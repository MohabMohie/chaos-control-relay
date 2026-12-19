#!/usr/bin/env python3
"""Desktop v3 routing, cross-slot RPC isolation, lease isolation, and WS reconnect tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_edge_crypto import ENV_V2, ENV_V3, ENV_V3_DESK, NOW_MS, OWNER_HASH, SPKI_B64, _clone, _flip_b64_bit
from tests.test_relay_hardening import _wait_until
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _make_test_campaign_lease, _ws_client_frame


async def _open_ws_raw(
    host: str,
    port: int,
    secret: str,
    *,
    slot: str = "mobile",
    nickname: str = "s25",
    platform: str | None = None,
    query_extra: str = "",
    auth_extra: dict[str, Any] | None = None,
    hmac_override: str | None = None,
    key_bytes: bytes = b"desk-route-wskey",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(key_bytes).decode("ascii")
    query = f"slot={slot}&nickname={nickname}"
    if platform is not None:
        query += f"&platform={platform}"
    if query_extra:
        query += f"&{query_extra.lstrip('?&')}"
    req = (
        f"GET /ws?{query} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()
    status_line = (await reader.readline()).decode("ascii")
    assert "101" in status_line, f"expected 101, got {status_line}"
    while (await reader.readline()) not in (b"\r\n", b"\n", b""):
        pass
    _, op_ch, raw_ch = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
    assert op_ch == 0x1, f"expected challenge text frame, got op={op_ch}"
    nonce = json.loads(raw_ch.decode("utf-8"))["nonce"]
    sig = (
        hmac_override
        if hmac_override is not None
        else hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    )
    auth_msg: dict[str, Any] = {"type": "auth", "hmac": sig, "slot": slot, "nickname": nickname}
    if platform is not None:
        auth_msg["platform"] = platform
    if auth_extra:
        auth_msg.update(auth_extra)
    writer.write(_ws_client_frame(0x1, json.dumps(auth_msg).encode("utf-8")))
    await writer.drain()
    _, op_reply, raw_reply = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
    assert op_reply == 0x1, f"expected auth reply text frame, got op={op_reply}"
    return reader, writer, json.loads(raw_reply.decode("utf-8"))


async def _read_next_rpc(reader: asyncio.StreamReader) -> dict[str, Any]:
    _, op, raw = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
    assert op == 0x1, f"expected rpc text frame, got op={op}"
    msg = json.loads(raw.decode("utf-8"))
    assert msg.get("type") == "rpc", f"expected rpc message, got {msg!r}"
    return msg


async def _send_rpc_result(writer: asyncio.StreamWriter, req_id: str, result: dict[str, Any]) -> None:
    frame = json.dumps({"type": "rpc_result", "id": req_id, "result": result}).encode("utf-8")
    writer.write(_ws_client_frame(0x1, frame))
    await writer.drain()


async def _ws_sync(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, marker: bytes = b"sync") -> None:
    writer.write(_ws_client_frame(0x9, marker))
    await writer.drain()
    _, op, data = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
    assert op == 0xA and data == marker, f"expected pong {marker!r}, got op={op} data={data!r}"


async def _close_ws(writer: asyncio.StreamWriter) -> OSError | None:
    if writer.is_closing():
        return None
    err: OSError | None = None
    try:
        writer.write(_ws_client_frame(0x8, b""))
        await writer.drain()
    except OSError as exc:
        err = exc
    writer.close()
    return err


class DesktopRoutingAndWsReconnectTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["OWNER_ECDSA_SPKI_B64"] = SPKI_B64
        os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH
        os.environ.pop("CHAOS_REVOKED_SPKIS", None)
        os.environ.pop("CHAOS_STRICT_WS_RECONNECT", None)
        self.fake_now_ms = NOW_MS
        self._ws_seq = 0

        crypto_patch = mock.patch.object(relay, "_chaos_crypto", None)
        crypto_patch.start()
        self.addCleanup(crypto_patch.stop)
        time_patch = mock.patch("time.time", side_effect=lambda: self.fake_now_ms / 1000.0)
        time_patch.start()
        self.addCleanup(time_patch.stop)

        self._td = tempfile.TemporaryDirectory()
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=Path(self._td.name) / "devices.json",
            clock_ms=lambda: self.fake_now_ms,
        )
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._tasks: list[asyncio.Task[Any]] = []
        self._writers: list[asyncio.StreamWriter] = []

    async def asyncTearDown(self) -> None:
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        for writer in self._writers:
            if not writer.is_closing():
                writer.close()
        await relay._shutdown_relay_state(self.state)
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _next_ws_key(self) -> bytes:
        self._ws_seq += 1
        return f"dr-ws-{self._ws_seq:010d}".encode("ascii")

    def _spawn_echo(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cmds: list[dict[str, Any]],
        *,
        slot_label: str,
    ) -> None:
        async def _loop() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(reader)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("event") == "remote_disconnect":
                        break
                    if msg.get("type") == "rpc":
                        payload = msg["payload"]
                        cmds.append(payload)
                        await _send_rpc_result(
                            writer,
                            msg["id"],
                            {
                                "ok": True,
                                "slot": slot_label,
                                "echo_task_id": payload.get("task_id"),
                                "echo_cmd": payload.get("cmd"),
                            },
                        )
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                self.assertIsNotNone(exc)
            finally:
                writer.close()

        self._tasks.append(asyncio.create_task(_loop()))

    async def _connect_ws(
        self,
        slot: str,
        *,
        nickname: str | None = None,
        platform: str | None = None,
        query_extra: str = "",
        auth_extra: dict[str, Any] | None = None,
        hmac_override: str | None = None,
        echo_cmds: list[dict[str, Any]] | None = None,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, dict[str, Any]]:
        eff_nick = nickname if nickname is not None else ("rog" if slot == "desktop" else "s25")
        eff_plat = platform if platform is not None else ("linux" if slot == "desktop" else None)
        reader, writer, reply = await _open_ws_raw(
            "127.0.0.1",
            self.port,
            TEST_SECRET,
            slot=slot,
            nickname=eff_nick,
            platform=eff_plat,
            query_extra=query_extra,
            auth_extra=auth_extra,
            hmac_override=hmac_override,
            key_bytes=self._next_ws_key(),
        )
        self._writers.append(writer)
        if echo_cmds is not None and reply.get("type") == "authed":
            self._spawn_echo(reader, writer, echo_cmds, slot_label=slot)
        return reader, writer, reply

    async def test_desktop_only_v3_routing_and_start_bg_isolation(self) -> None:
        desk_cmds: list[dict[str, Any]] = []
        _, _, auth = await self._connect_ws("desktop", echo_cmds=desk_cmds)
        self.assertEqual(auth.get("type"), "authed")
        await _wait_until(lambda: self.state.desktop_writer is not None and self.state.is_desktop_online())
        self.assertIsNone(self.state.phone_writer)
        self.assertFalse(self.state.is_mobile_online())

        c_rpc, b_rpc = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        self.assertEqual(c_rpc, 200)
        self.assertIs(b_rpc.get("ok"), True)
        self.assertEqual(b_rpc.get("slot"), "desktop")
        self.assertEqual(len(desk_cmds), 1)
        self.assertEqual(desk_cmds[0]["task_id"], ENV_V3_DESK["task_id"])
        self.assertEqual(desk_cmds[0]["sig_b64"], ENV_V3_DESK["sig_b64"])
        self.assertFalse(self.state.is_mobile_online())

        c_bat, b_bat = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", _clone(ENV_V3_DESK))
        self.assertEqual(c_bat, 200)
        self.assertIs(b_bat.get("ok"), True)
        self.assertEqual(b_bat.get("slot"), "desktop")
        self.assertEqual(len(desk_cmds), 2)
        self.assertEqual(desk_cmds[1]["task_id"], ENV_V3_DESK["task_id"])
        self.assertFalse(self.state.is_mobile_online())

        d_res = await relay._execute_drive_task_payload(self.state, "desk-drive-ok", _clone(ENV_V3_DESK))
        self.assertEqual(d_res["status"], "completed")
        self.assertIs(d_res.get("e2ee_v2"), True)
        self.assertIn("desktop", str(d_res.get("summary", "")).lower())
        self.assertEqual(len(desk_cmds), 3)
        self.assertEqual(desk_cmds[2]["task_id"], ENV_V3_DESK["task_id"])
        self.assertFalse(self.state.is_mobile_online())

        self.state.bg_display_active = False
        self.state.last_phone_activity = 123.5
        sbg_res = await relay.send_slot_action(self.state, "desktop", {"cmd": "start_bg"}, timeout_s=5.0)
        self.assertIs(sbg_res.get("ok"), True)
        self.assertEqual(desk_cmds[-1].get("cmd"), "start_bg")
        self.assertFalse(self.state.bg_display_active)
        self.assertEqual(self.state.last_phone_activity, 123.5)

    async def test_heartbeat_only_desktop_503_and_tampered_sig_403_before_online_probe(self) -> None:
        mob_cmds: list[dict[str, Any]] = []
        _, _, m_auth = await self._connect_ws("mobile", echo_cmds=mob_cmds)
        self.assertEqual(m_auth.get("type"), "authed")
        await _wait_until(self.state.is_mobile_online)

        tampered = {**_clone(ENV_V3_DESK), "sig_b64": _flip_b64_bit(ENV_V3_DESK["sig_b64"])}

        # Desktop completely offline: tampered sig rejected 403 before probing either slot online status.
        with (
            mock.patch.object(self.state, "is_desktop_ws_online", wraps=self.state.is_desktop_ws_online) as desk_probe,
            mock.patch.object(self.state, "is_mobile_online", wraps=self.state.is_mobile_online) as mob_probe,
        ):
            for route in ("/rpc", "/batch"):
                code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", tampered)
                self.assertEqual(code, 403)
            desk_probe.assert_not_called()
            mob_probe.assert_not_called()
        self.assertEqual(mob_cmds, [])

        # Heartbeat-only desktop (no WS): valid ENV_V3_DESK returns 503 and sends zero frames to phone_writer.
        c_hb, hb = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )
        self.assertEqual(c_hb, 200)
        self.assertIs(hb.get("online"), True)
        self.assertTrue(self.state.is_desktop_online())
        self.assertIsNone(self.state.desktop_writer)

        for route in ("/rpc", "/batch"):
            code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3_DESK))
            self.assertEqual(code, 503)
            self.assertEqual(body.get("error"), relay.DESKTOP_DISCONNECTED_MSG)
        self.assertEqual(mob_cmds, [])

        # Desktop WS online: tampered sig still rejected 403 before probing either slot online status.
        desk_cmds: list[dict[str, Any]] = []
        _, _, d_auth = await self._connect_ws("desktop", echo_cmds=desk_cmds)
        self.assertEqual(d_auth.get("type"), "authed")
        await _wait_until(lambda: self.state.desktop_writer is not None)
        with (
            mock.patch.object(self.state, "is_desktop_ws_online", wraps=self.state.is_desktop_ws_online) as desk_probe,
            mock.patch.object(self.state, "is_mobile_online", wraps=self.state.is_mobile_online) as mob_probe,
        ):
            for route in ("/rpc", "/batch"):
                code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", tampered)
                self.assertEqual(code, 403)
            desk_probe.assert_not_called()
            mob_probe.assert_not_called()
        self.assertEqual(desk_cmds, [])
        self.assertEqual(mob_cmds, [])

    async def test_invalid_v3_target_slot_rejected_403_in_passthrough_mode(self) -> None:
        mob_cmds: list[dict[str, Any]] = []
        desk_cmds: list[dict[str, Any]] = []
        await self._connect_ws("mobile", echo_cmds=mob_cmds)
        await self._connect_ws("desktop", echo_cmds=desk_cmds)
        await _wait_until(lambda: self.state.is_mobile_online() and self.state.desktop_writer is not None)

        bad_v3 = {**_clone(ENV_V3_DESK), "target_slot": "tablet"}
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            os.environ.pop("CHAOS_REVOKED_SPKIS", None)
            for payload in (bad_v3, {"chaos_envelope_v3": bad_v3}):
                wrapped = "chaos_envelope_v3" in payload
                for route in ("/rpc", "/batch"):
                    with self.subTest(route=route, wrapped=wrapped):
                        code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", payload)
                        self.assertEqual(code, 403)
                with self.subTest(route="drive", wrapped=wrapped):
                    d_res = await relay._execute_drive_task_payload(self.state, "bad-slot-drv", payload)
                    self.assertIsInstance(d_res, dict)
                    self.assertEqual(d_res.get("status"), "error")
        self.assertEqual(mob_cmds, [])
        self.assertEqual(desk_cmds, [])

    async def test_drive_worker_executes_desktop_only_v3_envelope(self) -> None:
        desk_cmds: list[dict[str, Any]] = []
        _, _, d_auth = await self._connect_ws("desktop", echo_cmds=desk_cmds)
        self.assertEqual(d_auth.get("type"), "authed")
        await _wait_until(lambda: self.state.desktop_writer is not None and self.state.is_desktop_ws_online())
        self.assertIsNone(self.state.phone_writer)
        self.assertFalse(self.state.is_mobile_online())

        class FakeDriveClient:
            def __init__(self) -> None:
                self.claimed: list[str] = []
                self.uploaded: dict[str, dict[str, Any]] = {}
                self._payloads: dict[str, dict[str, Any]] = {
                    "desk-1": _clone(ENV_V3_DESK),
                    "mob-1": {"task_id": "mob-plain", "steps": [{"cmd": "tree"}]},
                }

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks(self, *_args: str) -> list[dict[str, Any]]:
                base_meta = {
                    "shared": False,
                    "ownedByMe": True,
                    "owners": [{"me": True}],
                    "permissions": [{"type": "user", "role": "owner"}],
                    "appProperties": {"owner_hash": OWNER_HASH},
                }
                return [
                    {"id": "desk-1", "name": "task-desk-v3.json", **base_meta},
                    {"id": "mob-1", "name": "task-mob-plain.json", **base_meta},
                ]

            def claim_file(self, _tok: str, fid: str, name: str) -> dict[str, Any]:
                self.claimed.append(fid)
                return {"id": fid, "name": f"DONE_{name}"}

            def download_json(self, _tok: str, fid: str) -> dict[str, Any]:
                return self._payloads[fid]

            def upload_result(
                self, _tok: str, _folder: str, task_id: str, payload: dict[str, Any]
            ) -> dict[str, Any]:
                self.uploaded[task_id] = payload
                return {"id": f"up-{task_id}"}

        fake = FakeDriveClient()
        with mock.patch.dict(
            os.environ,
            {
                "GDRIVE_CLIENT_ID": "cid",
                "GDRIVE_CLIENT_SECRET": "csec",
                "GDRIVE_REFRESH_TOKEN": "rtok",
                "GDRIVE_QUEUE_FOLDER_ID": "mock-q-id",
                "GDRIVE_RESULTS_FOLDER_ID": "mock-r-id",
            },
            clear=False,
        ):
            processed = await relay.process_drive_queue_once(self.state, drive_client=fake)  # type: ignore[arg-type]

        self.assertEqual(processed, 2)
        self.assertEqual(fake.claimed, ["desk-1", "mob-1"])
        self.assertEqual(len(desk_cmds), 1)
        self.assertEqual(desk_cmds[0]["task_id"], ENV_V3_DESK["task_id"])

        desk_res = fake.uploaded[ENV_V3_DESK["task_id"]]
        self.assertEqual(desk_res.get("status"), "completed")
        self.assertIs(desk_res.get("e2ee_v2"), True)
        self.assertIn("desktop", str(desk_res.get("summary", "")).lower())

        mob_res = fake.uploaded["mob-plain"]
        self.assertEqual(mob_res.get("status"), "error")
        self.assertIn(relay.PHONE_DISCONNECTED_MSG, str(mob_res.get("summary", "")))
        self.assertIsNone(self.state.phone_writer)
        self.assertFalse(self.state.is_mobile_online())

    async def test_envelope_wrapper_conflicts_and_passthrough_investigate_lease_rejected(self) -> None:
        mob_cmds: list[dict[str, Any]] = []
        desk_cmds: list[dict[str, Any]] = []
        await self._connect_ws("mobile", echo_cmds=mob_cmds)
        await self._connect_ws("desktop", echo_cmds=desk_cmds)
        await _wait_until(lambda: self.state.is_mobile_online() and self.state.is_desktop_ws_online())

        conflict_cases = (
            (
                "dual_v2_v3",
                {"chaos_envelope_v2": _clone(ENV_V2), "chaos_envelope_v3": _clone(ENV_V3_DESK)},
            ),
            (
                "outer_target_slot_conflict",
                {"target_slot": "mobile", "chaos_envelope_v3": _clone(ENV_V3_DESK)},
            ),
            (
                "outer_phase_conflict",
                {"phase": "INVESTIGATE", "chaos_envelope_v3": _clone(ENV_V3)},
            ),
        )
        for label, payload in conflict_cases:
            for route in ("/rpc", "/batch"):
                with self.subTest(case=label, route=route):
                    code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", payload)
                    self.assertEqual(code, 403)
                    self.assertIs(body.get("ok"), False)
            with self.subTest(case=label, route="drive"):
                d_res = await relay._execute_drive_task_payload(self.state, f"drv-{label}", payload)
                self.assertEqual(d_res.get("status"), "error")

        lease_inv = _make_test_campaign_lease("camp-inv-pt", [{"cmd": "tree"}], now_ms=self.fake_now_ms)
        inv_env_with_lease = {
            **_clone(ENV_V3_DESK),
            "phase": "INVESTIGATE",
            "steps_sha256": lease_inv["steps_sha256"],
            "campaign_lease": lease_inv,
        }
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            os.environ.pop("CHAOS_REVOKED_SPKIS", None)
            for payload in (inv_env_with_lease, {"chaos_envelope_v3": inv_env_with_lease}):
                wrapped = "chaos_envelope_v3" in payload
                for route in ("/rpc", "/batch"):
                    with self.subTest(case="passthrough_inv_lease", route=route, wrapped=wrapped):
                        code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", payload)
                        self.assertEqual(code, 403)
                        self.assertEqual(body.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")
                with self.subTest(case="passthrough_inv_lease", route="drive", wrapped=wrapped):
                    d_res = await relay._execute_drive_task_payload(self.state, "drv-inv-lease", payload)
                    self.assertEqual(d_res.get("status"), "error")
                    self.assertEqual(d_res.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")

        self.assertFalse(
            self.state.campaign_ledger.has_active_lease("camp-inv-pt", device_id="desktop", now_ms=self.fake_now_ms)
        )
        self.assertEqual(mob_cmds, [])
        self.assertEqual(desk_cmds, [])

    async def test_desktop_lock_independence_and_active_runs_isolation(self) -> None:
        mob_r, mob_w, m_auth = await self._connect_ws("mobile")
        desk_r, desk_w, d_auth = await self._connect_ws("desktop")
        self.assertEqual(m_auth.get("type"), "authed")
        self.assertEqual(d_auth.get("type"), "authed")
        await _wait_until(lambda: self.state.is_mobile_online() and self.state.is_desktop_ws_online())

        desk_task = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", _clone(ENV_V3_DESK))
        )
        desk_msg = await _read_next_rpc(desk_r)
        self.assertTrue(self.state.desktop_task_lock.locked())
        self.assertFalse(self.state.task_lock.locked())
        self.assertEqual(self.state.active_runs, 0)

        mob_task = asyncio.create_task(
            asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/batch",
                {"steps": [{"cmd": "tree"}], "stop_bg_on_complete": False},
            )
        )
        mob_msg = await _read_next_rpc(mob_r)
        self.assertTrue(self.state.desktop_task_lock.locked())
        self.assertTrue(self.state.task_lock.locked())
        self.assertGreater(self.state.active_runs, 0)

        await _send_rpc_result(mob_w, mob_msg["id"], {"ok": True, "source": "mob_concurrent"})
        c_mob, b_mob = await asyncio.wait_for(mob_task, timeout=2.0)
        self.assertEqual(c_mob, 200)
        self.assertIs(b_mob.get("ok"), True)
        self.assertFalse(desk_task.done())
        self.assertTrue(self.state.desktop_task_lock.locked())
        self.assertFalse(self.state.task_lock.locked())
        self.assertEqual(self.state.active_runs, 0)

        await _send_rpc_result(desk_w, desk_msg["id"], {"ok": True, "source": "desk_done"})
        c_desk, b_desk = await asyncio.wait_for(desk_task, timeout=2.0)
        self.assertEqual(c_desk, 200)
        self.assertIs(b_desk.get("ok"), True)
        self.assertFalse(self.state.desktop_task_lock.locked())
        self.assertFalse(self.state.task_lock.locked())
        self.assertEqual(self.state.active_runs, 0)

    async def test_send_slot_action_cleans_pending_on_send_exception_and_cancel(self) -> None:
        await self._connect_ws("mobile")
        await self._connect_ws("desktop")
        await _wait_until(lambda: self.state.is_mobile_online() and self.state.is_desktop_ws_online())

        for slot in ("mobile", "desktop"):
            with self.subTest(slot=slot, case="send_exception"):
                with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=RuntimeError("boom")):
                    res = await relay.send_slot_action(self.state, slot, {"cmd": "ping"}, timeout_s=5.0)
                self.assertIs(res.get("ok"), False)
                self.assertIn("boom", str(res.get("error", "")))
                self.assertEqual(self.state.pending, {})
                self.assertEqual(self.state._pending_owners, {})

            with self.subTest(slot=slot, case="cancelled"):
                entered = asyncio.Event()
                release = asyncio.Event()

                async def _stall_send(*_args: Any, **_kwargs: Any) -> None:
                    entered.set()
                    await release.wait()

                with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=_stall_send):
                    task = asyncio.create_task(
                        relay.send_slot_action(self.state, slot, {"cmd": "ping"}, timeout_s=5.0)
                    )
                    await asyncio.wait_for(entered.wait(), timeout=2.0)
                    self.assertEqual(len(self.state.pending), 1)
                    self.assertEqual(len(self.state._pending_owners), 1)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                self.assertEqual(self.state.pending, {})
                self.assertEqual(self.state._pending_owners, {})

    async def test_heartbeat_non_bool_reconnect_rejected_400(self) -> None:
        await self._connect_ws("desktop")
        await _wait_until(self.state.is_desktop_ws_online)
        c_disc, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop"}
        )
        self.assertEqual(c_disc, 200)
        await _wait_until(lambda: not self.state.is_desktop_online())

        c_hb, b_hb = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux", "reconnect": "false"},
        )
        self.assertEqual(c_hb, 400)
        self.assertIs(b_hb.get("ok"), False)
        self.assertTrue(self.state.devices["desktop"]["disconnected_by_user"])
        self.assertFalse(self.state.is_desktop_online())

    async def test_cross_slot_rpc_result_spoofing_and_desktop_replacement_isolation(self) -> None:
        mob_r, mob_w, m_auth = await self._connect_ws("mobile")
        desk1_r, desk1_w, d1_auth = await self._connect_ws("desktop")
        self.assertEqual(m_auth.get("type"), "authed")
        self.assertEqual(d1_auth.get("type"), "authed")
        await _wait_until(lambda: self.state.phone_writer is not None and self.state.desktop_writer is not None)

        # Mobile WS spoofing desktop pending req_id is ignored; real desktop reply resolves it.
        desk_task = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk_msg = await _read_next_rpc(desk1_r)
        desk_rid = desk_msg["id"]
        self.assertEqual(self.state._pending_owners.get(desk_rid), (self.state.desktop_writer, "desktop"))
        await _send_rpc_result(mob_w, desk_rid, {"ok": False, "spoofed_by": "mobile"})
        await _ws_sync(mob_r, mob_w, b"m1")
        self.assertIn(desk_rid, self.state.pending)
        self.assertFalse(self.state.pending[desk_rid].done())
        self.assertFalse(desk_task.done())
        await _send_rpc_result(desk1_w, desk_rid, {"ok": True, "source": "desktop"})
        c_d, b_d = await asyncio.wait_for(desk_task, timeout=2.0)
        self.assertEqual(c_d, 200)
        self.assertEqual(b_d, {"ok": True, "source": "desktop"})

        # Desktop WS spoofing mobile pending req_id is ignored; real mobile reply resolves it.
        mob_task = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
        )
        mob_msg = await _read_next_rpc(mob_r)
        mob_rid = mob_msg["id"]
        self.assertEqual(self.state._pending_owners.get(mob_rid), (self.state.phone_writer, "mobile"))
        await _send_rpc_result(desk1_w, mob_rid, {"ok": False, "spoofed_by": "desktop"})
        await _ws_sync(desk1_r, desk1_w, b"d1")
        self.assertIn(mob_rid, self.state.pending)
        self.assertFalse(self.state.pending[mob_rid].done())
        self.assertFalse(mob_task.done())
        await _send_rpc_result(mob_w, mob_rid, {"ok": True, "source": "mobile"})
        c_m, b_m = await asyncio.wait_for(mob_task, timeout=2.0)
        self.assertEqual(c_m, 200)
        self.assertEqual(b_m, {"ok": True, "source": "mobile"})

        # Replacing desktop WS fails old desktop RPC immediately without disturbing mobile RPC,
        # and stale replaced desktop writer cannot spoof new desktop writer's req_id.
        mob_inflight = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
        )
        mob_rid2 = (await _read_next_rpc(mob_r))["id"]
        desk1_inflight = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk1_rid2 = (await _read_next_rpc(desk1_r))["id"]
        old_desk_writer = self.state.desktop_writer

        desk2_r, desk2_w, d2_auth = await self._connect_ws("desktop")
        self.assertEqual(d2_auth.get("type"), "authed")
        await _wait_until(lambda: self.state.desktop_writer is not None and self.state.desktop_writer is not old_desk_writer)

        c_old, b_old = await asyncio.wait_for(desk1_inflight, timeout=2.0)
        self.assertEqual(c_old, 200)
        self.assertIs(b_old.get("ok"), False)
        self.assertNotIn(desk1_rid2, self.state.pending)
        self.assertNotIn(desk1_rid2, self.state._pending_owners)
        self.assertIn(mob_rid2, self.state.pending)
        self.assertFalse(mob_inflight.done())

        desk2_inflight = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk2_rid = (await _read_next_rpc(desk2_r))["id"]
        self.assertEqual(self.state._pending_owners.get(desk2_rid), (self.state.desktop_writer, "desktop"))
        try:
            await _send_rpc_result(desk1_w, desk2_rid, {"ok": False, "spoofed_by": "stale_desktop"})
        except OSError as exc:
            self.assertIsInstance(exc, OSError)
        await _ws_sync(desk2_r, desk2_w, b"d2")
        self.assertIn(desk2_rid, self.state.pending)
        self.assertFalse(self.state.pending[desk2_rid].done())
        self.assertFalse(desk2_inflight.done())

        await _send_rpc_result(desk2_w, desk2_rid, {"ok": True, "source": "desk2"})
        c_d2, b_d2 = await asyncio.wait_for(desk2_inflight, timeout=2.0)
        self.assertEqual(c_d2, 200)
        self.assertEqual(b_d2, {"ok": True, "source": "desk2"})

        await _send_rpc_result(mob_w, mob_rid2, {"ok": True, "source": "mob_survived"})
        c_m2, b_m2 = await asyncio.wait_for(mob_inflight, timeout=2.0)
        self.assertEqual(c_m2, 200)
        self.assertEqual(b_m2, {"ok": True, "source": "mob_survived"})

    async def test_independent_disconnects_and_shutdown_clear_pending_owners(self) -> None:
        _, mob1_w, _ = await self._connect_ws("mobile")
        desk1_r, desk1_w, _ = await self._connect_ws("desktop")
        await _wait_until(lambda: self.state.is_mobile_online() and self.state.desktop_writer is not None)

        # Mobile WS close does not fail in-flight desktop RPC.
        desk_task1 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk_rid1 = (await _read_next_rpc(desk1_r))["id"]
        await _close_ws(mob1_w)
        await _wait_until(lambda: not self.state.is_mobile_online())
        self.assertIn(desk_rid1, self.state.pending)
        self.assertFalse(desk_task1.done())
        await _send_rpc_result(desk1_w, desk_rid1, {"ok": True, "case": "mob_close"})
        c1, b1 = await asyncio.wait_for(desk_task1, timeout=2.0)
        self.assertEqual((c1, b1), (200, {"ok": True, "case": "mob_close"}))

        # POST /devices/disconnect {"slot":"mobile"} does not fail in-flight desktop RPC.
        await self._connect_ws("mobile")
        await _wait_until(self.state.is_mobile_online)
        desk_task2 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk_rid2 = (await _read_next_rpc(desk1_r))["id"]
        c_dm, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "mobile"}
        )
        self.assertEqual(c_dm, 200)
        await _wait_until(lambda: not self.state.is_mobile_online())
        self.assertIn(desk_rid2, self.state.pending)
        self.assertFalse(desk_task2.done())
        await _send_rpc_result(desk1_w, desk_rid2, {"ok": True, "case": "mob_http_disc"})
        c2, b2 = await asyncio.wait_for(desk_task2, timeout=2.0)
        self.assertEqual((c2, b2), (200, {"ok": True, "case": "mob_http_disc"}))

        # Desktop WS close fails desktop RPC immediately without affecting mobile RPC.
        mob2_r, mob2_w, _ = await self._connect_ws("mobile")
        await _wait_until(self.state.is_mobile_online)
        mob_task1 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
        )
        mob_rid1 = (await _read_next_rpc(mob2_r))["id"]
        desk_task3 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk_rid3 = (await _read_next_rpc(desk1_r))["id"]
        await _close_ws(desk1_w)
        await _wait_until(lambda: self.state.desktop_writer is None)
        c3, b3 = await asyncio.wait_for(desk_task3, timeout=2.0)
        self.assertEqual(c3, 200)
        self.assertIs(b3.get("ok"), False)
        self.assertNotIn(desk_rid3, self.state.pending)
        self.assertNotIn(desk_rid3, self.state._pending_owners)
        self.assertIn(mob_rid1, self.state.pending)
        self.assertFalse(mob_task1.done())
        await _send_rpc_result(mob2_w, mob_rid1, {"ok": True, "case": "desk_close"})
        cm1, bm1 = await asyncio.wait_for(mob_task1, timeout=2.0)
        self.assertEqual((cm1, bm1), (200, {"ok": True, "case": "desk_close"}))

        # POST /devices/disconnect {"slot":"desktop"} fails desktop RPC immediately without affecting mobile RPC.
        desk2_r, _, _ = await self._connect_ws("desktop")
        await _wait_until(lambda: self.state.desktop_writer is not None)
        mob_task2 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
        )
        mob_rid2 = (await _read_next_rpc(mob2_r))["id"]
        desk_task4 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        desk_rid4 = (await _read_next_rpc(desk2_r))["id"]
        c_dd, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop"}
        )
        self.assertEqual(c_dd, 200)
        c4, b4 = await asyncio.wait_for(desk_task4, timeout=2.0)
        self.assertEqual(c4, 200)
        self.assertIs(b4.get("ok"), False)
        self.assertNotIn(desk_rid4, self.state.pending)
        self.assertNotIn(desk_rid4, self.state._pending_owners)
        self.assertIn(mob_rid2, self.state.pending)
        self.assertFalse(mob_task2.done())
        await _send_rpc_result(mob2_w, mob_rid2, {"ok": True, "case": "desk_http_disc"})
        cm2, bm2 = await asyncio.wait_for(mob_task2, timeout=2.0)
        self.assertEqual((cm2, bm2), (200, {"ok": True, "case": "desk_http_disc"}))

        # _shutdown_relay_state clears both state.pending and state._pending_owners.
        desk3_r, _, _ = await self._connect_ws("desktop")
        await _wait_until(lambda: self.state.desktop_writer is not None)
        mob_task3 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
        )
        await _read_next_rpc(mob2_r)
        desk_task5 = asyncio.create_task(
            asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", _clone(ENV_V3_DESK))
        )
        await _read_next_rpc(desk3_r)
        self.assertEqual(len(self.state.pending), 2)
        self.assertEqual(len(self.state._pending_owners), 2)
        await relay._shutdown_relay_state(self.state)
        self.assertEqual(self.state.pending, {})
        self.assertEqual(self.state._pending_owners, {})
        _, bm3 = await asyncio.wait_for(mob_task3, timeout=2.0)
        _, bd5 = await asyncio.wait_for(desk_task5, timeout=2.0)
        self.assertIs(bm3.get("ok"), False)
        self.assertIs(bd5.get("ok"), False)

    async def test_campaign_lease_ledger_desktop_isolation(self) -> None:
        mob_steps = [{"cmd": "tap", "x": 1, "y": 2}]
        desk_steps = [{"cmd": "tap", "x": 9, "y": 9}]
        lease_mob = _make_test_campaign_lease("camp-shared", mob_steps, now_ms=self.fake_now_ms)
        lease_desk = _make_test_campaign_lease("camp-shared", desk_steps, now_ms=self.fake_now_ms)

        c_rm, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"device_id": "mobile", "session_id": "s-mob", "campaign_lease": lease_mob},
        )
        c_rd, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"device_id": "desktop", "session_id": "s-desk", "campaign_lease": lease_desk},
        )
        self.assertEqual(c_rm, 200)
        self.assertEqual(c_rd, 200)
        self.assertEqual(
            self.state.campaign_ledger._entries[("mobile", "camp-shared")]["plan_digest_sha256"],
            lease_mob["plan_digest_sha256"],
        )
        self.assertEqual(
            self.state.campaign_ledger._entries[("desktop", "camp-shared")]["plan_digest_sha256"],
            lease_desk["plan_digest_sha256"],
        )

        lease_tab = _make_test_campaign_lease("camp-tablet", mob_steps, now_ms=self.fake_now_ms)
        c_tab, b_tab = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"device_id": "tablet", "session_id": "s-tab", "campaign_lease": lease_tab},
        )
        self.assertEqual(c_tab, 400)
        self.assertIs(b_tab.get("ok"), False)
        self.assertFalse(
            self.state.campaign_ledger.has_active_lease("camp-tablet", device_id="mobile", now_ms=self.fake_now_ms)
        )
        self.assertFalse(
            self.state.campaign_ledger.has_active_lease("camp-tablet", device_id="desktop", now_ms=self.fake_now_ms)
        )

        # target_slot="desktop" routes campaign_lease registration under device_id="desktop"
        # on /rpc, /batch, and Drive execution without colliding with mobile's entry.
        desk_cmds: list[dict[str, Any]] = []
        await self._connect_ws("desktop", echo_cmds=desk_cmds)
        await _wait_until(lambda: self.state.desktop_writer is not None)

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            os.environ.pop("CHAOS_REVOKED_SPKIS", None)

            for cid, mode in (
                ("camp-rpc-shared", "rpc"),
                ("camp-batch-shared", "batch"),
                ("camp-drive-shared", "drive"),
            ):
                l_mob = _make_test_campaign_lease(cid, mob_steps, now_ms=self.fake_now_ms)
                l_desk = _make_test_campaign_lease(cid, desk_steps, now_ms=self.fake_now_ms)
                self.state.campaign_ledger.register_or_verify_wave(
                    l_mob, device_id="mobile", session_id=f"sm-{mode}", now_ms=self.fake_now_ms
                )
                env_desk = {
                    **_clone(ENV_V3_DESK),
                    "phase": "EXECUTE_SILENTLY",
                    "steps_sha256": l_desk["steps_sha256"],
                    "session_id": f"sd-{mode}",
                    "campaign_lease": l_desk,
                }
                if mode == "rpc":
                    with mock.patch.object(
                        self.state.passthrough_campaign_ledger,
                        "verify_active_step_lease",
                        wraps=self.state.passthrough_campaign_ledger.verify_active_step_lease,
                    ) as verify_spy, mock.patch.object(
                        self.state.campaign_ledger,
                        "verify_active_step_lease",
                        wraps=self.state.campaign_ledger.verify_active_step_lease,
                    ) as real_spy:
                        code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", env_desk)
                    self.assertEqual(code, 200)
                    self.assertIs(body.get("ok"), True)
                    self.assertEqual(body.get("slot"), "desktop")
                    self.assertEqual(verify_spy.call_count, 1)
                    self.assertEqual(verify_spy.call_args.kwargs.get("device_id"), "desktop")
                    self.assertEqual(real_spy.call_count, 0)
                elif mode == "batch":
                    code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", env_desk)
                    self.assertEqual(code, 200)
                    self.assertIs(body.get("ok"), True)
                else:
                    d_res = await relay._execute_drive_task_payload(self.state, f"drv-{cid}", env_desk)
                    self.assertEqual(d_res["status"], "completed")
                    self.assertIn("desktop", str(d_res.get("summary", "")).lower())

                self.assertEqual(
                    self.state.campaign_ledger._entries[("mobile", cid)]["plan_digest_sha256"],
                    l_mob["plan_digest_sha256"],
                )
                self.assertNotIn(("desktop", cid), self.state.campaign_ledger._entries)
                if mode in ("batch", "drive"):
                    self.assertEqual(
                        self.state.passthrough_campaign_ledger._entries[("desktop", cid)]["plan_digest_sha256"],
                        l_desk["plan_digest_sha256"],
                    )

    async def _exercise_reconnect_slot(self, slot: str) -> bool:
        is_online = (
            self.state.is_mobile_online
            if slot == "mobile"
            else (lambda: self.state.desktop_writer is not None and self.state.is_desktop_online())
        )
        active_writer = (lambda: self.state.phone_writer) if slot == "mobile" else (lambda: self.state.desktop_writer)
        expected_refusal = {"event": "remote_disconnect", "slot": slot, "reason": "disconnected_by_user"}

        _, _, init_auth = await self._connect_ws(slot)
        self.assertEqual(init_auth.get("type"), "authed")
        await _wait_until(is_online)

        c_disc, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": slot})
        self.assertEqual(c_disc, 200)
        await _wait_until(lambda: not is_online())
        self.assertTrue(self.state.devices[slot]["disconnected_by_user"])

        # Default mode (CHAOS_STRICT_WS_RECONNECT unset).
        os.environ.pop("CHAOS_STRICT_WS_RECONNECT", None)
        for label, query_extra, auth_extra in (
            ("query_0", "reconnect=0", None),
            ("auth_false", "", {"reconnect": False}),
        ):
            with self.subTest(slot=slot, mode="default", case=label):
                r_ref, _, reply = await self._connect_ws(slot, query_extra=query_extra, auth_extra=auth_extra)
                self.assertEqual(reply, expected_refusal)
                _, op_close, _ = await asyncio.wait_for(relay._ws_read_frame(r_ref), timeout=2.0)
                self.assertEqual(op_close, 0x8)
                self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
                self.assertFalse(is_online())
                self.assertIsNone(active_writer())

        with self.subTest(slot=slot, mode="default", case="hmac_mismatch_before_disconnect"):
            _, _, reply_hmac = await self._connect_ws(
                slot, query_extra="reconnect=0", hmac_override="0" * 64
            )
            self.assertEqual(reply_hmac, {"type": "error", "error": "HMAC mismatch"})
            self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
            self.assertFalse(is_online())
            self.assertIsNone(active_writer())

        for label, bad_val in (("non_bool_str", "false"), ("non_bool_int", 1), ("non_bool_none", None)):
            with self.subTest(slot=slot, mode="default", case=label):
                _, _, reply_bad = await self._connect_ws(slot, auth_extra={"reconnect": bad_val})
                self.assertEqual(reply_bad.get("type"), "error")
                self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
                self.assertFalse(is_online())
                self.assertIsNone(active_writer())

        for label, query_extra, auth_extra in (
            ("query_multi_conflict", "reconnect=1&reconnect=0", None),
            ("query_empty", "reconnect=", None),
            ("query_ws_only", "reconnect=%20", None),
            ("query_invalid", "reconnect=invalid", None),
            ("query_0_auth_true_conflict", "reconnect=0", {"reconnect": True}),
        ):
            with self.subTest(slot=slot, mode="default", case=label):
                r_edge, _, reply_edge = await self._connect_ws(
                    slot, query_extra=query_extra, auth_extra=auth_extra
                )
                self.assertNotEqual(reply_edge.get("type"), "authed")
                self.assertTrue(
                    reply_edge == expected_refusal
                    or (reply_edge.get("type") == "error" and bool(reply_edge.get("error"))),
                    f"unexpected reconnect reply: {reply_edge!r}",
                )
                if reply_edge == expected_refusal:
                    _, op_close, _ = await asyncio.wait_for(relay._ws_read_frame(r_edge), timeout=2.0)
                    self.assertEqual(op_close, 0x8)
                self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
                self.assertFalse(is_online())
                self.assertIsNone(active_writer())

        with self.subTest(slot=slot, mode="default", case="omitted_legacy_allowed"):
            _, _, reply_ok = await self._connect_ws(slot)
            self.assertEqual(reply_ok.get("type"), "authed")
            await _wait_until(is_online)
            self.assertFalse(self.state.devices[slot]["disconnected_by_user"])

        # Strict mode (CHAOS_STRICT_WS_RECONNECT=1).
        c_disc2, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": slot})
        self.assertEqual(c_disc2, 200)
        await _wait_until(lambda: not is_online())
        os.environ["CHAOS_STRICT_WS_RECONNECT"] = "1"
        try:
            with self.subTest(slot=slot, mode="strict", case="hmac_mismatch_before_disconnect"):
                _, _, reply_hmac_s = await self._connect_ws(slot, hmac_override="0" * 64)
                self.assertEqual(reply_hmac_s, {"type": "error", "error": "HMAC mismatch"})
                self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
                self.assertFalse(is_online())
                self.assertIsNone(active_writer())

            with self.subTest(slot=slot, mode="strict", case="omitted_refused"):
                r_strict, _, reply_s = await self._connect_ws(slot)
                self.assertEqual(reply_s, expected_refusal)
                _, op_close, _ = await asyncio.wait_for(relay._ws_read_frame(r_strict), timeout=2.0)
                self.assertEqual(op_close, 0x8)
                self.assertTrue(self.state.devices[slot]["disconnected_by_user"])
                self.assertFalse(is_online())
                self.assertIsNone(active_writer())

            for label, query_extra, auth_extra in (
                ("query_1", "reconnect=1", None),
                ("auth_true", "", {"reconnect": True}),
            ):
                with self.subTest(slot=slot, mode="strict", case=label):
                    _, _, reply_ok = await self._connect_ws(slot, query_extra=query_extra, auth_extra=auth_extra)
                    self.assertEqual(reply_ok.get("type"), "authed")
                    await _wait_until(is_online)
                    self.assertFalse(self.state.devices[slot]["disconnected_by_user"])
                    c_d, _ = await asyncio.to_thread(
                        _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": slot}
                    )
                    self.assertEqual(c_d, 200)
                    await _wait_until(lambda: not is_online())
        finally:
            os.environ.pop("CHAOS_STRICT_WS_RECONNECT", None)

        return bool(self.state.devices[slot]["disconnected_by_user"])

    async def test_ws_coordinated_reconnect_semantics_mobile_and_desktop(self) -> None:
        self.assertTrue(await self._exercise_reconnect_slot("mobile"))
        self.assertTrue(await self._exercise_reconnect_slot("desktop"))

    async def test_ws_connected_field_and_drive_hinted_slot_skip(self) -> None:
        c0, d0 = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(c0, 200)
        by_slot0 = {d["slot"]: d for d in d0["devices"]}
        self.assertIs(by_slot0["mobile"]["ws_connected"], False)
        self.assertIs(by_slot0["desktop"]["ws_connected"], False)

        # HTTP heartbeat-only enrolled desktop: online=True, ws_connected=False.
        hc, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux", "reconnect": True},
        )
        self.assertEqual(hc, 200)
        _, dh = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        desk_hb = next(d for d in dh["devices"] if d["slot"] == "desktop")
        self.assertTrue(desk_hb["online"])
        self.assertIs(desk_hb["ws_connected"], False)

        desk_r, desk_w, _ = await self._connect_ws("desktop")
        try:
            await _wait_until(lambda: self.state.is_desktop_ws_online())
            _, d1 = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
            by_slot1 = {d["slot"]: d for d in d1["devices"]}
            self.assertIs(by_slot1["desktop"]["ws_connected"], True)
            self.assertIs(by_slot1["mobile"]["ws_connected"], False)

            # disconnected_by_user=True must report ws_connected=False even if writer still set.
            self.state.devices["desktop"]["disconnected_by_user"] = True
            _, d_disc = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
            self.assertIs(next(d for d in d_disc["devices"] if d["slot"] == "desktop")["ws_connected"], False)
            self.state.devices["desktop"]["disconnected_by_user"] = False

            claimed: list[str] = []
            uploaded: dict[str, dict[str, Any]] = {}
            pages_seen: list[str | None] = []
            base_ok = {
                "shared": False,
                "ownedByMe": True,
                "owners": [{"me": True}],
                "permissions": [{"type": "user", "role": "owner"}],
                "appProperties": {"owner_hash": OWNER_HASH, "target_slot": "mobile"},
            }
            page1 = [
                {"id": f"mob-hint-{i}", "name": f"task-mob-hint-{i}.json", **base_ok}
                for i in range(9)
            ] + [
                {
                    "id": "bad-foreign-mob",
                    "name": "task-foreign.json",
                    "shared": True,
                    "ownedByMe": False,
                    "owners": [{"me": False}],
                    "permissions": [{"type": "anyone", "role": "reader"}],
                    "appProperties": {"owner_hash": "f" * 64, "target_slot": "mobile"},
                }
            ]
            page2 = [
                {
                    "id": "desk-ready-1",
                    "name": "task-desk-ready.json",
                    "shared": False,
                    "ownedByMe": True,
                    "owners": [{"me": True}],
                    "permissions": [{"type": "user", "role": "owner"}],
                    "appProperties": {"owner_hash": OWNER_HASH, "target_slot": "desktop"},
                }
            ]

            class PagedHintedDriveClient:
                def get_access_token(self, *_a: str) -> str:
                    return "tok"

                def list_unclaimed_tasks_page(
                    self, _tok: str, _folder: str, page_token: str | None = None
                ) -> tuple[list[dict[str, Any]], str | None]:
                    pages_seen.append(page_token)
                    return (page1, "p2") if page_token is None else (page2, None)

                def claim_file(self, _tok: str, fid: str, name: str) -> dict[str, Any]:
                    claimed.append(fid)
                    return {"id": fid, "name": f"DONE_{name}"}

                def download_json(self, _tok: str, _fid: str) -> dict[str, Any]:
                    return {"task_id": "desk-ready-t", "steps": [{"cmd": "ping"}]}

                def upload_result(
                    self, _tok: str, _folder: str, task_id: str, payload: dict[str, Any]
                ) -> dict[str, Any]:
                    uploaded[task_id] = payload
                    return {"id": f"up-{task_id}"}

            with mock.patch.dict(
                os.environ,
                {
                    "GDRIVE_CLIENT_ID": "cid",
                    "GDRIVE_CLIENT_SECRET": "csec",
                    "GDRIVE_REFRESH_TOKEN": "rtok",
                    "GDRIVE_QUEUE_FOLDER_ID": "mock-q-id",
                    "GDRIVE_RESULTS_FOLDER_ID": "mock-r-id",
                    "CHAOS_EXPECTED_OWNER_HASH": OWNER_HASH,
                },
                clear=False,
            ):
                processed = await relay.process_drive_queue_once(self.state, drive_client=PagedHintedDriveClient())  # type: ignore[arg-type]

            self.assertEqual(pages_seen, [None, "p2"])
            self.assertIn("bad-foreign-mob", self.state._rejected_drive_files)
            self.assertIn("foreign", uploaded)
            self.assertEqual(claimed, ["desk-ready-1"])
            self.assertEqual(processed, 2)
        finally:
            del desk_r
            desk_w.close()
            await desk_w.wait_closed()

        await _wait_until(lambda: not self.state.is_desktop_ws_online())
        _, d_after = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertIs(next(d for d in d_after["devices"] if d["slot"] == "desktop")["ws_connected"], False)

        # Symmetric skip: mobile WS connected + desktop offline skips desktop-hinted file.
        mob_r, mob_w, _ = await self._connect_ws("mobile")
        try:
            await _wait_until(lambda: self.state.is_mobile_online())
            _, dm = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
            self.assertIs(next(d for d in dm["devices"] if d["slot"] == "mobile")["ws_connected"], True)
            sym_claimed: list[str] = []

            class DeskOnlyDrive:
                def get_access_token(self, *_a: str) -> str:
                    return "tok"

                def list_unclaimed_tasks_page(
                    self, _tok: str, _folder: str, page_token: str | None = None
                ) -> tuple[list[dict[str, Any]], str | None]:
                    del page_token
                    return (
                        [
                            {
                                "id": "desk-hint-only",
                                "name": "task-desk-only.json",
                                "shared": False,
                                "ownedByMe": True,
                                "owners": [{"me": True}],
                                "permissions": [{"type": "user", "role": "owner"}],
                                "appProperties": {"owner_hash": OWNER_HASH, "target_slot": "desktop"},
                            }
                        ],
                        None,
                    )

                def claim_file(self, _tok: str, fid: str, _name: str) -> dict[str, Any]:
                    sym_claimed.append(fid)
                    return {"id": fid}

            with mock.patch.dict(
                os.environ,
                {
                    "GDRIVE_CLIENT_ID": "cid",
                    "GDRIVE_CLIENT_SECRET": "csec",
                    "GDRIVE_REFRESH_TOKEN": "rtok",
                    "GDRIVE_QUEUE_FOLDER_ID": "mock-q-id",
                    "GDRIVE_RESULTS_FOLDER_ID": "mock-r-id",
                    "CHAOS_EXPECTED_OWNER_HASH": OWNER_HASH,
                },
                clear=False,
            ):
                p_sym = await relay.process_drive_queue_once(self.state, drive_client=DeskOnlyDrive())  # type: ignore[arg-type]
            self.assertEqual(p_sym, 0)
            self.assertEqual(sym_claimed, [])
        finally:
            del mob_r
            mob_w.close()
            await mob_w.wait_closed()

    async def test_drive_blind_envelope_error_semantics_and_safe_steps_executed(self) -> None:
        env_v3_mob = _clone(ENV_V3)
        env_v3_mob["target_slot"] = "mobile"
        cases = (
            ("desk_reject_0", ENV_V3_DESK, {"ok": False, "steps_executed": 0}, "Sealed desktop rejected ChaosEnvelope v3.", 0),
            (
                "desk_step_fail_2",
                ENV_V3_DESK,
                {"ok": False, "steps_executed": 2, "results": [{"ok": True}, {"ok": False}]},
                "Sealed desktop executed ChaosEnvelope v3 with step failure(s) (steps_executed=2).",
                2,
            ),
            (
                "desk_results_no_count",
                ENV_V3_DESK,
                {"ok": False, "results": [{"ok": True}]},
                "Sealed desktop executed ChaosEnvelope v3 with step failure(s) (steps_executed=0).",
                0,
            ),
            ("desk_explicit_err", ENV_V3_DESK, {"ok": False, "error": "boom", "steps_executed": 1}, "boom", 1),
            ("mob_v2_reject", ENV_V2, {"ok": False, "steps_executed": 0}, "Sealed phone rejected ChaosEnvelope v2.", 0),
            ("mob_v3_reject", env_v3_mob, {"ok": False, "steps_executed": 0}, "Sealed phone rejected ChaosEnvelope v3.", 0),
            (
                "mob_v3_step_fail",
                env_v3_mob,
                {"ok": False, "steps_executed": 3},
                "Sealed phone executed ChaosEnvelope v3 with step failure(s) (steps_executed=3).",
                3,
            ),
            ("malformed_none", ENV_V3_DESK, {"ok": False, "steps_executed": None}, "Sealed desktop rejected ChaosEnvelope v3.", 0),
            ("malformed_bool", ENV_V3_DESK, {"ok": False, "steps_executed": True}, "Sealed desktop rejected ChaosEnvelope v3.", 0),
            ("malformed_str", ENV_V3_DESK, {"ok": False, "steps_executed": "bad"}, "Sealed desktop rejected ChaosEnvelope v3.", 0),
            ("malformed_neg", ENV_V3_DESK, {"ok": False, "steps_executed": -2}, "Sealed desktop rejected ChaosEnvelope v3.", 0),
            ("ok_missing_steps", ENV_V3_DESK, {"ok": True}, "Executed blind E2EE ChaosEnvelope v3 on sealed desktop.", 1),
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            for label, env_doc, slot_reply, expected_summary, expected_steps in cases:
                with self.subTest(case=label):
                    self.state.passthrough_campaign_ledger = relay.CampaignLeaseLedger()
                    with (
                        mock.patch.object(self.state, "is_desktop_ws_online", return_value=True),
                        mock.patch.object(self.state, "is_mobile_online", return_value=True),
                        mock.patch.object(relay, "send_slot_action", new=mock.AsyncMock(return_value=slot_reply)),
                    ):
                        res = await relay._execute_drive_task_payload(self.state, f"e18-{label}", _clone(env_doc))
                    self.assertEqual(res["summary"], expected_summary)
                    self.assertEqual(res["steps_executed"], expected_steps)
                    self.assertEqual(res["output"], slot_reply)
                    if "step_fail" in label:
                        self.assertNotIn("rejected", res["summary"].lower())

    async def test_blind_batch_timeout_budget_and_partial_diagnostics(self) -> None:
        env_v3_mob = {**_clone(ENV_V3), "target_slot": "mobile"}
        partial_reply = {
            "ok": False,
            "error": "batch deadline exceeded",
            "steps_executed": 3,
            "results": [{"ok": True}, {"ok": True}, {"ok": False, "error": "timeout"}],
        }
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)

            for slot, env_doc in (("desktop", ENV_V3_DESK), ("mobile", env_v3_mob)):
                self.state.passthrough_campaign_ledger = relay.CampaignLeaseLedger()
                seen_calls: list[tuple[str, dict[str, Any], float, float]] = []

                async def _fake_send(_st: Any, tgt: str, payload: dict[str, Any], timeout_s: float = 20.0, max_timeout_s: float = 60.0) -> dict[str, Any]:
                    seen_calls.append((tgt, payload, timeout_s, max_timeout_s))
                    return partial_reply

                with (
                    mock.patch.object(self.state, "is_desktop_ws_online", return_value=True),
                    mock.patch.object(self.state, "is_mobile_online", return_value=True),
                    mock.patch.object(relay, "send_slot_action", side_effect=_fake_send),
                ):
                    code, b_res = await asyncio.to_thread(
                        _http_call,
                        "POST",
                        f"{self.base_url}/batch",
                        {"chaos_envelope_v3": _clone(env_doc), "timeout_ms": 45000},
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(b_res, partial_reply)

                    self.state.passthrough_campaign_ledger = relay.CampaignLeaseLedger()
                    d_res = await relay._execute_drive_task_payload(
                        self.state,
                        f"t20-{slot}",
                        {"chaos_envelope_v3": _clone(env_doc), "timeout_ms": 90000},
                    )
                    self.assertEqual(d_res["status"], "error")
                    self.assertEqual(d_res["steps_executed"], 3)
                    self.assertEqual(d_res["output"], partial_reply)

                self.assertEqual(seen_calls[0][0], slot)
                self.assertNotIn("timeout_ms", seen_calls[0][1])
                self.assertEqual(seen_calls[0][2], 45.0)
                self.assertEqual(seen_calls[0][3], 60.0)
                self.assertEqual(seen_calls[1][2], 60.0)
                self.assertEqual(seen_calls[1][3], 60.0)

            for bad_tm in (True, False, None, 0, -100, "45000", "bad", 10**400):
                with self.subTest(bad_timeout_ms=bad_tm):
                    c_bad, _ = await asyncio.to_thread(
                        _http_call,
                        "POST",
                        f"{self.base_url}/batch",
                        {"chaos_envelope_v3": _clone(ENV_V3_DESK), "timeout_ms": bad_tm},
                    )
                    self.assertEqual(c_bad, 400)
                    d_bad = await relay._execute_drive_task_payload(
                        self.state,
                        "t20-bad",
                        {"chaos_envelope_v3": _clone(ENV_V3_DESK), "timeout_ms": bad_tm},
                    )
                    self.assertEqual(d_bad["status"], "error")

            for non_finite in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(non_finite_timeout_ms=non_finite):
                    with self.assertRaises(ValueError):
                        relay._parse_blind_batch_timeout_s(
                            {"chaos_envelope_v3": _clone(ENV_V3_DESK), "timeout_ms": non_finite},
                            ENV_V3_DESK,
                        )

            # Envelope-only timeout_ms honored without outer wrapper override.
            env_only_s = relay._parse_blind_batch_timeout_s(
                {"chaos_envelope_v3": {**_clone(ENV_V3_DESK), "timeout_ms": 42_000}},
                {**_clone(ENV_V3_DESK), "timeout_ms": 42_000},
            )
            self.assertEqual(env_only_s, 42.0)

            # Conflicting outer vs envelope timeout_ms rejected.
            c_conf, _ = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/batch",
                {"chaos_envelope_v3": {**_clone(ENV_V3_DESK), "timeout_ms": 35000}, "timeout_ms": 45000},
            )
            self.assertEqual(c_conf, 400)

        # Health probe contract intact.
        c_hz, _ = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/healthz", None, token=None)
        self.assertEqual(c_hz, 200)
        c_h, _ = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/health", None, token=None)
        self.assertEqual(c_h, 401)

        # Relay-side RPC timeout reports timed_out + error_code.
        r_m, w_m, _ = await self._connect_ws("mobile")
        try:
            await _wait_until(self.state.is_mobile_online)
            with mock.patch("asyncio.wait_for", side_effect=asyncio.TimeoutError()):
                t_res = await relay.send_slot_action(self.state, "mobile", {"cmd": "ping"}, timeout_s=2.0)
            self.assertIs(t_res["ok"], False)
            self.assertIs(t_res["timed_out"], True)
            self.assertEqual(t_res["error_code"], "RPC_TIMEOUT")
        finally:
            del r_m
            w_m.close()
            await w_m.wait_closed()


if __name__ == "__main__":
    unittest.main()
