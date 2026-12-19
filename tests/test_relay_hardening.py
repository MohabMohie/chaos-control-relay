#!/usr/bin/env python3
"""Security, reliability, ADR-003 standalone fallback, and v1.3.0 device-manager tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.server
import json
import os
import socketserver
import stat
import tempfile
import threading
import time
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _make_test_campaign_lease, _ws_client_frame


async def _wait_until(predicate: Callable[[], bool], timeout_s: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = time.monotonic() + timeout_s
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for condition")
        tick: asyncio.Future[None] = loop.create_future()
        loop.call_later(0.005, lambda f=tick: None if f.done() else f.set_result(None))
        await tick


async def _open_authed_ws(
    host: str,
    port: int,
    secret: str,
    *,
    slot: str = "mobile",
    nickname: str = "s25",
    key_bytes: bytes = b"hardening-ws-key",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(key_bytes).decode("ascii")
    req = (
        f"GET /ws?slot={slot}&nickname={nickname} HTTP/1.1\r\n"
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
    _, _, raw_ch = await relay._ws_read_frame(reader)
    nonce = json.loads(raw_ch.decode("utf-8"))["nonce"]
    sig = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    writer.write(
        _ws_client_frame(
            0x1,
            json.dumps({"type": "auth", "hmac": sig, "slot": slot, "nickname": nickname}).encode("utf-8"),
        )
    )
    await writer.drain()
    _, _, raw_ok = await relay._ws_read_frame(reader)
    assert json.loads(raw_ok.decode("utf-8"))["type"] == "authed"
    return reader, writer


async def _raw_http_send(host: str, port: int, raw: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(raw)
        await writer.drain()
        return await asyncio.wait_for(reader.read(4096), timeout=3.0)
    finally:
        writer.close()


class RelayHardeningTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        self._td = tempfile.TemporaryDirectory()
        self.state_file = Path(self._td.name) / "devices.json"
        self.fake_now_ms = 1_800_000_000_000
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=self.state_file,
            clock_ms=lambda: self.fake_now_ms,
        )
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        self.port = self.server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._tasks: list[asyncio.Task[None]] = []

    async def asyncTearDown(self) -> None:
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        await relay._shutdown_relay_state(self.state)
        self.server.close()
        await self.server.wait_closed()
        self._td.cleanup()
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _spawn_phone_echo(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        cmds: list[dict[str, Any]],
        events: list[dict[str, Any]] | None = None,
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
                    if "event" in msg:
                        if events is not None:
                            events.append(msg)
                        if msg.get("event") == "remote_disconnect":
                            break
                        continue
                    if msg.get("type") == "rpc":
                        payload = msg["payload"]
                        cmds.append(payload)
                        reply = {
                            "type": "rpc_result",
                            "id": msg["id"],
                            "result": {"ok": True, "echo_cmd": payload.get("cmd")},
                        }
                        writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                        await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                self.assertIsNotNone(exc)
            finally:
                writer.close()

        self._tasks.append(asyncio.create_task(_loop()))

    async def test_devices_lifecycle_ttl_rename_disconnect_and_atomic_state(self) -> None:
        events: list[dict[str, Any]] = []
        cmds: list[dict[str, Any]] = []
        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, cmds, events)
        await _wait_until(self.state.is_mobile_online)

        code, hb = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(hb["online"])

        self.assertTrue(self.state_file.is_file())
        self.assertEqual(stat.S_IMODE(self.state_file.stat().st_mode), 0o600)
        self.assertEqual(list(self.state_file.parent.glob("*.tmp")), [])

        self.fake_now_ms += 46_000
        code, devs = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(code, 200)
        self.assertFalse(devs["devices"][1]["online"])

        c409, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/rename", {"slot": "mobile", "new_nickname": "rog"}
        )
        self.assertEqual(c409, 409)
        c200, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/rename", {"slot": "mobile", "new_nickname": "phone_1"}
        )
        self.assertEqual(c200, 200)
        await _wait_until(lambda: {"event": "device_renamed", "slot": "mobile", "nickname": "phone_1"} in events)

        prev_seen = self.state.devices["mobile"]["last_seen_ms"]
        self.fake_now_ms += 1_000
        writer.write(
            _ws_client_frame(
                0x1,
                json.dumps({"type": "device_hello", "slot": "desktop", "nickname": "hijacked", "platform": "windows"}).encode("utf-8"),
            )
        )
        await writer.drain()
        await _wait_until(lambda: self.state.devices["mobile"]["last_seen_ms"] > prev_seen)
        _, devs_after = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/devices")
        self.assertEqual(devs_after["devices"][1]["nickname"], "rog")
        self.assertEqual(devs_after["devices"][1]["platform"], "linux")

        c_dd, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop"}
        )
        self.assertEqual(c_dd, 200)
        _, hb_blocked = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/heartbeat", {"slot": "desktop", "nickname": "rog", "platform": "linux"}
        )
        self.assertTrue(hb_blocked["disconnected_by_user"])
        self.assertFalse(hb_blocked["online"])
        c_rec, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "desktop", "action": "reconnect"}
        )
        self.assertEqual(c_rec, 200)

        c_dm, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "mobile"}
        )
        self.assertEqual(c_dm, 200)
        await _wait_until(lambda: any(e.get("event") == "remote_disconnect" and e.get("slot") == "mobile" for e in events))
        self.assertFalse(self.state.is_mobile_online())

    async def test_adr003_standalone_guards_phase0_swipes_and_item_groups_deferral(self) -> None:
        cmds: list[dict[str, Any]] = []
        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, cmds)
        await _wait_until(self.state.is_mobile_online)

        c403, body403 = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 10, "y": 20})
        self.assertEqual(c403, 403)
        self.assertEqual(body403["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        c_sw, body_sw = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"phase": "INVESTIGATE", "steps": [{"cmd": "swipe", "x1": 100, "y1": 100, "x2": 105, "y2": 105, "duration_ms": 50}]},
        )
        self.assertEqual(c_sw, 403)
        self.assertEqual(body_sw["error_code"], "PHASE0_MUTATION_FORBIDDEN")

        c_ig0, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "item_groups": []}
        )
        self.assertEqual(c_ig0, 403)

        c_fk, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "steps": [{"cmd": "ping", "shell": True}]}
        )
        self.assertEqual(c_fk, 403)

        relay._validate_phase0_relay_payload({
            "phase": "INVESTIGATE",
            "v": 2,
            "alg": "ECDSA-P256+AES-256-GCM",
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
        })

        groups = [
            {
                "item_id": "drift_item",
                "preconditions": {"expect_package": "com.expected.app"},
                "observed_state": {"package": "com.other.app"},
                "steps": [{"cmd": "tap", "x": 10, "y": 20}],
            },
            {
                "item_id": "ok_item",
                "preconditions": {"expect_package": "com.expected.app"},
                "observed_state": {"package": "com.expected.app"},
                "steps": [{"cmd": "tap", "x": 30, "y": 40}],
            },
        ]
        lease = _make_test_campaign_lease("camp-h1", groups, now_ms=self.fake_now_ms)
        c_reg, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/campaign/register-lease", {"campaign_lease": lease}
        )
        self.assertEqual(c_reg, 200)

        c_pdig, body_pdig = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "approved_items": ["tampered"], "campaign_lease": lease},
        )
        self.assertEqual(c_pdig, 403)
        self.assertEqual(body_pdig["error_code"], "PLAN_DIGEST_MISMATCH")

        c_exec, exec_res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "campaign_lease": lease, "stop_bg_on_complete": True},
        )
        self.assertEqual(c_exec, 200)
        self.assertEqual(exec_res["status"], "COMPLETED_WITH_SKIPS")
        self.assertEqual(len(exec_res["unexpected_findings"]), 1)
        self.assertEqual(exec_res["unexpected_findings"][0]["item_id"], "drift_item")
        self.assertEqual(exec_res["unexpected_findings"][0]["action"], "SKIPPED_LEFT_UNTOUCHED")
        self.assertEqual([c["cmd"] for c in cmds], ["tap", "stop_bg"])
        self.assertEqual(cmds[0]["x"], 30)

        c_dup, dup_res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"item_groups": groups, "campaign_lease": lease},
        )
        self.assertEqual(c_dup, 409)
        self.assertEqual(dup_res["error_code"], "APPROVAL_BUDGET_EXCEEDED")

        ledger = relay.CampaignLeaseLedger(max_entries=16)
        for i in range(16):
            ttl = 1000 if i == 0 else 300_000
            l_i = _make_test_campaign_lease(f"c-{i}", [{"cmd": "ping"}], ttl_ms=ttl, now_ms=self.fake_now_ms)
            ledger.register_or_verify_wave(l_i, session_id=f"s-{i}", now_ms=self.fake_now_ms)
        l_16 = _make_test_campaign_lease("c-16", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignLedgerFullError):
            ledger.register_or_verify_wave(l_16, session_id="s-16", now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(l_16, session_id="s-16", now_ms=self.fake_now_ms + 1001)
        self.assertNotIn("mobile:s-0", ledger._active_session_campaign)

    async def test_require_e2ee_v2_enforced_on_rpc_batch_and_goal(self) -> None:
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        os.environ["GEMINI_API_KEY"] = "test-key"
        for path, body in (
            ("/rpc", {"cmd": "ping"}),
            ("/batch", {"steps": [{"cmd": "ping"}]}),
            ("/goal", {"goal": "check screen"}),
        ):
            code, res = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
            self.assertEqual(code, 403, f"{path} must reject plaintext when CHAOS_REQUIRE_E2EE_V2=1")
            self.assertIn("CHAOS_REQUIRE_E2EE_V2", res["error"])

    async def test_drive_firewall_pre_claim_dedupe_and_sanitization(self) -> None:
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"shared": True})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"ownedByMe": False})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"sharedWithMeTime": "2026-01-01T00:00:00Z"})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"permissions": [{"type": "anyone", "role": "reader"}]})
        with self.assertRaises(relay.DriveSingleOwnerError):
            relay.verify_drive_file_single_owner({"appProperties": {"owner_hash": "é-non-ascii"}}, expected_owner_hash="abc")
        with mock.patch.dict(os.environ, {"CHAOS_OWNER_PBKDF2_SALT_B64": "!!!not-base64!!!"}):
            with self.assertRaises(relay.DriveSingleOwnerError):
                relay.verify_drive_file_single_owner(
                    {"owners": [{"emailAddress": "owner@example.com", "me": True}]},
                    expected_owner_hash="abc",
                )

        self.assertEqual(relay._derive_task_id("task-../../evil?.json", {}), "evil")
        self.assertEqual(relay._drive_query_escape("a'b\\c"), "a\\'b\\\\c")

        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET)
        self._spawn_phone_echo(reader, writer, [])
        await _wait_until(self.state.is_mobile_online)
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "mock-q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "mock-r-id"

        class FakeDriveClient:
            def __init__(self) -> None:
                self.claimed: list[str] = []
                self.uploaded: list[str] = []

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks(self, *_args: str) -> list[dict[str, Any]]:
                return [{"id": "ext-1", "name": "task-shared.json", "shared": True, "ownedByMe": False}]

            def claim_file(self, _tok: str, fid: str, _name: str) -> dict[str, Any]:
                self.claimed.append(fid)
                return {"id": fid, "name": f"DONE_{_name}"}

            def download_json(self, *_args: str) -> dict[str, Any]:
                raise AssertionError("must not download rejected file")

            def upload_result(self, _tok: str, _folder: str, task_id: str, _payload: dict[str, Any]) -> dict[str, Any]:
                self.uploaded.append(task_id)
                return {"id": "up-1"}

        fake = FakeDriveClient()
        c1 = await relay.process_drive_queue_once(self.state, drive_client=fake)  # type: ignore[arg-type]
        c2 = await relay.process_drive_queue_once(self.state, drive_client=fake)  # type: ignore[arg-type]
        self.assertEqual(c1, 1)
        self.assertEqual(c2, 0)
        self.assertEqual(fake.claimed, [])
        self.assertEqual(fake.uploaded, ["shared"])

    async def test_ws_and_http_security_edge_cases_and_goal_resilience(self) -> None:
        raw_non_ascii_auth = (
            b"GET /devices HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Authorization: Bearer \xff\xfe\r\n\r\n"
        )
        resp_auth = await _raw_http_send("127.0.0.1", self.port, raw_non_ascii_auth)
        self.assertTrue(resp_auth.startswith(b"HTTP/1.1 401"))

        too_many_headers = b"GET /healthz HTTP/1.1\r\n" + b"".join(
            f"X-H-{i}: v\r\n".encode("ascii") for i in range(relay.MAX_HTTP_HEADERS + 2)
        ) + b"\r\n"
        resp_431 = await _raw_http_send("127.0.0.1", self.port, too_many_headers)
        self.assertTrue(resp_431.startswith(b"HTTP/1.1 431"))

        bad_ws_req = (
            b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Key: not-valid-key\r\n\r\n"
        )
        resp_ws400 = await _raw_http_send("127.0.0.1", self.port, bad_ws_req)
        self.assertTrue(resp_ws400.startswith(b"HTTP/1.1 400"))

        chunked_req = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ).encode("ascii")
        resp_chunked = await _raw_http_send("127.0.0.1", self.port, chunked_req)
        self.assertTrue(resp_chunked.startswith(b"HTTP/1.1 400"))

        r_bad, w_bad = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            key = base64.b64encode(b"bad-hmac-ws-key!").decode("ascii")
            w_bad.write(
                f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUpgrade: websocket\r\n"
                f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode("ascii")
            )
            await w_bad.drain()
            await r_bad.readline()
            while (await r_bad.readline()) not in (b"\r\n", b"\n", b""):
                pass
            await relay._ws_read_frame(r_bad)
            w_bad.write(_ws_client_frame(0x1, json.dumps({"type": "auth", "hmac": "é-non-ascii"}).encode("utf-8")))
            await w_bad.drain()
            _, _, err_raw = await asyncio.wait_for(relay._ws_read_frame(r_bad), timeout=2.0)
            self.assertEqual(json.loads(err_raw.decode("utf-8"))["error"], "HMAC mismatch")
        finally:
            w_bad.close()

        _, w_ping = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"ping-limit-wskey")
        try:
            await _wait_until(self.state.is_mobile_online)
            w_ping.write(_ws_client_frame(0x9, b"P" * 126, fin=True))
            await w_ping.drain()
            await _wait_until(lambda: self.state.phone_writer is None)
        finally:
            w_ping.close()

        c_ms, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/goal", {"goal": "x", "max_steps": "abc"})
        self.assertEqual(c_ms, 400)
        c_tm, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping", "timeout_ms": "bad"})
        self.assertEqual(c_tm, 400)

        _, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"cancel-clean-key")
        await _wait_until(self.state.is_mobile_online)
        act_task = asyncio.create_task(relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=10.0))
        await _wait_until(lambda: len(self.state.pending) == 1)
        act_task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await act_task
        self.assertEqual(len(self.state.pending), 0)

        os.environ["GEMINI_API_KEY"] = "test-key"
        with mock.patch.object(relay, "_call_gemini_generate_content", side_effect=RuntimeError("upstream 500")):
            c_502, b_502 = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/goal",
                {"goal": "read screen", "stop_bg_on_complete": False},
            )
        self.assertEqual(c_502, 502)
        self.assertFalse(b_502["ok"])

        class BigHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                body = b"X" * 2048
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True

        httpd = Server(("127.0.0.1", 0), BigHandler)
        t = threading.Thread(target=lambda: httpd.serve_forever(poll_interval=0.02), daemon=True)
        t.start()
        try:
            with self.assertRaises(RuntimeError):
                relay._http_request_bytes(
                    "GET",
                    f"http://127.0.0.1:{httpd.server_address[1]}/big",
                    {},
                    max_response_bytes=512,
                )
        finally:
            httpd.shutdown()
            httpd.server_close()
            t.join(timeout=2.0)

        script = [
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "tap", "args": {"x": "oops", "y": 10}}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "finish_task", "args": {"summary": "recovered"}}}]}}]},
        ]
        with mock.patch.object(relay, "_call_gemini_generate_content", side_effect=script):
            g_res = await relay.run_goal_loop(self.state, "test", "key", stop_bg_on_complete=False)
        self.assertTrue(g_res["ok"])
        self.assertEqual(g_res["summary"], "recovered")

        writer.close()

    async def test_r1_adversarial_regressions(self) -> None:
        # H-6: Duplicate headers hit MAX_HTTP_HEADERS
        dup_headers = b"GET /healthz HTTP/1.1\r\n" + b"X-Dup: 1\r\n" * (relay.MAX_HTTP_HEADERS + 2) + b"\r\n"
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, dup_headers)).startswith(b"HTTP/1.1 431"))

        # L-1: Empty Transfer-Encoding and underscore Content-Length rejected
        empty_te = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Transfer-Encoding:\r\n\r\n"
        ).encode("ascii")
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, empty_te)).startswith(b"HTTP/1.1 400"))
        bad_cl = (
            f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TEST_SECRET}\r\n"
            "Content-Length: 1_3\r\n\r\n{}"
        ).encode("ascii")
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, bad_cl)).startswith(b"HTTP/1.1 400"))

        # M-1: Non-hex digest rejected; wave 0 cannot run after wave 1
        bad_lease = _make_test_campaign_lease("nonhex-c", [{"cmd": "ping"}], plan_digest_sha256="z" * 64, now_ms=self.fake_now_ms)
        c_nh, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/campaign/register-lease", {"campaign_lease": bad_lease})
        self.assertEqual(c_nh, 400)
        ledger = relay.CampaignLeaseLedger()
        l0 = _make_test_campaign_lease("w-order", [{"cmd": "ping"}], wave_index=0, now_ms=self.fake_now_ms)
        l1 = _make_test_campaign_lease("w-order", [{"cmd": "ping"}], wave_index=1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(l0, device_id="mobile", now_ms=self.fake_now_ms, source="endpoint")
        ledger.register_or_verify_wave(l1, device_id="mobile", now_ms=self.fake_now_ms, source="batch")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave(l0, device_id="mobile", now_ms=self.fake_now_ms, source="batch", allow_pre_registered_once=True)

        # M-2: Overflow/bool swipe coords and desktop ops rejected on mobile Phase 0
        for bad_step in (
            {"cmd": "swipe", "x1": -1e308, "y1": 0, "x2": 1e308, "y2": 0, "duration_ms": 300},
            {"cmd": "swipe", "x1": False, "y1": 0, "x2": True, "y2": 120, "duration_ms": 300},
            {"cmd": "desktop.window_list"},
        ):
            c_m2, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {"phase": "INVESTIGATE", "steps": [bad_step]}
            )
            self.assertEqual(c_m2, 403)

        # M-5: Unsupported plaintext waves container rejected
        with self.assertRaises(ValueError):
            relay._verify_plaintext_lease_digests({"waves": []}, l0)

        # M-8: /goal rejects INVESTIGATE with campaign_lease and returns error_code
        c_m8, b_m8 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "inspect", "phase": "INVESTIGATE", "campaign_lease": l0},
        )
        self.assertEqual(c_m8, 403)
        self.assertEqual(b_m8["error_code"], "PHASE0_MUTATION_FORBIDDEN")

        # H-4: Offline phone 503 must NOT consume wave-0 lease
        tap_step = [{"cmd": "tap", "x": 5, "y": 6}]
        offline_lease = _make_test_campaign_lease("offline-retry", tap_step, now_ms=self.fake_now_ms)
        c_off, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"steps": tap_step, "campaign_lease": offline_lease}
        )
        self.assertEqual(c_off, 503)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("offline-retry"))

        # Connect phone for remaining live assertions
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r1-live-ws-key-1")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)

        # H-4 retry succeeds once phone connects
        c_on, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/batch", {"steps": tap_step, "campaign_lease": offline_lease}
        )
        self.assertEqual(c_on, 200)

        # B-1 & M-4: Mixed plaintext+envelope rejected, pure envelope forwarded without outer keys, env contains_mutations checked
        env_only = {"v": 2, "alg": "ECDSA-P256+AES-256-GCM", "ciphertext_b64": "AAAA", "sig_b64": "BBBB"}
        os.environ["CHAOS_REQUIRE_E2EE_V2"] = "1"
        c_mix, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "chaos_envelope_v2": env_only}
        )
        self.assertEqual(c_mix, 403)
        cmds.clear()
        c_pure, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"chaos_envelope_v2": env_only, "extra_tag": "ignored"}
        )
        self.assertEqual(c_pure, 200)
        self.assertEqual(cmds[-1], env_only)
        c_env_mut, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"phase": "INVESTIGATE", "chaos_envelope_v2": {**env_only, "contains_mutations": True}},
        )
        self.assertEqual(c_env_mut, 403)
        c_env_sh, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"phase": "INVESTIGATE", "chaos_envelope_v2": env_only, "shell": "id"},
        )
        self.assertEqual(c_env_sh, 403)
        del os.environ["CHAOS_REQUIRE_E2EE_V2"]

        # H-1: Invalid first-call steps_sha256 does not pollute ledger; drift rejected
        bad_s1 = _make_test_campaign_lease("pollute-c", [{"cmd": "tap", "x": 99, "y": 99}], now_ms=self.fake_now_ms)
        c_pol, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "campaign_lease": bad_s1}
        )
        self.assertEqual(c_pol, 403)
        self.assertFalse(self.state.campaign_ledger.has_active_lease("pollute-c"))
        good_s1 = _make_test_campaign_lease("drift-c", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        c_g1, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "campaign_lease": good_s1}
        )
        self.assertEqual(c_g1, 200)
        alt_step = {"cmd": "tap", "x": 3, "y": 4}
        drift_s2 = {**good_s1, "steps_sha256": relay._canonical_steps_sha256_fallback([alt_step])}
        c_g2, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {**alt_step, "campaign_lease": drift_s2}
        )
        self.assertEqual(c_g2, 409)

        # H-2: target_nickname spoofing cannot bypass session_id campaign lock
        sess_a = _make_test_campaign_lease("sess-a", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        sess_b = _make_test_campaign_lease("sess-b", [{"cmd": "tap", "x": 1, "y": 2}], now_ms=self.fake_now_ms)
        c_sa, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "tap", "x": 1, "y": 2, "session_id": "s1", "campaign_lease": sess_a}
        )
        self.assertEqual(c_sa, 200)
        c_sb, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"cmd": "tap", "x": 1, "y": 2, "target_nickname": "spoof", "session_id": "s1", "campaign_lease": sess_b},
        )
        self.assertEqual(c_sb, 409)

        # H-3 & M-3: tree failure skips item cleanly; forbidden key in item_groups rejected before item 0
        cmds.clear()
        orig_send = relay.send_phone_action

        async def _fail_tree(st: relay.RelayState, pl: dict[str, Any], **kw: Any) -> dict[str, Any]:
            if pl.get("cmd") == "tree":
                return {"ok": False, "error": "timeout"}
            return await orig_send(st, pl, **kw)

        with mock.patch.object(relay, "send_phone_action", side_effect=_fail_tree):
            tree_res = await relay._execute_campaign_item_groups_async(
                self.state,
                [{"item_id": "g1", "preconditions": {"expect_empty_composer": True, "forbid_unread_drift": True}, "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
                stop_bg_on_complete=False,
            )
        self.assertEqual(tree_res["unexpected_findings"][0]["reason"], "PRECONDITION_TREE_FAILED")
        self.assertEqual(cmds, [])
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            await relay._execute_campaign_item_groups_async(
                self.state,
                [{"item_id": "bad", "steps": [{"cmd": "ping", "shell": "id"}]}],
                stop_bg_on_complete=False,
            )

        # M-9: REPLACE_WITH_* folder skips Drive polling; missing shared/ownedByMe rejected
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "mock-r-id"

        class PartialDrive:
            def __init__(self) -> None:
                self.listed = 0
                self.uploaded = 0

            def get_access_token(self, *_a: str) -> str:
                return "tok"

            def list_unclaimed_tasks(self, *_a: str) -> list[dict[str, Any]]:
                self.listed += 1
                return [{"id": "partial-1", "name": "task-p.json"}]

            def upload_result(self, *_a: Any) -> dict[str, Any]:
                self.uploaded += 1
                return {"id": "u"}

        pd = PartialDrive()
        self.assertEqual(await relay.process_drive_queue_once(self.state, drive_client=pd), 0)  # type: ignore[arg-type]
        self.assertEqual(pd.listed, 0)
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "mock-q-id"
        self.assertEqual(await relay.process_drive_queue_once(self.state, drive_client=pd), 1)  # type: ignore[arg-type]
        self.assertEqual(pd.uploaded, 1)

        # M-7: Stale replaced writer's device_hello must NOT overwrite active mobile nickname
        r2, w2 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, nickname="fresh_mob", key_bytes=b"r1-live-ws-key-2")
        self._spawn_phone_echo(r2, w2, cmds)
        await _wait_until(lambda: self.state.phone_writer is not None and self.state.devices["mobile"]["nickname"] == "fresh_mob")
        w1.write(_ws_client_frame(0x1, json.dumps({"type": "device_hello", "slot": "mobile", "nickname": "stale_mob"}).encode("utf-8")))
        w1.close()
        w2.close()
        self.assertEqual(self.state.devices["mobile"]["nickname"], "fresh_mob")

        # L-3: Non-dict rpc_result normalized cleanly
        r3, w3 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r1-live-ws-key-3")
        await _wait_until(lambda: self.state.phone_writer is not None)
        rpc_task = asyncio.create_task(relay.send_phone_action(self.state, {"cmd": "ping"}, timeout_s=5.0))
        _, _, rpc_frame = await asyncio.wait_for(relay._ws_read_frame(r3), timeout=2.0)
        rid = json.loads(rpc_frame.decode("utf-8"))["id"]
        w3.write(_ws_client_frame(0x1, json.dumps({"type": "rpc_result", "id": rid, "result": "oops"}).encode("utf-8")))
        await w3.drain()
        norm_res = await rpc_task
        self.assertEqual(norm_res, {"ok": False, "error": "invalid result"})
        w3.close()

    async def test_r2_adversarial_regressions(self) -> None:
        # H-1: Direct & wrapped envelope mixing and Phase 0 item_groups inside env_v2 rejected
        direct_mixed = {
            "v": 2,
            "alg": "ECDSA-P256+AES-256-GCM",
            "ciphertext_b64": "AAAA",
            "sig_b64": "BBBB",
            "cmd": "tap",
            "x": 10,
            "y": 20,
            "shell": "id",
        }
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields(direct_mixed, direct_mixed)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({}, direct_mixed)
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._validate_phase0_relay_payload({
                "phase": "INVESTIGATE",
                "chaos_envelope_v2": {
                    "v": 2,
                    "alg": "ECDSA-P256+AES-256-GCM",
                    "ciphertext_b64": "AAAA",
                    "sig_b64": "BBBB",
                    "item_groups": [{"item_id": "x", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
                },
            })

        # H-2: register_or_verify_wave preserves steps_sha256; read-only /rpc rejects empty steps_sha256
        ledger = relay.CampaignLeaseLedger()
        tap1 = [{"cmd": "tap", "x": 1, "y": 2}]
        tap2 = [{"cmd": "tap", "x": 9, "y": 9}]
        lease1 = _make_test_campaign_lease("r2-c1", tap1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(lease1, device_id="mobile", session_id="s1", now_ms=self.fake_now_ms, source="batch")
        lease_drift = {**lease1, "steps_sha256": relay._canonical_steps_sha256_fallback(tap2)}
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(lease_drift, device_id="mobile", session_id="s1", now_ms=self.fake_now_ms)
        lease_empty_sha = {**lease1, "campaign_id": "r2-empty", "steps_sha256": ""}
        with self.assertRaises(ValueError):
            ledger.verify_active_step_lease(lease_empty_sha, device_id="mobile", session_id="s2", now_ms=self.fake_now_ms)

        # H-3: verify_active_step_lease enforces session lock on existing campaign; session_id conflict rejected
        la = _make_test_campaign_lease("r2-a", tap1, now_ms=self.fake_now_ms)
        lb = _make_test_campaign_lease("r2-b", tap1, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(la, device_id="mobile", session_id="sa", now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(lb, device_id="mobile", session_id="sb", now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(lb, device_id="mobile", session_id="sa", now_ms=self.fake_now_ms)
        with self.assertRaises(ValueError):
            relay._resolve_envelope_session_id({"session_id": "s1"}, {"session_id": "s2"})

        # L-1: Mismatched expires_at_ms on subsequent wave rejected
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave({**la, "wave_index": 1, "expires_at_ms": la["expires_at_ms"] + 5000}, device_id="mobile", now_ms=self.fake_now_ms)

        # M-4: String "false" fails composer_empty / input_empty preconditions
        ok_c, _, _, _ = relay._evaluate_item_preconditions_fallback({"expect_empty_composer": True}, {"composer_empty": "false"})
        ok_i, _, _, _ = relay._evaluate_item_preconditions_fallback({"expect_empty_input": True}, {"input_empty": "false"})
        self.assertFalse(ok_c)
        self.assertFalse(ok_i)

        # M-5: _writer_locks is WeakKeyDictionary and refuses closing writers
        import weakref
        self.assertIsInstance(self.state._writer_locks, weakref.WeakKeyDictionary)

        # M-7 & M-8: /goal rejects unbound campaign_lease; leased /rpc & /batch reject forbidden keys
        c_goal_unbound, b_gu = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "arbitrary goal", "phase": "EXECUTE_SILENTLY", "campaign_lease": lease1},
        )
        self.assertIn(c_goal_unbound, (403, 503))
        if c_goal_unbound == 403:
            self.assertEqual(b_gu["error_code"], "STEPS_DIGEST_MISMATCH")
        c_forb_rpc, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/rpc",
            {"cmd": "ping", "shell": "id"},
        )
        self.assertEqual(c_forb_rpc, 403)
        c_forb_batch, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"steps": [{"cmd": "ping", "shell": "id"}], "campaign_lease": _make_test_campaign_lease("fs", [{"cmd": "ping", "shell": "id"}], now_ms=self.fake_now_ms)},
        )
        self.assertEqual(c_forb_batch, 403)

        # M-2: Drive blind E2EE v3 wave 0 succeeds and uses isolated passthrough ledger when SPKI unset
        env_lease = _make_test_campaign_lease("r2-drive-env", tap1, now_ms=self.fake_now_ms)
        self.state.campaign_ledger.register_or_verify_wave(env_lease, device_id="mobile", now_ms=self.fake_now_ms, source="endpoint")
        cmds: list[dict[str, Any]] = []
        r1, w1 = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2-live-ws-key-1")
        self._spawn_phone_echo(r1, w1, cmds)
        await _wait_until(self.state.is_mobile_online)
        d_env = await relay._execute_drive_task_payload(
            self.state,
            "d-env-1",
            {
                "v": 3,
                "alg": "ECDSA-P256+AES-256-GCM",
                "target_slot": "mobile",
                "target_nickname": "s25",
                "steps_sha256": env_lease["steps_sha256"],
                "ciphertext_b64": "AAAA",
                "sig_b64": "BBBB",
                "campaign_lease": env_lease,
            },
        )
        self.assertEqual(d_env["status"], "completed")
        self.assertTrue(self.state.passthrough_campaign_ledger.has_active_lease("r2-drive-env"))

        # M-3: Drive item_groups pre-validates before consuming wave 0
        bad_ig_lease = _make_test_campaign_lease("r2-bad-ig", [{"item_id": "x", "steps": [{"cmd": "ping", "shell": "id"}]}], now_ms=self.fake_now_ms)
        d_ig = await relay._execute_drive_task_payload(
            self.state,
            "d-bad-ig",
            {"item_groups": [{"item_id": "x", "steps": [{"cmd": "ping", "shell": "id"}]}], "campaign_lease": bad_ig_lease},
        )
        self.assertEqual(d_ig["error_code"], "PHASE0_MUTATION_FORBIDDEN")
        self.assertFalse(self.state.campaign_ledger.has_active_lease("r2-bad-ig"))

        # M-7 live check: unbound goal lease returns 403 STEPS_DIGEST_MISMATCH even when Gemini configured
        os.environ["GEMINI_API_KEY"] = "test-key"
        c_gu_live, b_gu_live = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/goal",
            {"goal": "arbitrary goal", "phase": "EXECUTE_SILENTLY", "campaign_lease": lease1},
        )
        self.assertEqual(c_gu_live, 403)
        self.assertEqual(b_gu_live["error_code"], "STEPS_DIGEST_MISMATCH")

        # L-3: stop_bg_invoked is False when stop_bg returns ok=False
        async def _fail_stop(_st: relay.RelayState, pl: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            if pl.get("cmd") == "stop_bg":
                return {"ok": False, "error": "busy"}
            return {"ok": True}

        with mock.patch.object(relay, "send_phone_action", side_effect=_fail_stop):
            b_res = await relay.run_batch_steps(self.state, [{"cmd": "ping"}], stop_bg_on_complete=True)
            self.assertFalse(b_res["stop_bg_invoked"])
            ig_res = await relay._execute_campaign_item_groups_async(self.state, [], stop_bg_on_complete=True)
            self.assertFalse(ig_res["teardown_stop_bg_verified"])

        # L-5: Duplicate Content-Length and non-GET /ws rejected
        dup_cl = (
            b"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}"
        )
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, dup_cl)).startswith(b"HTTP/1.1 400"))
        post_ws = (
            b"POST /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n"
        )
        self.assertTrue((await _raw_http_send("127.0.0.1", self.port, post_ws)).startswith(b"HTTP/1.1 405"))

        # L-2: Offline phone fails precondition check with PRECONDITION_TREE_FAILED
        w1.close()
        await _wait_until(lambda: not self.state.is_mobile_online())
        off_ig = await relay._execute_campaign_item_groups_async(
            self.state,
            [{"item_id": "g_off", "preconditions": {"expect_package": ""}, "steps": [{"cmd": "tap", "x": 1, "y": 2}]}],
            stop_bg_on_complete=False,
        )
        self.assertEqual(off_ig["unexpected_findings"][0]["reason"], "PRECONDITION_TREE_FAILED")

        # M-1: list_unclaimed_tasks_page paginates past rejected head page
        pages = [
            {"files": [{"id": f"bad-{i}", "name": f"task-b{i}.json", "shared": True, "ownedByMe": False} for i in range(10)], "nextPageToken": "p2"},
            {"files": [{"id": "good-1", "name": "task-g1.json", "shared": False, "ownedByMe": True}]},
        ]
        page_calls: list[str] = []

        def _fake_http(_m: str, url: str, *_a: Any, **_kw: Any) -> tuple[int, bytes]:
            page_calls.append(url)
            data = pages.pop(0)
            return 200, json.dumps(data).encode("utf-8")

        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        for i in range(10):
            self.state._rejected_drive_files[f"bad-{i}"] = None
        client = relay.DriveOAuthClient()
        client._access_token = "tok"
        client._creds_fingerprint = ("cid", "csec", "rtok")
        client._expires_at = time.monotonic() + 300
        with mock.patch.object(relay, "_http_request_bytes", side_effect=_fake_http):
            p1, tok = client.list_unclaimed_tasks_page("tok", "q-id")
            self.assertEqual(len(p1), 10)
            self.assertEqual(tok, "p2")
            p2, tok2 = client.list_unclaimed_tasks_page("tok", "q-id", tok)
            self.assertEqual(p2[0]["id"], "good-1")
            self.assertIsNone(tok2)
        self.assertTrue(any("pageToken=p2" in u for u in page_calls))


if __name__ == "__main__":
    unittest.main()
