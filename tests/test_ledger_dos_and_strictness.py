#!/usr/bin/env python3
"""Fail-closed ledger, pre-auth DoS caps, strict input validation, and R2 minor regressions."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_edge_crypto import ENV_V2, ENV_V3, OWNER_HASH, SPKI_B64
from tests.test_relay_hardening import _open_authed_ws, _raw_http_send, _wait_until
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _make_test_campaign_lease, _ws_client_frame


async def _ws_open_challenge(
    host: str,
    port: int,
    *,
    query: str = "",
    key_bytes: bytes = b"dos-strict-wskey",
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, str]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(key_bytes).decode("ascii")
    req = (
        f"GET /ws{query} HTTP/1.1\r\n"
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
    _, _, raw_ch = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
    nonce = json.loads(raw_ch.decode("utf-8"))["nonce"]
    return reader, writer, nonce


class LedgerDosAndStrictnessTests(unittest.IsolatedAsyncioTestCase):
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
        for task in self._tasks:
            task.cancel()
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

    async def _assert_ws_closed(self, reader: asyncio.StreamReader) -> None:
        try:
            _, op, _ = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
        except (asyncio.IncompleteReadError, ConnectionError):
            return
        self.assertEqual(op, 0x8)

    async def test_campaign_ledger_fail_closed_http_503_and_bounds(self) -> None:
        ledger = relay.CampaignLeaseLedger(max_entries=16)
        for i in range(16):
            lease = _make_test_campaign_lease(f"cap-{i}", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
            ledger.register_or_verify_wave(lease, session_id=f"s-{i}", now_ms=self.fake_now_ms)
        overflow = _make_test_campaign_lease("cap-16", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        with self.assertRaises(relay.CampaignLedgerFullError) as ctx:
            ledger.register_or_verify_wave(overflow, session_id="s-16", now_ms=self.fake_now_ms)
        self.assertEqual(ctx.exception.code, "CAMPAIGN_LEDGER_FULL")

        self.state.campaign_ledger = relay.CampaignLeaseLedger(max_entries=16)
        for i in range(16):
            lease = _make_test_campaign_lease(f"http-cap-{i}", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
            code, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/campaign/register-lease", {"campaign_lease": lease}
            )
            self.assertEqual(code, 200)
        c503, b503 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"campaign_lease": _make_test_campaign_lease("http-cap-16", [{"cmd": "ping"}], now_ms=self.fake_now_ms)},
        )
        self.assertEqual(c503, 503)
        self.assertEqual(b503["error_code"], "CAMPAIGN_LEDGER_FULL")

        bounds = relay.CampaignLeaseLedger()
        base = _make_test_campaign_lease("bounds-ok", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        no_issued = dict(base)
        no_issued.pop("issued_at_ms")
        bad_cases = {
            "missing_issued_at_ms": {**no_issued, "campaign_id": "b-no-iat"},
            "ttl_over_900s": _make_test_campaign_lease("b-ttl", [{"cmd": "ping"}], ttl_ms=900_001, now_ms=self.fake_now_ms),
            "future_skew_issued_at_ms": {
                **base,
                "campaign_id": "b-skew",
                "issued_at_ms": self.fake_now_ms + 30_001,
                "expires_at_ms": self.fake_now_ms + 90_001,
            },
            "max_waves_gt_64": _make_test_campaign_lease("b-mw65", [{"cmd": "ping"}], max_waves=65, now_ms=self.fake_now_ms),
            "max_waves_lt_1": _make_test_campaign_lease("b-mw0", [{"cmd": "ping"}], max_waves=0, now_ms=self.fake_now_ms),
            "campaign_id_gt_128": _make_test_campaign_lease("c" * 129, [{"cmd": "ping"}], now_ms=self.fake_now_ms),
        }
        for label, bad_lease in bad_cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    bounds.register_or_verify_wave(bad_lease, now_ms=self.fake_now_ms)

        wave0 = _make_test_campaign_lease("iat-match", [{"cmd": "ping"}], wave_index=0, now_ms=self.fake_now_ms)
        bounds.register_or_verify_wave(wave0, now_ms=self.fake_now_ms)
        wave1_mismatch = {**wave0, "wave_index": 1, "issued_at_ms": wave0["issued_at_ms"] - 1000}
        with self.assertRaises(relay.CampaignBudgetConflictError):
            bounds.register_or_verify_wave(wave1_mismatch, now_ms=self.fake_now_ms)

    async def test_max_campaign_leases_env_clamping_and_get_active_entry_evicts(self) -> None:
        for raw, expected in (("5", 16), ("99999", 4096), ("bad", 512)):
            with self.subTest(raw=raw):
                with mock.patch.dict(os.environ, {"CHAOS_MAX_CAMPAIGN_LEASES": raw}):
                    st = relay.RelayState(TEST_SECRET, devices_state_path=self.state_file, clock_ms=lambda: self.fake_now_ms)
                self.assertEqual(st.campaign_ledger._max_entries, expected)

        ledger = relay.CampaignLeaseLedger()
        exp_lease = _make_test_campaign_lease("exp-get", [{"cmd": "ping"}], ttl_ms=1000, now_ms=self.fake_now_ms)
        ledger.register_or_verify_wave(exp_lease, device_id="mobile", session_id="s-exp", now_ms=self.fake_now_ms)
        self.assertIsNotNone(ledger.get_active_entry("exp-get", device_id="mobile", now_ms=self.fake_now_ms))
        self.assertIsNone(ledger.get_active_entry("exp-get", device_id="mobile", now_ms=self.fake_now_ms + 1001))
        self.assertNotIn(("mobile", "exp-get"), ledger._entries)
        self.assertNotIn("mobile:s-exp", ledger._active_session_campaign)

    async def test_preauth_ws_and_http_dos_caps(self) -> None:
        self.assertEqual(relay.MAX_PREAUTH_WS_FRAME_BYTES, 4096)
        self.assertEqual(relay.MAX_HTTP_HEADER_BYTES, 16 * 1024)

        r_big, w_big, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"preauth-big-ws01")
        try:
            oversized = b"{" + b"A" * relay.MAX_PREAUTH_WS_FRAME_BYTES
            try:
                w_big.write(_ws_client_frame(0x1, oversized, fin=True))
                await w_big.drain()
            except ConnectionError as exc:
                self.assertIsNotNone(exc)
            await self._assert_ws_closed(r_big)
            self.assertFalse(self.state.is_mobile_online())
        finally:
            w_big.close()

        for label, opcode, fin, payload, key in (
            ("fragmented_text", 0x1, False, b'{"type":"auth"', b"preauth-frag-ws1"),
            ("binary_data", 0x2, True, b"\x01\x02\x03", b"preauth-bin-ws01"),
        ):
            with self.subTest(case=label):
                r_bad, w_bad, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=key)
                try:
                    w_bad.write(_ws_client_frame(opcode, payload, fin=fin))
                    await w_bad.drain()
                    await self._assert_ws_closed(r_bad)
                    self.assertFalse(self.state.is_mobile_online())
                finally:
                    w_bad.close()

        big_headers = (
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            + b"".join(f"X-Pad-{i}: {'a' * 5000}\r\n".encode("ascii") for i in range(4))
            + b"\r\n"
        )
        self.assertGreater(len(big_headers), relay.MAX_HTTP_HEADER_BYTES)
        resp_431 = await _raw_http_send("127.0.0.1", self.port, big_headers)
        self.assertTrue(resp_431.startswith(b"HTTP/1.1 431"))

        bad_http_cases = {
            "missing_colon": b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nMalformedHeader\r\n\r\n",
            "obs_fold_space": b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Foo: bar\r\n continuation\r\n\r\n",
            "dup_authorization": (
                f"GET /devices HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Authorization: Bearer {TEST_SECRET}\r\n"
                f"authorization: Bearer {TEST_SECRET}\r\n\r\n"
            ).encode("ascii"),
            "dup_host": b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.example\r\n\r\n",
        }
        for label, raw_req in bad_http_cases.items():
            with self.subTest(case=label):
                resp = await _raw_http_send("127.0.0.1", self.port, raw_req)
                self.assertTrue(resp.startswith(b"HTTP/1.1 400"), f"{label}: got {resp[:64]!r}")

    async def test_strict_bool_float_and_container_validation(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"strict-val-wskey")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)
        os.environ["GEMINI_API_KEY"] = "test-key"

        ig_steps = [{"item_id": "g1", "steps": [{"cmd": "ping"}]}]
        ig_lease = _make_test_campaign_lease("strict-ig", ig_steps, now_ms=self.fake_now_ms)
        strict_bool_cases = (
            ("/rpc", {"cmd": "ping", "phase": "INVESTIGATE", "contains_mutations": "false"}),
            ("/batch", {"steps": [{"cmd": "ping"}], "stop_bg_on_complete": "false"}),
            ("/batch", {"steps": [{"cmd": "ping"}], "continue_on_error": "false"}),
            ("/batch", {"phase": "INVESTIGATE", "steps": [{"cmd": "ping"}], "contains_mutations": "false"}),
            ("/batch", {"item_groups": ig_steps, "campaign_lease": ig_lease, "stop_bg_on_complete": "false"}),
            ("/goal", {"goal": "inspect screen", "stop_bg_on_complete": "false"}),
        )
        for path, body in strict_bool_cases:
            with self.subTest(path=path, body=body):
                code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
                self.assertIn(code, (400, 403))
        self.assertEqual(cmds, [])

        c_hb, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/heartbeat",
            {"slot": "desktop", "nickname": "rog", "platform": "linux", "nickname_override": "false"},
        )
        self.assertEqual(c_hb, 400)

        r_ws, w_ws, nonce = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"strict-ovr-wskey")
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            w_ws.write(
                _ws_client_frame(
                    0x1,
                    json.dumps(
                        {"type": "auth", "hmac": sig, "slot": "desktop", "nickname": "rog", "nickname_override": "false"}
                    ).encode("utf-8"),
                )
            )
            await w_ws.drain()
            _, op, err_raw = await asyncio.wait_for(relay._ws_read_frame(r_ws), timeout=2.0)
            self.assertEqual(op, 0x1)
            self.assertEqual(json.loads(err_raw.decode("utf-8")).get("type"), "error")
            self.assertIsNone(self.state.desktop_writer)
        finally:
            w_ws.close()

        huge_body = json.dumps({"cmd": "ping", "timeout_ms": 10**400}).encode("utf-8")
        huge_req = (
            f"POST /rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Authorization: Bearer {TEST_SECRET}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(huge_body)}\r\n\r\n"
        ).encode("ascii") + huge_body
        resp_huge = await _raw_http_send("127.0.0.1", self.port, huge_req)
        self.assertTrue(resp_huge.startswith(b"HTTP/1.1 400"), f"got {resp_huge[:64]!r}")

        for body in (
            {"waves": []},
            {"item_groups": "bad"},
            {"steps": [{"cmd": "ping"}], "waves": []},
            {"steps": [{"cmd": "ping"}], "item_groups": "bad"},
        ):
            with self.subTest(batch_body=body):
                code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", body)
                self.assertEqual(code, 400)
        self.assertEqual(cmds, [])

    async def test_r2_minor_sweep_regressions(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2m-live-mobkey1")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)
        live_mob = self.state.phone_writer
        self.assertIsNotNone(live_mob)

        # 1. WS slot mismatch / invalid slot rejected post-HMAC without evicting live mobile writer
        for query, auth_slot, ws_key in (
            ("?slot=tablet", None, b"r2m-bad-slot-k01"),
            ("", "tablet", b"r2m-bad-slot-k02"),
            ("?slot=desktop", "mobile", b"r2m-bad-slot-k03"),
        ):
            with self.subTest(query=query, auth_slot=auth_slot):
                r_bad, w_bad, nonce = await _ws_open_challenge("127.0.0.1", self.port, query=query, key_bytes=ws_key)
                try:
                    sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
                    auth_msg: dict[str, Any] = {"type": "auth", "hmac": sig, "nickname": "rog"}
                    if auth_slot is not None:
                        auth_msg["slot"] = auth_slot
                    w_bad.write(_ws_client_frame(0x1, json.dumps(auth_msg).encode("utf-8")))
                    await w_bad.drain()
                    _, op, raw_err = await asyncio.wait_for(relay._ws_read_frame(r_bad), timeout=2.0)
                    self.assertEqual(op, 0x1)
                    self.assertEqual(json.loads(raw_err.decode("utf-8")).get("type"), "error")
                    self.assertIs(self.state.phone_writer, live_mob)
                    self.assertIsNone(self.state.desktop_writer)
                finally:
                    w_bad.close()

        # 2. Passthrough INVESTIGATE + non-dict campaign_lease rejected 403 PHASE0_MUTATION_FORBIDDEN
        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
        pass_env = {"v": 2, "alg": "ECDSA-P256+AES-256-GCM", "ciphertext_b64": "AAAA", "sig_b64": "BBBB"}
        for path in ("/rpc", "/batch"):
            for bad_lease in ("x", []):
                with self.subTest(path=path, bad_lease=bad_lease):
                    c_pt, b_pt = await asyncio.to_thread(
                        _http_call,
                        "POST",
                        f"{self.base_url}{path}",
                        {"phase": "INVESTIGATE", "chaos_envelope_v2": pass_env, "campaign_lease": bad_lease},
                    )
                    self.assertEqual(c_pt, 403)
                    self.assertEqual(b_pt.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")

        # 3. Non-passthrough INVESTIGATE + campaign_lease (no outer phase) returns 403 PHASE0_MUTATION_FORBIDDEN
        env_v3_inv = {**copy.deepcopy(ENV_V3), "phase": "INVESTIGATE"}
        with (
            mock.patch.dict(
                os.environ,
                {"OWNER_ECDSA_SPKI_B64": SPKI_B64, "CHAOS_EXPECTED_OWNER_HASH": OWNER_HASH},
            ),
            mock.patch.object(relay, "_chaos_crypto", None),
        ):
            for path in ("/rpc", "/batch"):
                c_np, b_np = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.base_url}{path}",
                    {"chaos_envelope_v3": env_v3_inv},
                )
                self.assertEqual(c_np, 403)
                self.assertEqual(b_np.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")
            inv_lease = _make_test_campaign_lease("np-inv", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
            inv_env_v3 = copy.deepcopy(ENV_V3)
            inv_env_v3.pop("phase", None)
            inv_env_v3["campaign_lease"] = inv_lease
            with mock.patch.object(
                relay,
                "verify_blind_envelope_at_edge",
                return_value={"verified": True, "phase": "INVESTIGATE"},
            ):
                for path in ("/rpc", "/batch"):
                    c_np2, b_np2 = await asyncio.to_thread(
                        _http_call,
                        "POST",
                        f"{self.base_url}{path}",
                        {"chaos_envelope_v3": inv_env_v3},
                    )
                    self.assertEqual(c_np2, 403)
                    self.assertEqual(b_np2.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")
                    c_v2_mix, _ = await asyncio.to_thread(
                        _http_call,
                        "POST",
                        f"{self.base_url}{path}",
                        {"chaos_envelope_v2": copy.deepcopy(ENV_V2), "campaign_lease": inv_lease},
                    )
                    self.assertEqual(c_v2_mix, 403)

        # 4. /campaign/register-lease rejects explicit device_id: null with 400
        reg_lease = _make_test_campaign_lease("null-dev", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        c_null_dev, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"campaign_lease": reg_lease, "device_id": None},
        )
        self.assertEqual(c_null_dev, 400)
        c_omit_dev, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/campaign/register-lease",
            {"campaign_lease": reg_lease},
        )
        self.assertEqual(c_omit_dev, 200)

        # 5. /devices/rename allows renaming mobile to stale unpaired desktop nickname and dedups shared writer broadcast
        self.state.devices["desktop"]["enrolled"] = False
        self.state.devices["desktop"]["nickname"] = "stale_pc"
        c_ren, _ = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/devices/rename",
            {"slot": "mobile", "new_nickname": "stale_pc"},
        )
        self.assertEqual(c_ren, 200)
        self.assertEqual(self.state.devices["mobile"]["nickname"], "stale_pc")

        self.state.desktop_writer = live_mob
        try:
            with mock.patch.object(relay, "_send_ws_frame_locked", wraps=relay._send_ws_frame_locked) as spy:
                c_dedup, _ = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.base_url}/devices/rename",
                    {"slot": "mobile", "new_nickname": "dedup_mob"},
                )
            self.assertEqual(c_dedup, 200)
            self.assertEqual(spy.call_count, 1)
        finally:
            self.state.desktop_writer = None

        # 6. send_slot_action mid-RPC writer replacement leaves bg_display_active and last_phone_activity untouched
        _, w_mid = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2m-midrpc-k0001")
        try:
            await _wait_until(lambda: self.state.phone_writer is not None and self.state.phone_writer is not live_mob)
            saved_writer = self.state.phone_writer
            sentinel_activity = 123.45
            self.state.bg_display_active = False
            self.state.last_phone_activity = sentinel_activity
            act_task = asyncio.create_task(
                relay.send_slot_action(self.state, "mobile", {"cmd": "start_bg"}, timeout_s=5.0)
            )
            try:
                await _wait_until(lambda: len(self.state.pending) == 1)
                fut = next(iter(self.state.pending.values()))
                self.state.last_phone_activity = sentinel_activity
                self.state.phone_writer = mock.MagicMock()
                fut.set_result({"ok": True})
                res_mid = await act_task
                self.assertEqual(res_mid, {"ok": True})
                self.assertFalse(self.state.bg_display_active)
                self.assertEqual(self.state.last_phone_activity, sentinel_activity)
            finally:
                self.state.phone_writer = saved_writer

            # 7. _handle_devices_disconnect persists disconnected_by_user=True BEFORE WS send drain
            observed: dict[str, Any] = {"called": False, "disconnected_by_user": None}

            async def _inspect_state_on_send(*_args: Any, **_kwargs: Any) -> None:
                observed["called"] = True
                doc = json.loads(self.state_file.read_text(encoding="utf-8"))
                observed["disconnected_by_user"] = doc["devices"]["mobile"]["disconnected_by_user"]

            with mock.patch.object(relay, "_send_ws_frames_locked", side_effect=_inspect_state_on_send):
                c_disc, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "mobile"}
                )
            self.assertEqual(c_disc, 200)
            self.assertTrue(observed["called"])
            self.assertTrue(observed["disconnected_by_user"])
        finally:
            w_mid.close()

        # 8. send_slot_action WS send timeout closes active writer, clears pending, returns "WS send timed out"
        _, w_to = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2m-timeout-k001")
        try:
            await _wait_until(self.state.is_mobile_online)
            active_w = self.state.phone_writer
            self.assertIsNotNone(active_w)
            with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=asyncio.TimeoutError()):
                res_to = await relay.send_slot_action(self.state, "mobile", {"cmd": "ping"}, timeout_s=5.0)
            self.assertFalse(res_to.get("ok"))
            self.assertIn("WS send timed out", str(res_to.get("error", "")))
            self.assertTrue(active_w.is_closing())
            self.assertIsNone(self.state.phone_writer)
            self.assertEqual(self.state.pending, {})
            self.assertEqual(self.state._pending_owners, {})
        finally:
            w_to.close()

    async def test_t3_ledger_atomicity_snapshots_and_bounds(self) -> None:
        ts = self.fake_now_ms
        self.assertEqual(relay.CampaignLeaseLedger(max_entries=99999)._max_entries, 4096)

        ledger = relay.CampaignLeaseLedger()
        long_sid = "s" * 257
        sid_lease = _make_test_campaign_lease("sid-long", [{"cmd": "ping"}], now_ms=ts)
        with self.assertRaises(ValueError):
            ledger.register_or_verify_wave(sid_lease, device_id="mobile", session_id=long_sid, now_ms=ts)
        with self.assertRaises(ValueError):
            ledger.verify_active_step_lease(sid_lease, device_id="mobile", session_id=long_sid, now_ms=ts)
        self.assertEqual(ledger._entries, {})
        self.assertEqual(ledger._active_session_campaign, {})

        w0 = _make_test_campaign_lease("atom-w", [{"cmd": "ping"}], wave_index=0, max_waves=4, now_ms=ts)
        w0.pop("steps_sha256")
        ledger.register_or_verify_wave(w0, device_id="mobile", session_id="", now_ms=ts)
        for label, bad_wave, bad_sid in (
            ("max_waves_mismatch", {**w0, "wave_index": 1, "max_waves": 5, "steps_sha256": "a" * 64}, "sess-bad-w"),
            ("dup_wave0", {**w0, "wave_index": 0, "steps_sha256": "b" * 64}, "sess-bad-w0"),
        ):
            with self.subTest(case=label):
                with self.assertRaises(relay.CampaignBudgetConflictError):
                    ledger.register_or_verify_wave(bad_wave, device_id="mobile", session_id=bad_sid, now_ms=ts)
                rec_w = ledger._entries[("mobile", "atom-w")]
                self.assertEqual(rec_w["session_key"], "")
                self.assertEqual(rec_w["steps_sha256"], "")
                self.assertNotIn(f"mobile:{bad_sid}", ledger._active_session_campaign)

        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(
                {**w0, "steps_sha256": "c" * 64},
                device_id="mobile",
                session_id="sess-bad-s1",
                now_ms=ts,
            )
        rec_w = ledger._entries[("mobile", "atom-w")]
        self.assertEqual(rec_w["session_key"], "")
        self.assertEqual(rec_w["steps_sha256"], "")
        self.assertNotIn("mobile:sess-bad-s1", ledger._active_session_campaign)

        s0 = _make_test_campaign_lease("atom-s", [{"cmd": "ping"}], wave_index=0, max_waves=4, now_ms=ts)
        orig_s0_sha = s0["steps_sha256"]
        ledger.register_or_verify_wave(s0, device_id="mobile", session_id="", now_ms=ts)
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.verify_active_step_lease(
                {**s0, "steps_sha256": "d" * 64},
                device_id="mobile",
                session_id="sess-bad-s2",
                now_ms=ts,
            )
        rec_s = ledger._entries[("mobile", "atom-s")]
        self.assertEqual(rec_s["session_key"], "")
        self.assertEqual(rec_s["steps_sha256"], orig_s0_sha)
        self.assertNotIn("mobile:sess-bad-s2", ledger._active_session_campaign)

        reg_lease = _make_test_campaign_lease("snap-reg", [{"cmd": "ping"}], wave_index=0, max_waves=4, now_ms=ts)
        snap_reg0 = ledger.register_or_verify_wave(reg_lease, device_id="mobile", session_id="s-snap-reg", now_ms=ts)
        orig_reg_pdig = snap_reg0["plan_digest_sha256"]
        snap_reg0["plan_digest_sha256"] = "0" * 64
        snap_reg0["max_waves"] = 999
        reg_after = ledger.get_active_entry("snap-reg", device_id="mobile", now_ms=ts)
        self.assertIsNotNone(reg_after)
        self.assertEqual(reg_after["plan_digest_sha256"], orig_reg_pdig)
        self.assertEqual(reg_after["max_waves"], 4)

        step_lease = _make_test_campaign_lease("snap-step", [{"cmd": "ping"}], wave_index=0, max_waves=4, now_ms=ts)
        snap_step = ledger.verify_active_step_lease(
            step_lease,
            device_id="mobile",
            session_id="s-snap-step",
            now_ms=ts,
            approved_steps=[{"cmd": "ping"}],
        )
        orig_digests = set(snap_step["approved_step_digests"])
        orig_step_sha = snap_step["steps_sha256"]
        self.assertEqual(len(orig_digests), 1)
        snap_step["approved_step_digests"].add("e" * 64)
        snap_step["steps_sha256"] = "f" * 64

        snap_get = ledger.get_active_entry("snap-step", device_id="mobile", now_ms=ts)
        self.assertIsNotNone(snap_get)
        self.assertEqual(snap_get["approved_step_digests"], orig_digests)
        self.assertEqual(snap_get["steps_sha256"], orig_step_sha)
        snap_get["approved_step_digests"].clear()
        snap_get["steps_sha256"] = "1" * 64

        snap_reg1 = ledger.register_or_verify_wave(
            {**step_lease, "wave_index": 1},
            device_id="mobile",
            session_id="s-snap-step",
            now_ms=ts,
        )
        self.assertEqual(snap_reg1["approved_step_digests"], orig_digests)
        snap_reg1["approved_step_digests"].clear()

        snap_step2 = ledger.verify_active_step_lease(
            {**step_lease, "wave_index": 1},
            device_id="mobile",
            session_id="s-snap-step",
            now_ms=ts,
        )
        self.assertEqual(snap_step2["approved_step_digests"], orig_digests)
        snap_step2["approved_step_digests"].add("2" * 64)

        snap_final = ledger.get_active_entry("snap-step", device_id="mobile", now_ms=ts)
        self.assertIsNotNone(snap_final)
        self.assertEqual(snap_final["approved_step_digests"], orig_digests)
        self.assertEqual(snap_final["steps_sha256"], orig_step_sha)

    async def test_t3_http_framing_and_limits(self) -> None:
        big_hdr = b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Big: " + b"a" * (64 * 1024 + 256) + b"\r\n\r\n"
        resp_431 = await _raw_http_send("127.0.0.1", self.port, big_hdr)
        self.assertTrue(resp_431.startswith(b"HTTP/1.1 431"), f"single header >64K: got {resp_431[:64]!r}")

        for label, pad_len in (("req_line_gt_16k", 16 * 1024 + 256), ("req_line_gt_64k", 64 * 1024 + 256)):
            with self.subTest(case=label):
                raw_rl = b"GET /healthz?" + b"a" * pad_len + b" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                resp_414 = await _raw_http_send("127.0.0.1", self.port, raw_rl)
                self.assertTrue(resp_414.startswith(b"HTTP/1.1 414"), f"{label}: got {resp_414[:64]!r}")

        bad_cases = {
            "space_before_colon": (
                f"POST /rpc HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Authorization: Bearer {TEST_SECRET}\r\n"
                f"Content-Length : 2\r\n\r\n{{}}"
            ).encode("ascii"),
            "embedded_cr": b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Cr: a\rb\r\n\r\n",
        }
        for label, raw_req in bad_cases.items():
            with self.subTest(case=label):
                resp_400 = await _raw_http_send("127.0.0.1", self.port, raw_req)
                self.assertTrue(resp_400.startswith(b"HTTP/1.1 400"), f"{label}: got {resp_400[:64]!r}")

        r_eof, w_eof = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            w_eof.write(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            await w_eof.drain()
            w_eof.write_eof()
            resp_eof = await asyncio.wait_for(r_eof.read(4096), timeout=3.0)
        finally:
            w_eof.close()
        self.assertTrue(resp_eof.startswith(b"HTTP/1.1 400"), f"truncated_eof: got {resp_eof[:64]!r}")

    async def test_t3_preauth_ws_dos_hardening(self) -> None:
        reject_cases = (
            ("reserved_0x3", _ws_client_frame(0x3, b""), b"t3-ws-res-03-k01"),
            ("reserved_0xB", _ws_client_frame(0xB, b""), b"t3-ws-res-0b-k01"),
            ("malformed_json", _ws_client_frame(0x1, b"{not-json"), b"t3-ws-badjson-k1"),
            ("non_auth_dict", _ws_client_frame(0x1, b'{"type":"ping"}'), b"t3-ws-nonauth-k1"),
            ("ctl_len_126_no_payload", b"\x89\xfe" + struct.pack("!H", 126), b"t3-ws-ctl126-k01"),
        )
        for label, frame, ws_key in reject_cases:
            with self.subTest(case=label):
                r_ws, w_ws, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=ws_key)
                try:
                    w_ws.write(frame)
                    await w_ws.drain()
                    await self._assert_ws_closed(r_ws)
                    self.assertFalse(self.state.is_mobile_online())
                finally:
                    w_ws.close()

        r_ping, w_ping, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"t3-ws-ping-key01")
        try:
            for i in (1, 2):
                payload = f"p{i}".encode("ascii")
                w_ping.write(_ws_client_frame(0x9, payload))
                await w_ping.drain()
                _, op, pong = await asyncio.wait_for(relay._ws_read_frame(r_ping), timeout=2.0)
                self.assertEqual(op, 0xA)
                self.assertEqual(pong, payload)
            w_ping.write(_ws_client_frame(0x9, b"p3"))
            await w_ping.drain()
            await self._assert_ws_closed(r_ping)
            self.assertFalse(self.state.is_mobile_online())
        finally:
            w_ping.close()

    async def test_t3_batch_step_bool_and_non_string_phase(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t3-batch-val-k01")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)

        cases = (
            ("batch_step_continue_on_error_str", "/batch", {"steps": [{"cmd": "ping"}, {"cmd": "ping", "continue_on_error": "false"}]}),
            ("rpc_non_string_phase", "/rpc", {"cmd": "ping", "phase": ["INVESTIGATE"]}),
            ("batch_non_string_phase", "/batch", {"steps": [{"cmd": "ping"}], "phase": ["INVESTIGATE"]}),
        )
        for label, path, body in cases:
            with self.subTest(case=label):
                code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
                self.assertEqual(code, 400)
        self.assertEqual(cmds, [])

    async def test_r2_payload_container_guards_and_phase0_overflow(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r2-guards-k00001")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)
        try:
            for label, body in (
                ("rpc_steps", {"cmd": "ping", "steps": [{"cmd": "ping"}]}),
                ("rpc_steps_none", {"cmd": "ping", "steps": None}),
                ("rpc_item_groups", {"cmd": "ping", "item_groups": []}),
                ("rpc_waves", {"cmd": "ping", "waves": []}),
                ("rpc_goal", {"cmd": "ping", "goal": "do something"}),
                ("rpc_goal_ws", {"cmd": "ping", " GOAL ": "do something"}),
                ("rpc_mixed_case_ws", {"cmd": "ping", " Steps ": []}),
            ):
                with self.subTest(case=label):
                    code, resp = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", body)
                    self.assertEqual(code, 400)
                    self.assertEqual(resp.get("error_code"), "PAYLOAD_INVALID")

            c_batch_nested, b_nested = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/batch",
                {"steps": [{"cmd": "ping", "steps": [{"cmd": "tap", "x": 1, "y": 2}]}]},
            )
            self.assertEqual(c_batch_nested, 400)
            self.assertEqual(b_nested.get("error_code"), "PAYLOAD_INVALID")

            c_batch_deep, b_deep = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/batch",
                {"steps": [{"cmd": "ping", "args": {"steps": [{"cmd": "tap"}]}}]},
            )
            self.assertEqual(c_batch_deep, 400)
            self.assertEqual(b_deep.get("error_code"), "PAYLOAD_INVALID")

            c_batch_waves_case, b_wc = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {"Waves": []}
            )
            self.assertEqual(c_batch_waves_case, 400)
            self.assertEqual(b_wc.get("error_code"), "PAYLOAD_INVALID")

            ig_nested = [{"item_id": "g1", "steps": [{"cmd": "tap", "x": 1, "y": 2, "waves": []}]}]
            ig_lease = _make_test_campaign_lease("r2-ig-nested", ig_nested, now_ms=self.fake_now_ms)
            c_ig, b_ig = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/batch",
                {"item_groups": ig_nested, "campaign_lease": ig_lease},
            )
            self.assertEqual(c_ig, 400)
            self.assertEqual(b_ig.get("error_code"), "PAYLOAD_INVALID")

            for label, drv_doc, expected_code in (
                ("nested_in_step", {"steps": [{"cmd": "ping", "item_groups": []}]}, "PAYLOAD_INVALID"),
                ("unleased_waves", {"waves": [{"steps": [{"cmd": "tap", "x": 1, "y": 2}]}]}, "PAYLOAD_INVALID"),
                ("bad_item_groups", {"item_groups": "bad"}, "PAYLOAD_INVALID"),
                ("bad_steps", {"steps": "bad"}, "PAYLOAD_INVALID"),
                ("item_groups_none", {"item_groups": None}, "PAYLOAD_INVALID"),
                ("waves_case", {"Waves": []}, "PAYLOAD_INVALID"),
                ("nested_in_grp", {"item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}], "waves": []}]}, "PAYLOAD_INVALID"),
                ("nested_in_rec", {"item_groups": [{"item_id": "g1", "steps": [{"cmd": "ping"}], "recovery_nav": [{"cmd": "ping", "steps": []}]}]}, "PAYLOAD_INVALID"),
            ):
                with self.subTest(drive_case=label):
                    drv_res = await relay._execute_drive_task_payload(self.state, f"r2-drv-{label}", drv_doc)
                    self.assertEqual(drv_res.get("status"), "error")
                    self.assertEqual(drv_res.get("error_code"), expected_code)

            with self.assertRaises(ValueError):
                relay._reject_nested_containers_in_doc({"waves": [{"waves": []}]})
            with self.assertRaises(ValueError):
                relay._reject_nested_containers_in_doc({"Waves": [{"Scroll_Steps": [{"Steps": []}]}]})

            with self.assertRaises(relay.Phase0MutationForbiddenError):
                relay._validate_phase0_step_fallback({"cmd": "ping", "steps": []}, 0, slot="mobile")
            for bad_swipe in (
                {"cmd": "swipe", "x1": 0, "y1": 0, "x2": 10**400, "y2": 0, "duration_ms": 250},
                {"cmd": "swipe", "x1": True, "y1": 0, "x2": 300, "y2": 0, "duration_ms": 250},
                {"cmd": "swipe", "x1": 0, "y1": 0, "x2": float("inf"), "y2": 0, "duration_ms": 250},
                {"cmd": "swipe", "x1": 1e308, "y1": 0, "x2": -1e308, "y2": 0, "duration_ms": 250},
                {"cmd": "swipe", "dx": 10**400, "dy": 0, "duration_ms": 250},
                {"cmd": "swipe", "dx": 300, "dy": 0, "duration_ms": True},
                {"cmd": "swipe", "dx": 300, "dy": 0, "duration_ms": 250.5},
            ):
                with self.subTest(bad_swipe=bad_swipe):
                    with self.assertRaises(relay.Phase0MutationForbiddenError):
                        relay._validate_phase0_step_fallback(bad_swipe, 0, slot="mobile")
            for bad_p0 in (
                {"item_groups": "not-a-list"},
                {"item_groups": None, "steps": [{"cmd": "ping"}]},
                {"waves": "not-a-list"},
                {"waves": None, "steps": [{"cmd": "ping"}]},
                {"Waves": [], "steps": [{"cmd": "ping"}]},
                {"CMD": "ping", "steps": [{"cmd": "ping"}]},
                {"cmd": "ping", "steps": [{"cmd": "ping"}]},
            ):
                with self.subTest(bad_p0=bad_p0):
                    with self.assertRaises(relay.Phase0MutationForbiddenError):
                        relay._validate_phase0_relay_payload(bad_p0, slot="mobile")

            for bad_groups in (
                [{"item_id": "g1", "shell": "id", "steps": [{"cmd": "ping"}]}],
                [{"item_id": "g1", "steps": "not-a-list"}],
                [{"item_id": "g1", "steps": [{"cmd": "ping"}], "recovery_nav": "ping"}],
                [{"item_id": "g1", "steps": [{"cmd": "ping"}], "recovery_nav": [{"cmd": "ping", "steps": []}]}],
                [{"item_id": "g1", "steps": [{"cmd": "ping"}], "waves": []}],
            ):
                with self.assertRaises(relay.Phase0MutationForbiddenError):
                    relay._prevalidate_item_groups(bad_groups)

            # Live HTTP session-locked campaign rejects omitted session_id on /rpc
            sess_step = {"cmd": "tap", "x": 1, "y": 2}
            sess_lease = _make_test_campaign_lease("r2-http-sess", [sess_step], now_ms=self.fake_now_ms)
            c_ok, _ = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/rpc", {**sess_step, "session_id": "s-lock", "campaign_lease": sess_lease}
            )
            self.assertEqual(c_ok, 200)
            c_omit, b_omit = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/rpc", {**sess_step, "campaign_lease": sess_lease}
            )
            self.assertEqual(c_omit, 409)
            self.assertEqual(b_omit.get("error_code"), "APPROVAL_BUDGET_EXCEEDED")
            self.assertEqual(cmds, [{**sess_step, "session_id": "s-lock", "campaign_lease": sess_lease}])
        finally:
            w_mob.close()
            await w_mob.wait_closed()

    def test_r2_campaign_ledger_rejects_omitted_session_id_and_preserves_errors(self) -> None:
        ledger = relay.CampaignLeaseLedger()
        ts = self.fake_now_ms
        steps = [{"cmd": "tap", "x": 1, "y": 2}]
        lease_w0 = _make_test_campaign_lease("r2-sess-lock", steps, wave_index=0, max_waves=3, now_ms=ts)
        lease_w1 = _make_test_campaign_lease("r2-sess-lock", steps, wave_index=1, max_waves=3, now_ms=ts)
        ledger.register_or_verify_wave(lease_w0, device_id="mobile", session_id="sess-1", now_ms=ts, source="batch")

        for bad_sid in ("", "   ", "SESS-1"):
            with self.subTest(bad_sid=bad_sid):
                with self.assertRaises(relay.CampaignBudgetConflictError):
                    ledger.register_or_verify_wave(lease_w1, device_id="mobile", session_id=bad_sid, now_ms=ts, source="batch")
                with self.assertRaises(relay.CampaignBudgetConflictError):
                    ledger.verify_active_step_lease(lease_w0, device_id="mobile", session_id=bad_sid, now_ms=ts)
        snap = ledger.verify_active_step_lease(lease_w0, device_id="mobile", session_id=" sess-1 ", now_ms=ts)
        self.assertEqual(snap["campaign_id"], "r2-sess-lock")

        # Existing campaign + invalid plan_digest_sha256 preserves STEPS_DIGEST_MISMATCH
        with self.assertRaises(ValueError) as bad_pdig_ctx:
            ledger.verify_active_step_lease({**lease_w0, "plan_digest_sha256": "not-hex"}, device_id="mobile", session_id="sess-1", now_ms=ts)
        self.assertEqual(relay._lease_err_code(str(bad_pdig_ctx.exception)), "STEPS_DIGEST_MISMATCH")

        # Malformed steps_sha256 with session conflict preserves CampaignBudgetConflictError
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave({**lease_w1, "steps_sha256": "bad"}, device_id="mobile", session_id="wrong", now_ms=ts)

        expired_new = _make_test_campaign_lease("r2-exp-new", steps, now_ms=ts - 600_000, ttl_ms=1000)
        with self.assertRaises(ValueError):
            ledger.register_or_verify_wave(expired_new, device_id="mobile", session_id="s-x", now_ms=ts)
        bad_ttl_existing = {**lease_w0, "expires_at_ms": lease_w0["issued_at_ms"]}
        with self.assertRaises(relay.CampaignBudgetConflictError) as ttl_ctx:
            ledger.verify_active_step_lease(bad_ttl_existing, device_id="mobile", session_id="sess-1", now_ms=ts)
        self.assertIn("APPROVAL_BUDGET_EXCEEDED:", str(ttl_ctx.exception))

    async def test_r5_non_canonical_container_keys_rejected_on_batch_and_drive(self) -> None:
        cases = (
            ("batch_item_groups_ws", {" Item_Groups ": [], "steps": []}, "Non-canonical container key"),
            ("batch_steps_upper_bad", {"steps": [{"cmd": "ping"}], "STEPS": "bad"}, "Non-canonical container key"),
            ("batch_missing_steps", {}, "'steps' must be a JSON array."),
        )
        for label, body, expected_msg in cases:
            with self.subTest(case=label):
                code, resp = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}/batch", body)
                self.assertEqual(code, 400)
                self.assertEqual(resp.get("error_code"), "PAYLOAD_INVALID")
                self.assertIn(expected_msg, str(resp.get("error", "")))

        _r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r5-drv-key-00001")
        try:
            await _wait_until(self.state.is_mobile_online)
            for label, doc in (
                ("drive_item_groups_ws", {" Item_Groups ": []}),
                ("drive_steps_case", {" Steps ": [{"cmd": "ping"}]}),
                ("drive_steps_dup_bad", {"steps": [{"cmd": "ping"}], "STEPS": "bad"}),
            ):
                with self.subTest(case=label):
                    res = await relay._execute_drive_task_payload(self.state, f"r5-{label}", doc)
                    self.assertEqual(res.get("status"), "error")
                    self.assertEqual(res.get("error_code"), "PAYLOAD_INVALID")
                    self.assertIn("Non-canonical container key", str(res.get("summary", "")))
        finally:
            w_mob.close()
            await w_mob.wait_closed()
            await _wait_until(lambda: not self.state.is_mobile_online())

    async def test_issue_19_envelope_mixing_allowlist_and_lifecycle_guards(self) -> None:
        # _DIRECT_ENVELOPE_DISALLOWED_KEYS rejects goal; recursive forbidden keys caught; unsigned outer session_id rejected.
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v3": copy.deepcopy(ENV_V3), "goal": "hack"}, ENV_V3)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v2": copy.deepcopy(ENV_V2), "phase": "INVESTIGATE"}, ENV_V2)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v2": copy.deepcopy(ENV_V2), " Phase ": "INVESTIGATE"}, ENV_V2)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v3": copy.deepcopy(ENV_V3), "campaign_lease": {}}, ENV_V3)
        with self.assertRaises(ValueError):
            relay._reject_mixed_envelope_fields({"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Campaign_Lease ": {}}, ENV_V3)
        with self.assertRaises(ValueError):
            relay._resolve_envelope_session_id({"session_id": "outer-s"}, {"v": 3})
        with self.assertRaises(relay.Phase0MutationForbiddenError):
            relay._reject_forbidden_step_keys({"nested": [{"args": {"shell": "id"}}]}, "test")

        # Recursive forbidden keys rejected on /batch and /goal.
        for path, body in (
            ("/batch", {"steps": [{"cmd": "ping"}], "meta": {"exec": "id"}}),
            ("/goal", {"goal": "read", "meta": [{"bash": "id"}]}),
        ):
            with self.subTest(path=path):
                code, resp = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
                self.assertEqual(code, 403)
                self.assertEqual(resp.get("error_code"), "PHASE0_MUTATION_FORBIDDEN")

        # Plaintext command allowlist enforced on /rpc, /batch, and Drive; unleased Drive goal rejected.
        for label, path, body, expected_code in (
            ("rpc_unknown", "/rpc", {"cmd": "rm_rf"}, "CWE78_CMD_REJECTED"),
            ("rpc_desktop", "/rpc", {"cmd": "desktop.window_list"}, "SLOT_CMD_FORBIDDEN"),
            ("batch_unknown", "/batch", {"steps": [{"cmd": "rm_rf"}]}, "CWE78_CMD_REJECTED"),
            ("batch_desktop", "/batch", {"steps": [{"cmd": "desktop.window_list"}]}, "SLOT_CMD_FORBIDDEN"),
            ("batch_empty", "/batch", {"steps": []}, "CWE78_CMD_REJECTED"),
        ):
            with self.subTest(case=label):
                code, resp = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{path}", body)
                self.assertEqual(code, 403)
                self.assertEqual(resp.get("error_code"), expected_code)

        with mock.patch.object(self.state, "is_mobile_online", return_value=True):
            d_bad = await relay._execute_drive_task_payload(self.state, "d19-bad", {"steps": [{"cmd": "rm_rf"}]})
            self.assertEqual(d_bad["error_code"], "CWE78_CMD_REJECTED")
            d_empty = await relay._execute_drive_task_payload(self.state, "d19-empty", {"steps": []})
            self.assertEqual(d_empty["error_code"], "CWE78_CMD_REJECTED")
            d_goal = await relay._execute_drive_task_payload(self.state, "d19-goal", {"goal": "tap button"})
            self.assertEqual(d_goal["error_code"], "UNLEASED_MUTATION_FORBIDDEN")

        # /goal rejects batch_preauthorized when req_phase == REPORT_ALL.
        goal_lease = _make_test_campaign_lease("g19-preauth", [{"cmd": "goal", "goal": "inspect"}], now_ms=self.fake_now_ms)
        captured_preauth: list[bool] = []

        async def _fake_goal(_st: Any, **_kw: Any) -> dict[str, Any]:
            captured_preauth.append(bool(_kw.get("batch_preauthorized")))
            return {"ok": True, "summary": "done", "steps_executed": 0, "history": []}

        with (
            mock.patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}, clear=False),
            mock.patch.object(self.state, "is_mobile_online", return_value=True),
            mock.patch.object(relay, "run_goal_loop", side_effect=_fake_goal),
        ):
            cg, _ = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/goal",
                {"goal": "inspect", "phase": "REPORT_ALL", "campaign_lease": goal_lease},
            )
            self.assertEqual(cg, 200)
        self.assertEqual(captured_preauth, [False])

        # _unmask_ws_payload rejects bool chunk_size; _send_ws_frames_locked fast-fails closing writer.
        with self.assertRaises(ValueError):
            relay._unmask_ws_payload(b"abcd", b"1234", chunk_size=True)  # type: ignore[arg-type]

        class _ClosingWriter:
            def is_closing(self) -> bool:
                return True

        with self.assertRaises(ConnectionError):
            await relay._send_ws_frames_locked(self.state, _ClosingWriter(), [(1, b"x")])  # type: ignore[arg-type]

    async def test_cycle_2_drive_malformed_empty_mixing_and_timeout_strictness(self) -> None:
        # Malformed envelope-shaped Drive docs and empty plaintext Drive docs fail closed.
        for label, doc, expected_code in (
            ("partial_v3", {"v": 3, "alg": relay._ENVELOPE_ALG, "ciphertext_b64": "AAAA"}, "ENVELOPE_MALFORMED"),
            ("bad_wrapper", {"chaos_envelope_v3": {"v": 3}}, "ENVELOPE_MALFORMED"),
            ("empty_doc", {}, "CWE78_CMD_REJECTED"),
        ):
            with self.subTest(drive_doc=label):
                with mock.patch.object(self.state, "is_mobile_online", return_value=True):
                    res = await relay._execute_drive_task_payload(self.state, f"c2-{label}", doc)
                self.assertEqual(res["status"], "error")
                self.assertEqual(res["error_code"], expected_code)

        # Empty item_groups rejected at admission before wave-0 consumption.
        empty_ig_lease = _make_test_campaign_lease("c2-empty-ig", [], now_ms=self.fake_now_ms)
        # assert-justified: _execute_campaign_item_groups_async(state, [], ...) is supported directly by test_relay_hardening.py:882; admission rejects empty item_groups in _verify_plaintext_lease_digests and /batch
        with self.assertRaises(ValueError):
            relay._verify_plaintext_lease_digests({"item_groups": []}, empty_ig_lease)
        with mock.patch.object(self.state, "is_mobile_online", return_value=True):
            c_eig, b_eig = await asyncio.to_thread(
                _http_call, "POST", f"{self.base_url}/batch", {"item_groups": [], "campaign_lease": empty_ig_lease}
            )
            self.assertEqual(c_eig, 403)
            self.assertEqual(b_eig.get("error_code"), "STEPS_DIGEST_MISMATCH")
            self.assertFalse(self.state.campaign_ledger.has_active_lease("c2-empty-ig"))

        # Mixing cmd + steps and container + container produce accurate messages.
        with self.assertRaises(ValueError) as mix_cmd_ctx:
            relay._validate_plaintext_container_keys({"cmd": "ping", "steps": [{"cmd": "ping"}]}, "/batch")
        self.assertIn("cannot mix 'cmd' with container", str(mix_cmd_ctx.exception))
        with self.assertRaises(ValueError) as mix_two_ctx:
            relay._validate_plaintext_container_keys({"steps": [], "item_groups": []}, "/batch")
        self.assertNotIn("'cmd'", str(mix_two_ctx.exception))
        self.assertIn("cannot mix container key(s)", str(mix_two_ctx.exception))
        mix_lease = _make_test_campaign_lease("c2-mix", [{"cmd": "ping"}], now_ms=self.fake_now_ms)
        with self.assertRaises(ValueError):
            relay._verify_plaintext_lease_digests({"cmd": "ping", "steps": [{"cmd": "ping"}]}, mix_lease)
        with self.assertRaises(ValueError):
            relay._verify_plaintext_lease_digests({"CMD": "ping", "steps": [{"cmd": "ping"}]}, mix_lease)

        # Case/whitespace-normalized wrapper consistency checks, including duplicate-key shadow bypasses.
        for label, outer in (
            ("dual_ws", {" Chaos_Envelope_V2 ": copy.deepcopy(ENV_V2), " Chaos_Envelope_V3 ": copy.deepcopy(ENV_V3)}),
            ("dual_shadow", {" Chaos_Envelope_V2 ": copy.deepcopy(ENV_V2), "chaos_envelope_v2": None, "chaos_envelope_v3": copy.deepcopy(ENV_V3)}),
            ("slot_ws", {"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Target_Slot ": "desktop"}),
            ("slot_shadow", {"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Target_Slot ": "desktop", "target_slot": "mobile"}),
            ("slot_none_shadow", {"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Target_Slot ": "desktop", "target_slot": None}),
            ("phase_ws", {"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Phase ": "INVESTIGATE"}),
            ("phase_outer_shadow", {"chaos_envelope_v3": copy.deepcopy(ENV_V3), " Phase ": "INVESTIGATE", "phase": "EXECUTE_SILENTLY"}),
        ):
            with self.subTest(wrapper=label):
                with self.assertRaises(ValueError):
                    relay._validate_envelope_wrapper_consistency(outer, ENV_V3)
        with self.assertRaises(ValueError):
            relay._validate_envelope_wrapper_consistency(
                {"chaos_envelope_v3": copy.deepcopy(ENV_V3)},
                {**copy.deepcopy(ENV_V3), " Phase ": "INVESTIGATE"},
            )

        # _validate_phase0_relay_payload rejects nested container when _chaos_crypto is present.
        fake_crypto = mock.Mock()
        fake_crypto.ReadOnlyViolationError = RuntimeError
        with mock.patch.object(relay, "_chaos_crypto", fake_crypto):
            with self.assertRaises(relay.Phase0MutationForbiddenError):
                relay._validate_phase0_relay_payload({"steps": [{"cmd": "ping", "steps": []}]})
        fake_crypto.validate_phase0_investigate_steps.assert_not_called()

        # POST /rpc rejects str, bool, None, zero, negative timeout_ms, and outer/inner envelope mismatch.
        for bad_tm in ("15000", True, None, 0, -5):
            with self.subTest(rpc_timeout_ms=bad_tm):
                code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping", "timeout_ms": bad_tm}
                )
                self.assertEqual(code, 400)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
            os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
            c_rpc_conf, _ = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/rpc",
                {"chaos_envelope_v3": {**copy.deepcopy(ENV_V3), "timeout_ms": 20_000}, "timeout_ms": 25_000},
            )
            self.assertEqual(c_rpc_conf, 400)


if __name__ == "__main__":
    unittest.main()
