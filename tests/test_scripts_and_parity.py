#!/usr/bin/env python3
"""Unit and integration tests for helper scripts, R2 minor sweep, and Turn 5 dedup."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from scripts.check_relay_parity import analyze_relay, check_parity, main as parity_main
from scripts.print_render_drive_env import extract_drive_env_from_rclone, main as drive_env_main
from tests.test_ledger_dos_and_strictness import _ws_open_challenge
from tests.test_relay_hardening import _open_authed_ws, _wait_until
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _ws_client_frame

REPO_RELAY = Path(__file__).resolve().parent.parent / "chaos_control_relay.py"


class _DummyWriter:
    def __init__(self) -> None:
        self.writes: list[bytes] = []

    def is_closing(self) -> bool:
        return False

    def write(self, data: bytes) -> None:
        self.writes.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None


class PrintRenderDriveEnvTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_conf(self, name: str, content: str) -> Path:
        path = self.tmp / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_default_prefers_explicit_client_id_and_token(self) -> None:
        cfg = self._write_conf(
            "rclone.conf",
            "\n".join(
                [
                    "[internal_drive]",
                    "type = drive",
                    'token = {"refresh_token":"tok-internal-123456"}',
                    "",
                    "[custom_drive]",
                    "type = drive",
                    "client_id = synthetic-client-id-123456",
                    "client_secret = synthetic-client-secret-abcdef",
                    'token = {"refresh_token":"synthetic-refresh-token-xyz789"}',
                    "",
                ]
            ),
        )
        chosen, env_map = extract_drive_env_from_rclone(cfg)
        self.assertEqual(chosen, "custom_drive")
        self.assertEqual(env_map["GDRIVE_CLIENT_ID"], "synthetic-client-id-123456")
        self.assertEqual(env_map["GDRIVE_CLIENT_SECRET"], "synthetic-client-secret-abcdef")
        self.assertEqual(env_map["GDRIVE_REFRESH_TOKEN"], "synthetic-refresh-token-xyz789")

    def test_remote_selection_accepts_trailing_colon(self) -> None:
        cfg = self._write_conf(
            "rclone.conf",
            "\n".join(
                [
                    "[first_drive]",
                    "type = drive",
                    "client_id = first-client-id-000000",
                    "client_secret = first-client-secret-0000",
                    'token = {"refresh_token":"first-refresh-token-0000"}',
                    "",
                    "[second_drive]",
                    "type = drive",
                    "client_id = second-client-id-111111",
                    "client_secret = second-client-secret-1111",
                    'token = {"refresh_token":"second-refresh-token-1111"}',
                    "",
                ]
            ),
        )
        chosen, env_map = extract_drive_env_from_rclone(
            cfg,
            remote_name="second_drive:",
            queue_folder_id="synthetic_queue_folder",
            results_folder_id="synthetic_results_folder",
        )
        self.assertEqual(chosen, "second_drive")
        self.assertEqual(env_map["GDRIVE_CLIENT_ID"], "second-client-id-111111")
        self.assertEqual(env_map["GDRIVE_QUEUE_FOLDER_ID"], "synthetic_queue_folder")
        self.assertEqual(env_map["GDRIVE_RESULTS_FOLDER_ID"], "synthetic_results_folder")

    def test_missing_file_raises_file_not_found(self) -> None:
        with self.assertRaises(FileNotFoundError):
            extract_drive_env_from_rclone(self.tmp / "missing.conf")

    def test_no_drive_section_raises_value_error(self) -> None:
        cfg = self._write_conf("s3.conf", "[bucket]\ntype = s3\n")
        with self.assertRaises(ValueError):
            extract_drive_env_from_rclone(cfg)

    def test_unknown_remote_raises_value_error(self) -> None:
        cfg = self._write_conf(
            "rclone.conf",
            '[gdrive]\ntype = drive\ntoken = {"refresh_token":"tok-1234567890"}\n',
        )
        with self.assertRaises(ValueError):
            extract_drive_env_from_rclone(cfg, remote_name="unknown")

    def test_invalid_token_and_refresh_token_raise_value_error(self) -> None:
        cases = (
            ("missing_token", "[gdrive]\ntype = drive\n"),
            ("malformed_json", "[gdrive]\ntype = drive\ntoken = {bad\n"),
            ("json_list", "[gdrive]\ntype = drive\ntoken = []\n"),
            ("json_string", '[gdrive]\ntype = drive\ntoken = "str"\n'),
            ("missing_refresh_token", '[gdrive]\ntype = drive\ntoken = {"access_token":"abc"}\n'),
            ("non_string_refresh_token", '[gdrive]\ntype = drive\ntoken = {"refresh_token":123}\n'),
        )
        for label, body in cases:
            with self.subTest(case=label):
                cfg = self._write_conf(f"{label}.conf", body)
                with self.assertRaises(ValueError):
                    extract_drive_env_from_rclone(cfg)

    def test_main_masked_returns_zero_and_masks_secrets(self) -> None:
        cid = "synthetic-client-id-123456"
        csec = "shortsec"
        rtok = "synthetic-refresh-token-xyz789"
        cfg = self._write_conf(
            "masked.conf",
            "\n".join(
                [
                    "[gdrive]",
                    "type = drive",
                    f"client_id = {cid}",
                    f"client_secret = {csec}",
                    f'token = {{"refresh_token":"{rtok}"}}',
                    "",
                ]
            ),
        )
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = drive_env_main(["--config", str(cfg), "--masked"])
        self.assertEqual(rc, 0)
        stdout = out.getvalue()
        self.assertNotIn(cid, stdout)
        self.assertNotIn(csec, stdout)
        self.assertNotIn(rtok, stdout)
        self.assertIn("GDRIVE_CLIENT_ID=synthe...3456", stdout)
        self.assertIn("GDRIVE_CLIENT_SECRET=***", stdout)
        self.assertIn("GDRIVE_REFRESH_TOKEN=synthe...z789", stdout)


class RelayParityScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.repo_text = REPO_RELAY.read_text(encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_py(self, name: str, content: str) -> Path:
        path = self.tmp / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_standalone_repo_relay_ok(self) -> None:
        info = analyze_relay(REPO_RELAY)
        self.assertEqual(info["version"], relay.VERSION)
        report = check_parity(REPO_RELAY)
        self.assertTrue(report["ok"])
        self.assertEqual(report["status"], "ok")

    def test_matching_synthetic_upstream_ok(self) -> None:
        upstream = self._write_py("upstream_match.py", self.repo_text)
        report = check_parity(REPO_RELAY, upstream)
        self.assertTrue(report["ok"])
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["drift"], [])

    def test_drifting_upstream_version_and_route(self) -> None:
        bumped = re.sub(
            r'^VERSION\s*=\s*"[^"]+"',
            'VERSION = "9.9.9"',
            self.repo_text,
            count=1,
            flags=re.MULTILINE,
        )
        self.assertNotEqual(bumped, self.repo_text)
        missing_route = self.repo_text.replace(
            'if path == "/goal" and method == "POST":',
            'if path == "/removed_goal" and method == "POST":',
            1,
        )
        self.assertNotEqual(missing_route, self.repo_text)

        for label, src in (("version_drift", bumped), ("route_drift", missing_route)):
            with self.subTest(case=label):
                upstream = self._write_py(f"{label}.py", src)
                report = check_parity(REPO_RELAY, upstream)
                self.assertFalse(report["ok"])
                self.assertEqual(report["status"], "drift")
                self.assertTrue(report["drift"])

                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = parity_main(["--relay", str(REPO_RELAY), "--upstream", str(upstream)])
                self.assertEqual(rc, 1)

    def test_invalid_relay_standalone_fail(self) -> None:
        cases = (
            ("input_call", 'VERSION = "1.3.0"\ndef bad():\n    return input("x")\n'),
            ("external_import", 'VERSION = "1.3.0"\nimport nonexistent_third_party_pkg\n'),
        )
        for label, src in cases:
            with self.subTest(case=label):
                bad_relay = self._write_py(f"{label}.py", src)
                report = check_parity(bad_relay)
                self.assertFalse(report["ok"])
                self.assertEqual(report["status"], "standalone_fail")

                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = parity_main(["--relay", str(bad_relay)])
                self.assertEqual(rc, 1)

    def test_all_symbols_reports_non_private_deltas(self) -> None:
        modified = self.repo_text + "\n\ndef extra_public_helper() -> None:\n    pass\n\ndef _ignored_private() -> None:\n    pass\n"
        upstream = self._write_py("upstream_extra_sym.py", modified)
        default_report = check_parity(REPO_RELAY, upstream)
        self.assertTrue(default_report["ok"])
        self.assertEqual(default_report["drift"], [])

        all_report = check_parity(REPO_RELAY, upstream, all_symbols=True)
        self.assertFalse(all_report["ok"])
        self.assertEqual(all_report["status"], "drift")
        self.assertTrue(any("missing non-private symbols" in item and "extra_public_helper" in item for item in all_report["drift"]))
        self.assertFalse(any("_ignored_private" in item for item in all_report["drift"]))

        extra_report = check_parity(upstream, REPO_RELAY, all_symbols=True)
        self.assertFalse(extra_report["ok"])
        self.assertTrue(any("extra non-private symbols" in item and "extra_public_helper" in item for item in extra_report["drift"]))

        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = parity_main(["--relay", str(REPO_RELAY), "--upstream", str(upstream), "--all-symbols", "--json"])
        self.assertEqual(rc, 1)
        parsed = json.loads(out.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertEqual(parsed["status"], "drift")
        self.assertTrue(any("extra_public_helper" in item for item in parsed["drift"]))
        self.assertFalse(any("_ignored_private" in item for item in parsed["drift"]))

        # REQUIRED_SYMBOLS deltas are not double-reported under non-private symbols.
        no_req = self.repo_text.replace("class CampaignLeaseLedger:", "class _RemovedLedger:", 1)
        req_up = self._write_py("upstream_no_req.py", no_req)
        req_report = check_parity(REPO_RELAY, req_up, all_symbols=True)
        self.assertTrue(any("extra shared symbols" in item and "CampaignLeaseLedger" in item for item in req_report["drift"]))
        self.assertFalse(any("extra non-private symbols" in item and "CampaignLeaseLedger" in item for item in req_report["drift"]))

        # --all-symbols without --upstream fails fast (exit code 2).
        err_no_up = io.StringIO()
        with contextlib.redirect_stderr(err_no_up):
            with self.assertRaises(SystemExit) as ctx:
                parity_main(["--relay", str(REPO_RELAY), "--all-symbols"])
        self.assertEqual(ctx.exception.code, 2)

    def test_include_private_reports_private_and_ast_body_drift(self) -> None:
        private_added = self.repo_text + "\n\ndef _secret_guard_extra() -> int:\n    return 1\n"
        up_priv = self._write_py("upstream_priv.py", private_added)
        self.assertTrue(check_parity(REPO_RELAY, up_priv, all_symbols=True)["ok"])
        priv_report = check_parity(REPO_RELAY, up_priv, include_private=True)
        self.assertFalse(priv_report["ok"])
        self.assertEqual(priv_report["status"], "drift")
        self.assertTrue(any("_secret_guard_extra" in item for item in priv_report["drift"]))

        body_changed = self.repo_text.replace("def _safe_digest_equal(a: Any, b: Any) -> bool:", "def _safe_digest_equal(a: Any, b: Any) -> bool:\n    # changed\n    if a == b:\n        return True", 1)
        self.assertNotEqual(body_changed, self.repo_text)
        up_body = self._write_py("upstream_body.py", body_changed)
        self.assertTrue(check_parity(REPO_RELAY, up_body, all_symbols=True)["ok"])
        body_report = check_parity(REPO_RELAY, up_body, include_private=True)
        self.assertFalse(body_report["ok"])
        self.assertTrue(any("modified symbol definitions" in item and "_safe_digest_equal" in item for item in body_report["drift"]))

        const_changed = self.repo_text.replace("MAX_BLIND_BATCH_TIMEOUT_S = 60.0", "MAX_BLIND_BATCH_TIMEOUT_S = 99.0", 1)
        const_changed = const_changed.replace('frozenset({"cmd", "goal"})', 'frozenset({"cmd"})', 1)
        const_changed += "\n_EXTRA_ONLY_IN_UPSTREAM = 1\n"
        up_const = self._write_py("upstream_const.py", const_changed)
        self.assertTrue(check_parity(REPO_RELAY, up_const, all_symbols=True)["ok"])
        const_report = check_parity(REPO_RELAY, up_const, include_private=True)
        self.assertFalse(const_report["ok"])
        self.assertTrue(any("MAX_BLIND_BATCH_TIMEOUT_S" in item for item in const_report["drift"]))
        self.assertTrue(any("_DIRECT_ENVELOPE_DISALLOWED_KEYS" in item for item in const_report["drift"]))
        self.assertTrue(any("missing constants" in item and "_EXTRA_ONLY_IN_UPSTREAM" in item for item in const_report["drift"]))

        err_no_up = io.StringIO()
        with contextlib.redirect_stderr(err_no_up):
            with self.assertRaises(SystemExit) as ctx:
                parity_main(["--relay", str(REPO_RELAY), "--include-private"])
        self.assertEqual(ctx.exception.code, 2)

    def test_missing_paths_return_exit_code_2(self) -> None:
        missing = self.tmp / "does_not_exist.py"
        for argv in (
            ["--relay", str(missing)],
            ["--relay", str(REPO_RELAY), "--upstream", str(missing)],
        ):
            with self.subTest(argv=argv):
                out = io.StringIO()
                err = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = parity_main(argv)
                self.assertEqual(rc, 2)


class RelaySweepAndDedupTests(unittest.IsolatedAsyncioTestCase):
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

    def test_redact_large_fields_preserves_none(self) -> None:
        out = relay._redact_large_fields({"ok": True, "jpeg_base64": None})
        self.assertEqual(out, {"ok": True, "jpeg_base64": None})
        self.assertIsNone(out["jpeg_base64"])

        redacted = relay._redact_large_fields({"ok": True, "jpeg_base64": "abcd1234"})
        self.assertEqual(redacted["jpeg_base64"], "<omitted 8 base64 chars>")

    async def test_send_ws_frames_locked_times_out_when_lock_held(self) -> None:
        writer = _DummyWriter()
        lock = asyncio.Lock()
        self.state._writer_locks[writer] = lock  # type: ignore[index]
        await lock.acquire()
        try:
            with self.assertRaises(asyncio.TimeoutError):
                await relay._send_ws_frames_locked(
                    self.state,
                    writer,  # type: ignore[arg-type]
                    [(0x1, b"hello")],
                    timeout_s=0.05,
                )
            self.assertEqual(writer.writes, [])
        finally:
            lock.release()

    async def test_ws_auth_suppresses_authed_when_disconnected_during_flush(self) -> None:
        reader, writer, nonce = await _ws_open_challenge(
            "127.0.0.1",
            self.port,
            query="?slot=mobile&nickname=s25",
            key_bytes=b"t5-auth-sup-k001",
        )
        sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        orig_flush = self.state._flush_devices_state_bytes_async
        flush_called = asyncio.Event()

        async def _hook_flush(seq: int, raw: bytes) -> None:
            flush_called.set()
            await orig_flush(seq, raw)
            self.state.devices["mobile"]["disconnected_by_user"] = True
            self.state.phone_writer = None

        received: list[dict[str, Any]] = []
        closed_by_frame = False
        disconnect_exc: BaseException | None = None
        try:
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_hook_flush):
                auth_msg = {"type": "auth", "hmac": sig, "slot": "mobile", "nickname": "s25"}
                writer.write(_ws_client_frame(0x1, json.dumps(auth_msg).encode("utf-8")))
                await writer.drain()
                try:
                    while True:
                        _, op, raw = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                        if op == 0x8:
                            closed_by_frame = True
                            break
                        if op == 0x1:
                            received.append(json.loads(raw.decode("utf-8")))
                except (asyncio.IncompleteReadError, ConnectionError) as exc:
                    disconnect_exc = exc
        finally:
            writer.close()

        self.assertTrue(flush_called.is_set())
        self.assertTrue(closed_by_frame or disconnect_exc is not None)
        self.assertFalse(
            any(msg.get("type") == "authed" for msg in received),
            f"unexpected authed frame received: {received!r}",
        )

    async def test_devices_heartbeat_returns_live_nickname_after_mid_save_rename(self) -> None:
        orig_save = self.state.save_devices_state_async
        rename_applied = False

        async def _save_then_rename() -> None:
            nonlocal rename_applied
            await orig_save()
            if not rename_applied:
                rename_applied = True
                self.state.devices["desktop"]["nickname"] = "rog-renamed"
                self.state.devices["desktop"]["renamed_on_server"] = True

        with mock.patch.object(self.state, "save_devices_state_async", side_effect=_save_then_rename):
            code, body = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/devices/heartbeat",
                {"slot": "desktop", "nickname": "rog-old", "platform": "linux"},
            )
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"))
        self.assertTrue(rename_applied)
        self.assertEqual(body.get("nickname"), "rog-renamed")

    async def test_batch_active_runs_single_counted(self) -> None:
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
        observed_runs: list[int] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t5-batch-cnt-k01")

        async def _echo_loop() -> None:
            try:
                while True:
                    _, op, data = await relay._ws_read_frame(r_mob)
                    if op == 0x8:
                        break
                    if op != 0x1:
                        continue
                    msg = json.loads(data.decode("utf-8"))
                    if msg.get("type") == "rpc":
                        observed_runs.append(self.state.active_runs)
                        reply = {"type": "rpc_result", "id": msg["id"], "result": {"ok": True}}
                        w_mob.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                        await w_mob.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                self.assertIsNotNone(exc)
            finally:
                w_mob.close()

        self._tasks.append(asyncio.create_task(_echo_loop()))
        await _wait_until(self.state.is_mobile_online)

        code, body = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.base_url}/batch",
            {"steps": [{"cmd": "ping"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"))
        self.assertEqual(observed_runs, [1])
        self.assertEqual(self.state.active_runs, 0)

    async def test_schedule_drive_registry_sync_tracks_single_task(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "fake-client-id"
        os.environ["GDRIVE_CLIENT_SECRET"] = "fake-client-secret"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "fake-refresh-token"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "fake-results-folder"

        entered = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def _fake_sync(_state: relay.RelayState) -> None:
            nonlocal calls
            calls += 1
            entered.set()
            await release.wait()

        with mock.patch.object(relay, "_sync_devices_registry_to_drive", side_effect=_fake_sync):
            for _ in range(5):
                relay._schedule_drive_registry_sync(self.state)
            self.assertEqual(len(self.state._bg_tasks), 1)
            first_task = self.state._drive_sync_task
            self.assertIsNotNone(first_task)
            assert first_task is not None
            self.assertFalse(first_task.done())
            try:
                await asyncio.wait_for(entered.wait(), timeout=1.0)
                relay._schedule_drive_registry_sync(self.state)
                self.assertIs(self.state._drive_sync_task, first_task)
                self.assertEqual(len(self.state._bg_tasks), 1)
            finally:
                release.set()
                await asyncio.wait_for(first_task, timeout=1.0)
        await _wait_until(lambda: len(self.state._bg_tasks) == 0)
        self.assertEqual(calls, 1)

    async def test_shutdown_cancels_bg_tasks_outliving_wait(self) -> None:
        started = asyncio.Event()
        cancelled = asyncio.Event()
        hold = asyncio.Event()
        seen_timeouts: list[float | None] = []

        async def _slow_bg() -> None:
            started.set()
            try:
                await hold.wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        async def _immediate_timeout_wait(
            aws: Any,
            *,
            timeout: float | None = None,
        ) -> tuple[set[Any], set[Any]]:
            seen_timeouts.append(timeout)
            return set(), set(aws)

        task = asyncio.create_task(_slow_bg())
        relay._track_bg_task(self.state, task)
        await started.wait()

        with mock.patch.object(asyncio, "wait", side_effect=_immediate_timeout_wait):
            await relay._shutdown_relay_state(self.state)

        self.assertEqual(seen_timeouts, [2.0])
        await asyncio.wait_for(asyncio.gather(task, return_exceptions=True), timeout=1.0)
        self.assertTrue(task.cancelled())
        self.assertTrue(cancelled.is_set())

    async def test_drive_sync_dirty_loop_coalesces_mid_upsert_trigger(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "fake-client-id"
        os.environ["GDRIVE_CLIENT_SECRET"] = "fake-client-secret"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "fake-refresh-token"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "fake-results-folder"

        upsert_calls: list[dict[str, Any]] = []
        token_calls = 0

        def _fake_token(*_args: Any) -> str:
            nonlocal token_calls
            token_calls += 1
            return "fake-access-token"

        def _fake_upsert(_token: str, _folder: str, payload: dict[str, Any]) -> None:
            upsert_calls.append(payload)
            if len(upsert_calls) == 1:
                # Re-mark dirty while first upsert runs to trigger exactly one more loop iteration.
                self.state._drive_sync_dirty = True

        with (
            mock.patch.object(self.state._drive_client, "get_access_token", side_effect=_fake_token),
            mock.patch.object(self.state._drive_client, "upsert_devices_registry", side_effect=_fake_upsert),
        ):
            relay._schedule_drive_registry_sync(self.state)
            sync_task = self.state._drive_sync_task
            self.assertIsNotNone(sync_task)
            assert sync_task is not None
            await asyncio.wait_for(sync_task, timeout=2.0)

        await _wait_until(lambda: len(self.state._bg_tasks) == 0)
        self.assertEqual(token_calls, 2)
        self.assertEqual(len(upsert_calls), 2)
        self.assertFalse(self.state._drive_sync_dirty)
        self.assertIsNone(self.state._drive_sync_task)

    async def test_devices_rename_aborts_broadcast_on_concurrent_rename(self) -> None:
        for k in ("GDRIVE_CLIENT_ID", "GDRIVE_CLIENT_SECRET", "GDRIVE_REFRESH_TOKEN", "GDRIVE_RESULTS_FOLDER_ID"):
            os.environ.pop(k, None)
        w_mob: asyncio.StreamWriter | None = None
        w_desk: asyncio.StreamWriter | None = None
        try:
            _r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r4-ren-mob-k0001")
            _r_desk, w_desk = await _open_authed_ws(
                "127.0.0.1", self.port, TEST_SECRET, slot="desktop", nickname="rog", key_bytes=b"r4-ren-desk-k001"
            )
            await _wait_until(lambda: self.state.is_mobile_online() and self.state.is_desktop_ws_online())
            sent_targets: list[tuple[bool, int, str, str, str]] = []
            orig_send = relay._send_ws_frame_locked

            async def _spy_send(st: relay.RelayState, target_w: asyncio.StreamWriter, op: int, payload: bytes, **kw: Any) -> None:
                msg = json.loads(payload.decode("utf-8"))
                sent_targets.append(
                    (
                        target_w is st.phone_writer,
                        op,
                        str(msg.get("event", "")),
                        str(msg.get("slot", "")),
                        str(msg.get("nickname", "")),
                    )
                )
                await orig_send(st, target_w, op, payload, **kw)
                if len(sent_targets) == 1:
                    st.devices["mobile"]["nickname"] = "s25-newer"

            resp_writer = _DummyWriter()
            with mock.patch.object(relay, "_send_ws_frame_locked", side_effect=_spy_send):
                await relay._handle_devices_rename(
                    self.state,
                    {"slot": "mobile", "new_nickname": "s25-first"},
                    resp_writer,  # type: ignore[arg-type]
                )
            self.assertEqual(sent_targets, [(True, 0x1, "device_renamed", "mobile", "s25-first")])
            raw_resp = b"".join(resp_writer.writes)
            self.assertTrue(raw_resp.startswith(b"HTTP/1.1 200"))
            body = json.loads(raw_resp.split(b"\r\n\r\n", 1)[1].decode("utf-8"))
            self.assertEqual(body.get("nickname"), "s25-newer")
        finally:
            for ws_w in (w_mob, w_desk):
                if ws_w is not None:
                    ws_w.close()
            for ws_w in (w_mob, w_desk):
                if ws_w is not None:
                    await ws_w.wait_closed()


if __name__ == "__main__":
    unittest.main()
