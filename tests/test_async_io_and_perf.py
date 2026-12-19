#!/usr/bin/env python3
"""Turn 4 async I/O offload, Drive pagination/client reuse, WS unmask, redaction, and cap tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import copy
import hashlib
import hmac
import json
import os
import random
import stat
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_ledger_dos_and_strictness import _ws_open_challenge
from tests.test_relay_hardening import _open_authed_ws, _raw_http_send, _wait_until
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _make_test_campaign_lease, _ws_client_frame


class AsyncIoAndPerfTests(unittest.IsolatedAsyncioTestCase):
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

    async def test_devices_state_fsync_offload_monotonic_guard_and_mode(self) -> None:
        main_thread = threading.main_thread()
        fsync_threads: list[threading.Thread] = []
        real_fsync = os.fsync

        def _spy_fsync(fd: int) -> None:
            fsync_threads.append(threading.current_thread())
            real_fsync(fd)

        with mock.patch.object(os, "fsync", side_effect=_spy_fsync):
            code, body = await asyncio.to_thread(
                _http_call,
                "POST",
                f"{self.base_url}/devices/heartbeat",
                {"slot": "desktop", "nickname": "rog", "platform": "linux"},
            )
        self.assertEqual(code, 200)
        self.assertTrue(body.get("ok"))
        self.assertTrue(fsync_threads, "expected os.fsync to be called on heartbeat")
        self.assertTrue(
            all(t is not main_thread for t in fsync_threads),
            f"os.fsync must run on worker thread, got {fsync_threads}",
        )

        self.state.save_devices_state()
        self.assertTrue(self.state_file.is_file())
        self.assertEqual(stat.S_IMODE(self.state_file.stat().st_mode), 0o600)
        self.assertEqual(list(Path(self._td.name).glob("*.tmp")), [])
        saved_doc = json.loads(self.state_file.read_text(encoding="utf-8"))
        self.assertEqual(saved_doc["devices"]["desktop"]["nickname"], "rog")

        new_raw = b'{"seq":100}\n'
        old_raw = b'{"seq":99}\n'
        self.state._write_devices_state_bytes(100, new_raw)
        self.assertEqual(self.state_file.read_bytes(), new_raw)
        self.state._write_devices_state_bytes(99, old_raw)
        self.assertEqual(self.state_file.read_bytes(), new_raw)

    async def test_failed_state_write_does_not_advance_written_seq(self) -> None:
        base_raw = b'{"seq":100}\n'
        retry_raw = b'{"seq":101}\n'
        higher_raw = b'{"seq":102}\n'
        self.state._write_devices_state_bytes(100, base_raw)
        self.assertEqual(self.state._state_written_seq, 100)
        self.assertEqual(self.state_file.read_bytes(), base_raw)

        with mock.patch.object(os, "replace", side_effect=OSError("disk full")) as replace_mock:
            self.state._write_devices_state_bytes(101, retry_raw)
        replace_mock.assert_called_once()
        self.assertEqual(self.state._state_written_seq, 100)
        self.assertEqual(self.state_file.read_bytes(), base_raw)
        self.assertEqual(list(Path(self._td.name).glob("*.tmp")), [])

        self.state._write_devices_state_bytes(101, retry_raw)
        self.assertEqual(self.state._state_written_seq, 101)
        self.assertEqual(self.state_file.read_bytes(), retry_raw)

        self.state._write_devices_state_bytes(102, higher_raw)
        self.assertEqual(self.state._state_written_seq, 102)
        self.assertEqual(self.state_file.read_bytes(), higher_raw)

    async def test_ws_authed_frame_always_first_during_delayed_state_write(self) -> None:
        real_write = self.state._write_devices_state_bytes
        write_entered = threading.Event()
        release_write = threading.Event()
        write_done = threading.Event()

        def _delayed_write(seq: int, raw: bytes) -> None:
            write_entered.set()
            try:
                release_write.wait(timeout=0.5)
                real_write(seq, raw)
            finally:
                write_done.set()

        reader, writer, nonce = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"t4-auth-order-01")
        rpc_task: asyncio.Task[tuple[int, dict[str, Any]]] | None = None
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_write_devices_state_bytes", side_effect=_delayed_write):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps({"type": "auth", "hmac": sig, "slot": "mobile", "nickname": "s25"}).encode("utf-8"),
                    )
                )
                await writer.drain()
                await _wait_until(lambda: write_entered.is_set() or self.state.is_mobile_online())
                if not self.state.is_mobile_online():
                    try:
                        await asyncio.wait_for(_wait_until(self.state.is_mobile_online), timeout=0.05)
                    except asyncio.TimeoutError:
                        release_write.set()
                        await _wait_until(self.state.is_mobile_online)
                rpc_task = asyncio.create_task(
                    asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
                )
                if not release_write.is_set():
                    await asyncio.sleep(0.05)
                    release_write.set()

                _, op1, raw1 = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                _, op2, raw2 = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                self.assertEqual(op1, 0x1)
                self.assertEqual(op2, 0x1)
                msg1 = json.loads(raw1.decode("utf-8"))
                msg2 = json.loads(raw2.decode("utf-8"))
                self.assertEqual(msg1.get("type"), "authed")
                self.assertEqual(msg2.get("type"), "rpc")
                self.assertEqual(msg2.get("payload"), {"cmd": "ping"})

                reply = {"type": "rpc_result", "id": msg2["id"], "result": {"ok": True, "echo_cmd": "ping"}}
                writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                await writer.drain()
                code, body = await asyncio.wait_for(rpc_task, timeout=2.0)
                self.assertEqual(code, 200)
                self.assertTrue(body.get("ok"))
                await _wait_until(write_done.is_set)
        finally:
            release_write.set()
            if rpc_task is not None and not rpc_task.done():
                rpc_task.cancel()
                await asyncio.gather(rpc_task, return_exceptions=True)
            writer.close()

    async def test_drive_queue_paginates_with_explicit_drive_client(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t4-drv-page-k001")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)

        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)

        for i in range(10):
            self.state._rejected_drive_files[f"bad-{i}"] = None

        class PaginatingDriveClient(relay.DriveOAuthClient):
            def __init__(self) -> None:
                super().__init__()
                self.page_tokens: list[str | None] = []
                self.claimed: list[str] = []
                self.uploaded: list[tuple[str, str]] = []

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(
                self,
                _access_token: str,
                _queue_folder_id: str,
                page_token: str | None = None,
            ) -> tuple[list[dict[str, Any]], str | None]:
                self.page_tokens.append(page_token)
                if page_token is None:
                    return (
                        [
                            {"id": f"bad-{i}", "name": f"task-bad-{i}.json", "shared": True, "ownedByMe": False}
                            for i in range(10)
                        ],
                        "p2",
                    )
                if page_token == "p2":
                    return (
                        [
                            {
                                "id": "good-1",
                                "name": "task-good-1.json",
                                "shared": False,
                                "ownedByMe": True,
                                "owners": [{"me": True}],
                                "permissions": [{"type": "user", "role": "owner"}],
                            }
                        ],
                        None,
                    )
                raise AssertionError(f"unexpected page_token={page_token!r}")

            def list_unclaimed_tasks(self, *_args: str) -> list[dict[str, Any]]:
                raise AssertionError("must paginate via list_unclaimed_tasks_page")

            def claim_file(self, _tok: str, fid: str, name: str) -> dict[str, Any]:
                self.claimed.append(fid)
                return {"id": fid, "name": f"DONE_{name}"}

            def download_json(self, _tok: str, fid: str) -> dict[str, Any]:
                if fid != "good-1":
                    raise AssertionError(f"unexpected download fid={fid!r}")
                return {"task_id": "good-1", "steps": [{"cmd": "ping"}]}

            def upload_result(
                self,
                _tok: str,
                _folder: str,
                task_id: str,
                payload: dict[str, Any],
            ) -> dict[str, Any]:
                self.uploaded.append((task_id, str(payload.get("status"))))
                return {"id": f"res-{task_id}"}

        client = PaginatingDriveClient()
        processed = await relay.process_drive_queue_once(self.state, drive_client=client)
        self.assertEqual(processed, 1)
        self.assertEqual(client.page_tokens, [None, "p2"])
        self.assertEqual(client.claimed, ["good-1"])
        self.assertEqual(cmds, [{"cmd": "ping"}, {"cmd": "stop_bg"}])
        self.assertEqual(client.uploaded, [("good-1", "completed")])

    async def test_drive_pagination_skips_invalid_entries_and_breaks_token_cycle(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t4-drv-skip-k001")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)

        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_QUEUE_FOLDER_ID"] = "q-id"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"
        os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)

        class SkipInvalidDriveClient(relay.DriveOAuthClient):
            def __init__(self) -> None:
                super().__init__()
                self.page_tokens: list[str | None] = []
                self.claimed: list[str] = []
                self.uploaded: list[tuple[str, str]] = []

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(
                self,
                _access_token: str,
                _queue_folder_id: str,
                page_token: str | None = None,
            ) -> tuple[list[Any], str | None]:
                self.page_tokens.append(page_token)
                if page_token is None:
                    return (
                        [
                            "not-a-dict",
                            {"id": "", "name": "empty-id.json", "shared": False, "ownedByMe": True},
                            {"id": "done-1", "name": "DONE_already.json", "shared": False, "ownedByMe": True},
                        ],
                        "p2",
                    )
                if page_token == "p2":
                    return (
                        [
                            {
                                "id": "good-2",
                                "name": "task-good-2.json",
                                "shared": False,
                                "ownedByMe": True,
                                "owners": [{"me": True}],
                                "permissions": [{"type": "user", "role": "owner"}],
                            }
                        ],
                        None,
                    )
                raise AssertionError(f"unexpected page_token={page_token!r}")

            def claim_file(self, _tok: str, fid: str, name: str) -> dict[str, Any]:
                self.claimed.append(fid)
                return {"id": fid, "name": f"DONE_{name}"}

            def download_json(self, _tok: str, fid: str) -> dict[str, Any]:
                if fid != "good-2":
                    raise AssertionError(f"unexpected download fid={fid!r}")
                return {"task_id": "good-2", "steps": [{"cmd": "ping"}]}

            def upload_result(
                self,
                _tok: str,
                _folder: str,
                task_id: str,
                payload: dict[str, Any],
            ) -> dict[str, Any]:
                self.uploaded.append((task_id, str(payload.get("status"))))
                return {"id": f"res-{task_id}"}

        skip_client = SkipInvalidDriveClient()
        processed = await relay.process_drive_queue_once(self.state, drive_client=skip_client)
        self.assertEqual(processed, 1)
        self.assertEqual(skip_client.page_tokens, [None, "p2"])
        self.assertEqual(skip_client.claimed, ["good-2"])
        self.assertEqual(cmds, [{"cmd": "ping"}, {"cmd": "stop_bg"}])
        self.assertEqual(skip_client.uploaded, [("good-2", "completed")])

        class CycleDriveClient(relay.DriveOAuthClient):
            def __init__(self) -> None:
                super().__init__()
                self.page_tokens: list[str | None] = []

            def get_access_token(self, *_args: str) -> str:
                return "tok"

            def list_unclaimed_tasks_page(
                self,
                _access_token: str,
                _queue_folder_id: str,
                page_token: str | None = None,
            ) -> tuple[list[dict[str, Any]], str | None]:
                self.page_tokens.append(page_token)
                next_tok = {"None": "p1", "p1": "p2", "p2": "p1"}[str(page_token)]
                return ([{"id": "done-loop", "name": "DONE_loop.json", "shared": False, "ownedByMe": True}], next_tok)

        cycle_client = CycleDriveClient()
        processed_cycle = await relay.process_drive_queue_once(self.state, drive_client=cycle_client)
        self.assertEqual(processed_cycle, 0)
        self.assertEqual(cycle_client.page_tokens, [None, "p1", "p2"])
        self.assertLess(len(cycle_client.page_tokens), 10)

    async def test_drive_combined_steps_and_goal_without_gemini_key(self) -> None:
        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t4-drv-combo-k01")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
        os.environ.pop("GEMINI_API_KEY", None)

        steps = [{"cmd": "ping"}]
        task_doc = {
            "steps": steps,
            "goal": "inspect screen",
            "campaign_lease": _make_test_campaign_lease("drv-steps-goal", steps, now_ms=self.fake_now_ms),
        }
        res = await relay._execute_drive_task_payload(self.state, "combo-task", task_doc)
        self.assertEqual(res.get("status"), "completed")
        self.assertEqual(res.get("steps_executed"), 1)
        out = res.get("output")
        self.assertIsInstance(out, dict)
        self.assertTrue(out["batch"].get("ok"))
        self.assertEqual(out.get("goal_skipped"), "GEMINI_API_KEY is not set")
        self.assertEqual(cmds, [{"cmd": "ping"}, {"cmd": "stop_bg"}])
        self.assertIsNotNone(
            self.state.campaign_ledger.get_active_entry(
                "drv-steps-goal",
                device_id="mobile",
                now_ms=self.fake_now_ms,
            )
        )

    async def test_shared_thread_safe_drive_oauth_client(self) -> None:
        client = relay.DriveOAuthClient()
        barrier = threading.Barrier(8)
        counter_lock = threading.Lock()
        refresh_calls = 0

        def _fake_refresh(method: str, _url: str, *_args: Any, **_kwargs: Any) -> tuple[int, bytes]:
            nonlocal refresh_calls
            if method != "POST":
                raise AssertionError(f"unexpected method {method}")
            with counter_lock:
                refresh_calls += 1
            threading.Event().wait(0.05)
            return 200, json.dumps({"access_token": "shared-tok", "expires_in": 3600}).encode("utf-8")

        def _fetch() -> str:
            barrier.wait(timeout=5.0)
            return client.get_access_token("cid", "csec", "rtok")

        with mock.patch.object(relay, "_http_request_bytes", side_effect=_fake_refresh):
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                tokens = list(pool.map(lambda _: _fetch(), range(8)))
        self.assertEqual(refresh_calls, 1)
        self.assertEqual(tokens, ["shared-tok"] * 8)

        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"

        sync_methods: list[str] = []

        def _fake_sync_http(method: str, _url: str, *_args: Any, **_kwargs: Any) -> tuple[int, bytes]:
            sync_methods.append(method)
            if method == "POST":
                return 200, b'{"access_token":"reg-tok","expires_in":3600}'
            if method == "GET":
                return 200, b'{"files":[{"id":"reg-1","name":"devices_registry.json"}]}'
            if method == "PATCH":
                return 200, b'{"id":"reg-1"}'
            raise AssertionError(f"unexpected method {method}")

        with mock.patch.object(relay, "_http_request_bytes", side_effect=_fake_sync_http):
            await relay._sync_devices_registry_to_drive(self.state)
            first_client = self.state._drive_client
            self.assertIsInstance(first_client, relay.DriveOAuthClient)
            with mock.patch.object(
                relay,
                "DriveOAuthClient",
                side_effect=AssertionError("must reuse state._drive_client"),
            ):
                await relay._sync_devices_registry_to_drive(self.state)
        self.assertIs(self.state._drive_client, first_client)
        self.assertEqual(sync_methods.count("POST"), 1)
        self.assertEqual(sync_methods.count("PATCH"), 2)

    async def test_sync_devices_registry_coalesces_concurrent_calls(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "cid"
        os.environ["GDRIVE_CLIENT_SECRET"] = "csec"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "rtok"
        os.environ["GDRIVE_RESULTS_FOLDER_ID"] = "r-id"

        lock = threading.Lock()
        active = 0
        max_active = 0
        calls = 0

        def _fake_upsert(_tok: str, _folder: str, _payload: dict[str, Any]) -> None:
            nonlocal active, max_active, calls
            with lock:
                active += 1
                max_active = max(max_active, active)
                calls += 1
            try:
                threading.Event().wait(0.05)
            finally:
                with lock:
                    active -= 1

        with (
            mock.patch.object(self.state._drive_client, "get_access_token", return_value="reg-tok"),
            mock.patch.object(self.state._drive_client, "upsert_devices_registry", side_effect=_fake_upsert),
        ):
            await asyncio.gather(*(relay._sync_devices_registry_to_drive(self.state) for _ in range(5)))

        self.assertEqual(max_active, 1)
        self.assertGreaterEqual(calls, 1)
        self.assertLessEqual(calls, 2)

    async def test_unmask_ws_payload_parity_and_large_frame(self) -> None:
        mask = b"\x37\xfa\x21\x3d"
        raw_full = random.Random(42).randbytes(600_000)
        expected_full = bytes(b ^ mask[i & 3] for i, b in enumerate(raw_full))
        for length in (0, 1, 3, 4, 125, 65_535, 65_536, 65_537, 65_536 + 6, 262_144, 600_000):
            with self.subTest(length=length):
                got = relay._unmask_ws_payload(raw_full[:length], mask)
                self.assertEqual(got, expected_full[:length])

        for sample in (b"", b"abcd"):
            for bad_mask in (b"", b"\x01\x02\x03", b"\x01\x02\x03\x04\x05"):
                with self.subTest(sample_len=len(sample), bad_mask=bad_mask):
                    with self.assertRaises(ValueError):
                        relay._unmask_ws_payload(sample, bad_mask)
            for bad_chunk in (0, -4, 3, 6):
                with self.subTest(sample_len=len(sample), bad_chunk=bad_chunk):
                    with self.assertRaises(ValueError):
                        relay._unmask_ws_payload(sample, mask, chunk_size=bad_chunk)

        payload_300k = raw_full[: 300 * 1024]
        reader = asyncio.StreamReader()
        reader.feed_data(_ws_client_frame(0x2, payload_300k))
        reader.feed_eof()
        fin, op, decoded = await relay._ws_read_frame(reader)
        self.assertTrue(fin)
        self.assertEqual(op, 0x2)
        self.assertEqual(decoded, payload_300k)

    async def test_run_goal_loop_redacts_jpeg_and_survives_stop_bg_error(self) -> None:
        seen_contents: list[list[dict[str, Any]]] = []
        gemini_replies = [
            {
                "candidates": [
                    {"content": {"role": "model", "parts": [{"functionCall": {"name": "tree", "args": {}}}]}}
                ]
            },
            {
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [{"functionCall": {"name": "finish_task", "args": {"summary": "done", "output": "ok"}}}],
                        }
                    }
                ]
            },
        ]
        phone_cmds: list[str] = []

        def _fake_gemini(
            _api_key: str,
            contents: list[dict[str, Any]],
            _gemini_url: str | None = None,
        ) -> dict[str, Any]:
            seen_contents.append(copy.deepcopy(contents))
            return gemini_replies.pop(0)

        async def _fake_send(_state: relay.RelayState, payload: dict[str, Any], **_kw: Any) -> dict[str, Any]:
            cmd = str(payload.get("cmd"))
            phone_cmds.append(cmd)
            if cmd == "stop_bg":
                raise RuntimeError("stop_bg boom")
            if cmd == "tree":
                return {"ok": True, "nodes": [], "jpeg_base64": "A" * 5000}
            raise AssertionError(f"unexpected cmd={cmd!r}")

        self.state.phone_writer = mock.MagicMock()
        try:
            with (
                mock.patch.object(relay, "_call_gemini_generate_content", side_effect=_fake_gemini),
                mock.patch.object(relay, "send_phone_action", side_effect=_fake_send),
            ):
                res = await relay.run_goal_loop(
                    self.state,
                    "inspect screen",
                    "fake-key",
                    stop_bg_on_complete=True,
                )
        finally:
            self.state.phone_writer = None

        self.assertEqual(len(seen_contents), 2)
        fn_resp = seen_contents[1][-1]["parts"][0]["functionResponse"]["response"]
        self.assertEqual(fn_resp.get("jpeg_base64"), "<omitted 5000 base64 chars>")
        self.assertNotIn("A" * 100, json.dumps(seen_contents[1]))
        self.assertEqual(phone_cmds, ["tree", "stop_bg"])
        self.assertTrue(res.get("ok"))
        self.assertEqual(res.get("status"), "completed")
        self.assertEqual(res.get("summary"), "done")
        self.assertEqual(res.get("output"), "ok")

    async def test_connection_cap_clamping_and_503(self) -> None:
        for raw, expected in (("2", 8), ("5000", 1024), ("bad", 128)):
            with self.subTest(raw=raw):
                with mock.patch.dict(os.environ, {"CHAOS_MAX_ACTIVE_CONNECTIONS": raw}):
                    self.assertEqual(relay._max_active_connections(), expected)

        saved_max = self.state._max_connections
        self.state._max_connections = 8  # reserved_cap=2, general_cap=6
        held: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        try:
            # Verify on_authed moves a general-lane WS into _active_authed_ws without enlarging unauth cap.
            for _ in range(5):
                held.append(await asyncio.open_connection("127.0.0.1", self.port))
            await _wait_until(lambda: self.state._active_general_connections == 5)
            r_gen_ws, w_gen_ws = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r3-gen-ws-move01")
            try:
                await _wait_until(lambda: self.state._active_authed_ws == 1)
                self.assertEqual(self.state._active_general_connections, 5)
                # general_cap = 8 - 2 - 1 = 5 -> unauth HTTP already hits 503, reserving both reserved slots!
                raw_after_ws = await _raw_http_send(
                    "127.0.0.1", self.port, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                )
                self.assertTrue(raw_after_ws.startswith(b"HTTP/1.1 503"), f"got {raw_after_ws[:64]!r}")
                await _wait_until(lambda: self.state._active_connections == 6)
            finally:
                w_gen_ws.close()
                await w_gen_ws.wait_closed()
            await _wait_until(lambda: self.state._active_authed_ws == 0 and self.state._active_connections == 5)

            # Fill 6th general slot with a real idle TCP connection.
            held.append(await asyncio.open_connection("127.0.0.1", self.port))
            await _wait_until(lambda: self.state._active_general_connections == 6)

            # Unauthenticated non-liveness HTTP and bogus /ws upgrade hit 503 in reserved lane.
            raw_unauth = await _raw_http_send(
                "127.0.0.1",
                self.port,
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            head_unauth, _, body_unauth = raw_unauth.partition(b"\r\n\r\n")
            self.assertTrue(head_unauth.startswith(b"HTTP/1.1 503"), f"got {head_unauth[:64]!r}")
            self.assertFalse(json.loads(body_unauth.decode("utf-8")).get("ok"))
            await _wait_until(lambda: self.state._active_connections == 6)

            raw_bad_ws = await _raw_http_send(
                "127.0.0.1",
                self.port,
                b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: bad\r\n\r\n",
            )
            self.assertTrue(raw_bad_ws.startswith(b"HTTP/1.1 503"), f"got {raw_bad_ws[:64]!r}")
            await _wait_until(lambda: self.state._active_connections == 6)

            # Liveness /healthz and Bearer-authed /health still succeed in reserved lane.
            raw_hz = await _raw_http_send(
                "127.0.0.1",
                self.port,
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            self.assertTrue(raw_hz.startswith(b"HTTP/1.1 200"), f"got {raw_hz[:64]!r}")
            await _wait_until(lambda: self.state._active_connections == 6)

            code_auth, body_auth = await asyncio.to_thread(_http_call, "GET", f"{self.base_url}/health")
            self.assertEqual(code_auth, 200)
            self.assertTrue(body_auth.get("ok"))
            await _wait_until(lambda: self.state._active_connections == 6)

            # Reserved-lane pre-auth WS sub-cap (1 at cap=8) keeps the 2nd reserved slot free for /healthz.
            r_pre, w_pre, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"r3-preauth-cap01")
            try:
                await _wait_until(lambda: self.state._active_reserved_preauth_ws == 1)
                r_pre2, w_pre2 = await asyncio.open_connection("127.0.0.1", self.port)
                try:
                    w_pre2.write(
                        b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        b"Sec-WebSocket-Key: cjMtcHJlYXV0aC1jYXAyIQ==\r\n\r\n"
                    )
                    await w_pre2.drain()
                    raw_pre2 = await asyncio.wait_for(r_pre2.read(), timeout=2.0)
                    self.assertTrue(raw_pre2.startswith(b"HTTP/1.1 503"), f"got {raw_pre2[:64]!r}")
                finally:
                    w_pre2.close()
                    await w_pre2.wait_closed()
                await _wait_until(lambda: self.state._active_connections == 7)
                raw_hz2 = await _raw_http_send(
                    "127.0.0.1", self.port, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                )
                self.assertTrue(raw_hz2.startswith(b"HTTP/1.1 200"), f"got {raw_hz2[:64]!r}")
            finally:
                w_pre.close()
                await w_pre.wait_closed()
            await _wait_until(
                lambda: self.state._active_reserved_preauth_ws == 0 and self.state._active_connections == 6
            )

            # Fill remaining 2 reserved slots with real sockets to hit hard ceiling (8).
            for _ in range(2):
                held.append(await asyncio.open_connection("127.0.0.1", self.port))
            await _wait_until(lambda: self.state._active_connections == 8)

            raw_full = await _raw_http_send(
                "127.0.0.1",
                self.port,
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            head_full, _, body_full = raw_full.partition(b"\r\n\r\n")
            self.assertTrue(head_full.startswith(b"HTTP/1.1 503"), f"got {head_full[:64]!r}")
            self.assertFalse(json.loads(body_full.decode("utf-8")).get("ok"))
        finally:
            for _r, w in held:
                w.close()
            for _r, w in held:
                await w.wait_closed()
            self.state._max_connections = saved_max
        await _wait_until(
            lambda: self.state._active_connections == 0
            and self.state._active_general_connections == 0
            and self.state._active_authed_ws == 0
            and self.state._active_reserved_preauth_ws == 0
        )
        raw_recovered = await _raw_http_send(
            "127.0.0.1",
            self.port,
            b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        )
        self.assertTrue(raw_recovered.startswith(b"HTTP/1.1 200"))

    async def test_handle_client_cancelled_closes_writer_and_decrements_active_connections(self) -> None:
        reader = asyncio.StreamReader()
        writer = mock.MagicMock(spec=asyncio.StreamWriter)
        writer.is_closing.return_value = False
        writer.wait_closed = mock.AsyncMock(return_value=None)
        self.assertEqual(self.state._active_connections, 0)
        self.assertEqual(self.state._active_general_connections, 0)

        task = asyncio.create_task(relay.handle_client(self.state, reader, writer))
        await _wait_until(lambda: self.state._active_connections == 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        writer.close.assert_called_once()
        self.assertEqual(self.state._active_connections, 0)
        self.assertEqual(self.state._active_general_connections, 0)

    def test_owner_spki_decode_cache_reuses_parsed_result_and_skips_errors(self) -> None:
        self.addCleanup(relay._decode_and_check_owner_spki_cached.cache_clear)
        relay._decode_and_check_owner_spki_cached.cache_clear()
        with self.assertRaises(ValueError):
            relay._decode_and_check_owner_spki("not-valid-spki")
        self.assertEqual(relay._decode_and_check_owner_spki_cached.cache_info().currsize, 0)
        with self.assertRaises(ValueError):
            relay._decode_and_check_owner_spki(123)  # type: ignore[arg-type]
        self.assertEqual(relay._decode_and_check_owner_spki_cached.cache_info().currsize, 0)

        # Valid SPKI from test_edge_crypto helper
        from tests.test_edge_crypto import SPKI_B64

        with mock.patch.object(relay, "_decode_p256_spki_der", wraps=relay._decode_p256_spki_der) as spy_der:
            res1 = relay._decode_and_check_owner_spki(SPKI_B64)
            res2 = relay._decode_and_check_owner_spki(f" {SPKI_B64} ")
        self.assertEqual(res1, res2)
        self.assertEqual(spy_der.call_count, 1)

    async def test_r2_pong_flood_and_drive_lease_not_consumed_on_invalid_input(self) -> None:
        r_pong, w_pong, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"t4-pong-flood-01")
        try:
            for i in range(3):
                w_pong.write(_ws_client_frame(0xA, f"pong-{i}".encode("ascii")))
                await w_pong.drain()
            await self._assert_ws_closed(r_pong)
            self.assertFalse(self.state.is_mobile_online())
        finally:
            w_pong.close()

        cmds: list[dict[str, Any]] = []
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"t4-drv-lease-k01")
        self._spawn_phone_echo(r_mob, w_mob, cmds)
        await _wait_until(self.state.is_mobile_online)
        os.environ.pop("CHAOS_REQUIRE_E2EE_V2", None)
        os.environ.pop("GEMINI_API_KEY", None)

        bad_max_steps = [{"cmd": "ping"}]
        bad_coe_steps = [{"cmd": "ping", "continue_on_error": "false"}]
        goal_text = "inspect screen"
        cases = (
            (
                "invalid_max_steps",
                "drv-bad-max",
                "max_steps",
                {
                    "steps": bad_max_steps,
                    "max_steps": "abc",
                    "campaign_lease": _make_test_campaign_lease("drv-bad-max", bad_max_steps, now_ms=self.fake_now_ms),
                },
            ),
            (
                "goal_only_missing_gemini_key",
                "drv-no-gem",
                "GEMINI_API_KEY",
                {
                    "goal": goal_text,
                    "campaign_lease": _make_test_campaign_lease(
                        "drv-no-gem",
                        [{"cmd": "goal", "goal": goal_text}],
                        now_ms=self.fake_now_ms,
                    ),
                },
            ),
            (
                "bad_step_continue_on_error",
                "drv-bad-coe",
                "continue_on_error",
                {
                    "steps": bad_coe_steps,
                    "campaign_lease": _make_test_campaign_lease("drv-bad-coe", bad_coe_steps, now_ms=self.fake_now_ms),
                },
            ),
        )
        for label, campaign_id, expected_substr, task_doc in cases:
            with self.subTest(case=label):
                res = await relay._execute_drive_task_payload(self.state, label, task_doc)
                self.assertEqual(res.get("status"), "error")
                self.assertIn(expected_substr, str(res.get("summary", "")))
                self.assertIsNone(
                    self.state.campaign_ledger.get_active_entry(
                        campaign_id,
                        device_id="mobile",
                        now_ms=self.fake_now_ms,
                    )
                )
        self.assertEqual(cmds, [])

    async def test_ws_auth_slow_flush_never_holds_writer_lock_or_kills_socket(self) -> None:
        real_write = self.state._write_devices_state_bytes
        write_entered = threading.Event()
        release_write = threading.Event()

        def _slow_write(seq: int, raw: bytes) -> None:
            write_entered.set()
            release_write.wait(timeout=2.0)
            real_write(seq, raw)

        reader, writer, nonce = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"r1-slow-flush-01")
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_write_devices_state_bytes", side_effect=_slow_write):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps({"type": "auth", "hmac": sig, "slot": "mobile", "nickname": "s25"}).encode("utf-8"),
                    )
                )
                await writer.drain()
                await _wait_until(write_entered.is_set)
                # Writer is not yet published and no writer_lock is held during fsync.
                self.assertFalse(self.state.is_mobile_online())
                self.assertFalse(any(lk.locked() for lk in self.state._writer_locks.values()))
                code_during, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"}
                )
                self.assertEqual(code_during, 503)
                release_write.set()
                _, op1, raw1 = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                self.assertEqual(op1, 0x1)
                self.assertEqual(json.loads(raw1.decode("utf-8")).get("type"), "authed")
                self.assertTrue(self.state.is_mobile_online())

                rpc_task = asyncio.create_task(
                    asyncio.to_thread(_http_call, "POST", f"{self.base_url}/rpc", {"cmd": "ping"})
                )
                _, op2, raw2 = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                self.assertEqual(op2, 0x1)
                msg2 = json.loads(raw2.decode("utf-8"))
                self.assertEqual(msg2.get("type"), "rpc")
                reply = {"type": "rpc_result", "id": msg2["id"], "result": {"ok": True}}
                writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                await writer.drain()
                code_after, body_after = await asyncio.wait_for(rpc_task, timeout=2.0)
                self.assertEqual(code_after, 200)
                self.assertTrue(body_after.get("ok"))
        finally:
            release_write.set()
            writer.close()
            await writer.wait_closed()

    async def test_ws_auth_disconnect_epoch_suppresses_explicit_reconnect_during_flush(self) -> None:
        self.state.devices["mobile"]["disconnected_by_user"] = True
        orig_flush = self.state._flush_devices_state_bytes_async
        flush_called = asyncio.Event()

        async def _disconnect_during_flush(seq: int, raw: bytes) -> None:
            await orig_flush(seq, raw)
            if not flush_called.is_set():
                flush_called.set()
                code, _ = await asyncio.to_thread(
                    _http_call, "POST", f"{self.base_url}/devices/disconnect", {"slot": "mobile", "action": "disconnect"}
                )
                self.assertEqual(code, 200)

        reader, writer, nonce = await _ws_open_challenge(
            "127.0.0.1", self.port, query="?slot=mobile&reconnect=1", key_bytes=b"r1-epoch-disc-01"
        )
        received: list[dict[str, Any]] = []
        closed = False
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_disconnect_during_flush):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps({"type": "auth", "hmac": sig, "slot": "mobile", "reconnect": True}).encode("utf-8"),
                    )
                )
                await writer.drain()
                try:
                    while True:
                        _, op, raw = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                        if op == 0x8:
                            closed = True
                            break
                        if op == 0x1:
                            received.append(json.loads(raw.decode("utf-8")))
                except (asyncio.IncompleteReadError, ConnectionError):
                    closed = True
        finally:
            writer.close()
            await writer.wait_closed()

        self.assertTrue(flush_called.is_set())
        self.assertTrue(closed)
        self.assertFalse(any(m.get("type") == "authed" for m in received))
        self.assertFalse(self.state.is_mobile_online())
        await _wait_until(
            lambda: self.state_file.is_file()
            and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["disconnected_by_user"]
            is True
        )

    async def test_ws_auth_suppressed_reconciles_disk_to_committed_memory(self) -> None:
        self.state.devices["mobile"]["disconnected_by_user"] = True
        self.state.devices["mobile"]["device_id"] = "old-mob"
        orig_flush = self.state._flush_devices_state_bytes_async
        hook_hit = False

        async def _disconnect_without_persist(seq: int, raw: bytes) -> None:
            nonlocal hook_hit
            await orig_flush(seq, raw)
            if not hook_hit:
                hook_hit = True
                async with self.state.write_lock:
                    self.state._disconnect_epoch["mobile"] += 1
                    self.state.devices["mobile"]["disconnected_by_user"] = True

        reader, writer, nonce = await _ws_open_challenge(
            "127.0.0.1", self.port, query="?slot=mobile&reconnect=1", key_bytes=b"r1-supp-recon-01"
        )
        closed = False
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_disconnect_without_persist):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps(
                            {
                                "type": "auth",
                                "hmac": sig,
                                "slot": "mobile",
                                "device_id": "new-uncommitted",
                                "reconnect": True,
                            }
                        ).encode("utf-8"),
                    )
                )
                await writer.drain()
                try:
                    await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                    self.fail("expected connection close on suppressed auth")
                except (asyncio.IncompleteReadError, ConnectionError):
                    closed = True
            await _wait_until(
                lambda: self.state_file.is_file()
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["disconnected_by_user"]
                is True
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["device_id"]
                == "old-mob"
            )
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]
            self.assertTrue(closed)
            self.assertIs(saved["disconnected_by_user"], True)
            self.assertEqual(saved["device_id"], "old-mob")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_ws_auth_concurrent_other_slot_save_triggers_resave(self) -> None:
        self.state.devices["mobile"]["disconnected_by_user"] = True
        self.state.devices["mobile"]["device_id"] = "old-mob"
        orig_flush = self.state._flush_devices_state_bytes_async
        hook_hit = False

        async def _other_slot_hb_during_flush(seq: int, raw: bytes) -> None:
            nonlocal hook_hit
            await orig_flush(seq, raw)
            if not hook_hit:
                hook_hit = True
                code, _ = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.base_url}/devices/heartbeat",
                    {"slot": "desktop", "nickname": "rog-r1", "platform": "linux"},
                )
                self.assertEqual(code, 200)

        reader, writer, nonce = await _ws_open_challenge(
            "127.0.0.1", self.port, query="?slot=mobile&reconnect=1", key_bytes=b"r1-seq-clobber-1"
        )
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_other_slot_hb_during_flush):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps(
                            {
                                "type": "auth",
                                "hmac": sig,
                                "slot": "mobile",
                                "device_id": "new-mob-r1",
                                "reconnect": True,
                            }
                        ).encode("utf-8"),
                    )
                )
                await writer.drain()
                _, op, raw = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                self.assertEqual(op, 0x1)
                self.assertEqual(json.loads(raw.decode("utf-8")).get("type"), "authed")
            await _wait_until(
                lambda: self.state_file.is_file()
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["device_id"]
                == "new-mob-r1"
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["disconnected_by_user"]
                is False
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["desktop"]["nickname"]
                == "rog-r1"
            )
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]
            self.assertEqual(saved["mobile"]["device_id"], "new-mob-r1")
            self.assertIs(saved["mobile"]["disconnected_by_user"], False)
            self.assertEqual(saved["desktop"]["nickname"], "rog-r1")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_ws_auth_rename_during_flush_preserves_nickname_and_resaves(self) -> None:
        orig_flush = self.state._flush_devices_state_bytes_async
        hook_hit = False

        async def _rename_during_flush(seq: int, raw: bytes) -> None:
            nonlocal hook_hit
            await orig_flush(seq, raw)
            if not hook_hit:
                hook_hit = True
                code, _ = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.base_url}/devices/rename",
                    {"slot": "mobile", "new_nickname": "s25-renamed"},
                )
                self.assertEqual(code, 200)

        reader, writer, nonce = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=b"r1-ren-flush-001")
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_rename_during_flush):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps(
                            {
                                "type": "auth",
                                "hmac": sig,
                                "slot": "mobile",
                                "nickname": "s25-old",
                                "device_id": "mob-r1-merged",
                            }
                        ).encode("utf-8"),
                    )
                )
                await writer.drain()
                _, op, raw = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                self.assertEqual(op, 0x1)
                self.assertEqual(json.loads(raw.decode("utf-8")).get("nickname"), "s25-renamed")
            await _wait_until(
                lambda: self.state_file.is_file()
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["nickname"]
                == "s25-renamed"
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["device_id"]
                == "mob-r1-merged"
            )
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]
            self.assertEqual(saved["nickname"], "s25-renamed")
            self.assertEqual(saved["device_id"], "mob-r1-merged")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_ws_device_hello_serialized_under_write_lock(self) -> None:
        r_mob, w_mob = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r1-hello-lock-01")
        orig_apply = relay._apply_ws_device_metadata
        lock_states: list[bool] = []

        def _spy_apply(*args: Any, **kwargs: Any) -> str:
            lock_states.append(self.state.write_lock.locked())
            return orig_apply(*args, **kwargs)

        try:
            with mock.patch.object(relay, "_apply_ws_device_metadata", side_effect=_spy_apply):
                w_mob.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps({"type": "device_hello", "slot": "mobile", "device_id": "hello-locked"}).encode("utf-8"),
                    )
                )
                await w_mob.drain()
                await _wait_until(lambda: self.state.devices["mobile"]["device_id"] == "hello-locked")
            self.assertEqual(lock_states, [True])
            self.assertEqual(self.state.devices["mobile"]["device_id"], "hello-locked")
        finally:
            w_mob.close()
            await w_mob.wait_closed()

    async def test_ws_protocol_errors_close_with_1002(self) -> None:
        mask = b"\x01\x02\x03\x04"
        cases: list[tuple[str, bytes, bytes, bool]] = [
            ("rsv1", b"r1-rsv1-bit-0001", bytes([0xC1, 0x80]) + mask, False),
            ("rsv2", b"r1-rsv2-bit-0001", bytes([0xA1, 0x80]) + mask, False),
            ("rsv3", b"r1-rsv3-bit-0001", bytes([0x91, 0x80]) + mask, False),
            ("reserved_0x3", b"r1-op-0x3-000001", bytes([0x83, 0x80]) + mask, False),
            ("reserved_0xB", b"r1-op-0xb-000001", bytes([0x8B, 0x80]) + mask, False),
            ("frag_ping", b"r1-frag-ping-001", _ws_client_frame(0x9, b"p", fin=False), False),
            ("oversized_ping", b"r1-big-ping-0001", _ws_client_frame(0x9, b"x" * 126, fin=True), False),
            ("close_len_1", b"r1-close-len1-01", _ws_client_frame(0x8, b"\x03", fin=True), False),
            (
                "mid_frag_data",
                b"r1-mid-frag-0001",
                _ws_client_frame(0x1, b'{"type":', fin=False) + _ws_client_frame(0x1, b'{"type":"ping"}', fin=True),
                False,
            ),
            ("orphan_cont", b"r1-unexp-cont-01", _ws_client_frame(0x0, b"orphan", fin=True), False),
            ("preauth_cont", b"r1-preauth-c-001", _ws_client_frame(0x0, b"orphan", fin=True), True),
        ]
        for label, key_bytes, raw_bytes, preauth in cases:
            with self.subTest(case=label):
                if preauth:
                    reader, writer, _ = await _ws_open_challenge("127.0.0.1", self.port, key_bytes=key_bytes)
                else:
                    reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=key_bytes)
                try:
                    writer.write(raw_bytes)
                    await writer.drain()
                    _, op, payload = await asyncio.wait_for(relay._ws_read_frame(reader), timeout=2.0)
                    self.assertEqual(op, 0x8)
                    self.assertEqual(struct.unpack("!H", payload)[0], 1002)
                    eof_data = await asyncio.wait_for(reader.read(), timeout=2.0)
                    self.assertEqual(eof_data, b"")
                    if not preauth:
                        await _wait_until(lambda: not self.state.is_mobile_online())
                        self.assertEqual(len(self.state._writer_locks), 0)
                finally:
                    writer.close()
                    await writer.wait_closed()

    def test_main_secret_error_message_matches_length_check(self) -> None:
        with (
            mock.patch.dict(os.environ, {"CHAOS_CONTROL_SECRET": "short"}, clear=False),
            mock.patch("sys.argv", ["chaos_control_relay.py"]),
        ):
            with self.assertRaises(SystemExit) as ctx:
                relay.main()
        self.assertIn(">=32 characters", str(ctx.exception))
        self.assertNotIn("hex chars", str(ctx.exception))

    async def test_ws_auth_cancelled_mid_flush_reconciles_disk(self) -> None:
        self.state.devices["mobile"]["disconnected_by_user"] = True
        self.state.devices["mobile"]["device_id"] = "old-mob"
        orig_flush = self.state._flush_devices_state_bytes_async
        hook_hit = False

        async def _cancel_after_write(seq: int, raw: bytes) -> None:
            nonlocal hook_hit
            await orig_flush(seq, raw)
            if not hook_hit:
                hook_hit = True
                raise asyncio.CancelledError()

        reader, writer, nonce = await _ws_open_challenge(
            "127.0.0.1", self.port, query="?slot=mobile&reconnect=1", key_bytes=b"r5-cancel-rec-01"
        )
        try:
            sig = hmac.new(TEST_SECRET.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
            with mock.patch.object(self.state, "_flush_devices_state_bytes_async", side_effect=_cancel_after_write):
                writer.write(
                    _ws_client_frame(
                        0x1,
                        json.dumps(
                            {
                                "type": "auth",
                                "hmac": sig,
                                "slot": "mobile",
                                "device_id": "cancelled-mob",
                                "reconnect": True,
                            }
                        ).encode("utf-8"),
                    )
                )
                await writer.drain()
                eof_data = await asyncio.wait_for(reader.read(), timeout=2.0)
                self.assertEqual(eof_data, b"")
            await _wait_until(
                lambda: self.state_file.is_file()
                and json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]["device_id"]
                == "old-mob"
            )
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))["devices"]["mobile"]
            self.assertTrue(hook_hit)
            self.assertIs(saved["disconnected_by_user"], True)
            self.assertEqual(saved["device_id"], "old-mob")
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_reserved_ws_cap_accounts_for_promoted_ws_overflow(self) -> None:
        saved_max = self.state._max_connections
        self.state._max_connections = 8  # reserved_cap=2, general_cap=6
        held: list[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = []
        w_prom: asyncio.StreamWriter | None = None
        try:
            for _ in range(6):
                held.append(await asyncio.open_connection("127.0.0.1", self.port))
            await _wait_until(lambda: self.state._active_general_connections == 6)

            # Authenticate 1 WS through reserved lane -> general_overflow=1 -> reserved_ws_cap=0
            _r_prom, w_prom = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r5-prom-overfl01")
            await _wait_until(
                lambda: self.state._active_authed_ws == 1
                and self.state._active_reserved_preauth_ws == 0
                and self.state._active_connections == 7
            )

            r_extra, w_extra = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                w_extra.write(
                    b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Key: cjUtcHJvbS1leHRyYS13MQ==\r\n\r\n"
                )
                await w_extra.drain()
                raw_extra = await asyncio.wait_for(r_extra.read(), timeout=2.0)
                self.assertTrue(raw_extra.startswith(b"HTTP/1.1 503"), f"got {raw_extra[:64]!r}")
            finally:
                w_extra.close()
                await w_extra.wait_closed()
            await _wait_until(lambda: self.state._active_connections == 7)

            # Final reserved slot stays free for /healthz.
            raw_hz = await _raw_http_send("127.0.0.1", self.port, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            self.assertTrue(raw_hz.startswith(b"HTTP/1.1 200"), f"got {raw_hz[:64]!r}")
            await _wait_until(lambda: self.state._active_connections == 7)

            # TOCTOU check: stalled-header WS entered before promotion must recompute general_cap.
            w_prom.close()
            await w_prom.wait_closed()
            w_prom = None
            await _wait_until(lambda: self.state._active_authed_ws == 0 and self.state._active_connections == 6)

            self.state._max_connections = 12  # reserved=3, general=9, reserved_ws_cap=1
            for _ in range(3):
                held.append(await asyncio.open_connection("127.0.0.1", self.port))
            await _wait_until(lambda: self.state._active_general_connections == 9)

            r_toctou, w_toctou = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                # Enter reserved lane with stale general_cap=9 and pause before final CRLF.
                w_toctou.write(
                    b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                    b"Sec-WebSocket-Key: cjUtdG9jdG91LXdzLXAxIQ==\r\n"
                )
                await w_toctou.drain()
                await _wait_until(lambda: self.state._active_connections == 10)
                # Promote a second reserved-lane WS while r_toctou is still waiting on headers.
                _r_p2, w_prom = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=b"r5-toctou-prom01")
                await _wait_until(lambda: self.state._active_authed_ws == 1 and self.state._active_connections == 11)
                # Now finish r_toctou headers: fresh general_cap=8 -> overflow=1 -> reserved_ws_cap=0 -> 503!
                w_toctou.write(b"\r\n")
                await w_toctou.drain()
                raw_toctou = await asyncio.wait_for(r_toctou.read(), timeout=2.0)
                self.assertTrue(raw_toctou.startswith(b"HTTP/1.1 503"), f"got {raw_toctou[:64]!r}")
            finally:
                w_toctou.close()
                await w_toctou.wait_closed()
            await _wait_until(lambda: self.state._active_connections == 10)
            raw_hz_toctou = await _raw_http_send(
                "127.0.0.1", self.port, b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            )
            self.assertTrue(raw_hz_toctou.startswith(b"HTTP/1.1 200"), f"got {raw_hz_toctou[:64]!r}")
        finally:
            if w_prom is not None:
                w_prom.close()
                await w_prom.wait_closed()
            for _r, w in held:
                w.close()
            for _r, w in held:
                await w.wait_closed()
            self.state._max_connections = saved_max
        await _wait_until(
            lambda: self.state._active_connections == 0
            and self.state._active_general_connections == 0
            and self.state._active_authed_ws == 0
            and self.state._active_reserved_preauth_ws == 0
        )


if __name__ == "__main__":
    unittest.main()
