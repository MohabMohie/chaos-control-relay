#!/usr/bin/env python3
"""Turn 4 async I/O offload, Drive pagination/client reuse, WS unmask, redaction, and cap tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import copy
import json
import os
import random
import stat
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

    async def test_unmask_ws_payload_parity_and_large_frame(self) -> None:
        mask = b"\x37\xfa\x21\x3d"
        raw_full = random.Random(42).randbytes(600_000)
        expected_full = bytes(b ^ mask[i & 3] for i, b in enumerate(raw_full))
        for length in (0, 1, 3, 4, 125, 262_143, 262_144, 262_145, 600_000):
            with self.subTest(length=length):
                got = relay._unmask_ws_payload(raw_full[:length], mask)
                self.assertEqual(got, expected_full[:length])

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
        saved_active = self.state._active_connections
        self.state._max_connections = 2
        self.state._active_connections = 2
        try:
            raw_resp = await _raw_http_send(
                "127.0.0.1",
                self.port,
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            )
            head, _, body = raw_resp.partition(b"\r\n\r\n")
            self.assertTrue(head.startswith(b"HTTP/1.1 503"), f"got {head[:64]!r}")
            doc = json.loads(body.decode("utf-8"))
            self.assertFalse(doc.get("ok"))
            await _wait_until(lambda: self.state._active_connections == 2)
        finally:
            self.state._max_connections = saved_max
            self.state._active_connections = saved_active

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


if __name__ == "__main__":
    unittest.main()
