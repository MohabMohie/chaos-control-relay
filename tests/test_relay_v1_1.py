#!/usr/bin/env python3
"""Unit and integration tests for ChaosControl Cloud Relay v1.1.0."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import http.server
import json
import os
import socketserver
import struct
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import chaos_control_relay as relay
from scripts.print_render_drive_env import extract_drive_env_from_rclone

TEST_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"


def _ws_client_frame(opcode: int, payload: bytes) -> bytes:
    mask = b"\x12\x34\x56\x78"
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n <= 125:
        header.append(0x80 | n)
    elif n <= 65535:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", n))
    masked = bytearray(payload)
    for i in range(n):
        masked[i] ^= mask[i & 3]
    return bytes(header) + mask + bytes(masked)


async def _connect_mock_phone(
    host: str,
    port: int,
    secret: str,
    received_cmds: list[dict[str, Any]],
) -> asyncio.Task[None]:
    reader, writer = await asyncio.open_connection(host, port)
    key = base64.b64encode(b"chaos-test-key!!").decode("ascii")
    req = (
        f"GET /ws HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    writer.write(req.encode("ascii"))
    await writer.drain()

    status_line = (await reader.readline()).decode("ascii")
    if "101" not in status_line:
        raise RuntimeError(f"Expected 101 Switching Protocols, got: {status_line}")
    while True:
        hline = await reader.readline()
        if hline in (b"\r\n", b"\n", b""):
            break

    opcode, raw_challenge = await relay._ws_read_frame(reader)
    assert opcode == 0x1
    challenge = json.loads(raw_challenge.decode("utf-8"))
    nonce = challenge["nonce"]
    sig = hmac.new(secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()

    auth_msg = json.dumps({
        "type": "auth",
        "hmac": sig,
        "device": "ROG-Mock-Phone",
        "sdk": 35,
    }).encode("utf-8")
    writer.write(_ws_client_frame(0x1, auth_msg))
    await writer.drain()

    opcode, raw_authed = await relay._ws_read_frame(reader)
    assert opcode == 0x1
    authed = json.loads(raw_authed.decode("utf-8"))
    assert authed.get("type") == "authed"

    async def _phone_loop() -> None:
        try:
            while True:
                op, data = await relay._ws_read_frame(reader)
                if op == 0x8:
                    break
                if op != 0x1:
                    continue
                envelope = json.loads(data.decode("utf-8"))
                if envelope.get("type") == "rpc":
                    req_id = envelope["id"]
                    payload = envelope["payload"]
                    received_cmds.append(payload)
                    cmd = payload.get("cmd")
                    if cmd == "tree":
                        res = {
                            "ok": True,
                            "display_id": 4,
                            "viewport": [1080, 2400],
                            "nodes": [{"id": "@n1", "text": "Send", "bounds": [900, 2100, 1040, 2200]}],
                        }
                    else:
                        res = {"ok": True, "display_id": 4, "echo_cmd": cmd}
                    reply = json.dumps({"type": "rpc_result", "id": req_id, "result": res}).encode("utf-8")
                    writer.write(_ws_client_frame(0x1, reply))
                    await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError):
            pass
        finally:
            writer.close()

    return asyncio.create_task(_phone_loop())


def _http_call(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    token: str | None = TEST_SECRET,
) -> tuple[int, dict[str, Any]]:
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            raw = resp.read().decode("utf-8")
            return int(resp.status), (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        return int(he.code), (json.loads(raw) if raw else {})


class MockGoogleApisServer:
    """In-process ThreadingHTTPServer mocking Google OAuth2, Drive v3, and Gemini v1beta."""

    def __init__(self) -> None:
        self.events: list[str] = []
        self.token_calls = 0
        self.files: dict[str, dict[str, Any]] = {}
        self.uploaded_results: list[tuple[dict[str, Any], dict[str, Any]]] = []
        self.gemini_script: list[dict[str, Any]] = []
        self.gemini_requests: list[dict[str, Any]] = []

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path == "/drive/v3/files":
                    outer.events.append("LIST")
                    q_str = qs.get("q", [""])[0]
                    matched = []
                    for fid, fobj in outer.files.items():
                        name = fobj["name"]
                        if "task-" in name and "DONE_" not in name and not fobj.get("trashed", False):
                            if fobj["parent"] in q_str:
                                matched.append({
                                    "id": fid,
                                    "name": name,
                                    "createdTime": fobj["createdTime"],
                                })
                    matched.sort(key=lambda x: x["createdTime"])
                    self._send_json(200, {"files": matched})
                    return

                if parsed.path.startswith("/drive/v3/files/"):
                    fid = parsed.path.rsplit("/", 1)[-1]
                    if qs.get("alt") == ["media"] and fid in outer.files:
                        outer.events.append(f"DOWNLOAD:{fid}:{outer.files[fid]['name']}")
                        self._send_json(200, outer.files[fid]["content"])
                        return

                self._send_json(404, {"error": "not found"})

            def do_PATCH(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                clen = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                if parsed.path.startswith("/drive/v3/files/"):
                    fid = parsed.path.rsplit("/", 1)[-1]
                    new_name = body["name"]
                    outer.files[fid]["name"] = new_name
                    outer.events.append(f"PATCH:{fid}:{new_name}")
                    self._send_json(200, {"id": fid, "name": new_name})
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                clen = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(clen)

                if parsed.path == "/token":
                    outer.token_calls += 1
                    outer.events.append("TOKEN")
                    form = urllib.parse.parse_qs(raw_body.decode("utf-8"))
                    assert form.get("grant_type") == ["refresh_token"]
                    self._send_json(200, {"access_token": "mock-ya29-token", "expires_in": 3600})
                    return

                if parsed.path == "/upload/drive/v3/files":
                    outer.events.append("UPLOAD")
                    ctype = self.headers.get("Content-Type", "")
                    boundary = ctype.split("boundary=", 1)[1].strip()
                    chunks = raw_body.split(f"--{boundary}".encode("utf-8"))
                    json_parts: list[dict[str, Any]] = []
                    for chunk in chunks:
                        stripped = chunk.strip()
                        if not stripped or stripped == b"--":
                            continue
                        _, part_body = stripped.split(b"\r\n\r\n", 1)
                        json_parts.append(json.loads(part_body.decode("utf-8")))
                    assert len(json_parts) == 2
                    outer.uploaded_results.append((json_parts[0], json_parts[1]))
                    self._send_json(200, {"id": f"res-{len(outer.uploaded_results)}", "name": json_parts[0]["name"]})
                    return

                if parsed.path == "/v1beta/models/gemini-2.5-flash:generateContent":
                    req_json = json.loads(raw_body.decode("utf-8"))
                    outer.gemini_requests.append(req_json)
                    if not outer.gemini_script:
                        self._send_json(500, {"error": "No scripted Gemini turn remaining"})
                        return
                    next_turn = outer.gemini_script.pop(0)
                    self._send_json(200, next_turn)
                    return

                self._send_json(404, {"error": "not found"})

        class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = ReusableTCPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=lambda: self._httpd.serve_forever(poll_interval=0.02), daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


class RelayV11Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.mock_api = MockGoogleApisServer()
        self.mock_api.start()
        self._saved_env = dict(os.environ)

        os.environ["CHAOS_GEMINI_API_URL"] = (
            f"{self.mock_api.base_url}/v1beta/models/gemini-2.5-flash:generateContent"
        )
        os.environ["CHAOS_OAUTH_TOKEN_URL"] = f"{self.mock_api.base_url}/token"
        os.environ["CHAOS_GDRIVE_FILES_URL"] = f"{self.mock_api.base_url}/drive/v3/files"
        os.environ["CHAOS_GDRIVE_UPLOAD_URL"] = f"{self.mock_api.base_url}/upload/drive/v3/files"
        os.environ["GEMINI_API_KEY"] = "test-gemini-api-key"

        self.state = relay.RelayState(TEST_SECRET)
        self.server = await asyncio.start_server(
            lambda r, w: relay.handle_client(self.state, r, w),
            "127.0.0.1",
            0,
        )
        sock = self.server.sockets[0]
        self.relay_port = sock.getsockname()[1]
        self.relay_url = f"http://127.0.0.1:{self.relay_port}"
        self.phone_cmds: list[dict[str, Any]] = []
        self.phone_task: asyncio.Task[None] | None = None

    async def asyncTearDown(self) -> None:
        if self.phone_task:
            self.phone_task.cancel()
            try:
                await self.phone_task
            except asyncio.CancelledError:
                pass
        self.server.close()
        await self.server.wait_closed()
        await asyncio.to_thread(self.mock_api.stop)
        os.environ.clear()
        os.environ.update(self._saved_env)

    async def _attach_phone(self) -> None:
        self.phone_task = await _connect_mock_phone(
            "127.0.0.1",
            self.relay_port,
            TEST_SECRET,
            self.phone_cmds,
        )
        for _ in range(50):
            if self.state.phone_writer is not None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNotNone(self.state.phone_writer)

    async def test_healthz_and_post_batch_with_wait_ms_and_stop_bg(self) -> None:
        code, hz = await asyncio.to_thread(_http_call, "GET", f"{self.relay_url}/healthz", None, None)
        self.assertEqual(code, 200)
        self.assertEqual(hz.get("version"), "1.1.0")

        await self._attach_phone()

        t0 = time.monotonic()
        batch_payload = {
            "steps": [
                {"cmd": "start_bg"},
                {"cmd": "launch", "package": "org.wikipedia"},
                {"cmd": "wait_ms", "ms": 60},
                {"cmd": "tap", "x": 540, "y": 1200},
            ],
            "stop_bg_on_complete": True,
        }
        code, res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            batch_payload,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertEqual(code, 200)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["steps_executed"], 4)
        self.assertTrue(res["stop_bg_invoked"])
        self.assertGreaterEqual(elapsed_ms, 50.0)

        # wait_ms runs on the relay; phone receives start_bg, launch, tap, and automatic stop_bg
        self.assertEqual(
            [c["cmd"] for c in self.phone_cmds],
            ["start_bg", "launch", "tap", "stop_bg"],
        )

        # Verify stop_bg_on_complete=False omits automatic stop_bg
        self.phone_cmds.clear()
        code2, res2 = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/batch",
            {"steps": [{"cmd": "start_bg"}, {"cmd": "tree"}], "stop_bg_on_complete": False},
        )
        self.assertEqual(code2, 200)
        self.assertFalse(res2["stop_bg_invoked"])
        self.assertEqual([c["cmd"] for c in self.phone_cmds], ["start_bg", "tree"])

    async def test_post_goal_require_user_confirmation_halts_immediately(self) -> None:
        await self._attach_phone()

        self.mock_api.gemini_script = [
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            {"functionCall": {"name": "start_bg", "args": {}}},
                            {"functionCall": {"name": "launch", "args": {"package": "com.whatsapp"}}},
                        ],
                    }
                }]
            },
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            {"functionCall": {"name": "tree", "args": {"max_nodes": 50}}},
                        ],
                    }
                }]
            },
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            {
                                "functionCall": {
                                    "name": "require_user_confirmation",
                                    "args": {
                                        "summary": "Drafted WhatsApp message to Alice; confirm before tapping Send.",
                                        "proposed_action": "tap(970, 2150)",
                                    },
                                }
                            },
                            # Even if a trailing tap appeared in parts, relay must halt BEFORE it!
                            {"functionCall": {"name": "tap", "args": {"x": 970, "y": 2150}}},
                        ],
                    }
                }]
            },
        ]

        code, res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/goal",
            {
                "goal": "Send 'See you at 7pm' to Alice on WhatsApp",
                "max_steps": 15,
                "stop_bg_on_complete": True,
            },
        )
        self.assertEqual(code, 200)
        self.assertEqual(res["status"], "confirmation_required")
        self.assertIn("Alice", res["summary"])
        self.assertEqual(res["steps_executed"], 3)

        # Must NOT tap Send AND must NOT invoke stop_bg while awaiting confirmation on that screen
        self.assertEqual([c["cmd"] for c in self.phone_cmds], ["start_bg", "launch", "tree"])

        # Confirm declared tool schema passed to Gemini contains all 10 required functions
        declared_names = {
            d["name"]
            for d in self.mock_api.gemini_requests[0]["tools"][0]["functionDeclarations"]
        }
        self.assertEqual(
            declared_names,
            {
                "start_bg",
                "launch",
                "deeplink",
                "tree",
                "tap",
                "swipe",
                "type",
                "key",
                "finish_task",
                "require_user_confirmation",
            },
        )

    async def test_post_goal_finish_task_invokes_stop_bg_cleanup(self) -> None:
        await self._attach_phone()

        self.mock_api.gemini_script = [
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{"functionCall": {"name": "start_bg", "args": {}}}],
                    }
                }]
            },
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {
                                "name": "finish_task",
                                "args": {"summary": "Checked screen cleanly.", "output": "OK"},
                            }
                        }],
                    }
                }]
            },
        ]

        code, res = await asyncio.to_thread(
            _http_call,
            "POST",
            f"{self.relay_url}/goal",
            {"goal": "Open background display and verify status", "stop_bg_on_complete": True},
        )
        self.assertEqual(code, 200)
        self.assertEqual(res["status"], "completed")
        self.assertEqual(res["output"], "OK")
        self.assertEqual([c["cmd"] for c in self.phone_cmds], ["start_bg", "stop_bg"])

    async def test_drive_worker_single_claim_rename_and_multipart_result_upload(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "mock-client-id.apps.googleusercontent.com"
        os.environ["GDRIVE_CLIENT_SECRET"] = "GOCSPX-mock-secret"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "1//0mock-refresh-token"

        queue_folder = relay.DEFAULT_GDRIVE_QUEUE_FOLDER_ID
        results_folder = relay.DEFAULT_GDRIVE_RESULTS_FOLDER_ID

        self.mock_api.files["file_001"] = {
            "name": "task-alpha42.json",
            "parent": queue_folder,
            "createdTime": "2026-12-17T20:00:00Z",
            "trashed": False,
            "content": {
                "task_id": "alpha42",
                "steps": [
                    {"cmd": "start_bg"},
                    {"cmd": "deeplink", "uri": "https://automatest.org"},
                    {"cmd": "wait_ms", "ms": 20},
                    {"cmd": "tree", "max_nodes": 30},
                ],
                "stop_bg_on_complete": True,
            },
        }

        client = relay.DriveOAuthClient()

        # Gate check: while phone is disconnected, zero HTTP calls occur
        count_disconnected = await relay.process_drive_queue_once(self.state, drive_client=client)
        self.assertEqual(count_disconnected, 0)
        self.assertEqual(self.mock_api.events, [])

        # Connect phone and process queue
        await self._attach_phone()
        count_claimed = await relay.process_drive_queue_once(self.state, drive_client=client)
        self.assertEqual(count_claimed, 1)

        # Strict ordering: TOKEN -> LIST -> PATCH DONE_ (single-claim) -> DOWNLOAD -> UPLOAD
        self.assertEqual(
            self.mock_api.events,
            [
                "TOKEN",
                "LIST",
                "PATCH:file_001:DONE_task-alpha42.json",
                "DOWNLOAD:file_001:DONE_task-alpha42.json",
                "UPLOAD",
            ],
        )
        self.assertEqual(self.mock_api.files["file_001"]["name"], "DONE_task-alpha42.json")
        self.assertEqual(
            [c["cmd"] for c in self.phone_cmds],
            ["start_bg", "deeplink", "tree", "stop_bg"],
        )

        # Verify uploaded result metadata + JSON payload
        self.assertEqual(len(self.mock_api.uploaded_results), 1)
        meta, result_doc = self.mock_api.uploaded_results[0]
        self.assertEqual(meta["name"], "result-alpha42.json")
        self.assertEqual(meta["parents"], [results_folder])
        self.assertEqual(result_doc["task_id"], "alpha42")
        self.assertEqual(result_doc["status"], "completed")
        self.assertEqual(result_doc["steps_executed"], 4)
        self.assertIsInstance(result_doc["output"], list)

        # Second poll reuses cached OAuth token (token_calls stays 1) and claims 0 tasks
        count_second = await relay.process_drive_queue_once(self.state, drive_client=client)
        self.assertEqual(count_second, 0)
        self.assertEqual(self.mock_api.token_calls, 1)

    async def test_rpc_auth_guard_and_send_phone_action(self) -> None:
        code401, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.relay_url}/rpc", {"cmd": "ping"}, "wrong-token"
        )
        self.assertEqual(code401, 401)

        code503, _ = await asyncio.to_thread(
            _http_call, "POST", f"{self.relay_url}/rpc", {"cmd": "ping"}, TEST_SECRET
        )
        self.assertEqual(code503, 503)

        await self._attach_phone()
        code200, res = await asyncio.to_thread(
            _http_call, "POST", f"{self.relay_url}/rpc", {"cmd": "ping"}, TEST_SECRET
        )
        self.assertEqual(code200, 200)
        self.assertTrue(res["ok"])
        self.assertEqual(res["echo_cmd"], "ping")

    async def test_drive_worker_combined_steps_and_goal_hitl_halt(self) -> None:
        os.environ["GDRIVE_CLIENT_ID"] = "mock-client-id.apps.googleusercontent.com"
        os.environ["GDRIVE_CLIENT_SECRET"] = "GOCSPX-mock-secret"
        os.environ["GDRIVE_REFRESH_TOKEN"] = "1//0mock-refresh-token"

        self.mock_api.files["file_002"] = {
            "name": "task-pay99.json",
            "parent": relay.DEFAULT_GDRIVE_QUEUE_FOLDER_ID,
            "createdTime": "2026-12-17T20:05:00Z",
            "trashed": False,
            "content": {
                "task_id": "pay99",
                "steps": [{"cmd": "start_bg"}, {"cmd": "launch", "package": "com.shop.app"}],
                "goal": "Proceed to checkout and pay $25",
                "max_steps": 10,
                "stop_bg_on_complete": True,
            },
        }
        self.mock_api.gemini_script = [
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [
                            {"functionCall": {"name": "tree", "args": {}}},
                        ],
                    }
                }]
            },
            {
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": {
                                "name": "require_user_confirmation",
                                "args": {
                                    "summary": "Checkout total is $25.00; confirm before tapping Pay Now.",
                                    "proposed_action": "tap Pay Now",
                                },
                            }
                        }],
                    }
                }]
            },
        ]

        await self._attach_phone()
        processed = await relay.process_drive_queue_once(self.state)
        self.assertEqual(processed, 1)
        self.assertEqual(self.mock_api.files["file_002"]["name"], "DONE_task-pay99.json")
        # start_bg -> launch (from steps) -> tree (from goal); NO stop_bg because halted for confirmation!
        self.assertEqual([c["cmd"] for c in self.phone_cmds], ["start_bg", "launch", "tree"])
        meta, result_doc = self.mock_api.uploaded_results[0]
        self.assertEqual(meta["name"], "result-pay99.json")
        self.assertEqual(result_doc["status"], "confirmation_required")
        self.assertEqual(result_doc["steps_executed"], 3)

    def test_rclone_env_extractor_helper(self) -> None:
        sample_conf = (
            "[gdrive]\n"
            "type = drive\n"
            "client_id = 998877-sample.apps.googleusercontent.com\n"
            "client_secret = GOCSPX-sampleSecret\n"
            'token = {"access_token":"ya29.old","token_type":"Bearer","refresh_token":"1//0sampleRefresh"}\n'
        )
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "rclone.conf"
            cfg.write_text(sample_conf, encoding="utf-8")
            remote, env_vars = extract_drive_env_from_rclone(cfg)
            self.assertEqual(remote, "gdrive")
            self.assertEqual(env_vars["GDRIVE_CLIENT_ID"], "998877-sample.apps.googleusercontent.com")
            self.assertEqual(env_vars["GDRIVE_CLIENT_SECRET"], "GOCSPX-sampleSecret")
            self.assertEqual(env_vars["GDRIVE_REFRESH_TOKEN"], "1//0sampleRefresh")
            self.assertEqual(env_vars["GDRIVE_QUEUE_FOLDER_ID"], relay.DEFAULT_GDRIVE_QUEUE_FOLDER_ID)
            self.assertEqual(env_vars["GDRIVE_RESULTS_FOLDER_ID"], relay.DEFAULT_GDRIVE_RESULTS_FOLDER_ID)


if __name__ == "__main__":
    unittest.main()
