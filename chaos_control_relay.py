#!/usr/bin/env python3
"""
chaos_control_relay.py - Zero-dependency Python 3 asyncio WebSocket & HTTPS JSON-RPC Relay.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import uuid
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class RelayState:
    def __init__(self, secret_hex: str) -> None:
        self.secret = secret_hex
        self.phone_writer: asyncio.StreamWriter | None = None
        self.phone_meta: dict[str, Any] | None = None
        self.pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self.write_lock = asyncio.Lock()


async def _ws_send_frame(writer: asyncio.StreamWriter, opcode: int, payload: bytes) -> None:
    header = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    if n <= 125:
        header.append(n)
    elif n <= 65535:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(bytes(header) + payload)
    await writer.drain()


async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    b0, b1 = await reader.readexactly(2)
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > 6 * 1024 * 1024:
        raise ValueError("Frame too large")
    mask = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            data[i] ^= mask[i & 3]
    return opcode, bytes(data)


async def _handle_ws(
    state: RelayState,
    headers: dict[str, str],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    sec_key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    writer.write(resp.encode("ascii"))
    await writer.drain()

    nonce = secrets.token_hex(24)
    await _ws_send_frame(writer, 0x1, json.dumps({"type": "challenge", "nonce": nonce}).encode("utf-8"))
    authed = False

    try:
        while True:
            opcode, payload = await _ws_read_frame(reader)
            if opcode == 0x8:
                break
            if opcode == 0x9:
                await _ws_send_frame(writer, 0xA, payload)
                continue
            if opcode != 0x1:
                continue
            msg = json.loads(payload.decode("utf-8"))
            mtype = msg.get("type")
            if mtype == "auth" and not authed:
                expected = hmac.new(state.secret.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, str(msg.get("hmac", ""))):
                    await _ws_send_frame(writer, 0x1, json.dumps({"type": "error", "error": "HMAC mismatch"}).encode())
                    break
                authed = True
                if state.phone_writer and state.phone_writer is not writer:
                    try:
                        state.phone_writer.close()
                    except Exception:
                        pass
                state.phone_writer = writer
                state.phone_meta = {"device": msg.get("device", "Android"), "sdk": msg.get("sdk", 0)}
                await _ws_send_frame(writer, 0x1, json.dumps({"type": "authed", "protocol": 1}).encode("utf-8"))
            elif mtype == "rpc_result" and authed and state.phone_writer is writer:
                fut = state.pending.pop(str(msg.get("id", "")), None)
                if fut and not fut.done():
                    fut.set_result(msg.get("result") or {"ok": False, "error": "empty result"})
    except (asyncio.IncompleteReadError, ConnectionError, ValueError):
        pass
    finally:
        if state.phone_writer is writer:
            state.phone_writer = None
            state.phone_meta = None
            for fut in list(state.pending.values()):
                if not fut.done():
                    fut.set_result({"ok": False, "error": "Phone disconnected mid-RPC"})
            state.pending.clear()
        writer.close()


async def _send_http_json(writer: asyncio.StreamWriter, status: int, reason: str, obj: dict[str, Any]) -> None:
    body = json.dumps(obj).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(head + body)
    await writer.drain()
    writer.close()


async def handle_client(state: RelayState, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        req_line = (await asyncio.wait_for(reader.readline(), timeout=10.0)).decode("ascii", errors="replace").strip()
        if not req_line:
            writer.close()
            return
        parts = req_line.split()
        if len(parts) < 2:
            writer.close()
            return
        method, raw_target = parts[0].upper(), parts[1]
        path = raw_target.split("?", 1)[0]

        headers: dict[str, str] = {}
        while True:
            hline = (await asyncio.wait_for(reader.readline(), timeout=10.0)).decode("ascii", errors="replace")
            if hline in ("\r\n", "\n", ""):
                break
            if ":" in hline:
                k, v = hline.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            await _handle_ws(state, headers, reader, writer)
            return

        if path in ("/", "/healthz") and method in ("GET", "HEAD"):
            await _send_http_json(writer, 200, "OK", {"status": "ok", "service": "chaos-control-relay"})
            return

        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(state.secret, token):
            await _send_http_json(writer, 401, "Unauthorized", {"ok": False, "error": "Unauthorized"})
            return

        if path == "/health" and method == "GET":
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "phone_connected": state.phone_writer is not None,
                "phone": state.phone_meta,
            })
            return

        if path == "/rpc" and method == "POST":
            clen = int(headers.get("content-length", "0"))
            raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=10.0) if clen > 0 else b"{}"
            if state.phone_writer is None:
                await _send_http_json(writer, 503, "Unavailable", {
                    "ok": False, "error": "Phone is not currently connected to ChaosControl Relay."
                })
                return
            payload = json.loads(raw_body.decode("utf-8"))
            req_id = str(uuid.uuid4())
            timeout_s = min(25.0, max(3.0, float(payload.get("timeout_ms", 15000)) / 1000.0))
            fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
            state.pending[req_id] = fut
            try:
                async with state.write_lock:
                    if state.phone_writer is None:
                        raise ConnectionError("Phone disconnected")
                    frame = json.dumps({"type": "rpc", "id": req_id, "payload": payload}).encode("utf-8")
                    await _ws_send_frame(state.phone_writer, 0x1, frame)
                result = await asyncio.wait_for(fut, timeout=timeout_s)
            except asyncio.TimeoutError:
                state.pending.pop(req_id, None)
                result = {"ok": False, "error": f"Phone RPC timed out after {timeout_s:.1f}s"}
            except Exception as exc:
                state.pending.pop(req_id, None)
                result = {"ok": False, "error": str(exc)}
            await _send_http_json(writer, 200, "OK", result)
            return

        await _send_http_json(writer, 404, "Not Found", {"ok": False, "error": "Not found"})
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def serve(host: str, port: int, secret: str) -> None:
    state = RelayState(secret)
    server = await asyncio.start_server(lambda r, w: handle_client(state, r, w), host, port)
    async with server:
        await server.serve_forever()


def main() -> None:
    p = argparse.ArgumentParser(description="ChaosControl Cloud Relay")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "10000")))
    args = p.parse_args()

    secret = os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    if len(secret) < 32:
        raise SystemExit("CHAOS_CONTROL_SECRET environment variable (>=32 hex chars) is required.")
    asyncio.run(serve(args.host, args.port, secret))


if __name__ == "__main__":
    main()
