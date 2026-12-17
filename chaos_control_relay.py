#!/usr/bin/env python3
"""
chaos_control_relay.py - Pure-stdlib Python 3.11+ Cloud Relay for ChaosControl (v1.1.1).

Capabilities:
  - WSS/WS phone tunnel (/ws) with SHA-1 RFC 6455 upgrade + HMAC-SHA256 challenge-response
  - Unauthenticated Render health probe (GET/HEAD / and /healthz)
  - Bearer-authenticated single action RPC (POST /rpc), status check (GET /health),
    sequential multi-step runner (POST /batch), and bounded Gemini 2.5 Flash goal loop (POST /goal)
  - Optional background Google Drive Task Queue Worker (drive_task_worker) polling every 3s
    when a phone is connected and GDRIVE_CLIENT_ID / GDRIVE_CLIENT_SECRET / GDRIVE_REFRESH_TOKEN
    are configured, enforcing single-claim DONE_ rename before execution and uploading
    result-<task_id>.json via Drive v3 multipart upload.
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
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from typing import Any

VERSION = "1.1.2"
RELAY_VERSION = VERSION
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE_BYTES = 8 * 1024 * 1024

GOOGLE_AGENT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

DEFAULT_GDRIVE_QUEUE_FOLDER_ID = "1qL_aufKwW_Fd4bmLSjfWhLkphwDLSiO8"
DEFAULT_GDRIVE_RESULTS_FOLDER_ID = "1ukXLk60hdinr93L9-30LLFsH3heh3IW-"

DEFAULT_GEMINI_GENERATE_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
)
DEFAULT_GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
DEFAULT_GDRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
DEFAULT_GDRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"

PHONE_DISCONNECTED_MSG = "Phone is not currently connected to ChaosControl Relay."

PHONE_TOOL_NAMES = frozenset({
    "start_bg",
    "launch",
    "deeplink",
    "tree",
    "tap",
    "swipe",
    "type",
    "key",
})

GOAL_SYSTEM_INSTRUCTION = (
    "You control an isolated off-screen Android background VirtualDisplay via ChaosControl.\n"
    "Workflow rules:\n"
    "1. Call start_bg first if the background display is not yet active, then open the target app "
    "with launch(package=...) or deeplink(uri=...). Never send the HOME key on the background display.\n"
    "2. Call tree() to inspect visible accessibility nodes and their pixel bounds before calling "
    "tap(x, y), swipe(x1, y1, x2, y2), type(text), or key(keycode).\n"
    "3. MANDATORY HUMAN-IN-THE-LOOP SAFETY: Before performing ANY irreversible, external, financial, "
    "destructive, or security-sensitive commit action — such as sending messages/emails/posts, "
    "completing payments/orders/transfers, deleting data/files/chats, or modifying account/security "
    "settings — STOP before tapping the final commit control and immediately call "
    "require_user_confirmation(summary=..., proposed_action=...) so the user can approve.\n"
    "4. Once a safe or read-only goal is complete, call finish_task(summary=..., output=...)."
)

GEMINI_TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "name": "start_bg",
        "description": "Create or attach to the off-screen Android background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "width": {"type": "INTEGER", "description": "Optional logical width in px."},
                "height": {"type": "INTEGER", "description": "Optional logical height in px."},
                "dpi": {"type": "INTEGER", "description": "Optional density DPI."},
            },
        },
    },
    {
        "name": "launch",
        "description": "Launch an Android package onto the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "package": {"type": "STRING", "description": "Android package or component name."},
                "force_move": {
                    "type": "BOOLEAN",
                    "description": "Move task to background display if already running.",
                },
            },
            "required": ["package"],
        },
    },
    {
        "name": "deeplink",
        "description": "Open an android.intent.action.VIEW URI deep link on the background display.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "uri": {"type": "STRING", "description": "Target URI to open."},
                "package": {"type": "STRING", "description": "Optional target Android package."},
            },
            "required": ["uri"],
        },
    },
    {
        "name": "tree",
        "description": "Read the compact accessibility node tree of the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "max_nodes": {
                    "type": "INTEGER",
                    "description": "Maximum interactive/text nodes to return (10-250, default 80).",
                },
            },
        },
    },
    {
        "name": "tap",
        "description": "Tap coordinates (x, y) on the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "x": {"type": "INTEGER", "description": "Horizontal pixel coordinate."},
                "y": {"type": "INTEGER", "description": "Vertical pixel coordinate."},
            },
            "required": ["x", "y"],
        },
    },
    {
        "name": "swipe",
        "description": "Swipe from (x1, y1) to (x2, y2) on the background VirtualDisplay.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "x1": {"type": "INTEGER", "description": "Start X coordinate."},
                "y1": {"type": "INTEGER", "description": "Start Y coordinate."},
                "x2": {"type": "INTEGER", "description": "End X coordinate."},
                "y2": {"type": "INTEGER", "description": "End Y coordinate."},
                "duration_ms": {"type": "INTEGER", "description": "Swipe duration in ms (default 300)."},
            },
            "required": ["x1", "y1", "x2", "y2"],
        },
    },
    {
        "name": "type",
        "description": "Inject Unicode text into the currently focused editable field.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "text": {"type": "STRING", "description": "Text to set on the focused input field."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "key",
        "description": "Send BACK, ENTER, DEL, APP_SWITCH, TAB, ESCAPE, or numeric Android keycode.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "keycode": {"type": "STRING", "description": "Key name or numeric keycode (never HOME)."},
            },
            "required": ["keycode"],
        },
    },
    {
        "name": "finish_task",
        "description": "Mark the goal complete and return a concise summary and structured output.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "summary": {"type": "STRING", "description": "Human-readable summary of what was done."},
                "output": {"type": "STRING", "description": "Optional extracted data or final answer."},
            },
            "required": ["summary"],
        },
    },
    {
        "name": "require_user_confirmation",
        "description": (
            "Halt immediately before any irreversible action (sending messages, payments, deletions, "
            "public posts, or account/security changes) and request explicit user confirmation."
        ),
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "summary": {
                    "type": "STRING",
                    "description": "Clear explanation of the pending irreversible action awaiting approval.",
                },
                "proposed_action": {
                    "type": "STRING",
                    "description": "Exact button/action that would be triggered after approval.",
                },
            },
            "required": ["summary"],
        },
    },
]


class RelayState:
    bg_display_active: bool = False
    last_phone_activity: float = 0.0
    active_runs: int = 0
    idle_bg_timeout_s: float = 90.0

    def __init__(self, secret_hex: str) -> None:
        self.secret = secret_hex
        self.phone_writer: asyncio.StreamWriter | None = None
        self.phone_meta: dict[str, Any] | None = None
        self.pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self.write_lock = asyncio.Lock()
        self.task_lock = asyncio.Lock()
        self.bg_display_active: bool = False
        self.last_phone_activity: float = 0.0
        self.active_runs: int = 0
        self.idle_bg_timeout_s: float = float(os.environ.get("CHAOS_IDLE_BG_TIMEOUT_S", "90"))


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


async def _ws_read_frame(reader: asyncio.StreamReader) -> tuple[bool, int, bytes]:
    b0, b1 = await reader.readexactly(2)
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > MAX_MESSAGE_BYTES:
        raise ValueError("Frame too large")
    mask = await reader.readexactly(4) if masked else b""
    data = bytearray(await reader.readexactly(length))
    if masked:
        for i in range(length):
            data[i] ^= mask[i & 3]
    return fin, opcode, bytes(data)


async def send_phone_action(
    state: RelayState,
    payload: dict[str, Any],
    timeout_s: float = 20.0,
) -> dict[str, Any]:
    """Send a single JSON action command to the connected Android phone over WebSocket."""
    if state.phone_writer is None:
        return {"ok": False, "error": PHONE_DISCONNECTED_MSG}

    eff_timeout = timeout_s
    if "timeout_ms" in payload:
        try:
            eff_timeout = min(60.0, max(1.0, float(payload["timeout_ms"]) / 1000.0))
        except (TypeError, ValueError):
            eff_timeout = timeout_s

    req_id = str(uuid.uuid4())
    fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    state.pending[req_id] = fut
    try:
        async with state.write_lock:
            if state.phone_writer is None:
                raise ConnectionError(PHONE_DISCONNECTED_MSG)
            frame = json.dumps({"type": "rpc", "id": req_id, "payload": payload}).encode("utf-8")
            await _ws_send_frame(state.phone_writer, 1, frame)
            state.last_phone_activity = time.monotonic()
        res = await asyncio.wait_for(fut, timeout=eff_timeout)
        state.last_phone_activity = time.monotonic()
        if isinstance(res, dict) and res.get("ok") is True:
            cmd_name = payload.get("cmd")
            if cmd_name == "start_bg":
                state.bg_display_active = True
            elif cmd_name == "stop_bg":
                state.bg_display_active = False
        return res
    except asyncio.TimeoutError:
        state.pending.pop(req_id, None)
        return {"ok": False, "error": f"Phone RPC timed out after {eff_timeout:.1f}s"}
    except Exception as exc:
        state.pending.pop(req_id, None)
        return {"ok": False, "error": str(exc)}


def _redact_large_fields(res: dict[str, Any]) -> dict[str, Any]:
    if "jpeg_base64" not in res:
        return res
    copy = dict(res)
    b64 = str(copy.get("jpeg_base64", ""))
    copy["jpeg_base64"] = f"<omitted {len(b64)} base64 chars>"
    return copy


async def run_batch_steps(
    state: RelayState,
    steps: list[dict[str, Any]],
    stop_bg_on_complete: bool = True,
    continue_on_error: bool = False,
) -> dict[str, Any]:
    """Execute a list of phone steps (including wait_ms) sequentially in one pass."""
    state.active_runs += 1
    try:
        results: list[dict[str, Any]] = []
        all_ok = True
        error_msg: str | None = None
        stop_bg_invoked = False

        try:
            for idx, raw_step in enumerate(steps):
                if not isinstance(raw_step, dict):
                    all_ok = False
                    error_msg = f"Step {idx} must be a JSON object."
                    break
                cmd = str(raw_step.get("cmd", "")).strip().lower()
                if not cmd:
                    all_ok = False
                    error_msg = f"Step {idx} is missing 'cmd'."
                    break

                if cmd == "wait_ms":
                    try:
                        ms = max(0, min(60000, int(raw_step.get("ms", 1000))))
                    except (TypeError, ValueError):
                        ms = 1000
                    await asyncio.sleep(ms / 1000.0)
                    results.append({"ok": True, "cmd": "wait_ms", "waited_ms": ms})
                    continue

                res = await send_phone_action(state, raw_step, timeout_s=20.0)
                step_record = {"cmd": cmd, **res}
                results.append(step_record)
                if not res.get("ok", False) and not continue_on_error and not raw_step.get("continue_on_error", False):
                    all_ok = False
                    error_msg = str(res.get("error") or f"Step {idx} ({cmd}) failed.")
                    break
        finally:
            if stop_bg_on_complete and state.phone_writer is not None:
                await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                stop_bg_invoked = True

        out: dict[str, Any] = {
            "ok": all_ok,
            "status": "completed" if all_ok else "error",
            "steps_executed": len(results),
            "results": results,
            "stop_bg_invoked": stop_bg_invoked,
        }
        if error_msg:
            out["error"] = error_msg
        return out
    finally:
        state.active_runs = max(0, state.active_runs - 1)


def _tool_call_to_phone_payload(fn_name: str, fn_args: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {"cmd": fn_name, "screen": "background"}
    if fn_name == "start_bg":
        for k in ("width", "height", "dpi"):
            if fn_args.get(k) is not None:
                payload[k] = int(fn_args[k])
    elif fn_name == "launch":
        payload["package"] = str(fn_args.get("package", "")).strip()
        if "force_move" in fn_args:
            payload["force_move"] = bool(fn_args["force_move"])
    elif fn_name == "deeplink":
        payload["uri"] = str(fn_args.get("uri", "")).strip()
        if fn_args.get("package"):
            payload["package"] = str(fn_args["package"]).strip()
    elif fn_name == "tree":
        payload["max_nodes"] = int(fn_args.get("max_nodes", 80))
    elif fn_name == "tap":
        payload["x"] = int(fn_args["x"])
        payload["y"] = int(fn_args["y"])
    elif fn_name == "swipe":
        payload["x1"] = int(fn_args["x1"])
        payload["y1"] = int(fn_args["y1"])
        payload["x2"] = int(fn_args["x2"])
        payload["y2"] = int(fn_args["y2"])
        payload["duration_ms"] = int(fn_args.get("duration_ms", 300))
    elif fn_name == "type":
        payload["text"] = str(fn_args.get("text", ""))
    elif fn_name == "key":
        payload["keycode"] = str(fn_args.get("keycode", "")).strip()
    return payload


def _http_request_bytes(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout_s: float = 30.0,
) -> tuple[int, bytes]:
    req_headers = {"User-Agent": GOOGLE_AGENT_UA, **headers}
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as he:
        err_bytes = he.read() if he.fp is not None else b""
        raise RuntimeError(
            f"HTTP {he.code} on {method} {url.split('?', 1)[0]}: "
            f"{err_bytes.decode('utf-8', errors='replace')[:400]}"
        ) from he


def _call_gemini_generate_content(
    api_key: str,
    contents: list[dict[str, Any]],
    gemini_url: str | None = None,
) -> dict[str, Any]:
    target_url = (gemini_url or os.environ.get("CHAOS_GEMINI_API_URL", "")).strip() or DEFAULT_GEMINI_GENERATE_URL
    req_body = json.dumps({
        "systemInstruction": {"parts": [{"text": GOAL_SYSTEM_INSTRUCTION}]},
        "contents": contents,
        "tools": [{"functionDeclarations": GEMINI_TOOL_DECLARATIONS}],
        "generationConfig": {"temperature": 0.1},
    }).encode("utf-8")
    _, raw = _http_request_bytes(
        "POST",
        target_url,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-goog-api-key": api_key,
        },
        body=req_body,
        timeout_s=45.0,
    )
    return json.loads(raw.decode("utf-8"))


async def run_goal_loop(
    state: RelayState,
    goal: str,
    gemini_api_key: str,
    max_steps: int = 15,
    stop_bg_on_complete: bool = True,
    gemini_url: str | None = None,
) -> dict[str, Any]:
    """Run a bounded gemini-2.5-flash function-calling loop with HITL confirmation safety."""
    state.active_runs += 1
    try:
        bounded_steps = max(1, min(50, int(max_steps)))
        steps_executed = 0
        halted_for_confirmation = False
        stop_bg_invoked = False
        trace: list[dict[str, Any]] = []
        contents: list[dict[str, Any]] = [
            {"role": "user", "parts": [{"text": f"Goal: {goal}"}]},
        ]

        try:
            for _ in range(bounded_steps):
                resp = await asyncio.to_thread(
                    _call_gemini_generate_content,
                    gemini_api_key,
                    contents,
                    gemini_url,
                )
                candidates = resp.get("candidates") or []
                if not candidates:
                    return {
                        "ok": False,
                        "status": "error",
                        "summary": "Gemini returned no candidates.",
                        "steps_executed": steps_executed,
                        "output": {"trace": trace},
                    }

                model_content = candidates[0].get("content") or {"role": "model", "parts": []}
                parts = model_content.get("parts") or []
                contents.append(model_content)

                fc_list = [
                    p["functionCall"]
                    for p in parts
                    if isinstance(p, dict) and isinstance(p.get("functionCall"), dict)
                ]
                if not fc_list:
                    text_out = "\n".join(
                        str(p.get("text", ""))
                        for p in parts
                        if isinstance(p, dict) and p.get("text") and not p.get("thought")
                    ).strip()
                    summary = text_out or "Goal completed."
                    return {
                        "ok": True,
                        "status": "completed",
                        "summary": summary,
                        "steps_executed": steps_executed,
                        "output": text_out,
                        "trace": trace,
                    }

                fn_responses: list[dict[str, Any]] = []
                for fc in fc_list:
                    fn_name = str(fc.get("name", "")).strip()
                    fn_args = fc.get("args") if isinstance(fc.get("args"), dict) else {}

                    if fn_name == "require_user_confirmation":
                        halted_for_confirmation = True
                        summary = str(
                            fn_args.get("summary")
                            or "User confirmation required before executing irreversible action."
                        )
                        proposed = fn_args.get("proposed_action")
                        trace.append({
                            "tool": fn_name,
                            "args": fn_args,
                            "status": "confirmation_required",
                        })
                        return {
                            "ok": True,
                            "status": "confirmation_required",
                            "summary": summary,
                            "proposed_action": proposed,
                            "steps_executed": steps_executed,
                            "output": {
                                "proposed_action": proposed,
                                "trace": trace,
                            },
                        }

                    if fn_name == "finish_task":
                        summary = str(fn_args.get("summary") or "Goal completed.")
                        out_val = fn_args.get("output", summary)
                        trace.append({"tool": fn_name, "args": fn_args, "status": "completed"})
                        return {
                            "ok": True,
                            "status": "completed",
                            "summary": summary,
                            "steps_executed": steps_executed,
                            "output": out_val,
                            "trace": trace,
                        }

                    if fn_name in PHONE_TOOL_NAMES:
                        if steps_executed >= bounded_steps:
                            return {
                                "ok": False,
                                "status": "max_steps_exceeded",
                                "summary": f"Reached max_steps ({bounded_steps}) without completing goal.",
                                "steps_executed": steps_executed,
                                "output": {"trace": trace},
                            }
                        rpc_payload = _tool_call_to_phone_payload(fn_name, fn_args)
                        steps_executed += 1
                        phone_res = await send_phone_action(state, rpc_payload, timeout_s=20.0)
                        trace.append({
                            "tool": fn_name,
                            "args": fn_args,
                            "result": _redact_large_fields(phone_res),
                        })
                        fn_responses.append({
                            "functionResponse": {
                                "name": fn_name,
                                "response": phone_res,
                            }
                        })
                    else:
                        fn_responses.append({
                            "functionResponse": {
                                "name": fn_name,
                                "response": {"ok": False, "error": f"Unsupported function: {fn_name}"},
                            }
                        })

                contents.append({"role": "user", "parts": fn_responses})

            return {
                "ok": False,
                "status": "max_steps_exceeded",
                "summary": f"Reached max_steps ({bounded_steps}) without completing goal.",
                "steps_executed": steps_executed,
                "output": {"trace": trace},
            }
        finally:
            if stop_bg_on_complete and not halted_for_confirmation and state.phone_writer is not None:
                await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                stop_bg_invoked = True
                trace.append({"tool": "stop_bg", "auto_cleanup": stop_bg_invoked})
    finally:
        state.active_runs = max(0, state.active_runs - 1)


class DriveOAuthClient:
    """Pure-stdlib Google Drive v3 OAuth2 + REST helper with cached token refresh."""

    def __init__(
        self,
        token_url: str | None = None,
        files_url: str | None = None,
        upload_url: str | None = None,
    ) -> None:
        self._token_url = token_url
        self._files_url = files_url
        self._upload_url = upload_url
        self._access_token: str | None = None
        self._expires_at: float = 0.0
        self._creds_fingerprint: tuple[str, str, str] | None = None

    def _resolve_urls(self) -> tuple[str, str, str]:
        t_url = (
            self._token_url
            or os.environ.get("CHAOS_OAUTH_TOKEN_URL", "").strip()
            or DEFAULT_GOOGLE_OAUTH_TOKEN_URL
        )
        f_url = (
            self._files_url
            or os.environ.get("CHAOS_GDRIVE_FILES_URL", "").strip()
            or DEFAULT_GDRIVE_FILES_URL
        )
        u_url = (
            self._upload_url
            or os.environ.get("CHAOS_GDRIVE_UPLOAD_URL", "").strip()
            or DEFAULT_GDRIVE_UPLOAD_URL
        )
        return t_url, f_url, u_url

    def get_access_token(self, client_id: str, client_secret: str, refresh_token: str) -> str:
        fp = (client_id, client_secret, refresh_token)
        now = time.monotonic()
        if self._access_token and self._creds_fingerprint == fp and now < self._expires_at:
            return self._access_token

        token_url, _, _ = self._resolve_urls()
        form = urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8")
        _, raw = _http_request_bytes(
            "POST",
            token_url,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            body=form,
            timeout_s=20.0,
        )
        data = json.loads(raw.decode("utf-8"))
        token = str(data.get("access_token", "")).strip()
        if not token:
            raise RuntimeError("OAuth2 token refresh response did not contain access_token.")
        expires_in = float(data.get("expires_in", 3600))
        self._access_token = token
        self._creds_fingerprint = fp
        self._expires_at = time.monotonic() + max(0.0, expires_in - 60.0)
        return token

    def list_unclaimed_tasks(self, access_token: str, queue_folder_id: str) -> list[dict[str, Any]]:
        _, files_url, _ = self._resolve_urls()
        query = (
            f"'{queue_folder_id}' in parents and name contains 'task-' "
            "and not name contains 'DONE_' and trashed = false"
        )
        qs = urllib.parse.urlencode({
            "q": query,
            "orderBy": "createdTime",
            "fields": "files(id,name,createdTime)",
            "pageSize": "10",
        })
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}?{qs}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=20.0,
        )
        payload = json.loads(raw.decode("utf-8"))
        files = payload.get("files")
        return files if isinstance(files, list) else []

    def claim_file(self, access_token: str, file_id: str, current_name: str) -> dict[str, Any]:
        _, files_url, _ = self._resolve_urls()
        done_name = current_name if current_name.startswith("DONE_") else f"DONE_{current_name}"
        safe_id = urllib.parse.quote(file_id, safe="")
        _, raw = _http_request_bytes(
            "PATCH",
            f"{files_url}/{safe_id}?fields=id,name",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            body=json.dumps({"name": done_name}).encode("utf-8"),
            timeout_s=20.0,
        )
        return json.loads(raw.decode("utf-8"))

    def download_json(self, access_token: str, file_id: str) -> dict[str, Any]:
        _, files_url, _ = self._resolve_urls()
        safe_id = urllib.parse.quote(file_id, safe="")
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}/{safe_id}?alt=media",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=25.0,
        )
        return json.loads(raw.decode("utf-8"))

    def upload_result(
        self,
        access_token: str,
        results_folder_id: str,
        task_id: str,
        result_payload: dict[str, Any],
    ) -> dict[str, Any]:
        _, _, upload_url = self._resolve_urls()
        boundary = f"chaos_relay_{uuid.uuid4().hex}"
        metadata = {
            "name": f"result-{task_id}.json",
            "parents": [results_folder_id],
            "mimeType": "application/json",
        }
        meta_bytes = json.dumps(metadata).encode("utf-8")
        media_bytes = json.dumps(result_payload, indent=2, ensure_ascii=False).encode("utf-8")
        multipart_body = (
            f"--{boundary}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + meta_bytes + (
            f"\r\n--{boundary}\r\n"
            "Content-Type: application/json; charset=UTF-8\r\n\r\n"
        ).encode("utf-8") + media_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

        _, raw = _http_request_bytes(
            "POST",
            f"{upload_url}?uploadType=multipart",
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": f"multipart/related; boundary={boundary}",
                "Accept": "application/json",
            },
            body=multipart_body,
            timeout_s=30.0,
        )
        return json.loads(raw.decode("utf-8"))


def _derive_task_id(file_name: str, task_doc: dict[str, Any]) -> str:
    explicit = str(task_doc.get("task_id") or "").strip()
    if explicit:
        return explicit
    stem = file_name
    if stem.startswith("DONE_"):
        stem = stem[5:]
    if stem.startswith("task-"):
        stem = stem[5:]
    if stem.endswith(".json"):
        stem = stem[:-5]
    return stem or uuid.uuid4().hex[:8]


async def _execute_drive_task_payload(
    state: RelayState,
    task_id: str,
    task_doc: dict[str, Any],
) -> dict[str, Any]:
    state.active_runs += 1
    try:
        steps = task_doc.get("steps") if isinstance(task_doc.get("steps"), list) else []
        goal = str(task_doc.get("goal") or "").strip()
        max_steps = int(task_doc.get("max_steps", 15))
        stop_bg = bool(task_doc.get("stop_bg_on_complete", True))
        gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()

        total_steps = 0
        status = "completed"
        summary = "No steps or goal executed."
        output_obj: Any = {}
        halted_for_confirmation = False

        async with state.task_lock:
            try:
                if steps:
                    batch_res = await run_batch_steps(
                        state,
                        steps,
                        stop_bg_on_complete=False,
                        continue_on_error=bool(task_doc.get("continue_on_error", False)),
                    )
                    total_steps += int(batch_res.get("steps_executed", 0))
                    output_obj["batch"] = batch_res
                    if not batch_res.get("ok", False):
                        status = "error"
                        summary = str(batch_res.get("error") or "Batch steps failed.")
                    else:
                        summary = f"Executed {total_steps} batch step(s)."

                if status != "error" and goal:
                    if gemini_key:
                        goal_res = await run_goal_loop(
                            state,
                            goal=goal,
                            gemini_api_key=gemini_key,
                            max_steps=max_steps,
                            stop_bg_on_complete=False,
                        )
                        total_steps += int(goal_res.get("steps_executed", 0))
                        output_obj["goal"] = goal_res
                        status = str(goal_res.get("status") or "completed")
                        summary = str(goal_res.get("summary") or summary)
                        if status == "confirmation_required":
                            halted_for_confirmation = True
                    elif not steps:
                        status = "error"
                        summary = "Task specifies 'goal', but GEMINI_API_KEY is not configured on relay."
                    else:
                        output_obj["goal_skipped"] = "GEMINI_API_KEY is not set"
            except Exception as exc:
                status = "error"
                summary = f"Task execution error: {exc}"
            finally:
                if stop_bg and not halted_for_confirmation and state.phone_writer is not None:
                    await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)

        final_output: Any = output_obj
        if set(output_obj.keys()) == {"goal"} and isinstance(output_obj["goal"], dict):
            final_output = output_obj["goal"].get("output", output_obj["goal"])
        elif set(output_obj.keys()) == {"batch"} and isinstance(output_obj["batch"], dict):
            final_output = output_obj["batch"].get("results", output_obj["batch"])

        return {
            "task_id": task_id,
            "status": status,
            "summary": summary,
            "steps_executed": total_steps,
            "output": final_output,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }
    finally:
        state.active_runs = max(0, state.active_runs - 1)


def _drive_credentials() -> tuple[str, str, str] | None:
    cid = os.environ.get("GDRIVE_CLIENT_ID", "").strip()
    csec = os.environ.get("GDRIVE_CLIENT_SECRET", "").strip()
    rtok = os.environ.get("GDRIVE_REFRESH_TOKEN", "").strip()
    if cid and csec and rtok:
        return cid, csec, rtok
    return None


async def process_drive_queue_once(
    state: RelayState,
    drive_client: DriveOAuthClient | None = None,
) -> int:
    """Perform one active Google Drive task queue check if phone is connected and creds are set."""
    if state.phone_writer is None:
        return 0
    creds = _drive_credentials()
    if creds is None:
        return 0

    client = drive_client or DriveOAuthClient()
    queue_folder_id = (
        os.environ.get("GDRIVE_QUEUE_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_QUEUE_FOLDER_ID
    )
    results_folder_id = (
        os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    )

    access_token = await asyncio.to_thread(client.get_access_token, *creds)
    files = await asyncio.to_thread(client.list_unclaimed_tasks, access_token, queue_folder_id)

    processed = 0
    for fmeta in files:
        if state.phone_writer is None:
            break
        file_id = str(fmeta.get("id") or "").strip()
        file_name = str(fmeta.get("name") or "").strip()
        if not file_id or not file_name or "DONE_" in file_name:
            continue

        # Single-claim guarantee: rename to DONE_<name> BEFORE downloading or executing.
        await asyncio.to_thread(client.claim_file, access_token, file_id, file_name)

        try:
            task_doc = await asyncio.to_thread(client.download_json, access_token, file_id)
            if not isinstance(task_doc, dict):
                raise ValueError("Task payload must be a JSON object.")
            task_id = _derive_task_id(file_name, task_doc)
            result_payload = await _execute_drive_task_payload(state, task_id, task_doc)
        except Exception as exc:
            task_id = _derive_task_id(file_name, {})
            result_payload = {
                "task_id": task_id,
                "status": "error",
                "summary": f"Failed to read or execute task '{file_name}': {exc}",
                "steps_executed": 0,
                "output": None,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }

        await asyncio.to_thread(
            client.upload_result,
            access_token,
            results_folder_id,
            task_id,
            result_payload,
        )
        processed += 1

    return processed


async def drive_task_worker(state: RelayState, poll_interval_s: float = 3.0) -> None:
    """Background asyncio worker polling Google Drive queue every 3 seconds when active."""
    client = DriveOAuthClient()
    while True:
        try:
            if state.phone_writer is not None and _drive_credentials() is not None:
                await process_drive_queue_once(state, drive_client=client)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"[drive_task_worker] warning: {exc}", file=sys.stderr, flush=True)
        await asyncio.sleep(poll_interval_s)


async def idle_display_watchdog_loop(state: RelayState, poll_interval_s: float = 5.0) -> None:
    """Background asyncio watchdog auto-releasing leaked idle off-screen VirtualDisplays."""
    while True:
        await asyncio.sleep(poll_interval_s)
        try:
            if (
                state.phone_writer is not None
                and state.bg_display_active
                and state.active_runs == 0
                and state.idle_bg_timeout_s > 0
                and (time.monotonic() - state.last_phone_activity) >= state.idle_bg_timeout_s
            ):
                await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                state.bg_display_active = False
                print(
                    "[watchdog] Auto-released idle background VirtualDisplay",
                    file=sys.stderr,
                    flush=True,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if state.phone_writer is None:
                state.bg_display_active = False
            print(f"[watchdog] warning: {exc}", file=sys.stderr, flush=True)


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
    frag_buf = bytearray()
    frag_opcode = 0

    try:
        while True:
            fin, opcode, payload = await _ws_read_frame(reader)
            # RFC 6455 Section 5.4: control frames (opcode >= 0x8) may arrive
            # interleaved between fragmented data frames without disturbing frag_buf.
            if opcode >= 0x8:
                if opcode == 0x8:
                    break
                if opcode == 0x9:
                    async with state.write_lock:
                        await _ws_send_frame(writer, 0xA, payload)
                    continue
                if opcode == 0xA:
                    continue
                continue

            if opcode in (0x1, 0x2):
                frag_buf.clear()
                frag_opcode = opcode
                if len(payload) > MAX_MESSAGE_BYTES:
                    raise ValueError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            elif opcode == 0x0 and frag_opcode != 0:
                if len(frag_buf) + len(payload) > MAX_MESSAGE_BYTES:
                    raise ValueError("WebSocket message exceeds MAX_MESSAGE_BYTES")
                frag_buf.extend(payload)
            else:
                continue

            if not fin:
                continue

            completed_opcode = frag_opcode
            raw_msg = bytes(frag_buf)
            frag_buf.clear()
            frag_opcode = 0

            if completed_opcode != 0x1:
                continue

            try:
                msg = json.loads(raw_msg.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                frag_buf.clear()
                frag_opcode = 0
                print(
                    f"[ws] ignoring malformed UTF-8/JSON message ({len(raw_msg)} bytes): {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            if not isinstance(msg, dict):
                print(
                    f"[ws] ignoring non-object JSON message ({type(msg).__name__})",
                    file=sys.stderr,
                    flush=True,
                )
                continue

            mtype = msg.get("type")
            if mtype == "auth" and not authed:
                expected = hmac.new(
                    state.secret.encode("utf-8"),
                    nonce.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(expected, str(msg.get("hmac", ""))):
                    async with state.write_lock:
                        await _ws_send_frame(
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "HMAC mismatch"}).encode("utf-8"),
                        )
                    break
                authed = True
                async with state.write_lock:
                    if state.phone_writer and state.phone_writer is not writer:
                        try:
                            state.phone_writer.close()
                        except Exception:
                            pass
                    state.phone_writer = writer
                    state.phone_meta = {
                        "device": msg.get("device", "Android"),
                        "sdk": msg.get("sdk", 0),
                    }
                    await _ws_send_frame(
                        writer,
                        0x1,
                        json.dumps({"type": "authed", "protocol": 1}).encode("utf-8"),
                    )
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
            state.bg_display_active = False
            for fut in list(state.pending.values()):
                if not fut.done():
                    fut.set_result({"ok": False, "error": "Phone disconnected mid-RPC"})
            state.pending.clear()
        writer.close()


async def _send_http_json(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: dict[str, Any],
    send_body: bool = True,
) -> None:
    body = json.dumps(obj).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(head + (body if send_body else b""))
    await writer.drain()
    writer.close()


async def _read_http_json_body(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    clen = int(headers.get("content-length", "0"))
    if clen < 0 or clen > 4 * 1024 * 1024:
        raise ValueError("Invalid Content-Length")
    raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=timeout_s) if clen > 0 else b"{}"
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


async def handle_client(state: RelayState, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        req_line = (
            await asyncio.wait_for(reader.readline(), timeout=10.0)
        ).decode("ascii", errors="replace").strip()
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
            hline = (
                await asyncio.wait_for(reader.readline(), timeout=10.0)
            ).decode("ascii", errors="replace")
            if hline in ("\r\n", "\n", ""):
                break
            if ":" in hline:
                k, v = hline.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            await _handle_ws(state, headers, reader, writer)
            return

        if path in ("/", "/healthz") and method in ("GET", "HEAD"):
            await _send_http_json(
                writer,
                200,
                "OK",
                {
                    "status": "ok",
                    "service": "chaos-control-relay",
                    "version": RELAY_VERSION,
                    "phone_connected": state.phone_writer is not None,
                    "bg_display_active": state.bg_display_active,
                    "idle_bg_timeout_s": state.idle_bg_timeout_s,
                },
                send_body=(method != "HEAD"),
            )
            return

        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not hmac.compare_digest(state.secret, token):
            await _send_http_json(writer, 401, "Unauthorized", {"ok": False, "error": "Unauthorized"})
            return

        if path == "/health" and method == "GET":
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "version": RELAY_VERSION,
                "phone_connected": state.phone_writer is not None,
                "phone": state.phone_meta,
                "drive_worker_configured": _drive_credentials() is not None,
                "gemini_configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
            })
            return

        if path == "/rpc" and method == "POST":
            try:
                payload = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            if state.phone_writer is None:
                await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                return
            timeout_s = min(25.0, max(3.0, float(payload.get("timeout_ms", 15000)) / 1000.0))
            result = await send_phone_action(state, payload, timeout_s=timeout_s)
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/batch" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            steps = body.get("steps")
            if not isinstance(steps, list):
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error": "'steps' must be a JSON array."},
                )
                return
            if state.phone_writer is None:
                await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                return
            stop_bg = bool(body.get("stop_bg_on_complete", True))
            cont_err = bool(body.get("continue_on_error", False))
            state.active_runs += 1
            try:
                async with state.task_lock:
                    result = await run_batch_steps(
                        state,
                        steps,
                        stop_bg_on_complete=stop_bg,
                        continue_on_error=cont_err,
                    )
            finally:
                state.active_runs = max(0, state.active_runs - 1)
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/goal" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            goal = str(body.get("goal") or "").strip()
            if not goal:
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error": "'goal' must be a non-empty string."},
                )
                return
            gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
            if not gemini_key:
                await _send_http_json(
                    writer,
                    503,
                    "Unavailable",
                    {"ok": False, "status": "error", "error": "GEMINI_API_KEY is not configured."},
                )
                return
            if state.phone_writer is None:
                await _send_http_json(
                    writer,
                    503,
                    "Unavailable",
                    {"ok": False, "status": "error", "error": PHONE_DISCONNECTED_MSG},
                )
                return
            max_steps = int(body.get("max_steps", 15))
            stop_bg = bool(body.get("stop_bg_on_complete", True))
            state.active_runs += 1
            try:
                async with state.task_lock:
                    result = await run_goal_loop(
                        state,
                        goal=goal,
                        gemini_api_key=gemini_key,
                        max_steps=max_steps,
                        stop_bg_on_complete=stop_bg,
                    )
            finally:
                state.active_runs = max(0, state.active_runs - 1)
            await _send_http_json(writer, 200, "OK", result)
            return

        await _send_http_json(writer, 404, "Not Found", {"ok": False, "error": "Not found"})
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def serve(
    host: str,
    port: int,
    secret: str,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> None:
    state = RelayState(secret)
    ssl_ctx = None
    if tls_cert and tls_key:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ssl_ctx.load_cert_chain(tls_cert, tls_key)

    server = await asyncio.start_server(
        lambda r, w: handle_client(state, r, w),
        host,
        port,
        ssl=ssl_ctx,
    )
    worker_task = asyncio.create_task(drive_task_worker(state))
    watchdog_task = asyncio.create_task(idle_display_watchdog_loop(state))
    try:
        async with server:
            await server.serve_forever()
    finally:
        for bg_task in (watchdog_task, worker_task):
            bg_task.cancel()
            try:
                await bg_task
            except asyncio.CancelledError:
                pass


def main() -> None:
    p = argparse.ArgumentParser(description=f"ChaosControl Cloud Relay (v{VERSION})")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", "10000")))
    p.add_argument("--vault", help="Optional path to chaos-control-pairing-vault.json")
    p.add_argument("--tls-cert", help="Optional PEM cert for direct TLS listener")
    p.add_argument("--tls-key", help="Optional PEM key for direct TLS listener")
    args = p.parse_args()

    secret = os.environ.get("CHAOS_CONTROL_SECRET", "").strip()
    if not secret and args.vault:
        with open(args.vault, encoding="utf-8") as vf:
            secret = str(json.load(vf).get("relay_secret_hex", "")).strip()
    if len(secret) < 32:
        raise SystemExit("CHAOS_CONTROL_SECRET environment variable (>=32 hex chars) is required.")
    asyncio.run(serve(args.host, args.port, secret, args.tls_cert, args.tls_key))


if __name__ == "__main__":
    main()
