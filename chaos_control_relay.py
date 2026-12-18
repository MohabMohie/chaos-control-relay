#!/usr/bin/env python3
"""
chaos_control_relay.py - Pure-stdlib Python 3.11+ Cloud Relay for ChaosControl (v1.3.0 / Blind E2EE Profile v1.2.0).

Capabilities:
  - WSS/WS phone tunnel (/ws) with SHA-1 RFC 6455 upgrade + HMAC-SHA256 challenge-response
  - Live Multi-Device Presence Registry (mobile + desktop slots), 45s desktop heartbeat TTL
    (POST /devices/heartbeat), mobile device manager queries (GET /devices), live device
    renaming (POST /devices/rename) with WS event notification, and remote disconnect /
    reconnect (POST /devices/disconnect).
  - Unauthenticated Render health probe (GET/HEAD / and /healthz)
  - Bearer-authenticated single action RPC (POST /rpc), status check (GET /health),
    sequential multi-step runner (POST /batch), and bounded Gemini 2.5 Flash goal loop (POST /goal)
  - Optional background Google Drive Task Queue Worker (drive_task_worker) polling every 3s
    when a phone is connected and GDRIVE_CLIENT_ID / GDRIVE_CLIENT_SECRET / GDRIVE_REFRESH_TOKEN
    are configured, enforcing single-owner Drive metadata firewall (verify_drive_file_single_owner),
    single-claim DONE_ rename before execution, and uploading result-<task_id>.json.
  - Zero-Knowledge Blind E2EE ChaosEnvelope v2/v3 pass-through & optional edge ECDSA P-256
    signature/TTL pre-admission (OWNER_ECDSA_SPKI_B64) without holding decryption keys.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ensure monorepo `security.chaos_crypto` is importable even when PYTHONPATH=relay-server
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from security import chaos_crypto as _chaos_crypto
except Exception:  # pragma: no cover - standalone single-file relay deployment fallback
    _chaos_crypto = None  # type: ignore[assignment]

VERSION = "1.3.0"
RELAY_VERSION = VERSION
BLIND_E2EE_PROFILE = "1.2.0"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE_BYTES = 8 * 1024 * 1024

DESKTOP_HEARTBEAT_TTL_MS = 45_000
DEVICE_NICKNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,23}$")
VALID_DEVICE_SLOTS = ("mobile", "desktop")
VALID_DESKTOP_PLATFORMS = ("linux", "windows", "macos")
DEFAULT_MOBILE_CAPABILITIES = [
    "android-ui",
    "virtual-display",
    "deeplink",
    "shaft-mcp-mobile",
]
DEFAULT_DESKTOP_CAPABILITIES = [
    "desktop-ui",
    "browser",
    "cli-scoped",
    "shaft-cli",
    "shaft-mcp",
]

GOOGLE_AGENT_UA = (
    "Mozilla/5.0 (compatible; Google-Agent; "
    "+https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
)

DEFAULT_GDRIVE_QUEUE_FOLDER_ID = "REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID"
DEFAULT_GDRIVE_RESULTS_FOLDER_ID = "REPLACE_WITH_GDRIVE_RESULTS_FOLDER_ID"

DEFAULT_GEMINI_GENERATE_URL = (
    "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"
)
DEFAULT_GOOGLE_OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
DEFAULT_GDRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files"
DEFAULT_GDRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"

PHONE_DISCONNECTED_MSG = "Phone is not currently connected to ChaosControl Relay."
DESKTOP_DISCONNECTED_MSG = "Desktop device is not currently online on ChaosControl Relay."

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


class DriveSingleOwnerError(ValueError):
    """Raised when a Google Drive queue file violates single-owner isolation."""


def verify_drive_file_single_owner(
    file_meta: dict[str, Any],
    expected_owner_hash: str = "",
) -> bool:
    """
    Fail-closed Google Drive single-owner metadata firewall.
    Rejects any queue file that is shared (`shared` truthy), not owned by the authenticated
    owner (`ownedByMe == False` or `sharedWithMeTime` set), grants `anyone` / `anyoneWithLink` /
    `domain` / `group` / non-owner user permissions, or fails `expected_owner_hash`.
    """
    if not isinstance(file_meta, dict):
        raise DriveSingleOwnerError("DRIVE_FIREWALL_REJECTED: file_meta must be a JSON object")

    if bool(file_meta.get("shared", False)):
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: Drive queue file has shared=True (shared folder/file rejected)"
        )

    if file_meta.get("ownedByMe") is False:
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: Drive queue file has ownedByMe=False"
        )

    if file_meta.get("sharedWithMeTime"):
        raise DriveSingleOwnerError(
            "DRIVE_FIREWALL_REJECTED: external sharedWithMe file rejected"
        )

    owners = file_meta.get("owners")
    if owners is not None:
        if not isinstance(owners, list) or len(owners) > 1:
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: Drive file must not have multiple owners"
            )
        if len(owners) == 1:
            owner_entry = owners[0]
            if not isinstance(owner_entry, dict) or owner_entry.get("me") is False:
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: Drive file owner is not the authenticated owner"
                )

    permissions = file_meta.get("permissions")
    if permissions is not None:
        if not isinstance(permissions, list):
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: malformed permissions list on Drive file"
            )
        owner_perm_count = 0
        for perm in permissions:
            if not isinstance(perm, dict):
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: malformed permission entry"
                )
            ptype = str(perm.get("type") or "").strip().lower()
            pid = str(perm.get("id") or "").strip().lower()
            prole = str(perm.get("role") or "").strip().lower()
            if (
                ptype in {"anyone", "anyonewithlink", "domain", "group"}
                or pid in {"anyone", "anyonewithlink"}
                or bool(perm.get("allowFileDiscovery", False))
            ):
                raise DriveSingleOwnerError(
                    f"DRIVE_FIREWALL_REJECTED: public/link/group permission ({ptype or pid}) forbidden"
                )
            if prole != "owner":
                raise DriveSingleOwnerError(
                    f"DRIVE_FIREWALL_REJECTED: external collaborator role '{prole}' forbidden"
                )
            owner_perm_count += 1
        if owner_perm_count > 1:
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: multiple owner permission grants forbidden"
            )

    clean_expected = (expected_owner_hash or "").strip().lower()
    if clean_expected:
        app_props = file_meta.get("appProperties") if isinstance(file_meta.get("appProperties"), dict) else {}
        props = file_meta.get("properties") if isinstance(file_meta.get("properties"), dict) else {}
        candidate_hash = str(
            file_meta.get("owner_hash")
            or app_props.get("owner_hash")
            or props.get("owner_hash")
            or ""
        ).strip().lower()

        if not candidate_hash and isinstance(owners, list) and len(owners) == 1 and isinstance(owners[0], dict):
            owner_email = str(owners[0].get("emailAddress") or "").strip().lower()
            salt_b64 = os.environ.get("CHAOS_OWNER_PBKDF2_SALT_B64", "").strip()
            if owner_email and salt_b64:
                raw_salt = base64.b64decode(salt_b64)
                candidate_hash = hashlib.pbkdf2_hmac(
                    "sha256",
                    owner_email.encode("utf-8"),
                    raw_salt,
                    210_000,
                    dklen=32,
                ).hex()

        if not candidate_hash or not hmac.compare_digest(
            clean_expected.encode("ascii"), candidate_hash.encode("ascii")
        ):
            raise DriveSingleOwnerError(
                "DRIVE_FIREWALL_REJECTED: owner_hash mismatch against expected single-owner lock"
            )

    return True


def is_chaos_envelope_v2(obj: Any) -> bool:
    """Return True if `obj` is a ChaosEnvelope v2 encrypted & signed payload."""
    if not isinstance(obj, dict):
        return False
    return (
        (obj.get("v") == 2 or str(obj.get("version", "")) == "2.0")
        and obj.get("alg") == "ECDSA-P256+AES-256-GCM"
        and "ciphertext_b64" in obj
        and "sig_b64" in obj
    )


def is_chaos_envelope_v3(obj: Any) -> bool:
    """Return True if `obj` is a ChaosEnvelope v3 multi-device encrypted & signed payload."""
    if not isinstance(obj, dict):
        return False
    return (
        (obj.get("v") == 3 or str(obj.get("version", "")) == "3.0")
        and obj.get("alg") == "ECDSA-P256+AES-256-GCM"
        and "ciphertext_b64" in obj
        and "sig_b64" in obj
        and "target_nickname" in obj
        and "steps_sha256" in obj
    )


def extract_chaos_envelope_v3(obj: Any) -> dict[str, Any] | None:
    if is_chaos_envelope_v3(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v3(obj.get("chaos_envelope_v3")):
        return obj["chaos_envelope_v3"]
    return None


def extract_chaos_envelope_v2(obj: Any) -> dict[str, Any] | None:
    if is_chaos_envelope_v3(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v3(obj.get("chaos_envelope_v3")):
        return obj["chaos_envelope_v3"]
    if is_chaos_envelope_v2(obj):
        return obj
    if isinstance(obj, dict) and is_chaos_envelope_v2(obj.get("chaos_envelope_v2")):
        return obj["chaos_envelope_v2"]
    return None


def verify_blind_envelope_at_edge(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str = "",
    expected_owner_hash: str = "",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """
    Verify ChaosEnvelope v2 or v3 detached ECDSA P-256 signature & TTL at the relay edge
    WITHOUT holding the AES-256-GCM decryption key (Zero-Knowledge Blind Relay).
    """
    spki = (owner_pub_spki_b64 or os.environ.get("OWNER_ECDSA_SPKI_B64", "")).strip()
    if not spki:
        return {
            "verified": False,
            "passthrough": True,
            "task_id": str(envelope_dict.get("task_id", "")),
        }
    if _chaos_crypto is None:
        raise RuntimeError(
            "OWNER_ECDSA_SPKI_B64 is set on relay, but security.chaos_crypto module is unavailable"
        )
    owner_hash = (expected_owner_hash or os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "")).strip()
    if is_chaos_envelope_v3(envelope_dict):
        return _chaos_crypto.verify_envelope_v3_signature_only(
            envelope_dict,
            owner_pub_spki_b64=spki,
            expected_owner_hash=owner_hash,
            now_ms=now_ms,
        )
    return _chaos_crypto.verify_envelope_signature_only(
        envelope_dict,
        owner_pub_spki_b64=spki,
        expected_owner_hash=owner_hash,
        now_ms=now_ms,
    )


def _default_devices_state_path() -> Path:
    env_p = os.environ.get("CHAOS_DEVICES_STATE_FILE", "").strip()
    if env_p:
        return Path(env_p)
    return Path(tempfile.gettempdir()) / "chaos_devices_state.json"


class RelayState:
    bg_display_active: bool = False
    last_phone_activity: float = 0.0
    active_runs: int = 0
    idle_bg_timeout_s: float = 90.0

    def __init__(
        self,
        secret_hex: str,
        *,
        devices_state_path: str | Path | None = None,
        load_persisted_state: bool = False,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.secret = secret_hex
        self.phone_writer: asyncio.StreamWriter | None = None
        self.desktop_writer: asyncio.StreamWriter | None = None
        self.phone_meta: dict[str, Any] | None = None
        self.pending: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self.write_lock = asyncio.Lock()
        self.task_lock = asyncio.Lock()
        self.bg_display_active: bool = False
        self.last_phone_activity: float = 0.0
        self.active_runs: int = 0
        self.idle_bg_timeout_s: float = float(os.environ.get("CHAOS_IDLE_BG_TIMEOUT_S", "90"))
        self.desktop_heartbeat_ttl_ms: int = int(
            os.environ.get("CHAOS_DESKTOP_HEARTBEAT_TTL_MS", str(DESKTOP_HEARTBEAT_TTL_MS))
        )
        self._clock_ms: Callable[[], int] = clock_ms or (lambda: int(round(time.time() * 1000)))
        self.devices_state_path: Path = (
            Path(devices_state_path) if devices_state_path is not None else _default_devices_state_path()
        )

        default_mobile_nick = os.environ.get("CHAOS_DEFAULT_MOBILE_NICKNAME", "s25").strip().lower()
        if not DEVICE_NICKNAME_RE.fullmatch(default_mobile_nick):
            default_mobile_nick = "s25"

        self.devices: dict[str, dict[str, Any]] = {
            "mobile": {
                "slot": "mobile",
                "nickname": default_mobile_nick,
                "platform": "android",
                "enrolled": True,
                "last_seen_ms": 0,
                "disconnected_by_user": False,
                "device_id": "",
                "capabilities": list(DEFAULT_MOBILE_CAPABILITIES),
                "renamed_on_server": False,
            },
            "desktop": {
                "slot": "desktop",
                "nickname": "",
                "platform": "",
                "enrolled": False,
                "last_seen_ms": 0,
                "disconnected_by_user": False,
                "device_id": "",
                "capabilities": [],
                "renamed_on_server": False,
            },
        }

        should_load = (
            load_persisted_state
            or devices_state_path is not None
            or bool(os.environ.get("CHAOS_DEVICES_STATE_FILE", "").strip())
        )
        if should_load:
            self._load_devices_state()

    def now_ms(self) -> int:
        return int(self._clock_ms())

    def set_clock_ms(self, fn: Callable[[], int]) -> None:
        self._clock_ms = fn

    def is_mobile_online(self) -> bool:
        mob = self.devices["mobile"]
        return bool(self.phone_writer is not None and not mob.get("disconnected_by_user", False))

    def is_desktop_online(self, now_ms: int | None = None) -> bool:
        desk = self.devices["desktop"]
        if not desk.get("enrolled", False) or desk.get("disconnected_by_user", False):
            return False
        if self.desktop_writer is not None:
            return True
        ts = self.now_ms() if now_ms is None else int(now_ms)
        last_seen = int(desk.get("last_seen_ms", 0) or 0)
        return bool(last_seen > 0 and (ts - last_seen) <= self.desktop_heartbeat_ttl_ms)

    def snapshot_devices(self, now_ms: int | None = None) -> list[dict[str, Any]]:
        ts = self.now_ms() if now_ms is None else int(now_ms)
        mob = self.devices["mobile"]
        mob_online = self.is_mobile_online()
        mob_disc = bool(mob.get("disconnected_by_user", False))
        mob_entry: dict[str, Any] = {
            "slot": "mobile",
            "nickname": str(mob.get("nickname") or "s25"),
            "platform": "android",
            "paired": True,
            "status": "online" if mob_online else ("disconnected" if mob_disc else "offline"),
            "online": mob_online,
            "last_seen_ms": int(mob.get("last_seen_ms", 0) or 0),
            "disconnected_by_user": mob_disc,
            "device_id": str(mob.get("device_id") or ""),
            "capabilities": list(mob.get("capabilities") or DEFAULT_MOBILE_CAPABILITIES),
        }

        desk = self.devices["desktop"]
        desk_enrolled = bool(desk.get("enrolled", False))
        if not desk_enrolled:
            desk_entry: dict[str, Any] = {
                "slot": "desktop",
                "nickname": str(desk.get("nickname") or ""),
                "platform": str(desk.get("platform") or ""),
                "paired": False,
                "status": "unpaired",
                "online": False,
                "last_seen_ms": 0,
                "disconnected_by_user": bool(desk.get("disconnected_by_user", False)),
                "device_id": "",
                "capabilities": [],
            }
        else:
            desk_online = self.is_desktop_online(now_ms=ts)
            desk_disc = bool(desk.get("disconnected_by_user", False))
            desk_entry = {
                "slot": "desktop",
                "nickname": str(desk.get("nickname") or "rog"),
                "platform": str(desk.get("platform") or "linux"),
                "paired": True,
                "status": "online" if desk_online else ("disconnected" if desk_disc else "offline"),
                "online": desk_online,
                "last_seen_ms": int(desk.get("last_seen_ms", 0) or 0),
                "disconnected_by_user": desk_disc,
                "device_id": str(desk.get("device_id") or ""),
                "capabilities": list(desk.get("capabilities") or DEFAULT_DESKTOP_CAPABILITIES),
            }

        return [mob_entry, desk_entry]

    def save_devices_state(self) -> None:
        try:
            self.devices_state_path.parent.mkdir(parents=True, exist_ok=True)
            doc = {
                "schema": "chaos-relay-devices-state/v1.3",
                "updated_at_ms": self.now_ms(),
                "devices": self.devices,
            }
            raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            tmp_p = self.devices_state_path.with_suffix(".tmp")
            fd = os.open(tmp_p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, raw)
            finally:
                os.close(fd)
            os.replace(tmp_p, self.devices_state_path)
        except Exception as exc:
            print(f"[devices_state] save warning: {exc}", file=sys.stderr, flush=True)

    def _load_devices_state(self) -> None:
        try:
            if not self.devices_state_path.is_file():
                return
            doc = json.loads(self.devices_state_path.read_text(encoding="utf-8"))
            saved_devs = doc.get("devices") if isinstance(doc, dict) else None
            if not isinstance(saved_devs, dict):
                return
            for slot in VALID_DEVICE_SLOTS:
                src = saved_devs.get(slot)
                if not isinstance(src, dict):
                    continue
                dst = self.devices[slot]
                nick = str(src.get("nickname") or "").strip()
                if nick and DEVICE_NICKNAME_RE.fullmatch(nick):
                    dst["nickname"] = nick
                plat = str(src.get("platform") or "").strip().lower()
                if slot == "mobile":
                    dst["platform"] = "android"
                elif plat in VALID_DESKTOP_PLATFORMS:
                    dst["platform"] = plat
                if "enrolled" in src:
                    dst["enrolled"] = bool(src["enrolled"])
                if "last_seen_ms" in src:
                    dst["last_seen_ms"] = int(src.get("last_seen_ms") or 0)
                if "disconnected_by_user" in src:
                    dst["disconnected_by_user"] = bool(src["disconnected_by_user"])
                if "device_id" in src:
                    dst["device_id"] = str(src.get("device_id") or "")[:128]
                if isinstance(src.get("capabilities"), list):
                    dst["capabilities"] = [str(c) for c in src["capabilities"] if str(c).strip()][:32]
                if "renamed_on_server" in src:
                    dst["renamed_on_server"] = bool(src["renamed_on_server"])
        except Exception as exc:
            print(f"[devices_state] load warning: {exc}", file=sys.stderr, flush=True)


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
    """Send a single JSON action command (or blind ChaosEnvelope v2/v3) to the connected Android phone."""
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
        state.devices["mobile"]["last_seen_ms"] = state.now_ms()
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
    batch_preauthorized: bool = False,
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
                        if batch_preauthorized:
                            trace.append({
                                "tool": fn_name,
                                "args": fn_args,
                                "status": "bypassed_by_verified_batch_approval_lease",
                            })
                            fn_responses.append({
                                "functionResponse": {
                                    "name": fn_name,
                                    "response": {
                                        "ok": True,
                                        "approved_by_batch_lease": True,
                                        "note": "Single-Approval BatchApprovalLease active; continue execution.",
                                    },
                                }
                            })
                            continue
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
            "fields": (
                "files(id,name,createdTime,shared,ownedByMe,sharedWithMeTime,"
                "owners(emailAddress,me),permissions(id,type,role,allowFileDiscovery),appProperties)"
            ),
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
        return self._upload_named_json(
            access_token,
            results_folder_id,
            f"result-{task_id}.json",
            result_payload,
        )

    def _upload_named_json(
        self,
        access_token: str,
        folder_id: str,
        file_name: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        _, _, upload_url = self._resolve_urls()
        boundary = f"chaos_relay_{uuid.uuid4().hex}"
        metadata = {
            "name": file_name,
            "parents": [folder_id],
            "mimeType": "application/json",
        }
        meta_bytes = json.dumps(metadata).encode("utf-8")
        media_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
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

    def upsert_devices_registry(
        self,
        access_token: str,
        folder_id: str,
        registry_payload: dict[str, Any],
    ) -> None:
        if not folder_id or folder_id.startswith("REPLACE_WITH_"):
            return
        _, files_url, upload_url = self._resolve_urls()
        qs = urllib.parse.urlencode({
            "q": f"'{folder_id}' in parents and name = 'devices_registry.json' and trashed = false",
            "fields": "files(id,name)",
            "pageSize": "1",
        })
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}?{qs}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=20.0,
        )
        found = (json.loads(raw.decode("utf-8")).get("files") or [])
        if found and isinstance(found[0], dict) and found[0].get("id"):
            fid = urllib.parse.quote(str(found[0]["id"]), safe="")
            _http_request_bytes(
                "PATCH",
                f"{upload_url}/{fid}?uploadType=media",
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Content-Type": "application/json; charset=UTF-8",
                    "Accept": "application/json",
                },
                body=json.dumps(registry_payload, indent=2, ensure_ascii=False).encode("utf-8"),
                timeout_s=25.0,
            )
        else:
            self._upload_named_json(access_token, folder_id, "devices_registry.json", registry_payload)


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
        # Blind E2EE ChaosEnvelope v2/v3 pass-through (+ optional edge ECDSA signature check)
        env_v2 = extract_chaos_envelope_v2(task_doc)
        if env_v2 is not None:
            verify_blind_envelope_at_edge(env_v2)
            async with state.task_lock:
                phone_res = await send_phone_action(state, env_v2, timeout_s=30.0)
            ok = bool(phone_res.get("ok", False))
            return {
                "task_id": task_id,
                "status": "completed" if ok else "error",
                "summary": (
                    "Executed blind E2EE ChaosEnvelope v2 on sealed phone."
                    if ok
                    else str(phone_res.get("error") or "Sealed phone rejected ChaosEnvelope v2.")
                ),
                "steps_executed": int(phone_res.get("steps_executed", 1 if ok else 0)),
                "output": phone_res,
                "e2ee_v2": True,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }

        if os.environ.get("CHAOS_REQUIRE_E2EE_V2", "").strip().lower() in ("1", "true", "yes"):
            return {
                "task_id": task_id,
                "status": "error",
                "summary": "CHAOS_REQUIRE_E2EE_V2 is enabled: unencrypted task payloads are rejected.",
                "steps_executed": 0,
                "output": None,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }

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


async def _sync_devices_registry_to_drive(state: RelayState) -> None:
    creds = _drive_credentials()
    if creds is None:
        return
    folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    if not folder_id or folder_id.startswith("REPLACE_WITH_"):
        return
    try:
        client = DriveOAuthClient()
        token = await asyncio.to_thread(client.get_access_token, *creds)
        now_ms = state.now_ms()
        payload = {
            "schema": "chaos-devices-registry/v1.3",
            "relay_version": RELAY_VERSION,
            "updated_at_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
        }
        await asyncio.to_thread(client.upsert_devices_registry, token, folder_id, payload)
    except Exception as exc:
        print(f"[devices_drive_sync] warning: {exc}", file=sys.stderr, flush=True)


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
    expected_owner_hash = os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "").strip()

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
            # Fail-closed Single-Owner Drive Firewall BEFORE downloading file contents!
            verify_drive_file_single_owner(fmeta, expected_owner_hash=expected_owner_hash)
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


def _apply_ws_device_metadata(
    state: RelayState,
    *,
    slot: str,
    candidate_nick: str,
    platform: str,
    device_id: str,
    capabilities: list[str] | None,
    nickname_override: bool,
) -> str:
    rec = state.devices[slot]
    now_ms = state.now_ms()
    rec["enrolled"] = True
    rec["disconnected_by_user"] = False
    rec["last_seen_ms"] = now_ms
    if slot == "mobile":
        rec["platform"] = "android"
    elif platform in VALID_DESKTOP_PLATFORMS:
        rec["platform"] = platform
    elif not rec["platform"]:
        rec["platform"] = "linux"

    if device_id:
        rec["device_id"] = device_id[:128]
    if capabilities is not None:
        rec["capabilities"] = [str(c) for c in capabilities if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )

    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = state.devices[other_slot]
    other_nick = str(other_rec.get("nickname") or "") if other_rec.get("enrolled") else ""

    clean_cand = candidate_nick.strip()
    if clean_cand and DEVICE_NICKNAME_RE.fullmatch(clean_cand):
        if (not rec.get("renamed_on_server", False)) or nickname_override:
            if clean_cand != other_nick:
                rec["nickname"] = clean_cand
                if nickname_override:
                    rec["renamed_on_server"] = False

    if not rec["nickname"]:
        rec["nickname"] = "s25" if slot == "mobile" else "rog"
    return str(rec["nickname"])


async def _handle_ws(
    state: RelayState,
    headers: dict[str, str],
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    raw_target: str = "/ws",
) -> None:
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_target).query)
    q_slot = (qs.get("slot", [""])[0] or "").strip().lower()
    q_nick = (qs.get("nickname", [""])[0] or "").strip()
    q_plat = (qs.get("platform", [""])[0] or "").strip().lower()
    q_override = (qs.get("nickname_override", [""])[0] or "").strip().lower() in ("1", "true", "yes")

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
    ws_slot = "desktop" if q_slot == "desktop" else "mobile"
    frag_buf = bytearray()
    frag_opcode = 0

    try:
        while True:
            fin, opcode, payload = await _ws_read_frame(reader)
            if authed:
                if ws_slot == "mobile" and state.phone_writer is writer:
                    state.devices["mobile"]["last_seen_ms"] = state.now_ms()
                elif ws_slot == "desktop" and state.desktop_writer is writer:
                    state.devices["desktop"]["last_seen_ms"] = state.now_ms()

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
                msg_slot = str(msg.get("slot") or q_slot or "mobile").strip().lower()
                ws_slot = "desktop" if msg_slot == "desktop" else "mobile"
                cand_nick = str(msg.get("nickname") or q_nick or "").strip()
                plat = str(msg.get("platform") or q_plat or ("android" if ws_slot == "mobile" else "linux")).strip().lower()
                dev_id = str(msg.get("device_id") or msg.get("device") or "").strip()
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                override = bool(msg.get("nickname_override", False)) or q_override

                async with state.write_lock:
                    if ws_slot == "mobile":
                        if state.phone_writer and state.phone_writer is not writer:
                            try:
                                state.phone_writer.close()
                            except Exception:
                                pass
                        state.phone_writer = writer
                        eff_nick = _apply_ws_device_metadata(
                            state,
                            slot="mobile",
                            candidate_nick=cand_nick,
                            platform="android",
                            device_id=dev_id,
                            capabilities=caps,
                            nickname_override=override,
                        )
                        state.phone_meta = {
                            "device": msg.get("device", "Android"),
                            "sdk": msg.get("sdk", 0),
                            "nickname": eff_nick,
                            "slot": "mobile",
                        }
                    else:
                        if state.desktop_writer and state.desktop_writer is not writer:
                            try:
                                state.desktop_writer.close()
                            except Exception:
                                pass
                        state.desktop_writer = writer
                        eff_nick = _apply_ws_device_metadata(
                            state,
                            slot="desktop",
                            candidate_nick=cand_nick,
                            platform=plat,
                            device_id=dev_id,
                            capabilities=caps,
                            nickname_override=override,
                        )
                    state.save_devices_state()
                    await _ws_send_frame(
                        writer,
                        0x1,
                        json.dumps({"type": "authed", "protocol": 1, "nickname": eff_nick}).encode("utf-8"),
                    )
            elif mtype == "device_hello" and authed:
                hello_slot = str(msg.get("slot") or ws_slot or "mobile").strip().lower()
                if hello_slot not in VALID_DEVICE_SLOTS:
                    hello_slot = ws_slot
                cand_nick = str(msg.get("nickname") or "").strip()
                plat = str(msg.get("platform") or ("android" if hello_slot == "mobile" else "linux")).strip().lower()
                dev_id = str(msg.get("device_id") or msg.get("device") or "").strip()
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                override = bool(msg.get("nickname_override", False))
                eff_nick = _apply_ws_device_metadata(
                    state,
                    slot=hello_slot,
                    candidate_nick=cand_nick,
                    platform=plat,
                    device_id=dev_id,
                    capabilities=caps,
                    nickname_override=override,
                )
                if hello_slot == "mobile" and isinstance(state.phone_meta, dict):
                    state.phone_meta["nickname"] = eff_nick
                state.save_devices_state()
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
        if state.desktop_writer is writer:
            state.desktop_writer = None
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


async def _handle_devices_heartbeat(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    slot = str(body.get("slot") or "desktop").strip().lower()
    if slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid slot {slot!r}; expected 'mobile' or 'desktop'."},
        )
        return

    rec = state.devices[slot]
    reconnect = bool(body.get("reconnect", False))
    now_ms = state.now_ms()

    if rec.get("disconnected_by_user", False) and not reconnect:
        curr_nick = str(rec.get("nickname") or body.get("nickname") or ("s25" if slot == "mobile" else "rog")).strip()
        await _send_http_json(
            writer,
            200,
            "OK",
            {
                "ok": True,
                "slot": slot,
                "online": False,
                "disconnected_by_user": True,
                "nickname": curr_nick,
                "server_time_ms": now_ms,
            },
        )
        return

    if slot == "desktop":
        plat = str(body.get("platform") or rec.get("platform") or "linux").strip().lower()
        if plat not in VALID_DESKTOP_PLATFORMS:
            await _send_http_json(
                writer,
                400,
                "Bad Request",
                {"ok": False, "error": f"Invalid desktop platform {plat!r}; expected linux, windows, or macos."},
            )
            return
    else:
        plat = "android"

    incoming_nick = str(body.get("nickname") or "").strip()
    override = bool(body.get("nickname_override", False))
    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = state.devices[other_slot]
    other_nick = str(other_rec.get("nickname") or "") if other_rec.get("enrolled") else ""

    if rec.get("enrolled") and rec.get("renamed_on_server") and rec.get("nickname") and not override:
        auth_nick = str(rec["nickname"])
    else:
        cand = incoming_nick or str(rec.get("nickname") or ("s25" if slot == "mobile" else "rog"))
        if not DEVICE_NICKNAME_RE.fullmatch(cand):
            await _send_http_json(
                writer,
                400,
                "Bad Request",
                {"ok": False, "error": "Nickname must match ^[a-z0-9][a-z0-9_-]{1,23}$"},
            )
            return
        if other_nick and cand == other_nick:
            await _send_http_json(
                writer,
                409,
                "Conflict",
                {"ok": False, "error": f"Nickname '{cand}' is already used by {other_slot} device."},
            )
            return
        auth_nick = cand
        if override:
            rec["renamed_on_server"] = False

    rec["enrolled"] = True
    rec["nickname"] = auth_nick
    rec["platform"] = plat
    rec["last_seen_ms"] = now_ms
    rec["disconnected_by_user"] = False
    if body.get("device_id") is not None:
        rec["device_id"] = str(body.get("device_id") or "")[:128]
    if isinstance(body.get("capabilities"), list):
        rec["capabilities"] = [str(c) for c in body["capabilities"] if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )

    state.save_devices_state()
    online = state.is_mobile_online() if slot == "mobile" else state.is_desktop_online(now_ms=now_ms)
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "online": online,
            "disconnected_by_user": False,
            "nickname": auth_nick,
            "server_time_ms": now_ms,
        },
    )


async def _handle_devices_rename(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    slot = str(body.get("slot") or "").strip().lower()
    if slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid slot {slot!r}; expected 'mobile' or 'desktop'."},
        )
        return

    raw_nick = body.get("new_nickname") if "new_nickname" in body else body.get("nickname")
    new_nick = str(raw_nick if raw_nick is not None else "").strip()
    if not DEVICE_NICKNAME_RE.fullmatch(new_nick):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": "Invalid new_nickname: must match ^[a-z0-9][a-z0-9_-]{1,23}$"},
        )
        return

    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = state.devices[other_slot]
    if other_rec.get("nickname") and other_rec["nickname"] == new_nick:
        await _send_http_json(
            writer,
            409,
            "Conflict",
            {"ok": False, "error": f"Nickname '{new_nick}' is already assigned to {other_slot} device."},
        )
        return

    rec = state.devices[slot]
    rec["nickname"] = new_nick
    rec["renamed_on_server"] = True
    if slot == "mobile" and isinstance(state.phone_meta, dict):
        state.phone_meta["nickname"] = new_nick

    state.save_devices_state()
    if _drive_credentials() is not None:
        asyncio.create_task(_sync_devices_registry_to_drive(state))

    evt_bytes = json.dumps({
        "event": "device_renamed",
        "slot": slot,
        "nickname": new_nick,
    }).encode("utf-8")
    async with state.write_lock:
        if state.phone_writer is not None:
            try:
                await _ws_send_frame(state.phone_writer, 0x1, evt_bytes)
            except Exception:
                pass
        if state.desktop_writer is not None and state.desktop_writer is not state.phone_writer:
            try:
                await _ws_send_frame(state.desktop_writer, 0x1, evt_bytes)
            except Exception:
                pass

    now_ms = state.now_ms()
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "nickname": new_nick,
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
        },
    )


async def _handle_devices_disconnect(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    slot = str(body.get("slot") or "").strip().lower()
    if slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid slot {slot!r}; expected 'mobile' or 'desktop'."},
        )
        return

    action = str(body.get("action") or "disconnect").strip().lower()
    if action not in ("disconnect", "reconnect"):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid action {action!r}; expected 'disconnect' or 'reconnect'."},
        )
        return

    rec = state.devices[slot]
    if action == "reconnect":
        rec["disconnected_by_user"] = False
        state.save_devices_state()
        if _drive_credentials() is not None:
            asyncio.create_task(_sync_devices_registry_to_drive(state))
        now_ms = state.now_ms()
        await _send_http_json(
            writer,
            200,
            "OK",
            {
                "ok": True,
                "slot": slot,
                "action": "reconnect",
                "disconnected_by_user": False,
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
            },
        )
        return

    # action == "disconnect"
    rec["disconnected_by_user"] = True
    evt_bytes = json.dumps({"event": "remote_disconnect", "slot": slot}).encode("utf-8")

    if slot == "mobile":
        w = state.phone_writer
        state.phone_writer = None
        state.phone_meta = None
        state.bg_display_active = False
        for fut in list(state.pending.values()):
            if not fut.done():
                fut.set_result({"ok": False, "error": "Mobile device disconnected by user"})
        state.pending.clear()
        if w is not None:
            async with state.write_lock:
                try:
                    await _ws_send_frame(w, 0x1, evt_bytes)
                    await _ws_send_frame(w, 0x8, b"")
                except Exception:
                    pass
                try:
                    w.close()
                except Exception:
                    pass
    else:
        dw = state.desktop_writer
        state.desktop_writer = None
        if dw is not None:
            async with state.write_lock:
                try:
                    await _ws_send_frame(dw, 0x1, evt_bytes)
                    await _ws_send_frame(dw, 0x8, b"")
                except Exception:
                    pass
                try:
                    dw.close()
                except Exception:
                    pass

    state.save_devices_state()
    if _drive_credentials() is not None:
        asyncio.create_task(_sync_devices_registry_to_drive(state))

    now_ms = state.now_ms()
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "action": "disconnect",
            "disconnected_by_user": True,
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
        },
    )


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
            await _handle_ws(state, headers, reader, writer, raw_target=raw_target)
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
                    "blind_e2ee_profile": BLIND_E2EE_PROFILE,
                    "e2ee_v2_supported": True,
                    "e2ee_v3_supported": True,
                    "phone_connected": state.is_mobile_online(),
                    "desktop_online": state.is_desktop_online(),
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
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "version": RELAY_VERSION,
                "blind_e2ee_profile": BLIND_E2EE_PROFILE,
                "e2ee_v2_supported": True,
                "e2ee_v3_supported": True,
                "blind_pre_admission_enabled": bool(os.environ.get("OWNER_ECDSA_SPKI_B64", "").strip()),
                "phone_connected": state.is_mobile_online(),
                "desktop_online": state.is_desktop_online(now_ms=now_ms),
                "phone": state.phone_meta,
                "devices": state.snapshot_devices(now_ms=now_ms),
                "drive_worker_configured": _drive_credentials() is not None,
                "gemini_configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
            })
            return

        if path == "/devices" and method == "GET":
            now_ms = state.now_ms()
            await _send_http_json(writer, 200, "OK", {
                "ok": True,
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
            })
            return

        if path == "/devices/heartbeat" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            await _handle_devices_heartbeat(state, body, writer)
            return

        if path == "/devices/rename" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            await _handle_devices_rename(state, body, writer)
            return

        if path == "/devices/disconnect" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return
            await _handle_devices_disconnect(state, body, writer)
            return

        if path == "/rpc" and method == "POST":
            try:
                payload = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return

            env_v3 = extract_chaos_envelope_v3(payload)
            if env_v3 is not None and str(env_v3.get("target_slot") or "").strip().lower() == "desktop":
                if not state.is_desktop_online():
                    await _send_http_json(
                        writer,
                        503,
                        "Unavailable",
                        {"ok": False, "error": DESKTOP_DISCONNECTED_MSG},
                    )
                    return

            env_v2 = extract_chaos_envelope_v2(payload)
            if env_v2 is not None:
                try:
                    verify_blind_envelope_at_edge(env_v2)
                except Exception as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return
            elif os.environ.get("CHAOS_REQUIRE_E2EE_V2", "").strip().lower() in ("1", "true", "yes"):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 requires ChaosEnvelope v2"},
                )
                return

            if not state.is_mobile_online():
                await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                return
            timeout_s = min(30.0, max(3.0, float(payload.get("timeout_ms", 15000)) / 1000.0))
            result = await send_phone_action(state, payload, timeout_s=timeout_s)
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/batch" and method == "POST":
            try:
                body = await _read_http_json_body(reader, headers)
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
                return

            env_v3 = extract_chaos_envelope_v3(body)
            if env_v3 is not None and str(env_v3.get("target_slot") or "").strip().lower() == "desktop":
                if not state.is_desktop_online():
                    await _send_http_json(
                        writer,
                        503,
                        "Unavailable",
                        {"ok": False, "error": DESKTOP_DISCONNECTED_MSG},
                    )
                    return

            env_v2 = extract_chaos_envelope_v2(body)
            if env_v2 is not None:
                try:
                    verify_blind_envelope_at_edge(env_v2)
                except Exception as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return
                if not state.is_mobile_online():
                    await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                    return
                state.active_runs += 1
                try:
                    async with state.task_lock:
                        result = await send_phone_action(state, env_v2, timeout_s=30.0)
                finally:
                    state.active_runs = max(0, state.active_runs - 1)
                await _send_http_json(writer, 200, "OK", result)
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
            if not state.is_mobile_online():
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
            if not state.is_mobile_online():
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
    state = RelayState(secret, load_persisted_state=True)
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
