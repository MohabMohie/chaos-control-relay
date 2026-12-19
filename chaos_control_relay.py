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
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import signal
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import weakref
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

# Ensure monorepo `security.chaos_crypto` is importable even when PYTHONPATH=relay-server
_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    from core import campaign_runner as _campaign_runner
    from security import chaos_crypto as _chaos_crypto
except Exception:  # pragma: no cover - standalone single-file relay deployment fallback
    _campaign_runner = None  # type: ignore[assignment]
    _chaos_crypto = None  # type: ignore[assignment]

VERSION = "1.3.0"
RELAY_VERSION = VERSION
BLIND_E2EE_PROFILE = "1.2.0"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_MESSAGE_BYTES = 8 * 1024 * 1024
MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_HTTP_HEADERS = 128
MAX_HTTP_HEADER_BYTES = 16 * 1024
MAX_PREAUTH_WS_FRAME_BYTES = 4096
WS_AUTH_TIMEOUT_S = 15.0
MAX_REJECTED_DRIVE_IDS = 512
MIN_SCROLL_SWIPE_DIST_PX = 120.0
MIN_SCROLL_SWIPE_DURATION_MS = 180
_FORBIDDEN_PAYLOAD_KEYS: frozenset[str] = frozenset({
    "shell",
    "exec",
    "sh",
    "bash",
    "raw_cmd",
    "su",
    "command_line",
})
_TASK_ID_SANITIZE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
WS_SEND_TIMEOUT_S = 5.0
MAX_BLIND_BATCH_TIMEOUT_S = 60.0
_ACTION_CONTAINER_KEYS: frozenset[str] = frozenset({"steps", "item_groups", "waves"})
_DIRECT_ENVELOPE_DISALLOWED_KEYS: frozenset[str] = (
    frozenset({"cmd", "goal"}) | _ACTION_CONTAINER_KEYS | _FORBIDDEN_PAYLOAD_KEYS
)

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
                try:
                    raw_salt = base64.b64decode(salt_b64, validate=True)
                except ValueError as exc:
                    raise DriveSingleOwnerError(
                        "DRIVE_FIREWALL_REJECTED: invalid CHAOS_OWNER_PBKDF2_SALT_B64"
                    ) from exc
                candidate_hash = hashlib.pbkdf2_hmac(
                    "sha256",
                    owner_email.encode("utf-8"),
                    raw_salt,
                    210_000,
                    dklen=32,
                ).hex()

        if not candidate_hash or not _safe_digest_equal(clean_expected, candidate_hash):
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


def _resolve_envelope_target_slot(env: dict[str, Any]) -> str:
    if is_chaos_envelope_v3(env):
        raw_slot = env.get("target_slot")
        if raw_slot is None:
            return "mobile"
        if not isinstance(raw_slot, str):
            raise ValueError("ENVELOPE_MALFORMED: invalid target_slot")
        slot = raw_slot.strip().lower()
        if slot not in VALID_DEVICE_SLOTS:
            raise ValueError("ENVELOPE_MALFORMED: invalid target_slot")
        return slot
    return "mobile"


_ENVELOPE_ALG = "ECDSA-P256+AES-256-GCM"
_ENVELOPE_V2_VERSION = "2.0"
_ENVELOPE_V3_VERSION = "3.0"
_SIG_DOMAIN_PREFIX_V2 = b"ChaosEnvelope-v2-SIG\x00"
_SIG_DOMAIN_PREFIX_V3 = b"ChaosEnvelope-v3-SIG\x00"
_MAX_ENVELOPE_TTL_MS = 300_000
_MAX_CAMPAIGN_LEASE_TTL_MS = 900_000
_MAX_FUTURE_SKEW_MS = 30_000
_MAX_CIPHERTEXT_B64_LEN = MAX_MESSAGE_BYTES * 4 // 3 + 4
_REQUIRED_CAMPAIGN_LEASE_KEYS: tuple[str, ...] = (
    "campaign_id",
    "plan_digest_sha256",
    "steps_sha256",
    "issued_at_ms",
    "expires_at_ms",
    "wave_index",
    "max_waves",
    "max_approval_budget",
    "approvals_consumed",
    "mid_run_approval_policy",
    "post_run_approval_policy",
    "unexpected_policy",
)
_VALID_CAMPAIGN_PHASES: frozenset[str] = frozenset({
    "INVESTIGATE",
    "APPROVE_ONCE",
    "EXECUTE_SILENTLY",
    "REPORT_ALL",
})

# Standard NIST P-256 (secp256r1) curve parameters & RFC 5480 SPKI prefix (verify-only)
_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _p256_is_on_curve(pt: tuple[int, int] | None) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_jac_double(X1: int, Y1: int, Z1: int) -> tuple[int, int, int]:
    if Z1 == 0 or Y1 == 0:
        return (1, 1, 0)
    P = _P256_P
    Z2 = (Z1 * Z1) % P
    M = (3 * (X1 - Z2) * (X1 + Z2)) % P
    Y2 = (Y1 * Y1) % P
    S = (4 * X1 * Y2) % P
    X3 = (M * M - 2 * S) % P
    Y4 = (Y2 * Y2) % P
    Y3 = (M * (S - X3) - 8 * Y4) % P
    Z3 = (2 * Y1 * Z1) % P
    return (X3, Y3, Z3)


def _p256_jac_add(
    X1: int, Y1: int, Z1: int, X2: int, Y2: int, Z2: int
) -> tuple[int, int, int]:
    if Z1 == 0:
        return (X2, Y2, Z2)
    if Z2 == 0:
        return (X1, Y1, Z1)
    P = _P256_P
    Z1Z1 = (Z1 * Z1) % P
    Z2Z2 = (Z2 * Z2) % P
    U1 = (X1 * Z2Z2) % P
    U2 = (X2 * Z1Z1) % P
    S1 = (Y1 * Z2 * Z2Z2) % P
    S2 = (Y2 * Z1 * Z1Z1) % P
    if U1 == U2:
        if S1 != S2:
            return (1, 1, 0)
        return _p256_jac_double(X1, Y1, Z1)
    H = (U2 - U1) % P
    R = (S2 - S1) % P
    H2 = (H * H) % P
    H3 = (H * H2) % P
    U1H2 = (U1 * H2) % P
    X3 = (R * R - H3 - 2 * U1H2) % P
    Y3 = (R * (U1H2 - X3) - S1 * H3) % P
    Z3 = (H * Z1 * Z2) % P
    return (X3, Y3, Z3)


def _p256_scalar_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _P256_N
    if k == 0:
        return None
    Rx, Ry, Rz = 1, 1, 0
    Qx, Qy, Qz = pt[0], pt[1], 1
    for bit in range(k.bit_length() - 1, -1, -1):
        Rx, Ry, Rz = _p256_jac_double(Rx, Ry, Rz)
        if (k >> bit) & 1:
            Rx, Ry, Rz = _p256_jac_add(Rx, Ry, Rz, Qx, Qy, Qz)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _p256_add_affine(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    Rx, Ry, Rz = _p256_jac_add(p1[0], p1[1], 1, p2[0], p2[1], 1)
    if Rz == 0:
        return None
    invZ = pow(Rz, -1, _P256_P)
    invZ2 = (invZ * invZ) % _P256_P
    invZ3 = (invZ2 * invZ) % _P256_P
    return ((Rx * invZ2) % _P256_P, (Ry * invZ3) % _P256_P)


def _asn1_read_tlv(buf: bytes, idx: int = 0) -> tuple[int, bytes, int]:
    if idx + 2 > len(buf):
        raise ValueError("ASN1_PARSE_ERROR: truncated DER TLV header")
    tag = buf[idx]
    b1 = buf[idx + 1]
    pos = idx + 2
    if b1 < 0x80:
        length = b1
    else:
        nbytes = b1 & 0x7F
        if nbytes == 0 or nbytes > 4 or pos + nbytes > len(buf):
            raise ValueError("ASN1_PARSE_ERROR: invalid DER length")
        len_bytes = buf[pos : pos + nbytes]
        if len_bytes[0] == 0:
            raise ValueError("ASN1_PARSE_ERROR: non-canonical leading zero in DER length")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise ValueError("ASN1_PARSE_ERROR: overlong DER length encoding")
        pos += nbytes
    if pos + length > len(buf):
        raise ValueError("ASN1_PARSE_ERROR: DER value exceeds buffer")
    return tag, buf[pos : pos + length], pos + length


def _decode_der_int(buf: bytes, idx: int) -> tuple[int, int]:
    tag, val, next_idx = _asn1_read_tlv(buf, idx)
    if tag != 0x02 or not val or (val[0] & 0x80):
        raise ValueError("SIGNATURE_INVALID: malformed DER INTEGER")
    if len(val) > 1 and val[0] == 0x00 and not (val[1] & 0x80):
        raise ValueError("SIGNATURE_INVALID: non-canonical leading zero in DER INTEGER")
    return int.from_bytes(val, "big"), next_idx


def _decode_ecdsa_der_sig(der: bytes) -> tuple[int, int]:
    tag, seq, end_idx = _asn1_read_tlv(der, 0)
    if tag != 0x30 or end_idx != len(der):
        raise ValueError("SIGNATURE_INVALID: malformed ECDSA DER SEQUENCE")
    r, pos = _decode_der_int(seq, 0)
    s, pos2 = _decode_der_int(seq, pos)
    if pos2 != len(seq):
        raise ValueError("SIGNATURE_INVALID: trailing bytes in ECDSA DER signature")
    return r, s


def _decode_p256_spki_der(spki_der: bytes) -> tuple[int, int]:
    if len(spki_der) != 91 or not spki_der.startswith(_P256_SPKI_PREFIX) or spki_der[26] != 0x04:
        raise ValueError("SPKI_INVALID: expected 91-byte uncompressed NIST P-256 SPKI DER")
    x = int.from_bytes(spki_der[27:59], "big")
    y = int.from_bytes(spki_der[59:91], "big")
    pt = (x, y)
    if not _p256_is_on_curve(pt):
        raise ValueError("SPKI_INVALID: public key point is not on NIST P-256")
    return pt


def _ecdsa_p256_verify_stdlib(spki_der: bytes, data: bytes, sig_der: bytes) -> bool:
    try:
        Q = _decode_p256_spki_der(spki_der)
        r, s = _decode_ecdsa_der_sig(sig_der)
    except Exception:
        return False
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(data).digest(), "big")
    w = pow(s, -1, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    p1 = _p256_scalar_mul(u1, (_P256_GX, _P256_GY))
    p2 = _p256_scalar_mul(u2, Q)
    R = _p256_add_affine(p1, p2)
    if R is None:
        return False
    return hmac.compare_digest(
        (R[0] % _P256_N).to_bytes(32, "big"),
        r.to_bytes(32, "big"),
    )


def _require_json_int(value: Any, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"ENVELOPE_MALFORMED: {name} must be an integer")
    return value


def _decode_strict_b64(
    raw: Any,
    field_name: str,
    *,
    max_b64_len: int | None = None,
    exact_b64_len: int | None = None,
) -> bytes:
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be a base64 string")
    if exact_b64_len is not None and len(raw) != exact_b64_len:
        raise ValueError(f"{field_name} must be exactly {exact_b64_len} base64 chars")
    if max_b64_len is not None and len(raw) > max_b64_len:
        raise ValueError(f"{field_name} exceeds maximum length ({max_b64_len} base64 chars)")
    if not raw or len(raw) % 4 != 0:
        raise ValueError(f"{field_name} must be valid padded base64")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except Exception as exc:
        raise ValueError(f"invalid base64 in {field_name}") from exc
    if not decoded:
        raise ValueError(f"{field_name} decoded to empty bytes")
    if base64.b64encode(decoded).decode("ascii") != raw:
        raise ValueError(f"{field_name} must be canonical padded base64")
    return decoded


def _build_canonical_aad_v2_stdlib(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
) -> bytes:
    aad_obj = {
        "alg": alg,
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "task_id": task_id,
        "v": v,
    }
    return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _build_canonical_aad_v3_stdlib(
    *,
    v: int,
    alg: str,
    kid: str,
    owner_hash: str,
    target_nickname: str,
    target_slot: str,
    target_device_spki_sha256: str,
    batch_preauthorized: bool,
    steps_sha256: str,
    session_id: str,
    task_id: str,
    issued_at_ms: int,
    expires_at_ms: int,
    seq: int,
    nonce_b64: str,
    phase: str | None = None,
    campaign_lease: dict[str, Any] | None = None,
) -> bytes:
    aad_obj: dict[str, Any] = {
        "alg": alg,
        "batch_preauthorized": bool(batch_preauthorized),
        "expires_at_ms": expires_at_ms,
        "issued_at_ms": issued_at_ms,
        "kid": kid,
        "nonce_b64": nonce_b64,
        "owner_hash": owner_hash,
        "seq": seq,
        "session_id": session_id,
        "steps_sha256": steps_sha256,
        "target_device_spki_sha256": target_device_spki_sha256,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "task_id": task_id,
        "v": v,
    }
    if phase is not None:
        aad_obj["phase"] = phase
    if campaign_lease is not None:
        aad_obj["campaign_lease"] = campaign_lease
    try:
        return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("ENVELOPE_MALFORMED: header contains invalid Unicode surrogate") from exc


def _build_sig_transcript(prefix: bytes, aad: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    parts = [prefix]
    for item in (aad, iv, ciphertext, tag):
        parts.append(struct.pack(">I", len(item)))
        parts.append(item)
    return b"".join(parts)


def _validate_campaign_lease_header_stdlib(
    raw_lease: Any,
    env_phase: str,
    *,
    env_steps_sha256: str = "",
    now_ms: int | None = None,
) -> int:
    if not isinstance(raw_lease, dict):
        raise ValueError("CAMPAIGN_LEASE_INVALID: campaign_lease must be a JSON object")
    missing = [k for k in _REQUIRED_CAMPAIGN_LEASE_KEYS if k not in raw_lease]
    if missing:
        raise ValueError(f"CAMPAIGN_LEASE_INVALID: missing required campaign_lease key(s): {missing}")
    if "schema_version" in raw_lease and not isinstance(raw_lease["schema_version"], str):
        raise ValueError("CAMPAIGN_LEASE_INVALID: schema_version must be a string")
    campaign_id = raw_lease["campaign_id"]
    if not isinstance(campaign_id, str) or not campaign_id.strip():
        raise ValueError("CAMPAIGN_LEASE_INVALID: campaign_id is required")
    raw_plan = raw_lease["plan_digest_sha256"]
    plan_digest = raw_plan.strip().lower() if isinstance(raw_plan, str) else ""
    if not _HEX64_RE.fullmatch(plan_digest):
        raise ValueError("CAMPAIGN_LEASE_INVALID: plan_digest_sha256 must be 64-char lowercase hex")
    raw_steps = raw_lease["steps_sha256"]
    if not isinstance(raw_steps, str):
        raise ValueError("CAMPAIGN_LEASE_INVALID: steps_sha256 must be a string")
    steps_sha = raw_steps.strip().lower()
    if not _HEX64_RE.fullmatch(steps_sha):
        raise ValueError("CAMPAIGN_LEASE_INVALID: steps_sha256 must be 64-char lowercase hex")
    if env_steps_sha256 and not _safe_digest_equal(env_steps_sha256.strip().lower(), steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease.steps_sha256 does not match envelope steps_sha256")
    issued_at_ms = _require_json_int(raw_lease["issued_at_ms"], "campaign_lease.issued_at_ms")
    expires_at_ms = _require_json_int(raw_lease["expires_at_ms"], "campaign_lease.expires_at_ms")
    wave_index = _require_json_int(raw_lease["wave_index"], "campaign_lease.wave_index")
    max_waves = _require_json_int(raw_lease["max_waves"], "campaign_lease.max_waves")
    max_budget = _require_json_int(raw_lease["max_approval_budget"], "campaign_lease.max_approval_budget")
    consumed = _require_json_int(raw_lease["approvals_consumed"], "campaign_lease.approvals_consumed")
    if max_budget != 1:
        raise ValueError(f"APPROVAL_BUDGET_EXCEEDED: max_approval_budget must equal 1, got {max_budget}")
    if env_phase == "INVESTIGATE":
        raise ValueError("CAMPAIGN_LEASE_INVALID: Phase 0 INVESTIGATE cannot hold a CampaignApprovalLease")
    if consumed != 1:
        raise ValueError("UNLEASED_MUTATION_FORBIDDEN: CampaignApprovalLease requires approvals_consumed == 1")
    if not isinstance(raw_lease["mid_run_approval_policy"], str) or raw_lease["mid_run_approval_policy"] != "FORBIDDEN":
        raise ValueError("APPROVAL_BUDGET_EXCEEDED: mid_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["post_run_approval_policy"], str) or raw_lease["post_run_approval_policy"] != "FORBIDDEN":
        raise ValueError("APPROVAL_BUDGET_EXCEEDED: post_run_approval_policy must be FORBIDDEN")
    if not isinstance(raw_lease["unexpected_policy"], str) or raw_lease["unexpected_policy"] != "SKIP_AND_DEFER_TO_END_REPORT":
        raise ValueError("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
    if max_waves < 1 or max_waves > 64:
        raise ValueError(f"CAMPAIGN_LEASE_INVALID: max_waves ({max_waves}) out of [1, 64]")
    if wave_index < 0 or wave_index >= max_waves:
        raise ValueError(
            f"CAMPAIGN_LEASE_INVALID: wave_index ({wave_index}) must satisfy 0 <= wave_index < max_waves ({max_waves})"
        )
    if issued_at_ms < 0:
        raise ValueError("TTL_WINDOW_INVALID: CampaignApprovalLease issued_at_ms must be >= 0")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > _MAX_CAMPAIGN_LEASE_TTL_MS:
        raise ValueError(
            f"TTL_WINDOW_INVALID: CampaignApprovalLease TTL {ttl}ms outside (0, {_MAX_CAMPAIGN_LEASE_TTL_MS}]ms"
        )
    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: CampaignApprovalLease has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound")
    return expires_at_ms


@lru_cache(maxsize=32)
def _decode_and_check_owner_spki_cached(spki_in: str) -> tuple[bytes, str]:
    spki_der = _decode_strict_b64(spki_in, "owner_pub_spki_b64", exact_b64_len=124)
    _decode_p256_spki_der(spki_der)
    return spki_der, hashlib.sha256(spki_der).hexdigest()


def _decode_and_check_owner_spki(owner_pub_spki_b64: str) -> tuple[bytes, str]:
    if not isinstance(owner_pub_spki_b64, str):
        raise ValueError("SPKI_INVALID: owner_pub_spki_b64 must be a string")
    try:
        return _decode_and_check_owner_spki_cached(owner_pub_spki_b64.strip())
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("SPKI_INVALID: "):
            raise
        raise ValueError(f"SPKI_INVALID: {msg}") from exc


def _verify_envelope_v2_sig_only_stdlib(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Pure-stdlib verify-only ChaosEnvelope v2 edge pre-admission check."""
    if not isinstance(envelope_dict, dict):
        raise ValueError("ENVELOPE_MALFORMED: envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else _ENVELOPE_V2_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != 2
        or not isinstance(raw_ver, str)
        or raw_ver != _ENVELOPE_V2_VERSION
        or not isinstance(alg, str)
        or alg != _ENVELOPE_ALG
    ):
        raise ValueError(f"ALG_UNSUPPORTED: unsupported envelope v={v!r} version={raw_ver!r} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""
    if not got_kid or not _safe_digest_equal(expected_kid, got_kid):
        raise ValueError("KID_MISMATCH: envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict:
        raw_oh = envelope_dict["owner_hash"]
        if not isinstance(raw_oh, str):
            raise ValueError("ENVELOPE_MALFORMED: owner_hash must be a string")
        got_owner_hash = raw_oh.strip().lower()
    else:
        got_owner_hash = ""
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_equal(exp_oh, got_owner_hash):
            raise ValueError("OWNER_HASH_MISMATCH: owner identity digest mismatch")

    try:
        issued_at_ms = _require_json_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_json_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_json_int(envelope_dict["seq"], "seq")
        if seq < 0:
            raise ValueError("ENVELOPE_MALFORMED: seq must be non-negative")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict["session_id"] if "session_id" in envelope_dict else "default"
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
    except (KeyError, ValueError, TypeError) as exc:
        msg = str(exc)
        if msg.startswith("ENVELOPE_MALFORMED: "):
            raise ValueError(msg) from exc
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {msg}") from exc

    if not task_id:
        raise ValueError("ENVELOPE_MALFORMED: task_id must be non-empty")

    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    ttl = expires_at_ms - issued_at_ms
    if ttl <= 0 or ttl > _MAX_ENVELOPE_TTL_MS:
        raise ValueError(
            f"TTL_WINDOW_INVALID: envelope TTL {ttl}ms outside allowed (0, {_MAX_ENVELOPE_TTL_MS}]ms window"
        )
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: envelope has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future clock-skew bound")

    try:
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_b64_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_b64_len=16)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_b64_len=24)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_b64_len=16384)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_b64_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {exc}") from exc

    if len(nonce_bytes) < 16 or len(iv_bytes) != 12 or len(tag) != 16:
        raise ValueError("ENVELOPE_MALFORMED: invalid nonce, IV, or tag length")

    r, s = _decode_ecdsa_der_sig(sig_der)
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        raise ValueError("SIGNATURE_INVALID: ECDSA signature scalars out of range")

    expected_aad = _build_canonical_aad_v2_stdlib(
        v=2,
        alg=_ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ValueError("AAD_TAMPERED: envelope header fields do not match canonical AAD")

    try:
        ciphertext = _decode_strict_b64(
            envelope_dict["ciphertext_b64"],
            "ciphertext_b64",
            max_b64_len=_MAX_CIPHERTEXT_B64_LEN,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope field encoding: {exc}") from exc

    transcript = _build_sig_transcript(_SIG_DOMAIN_PREFIX_V2, aad_bytes, iv_bytes, ciphertext, tag)
    if not _ecdsa_p256_verify_stdlib(spki_der, transcript, sig_der):
        raise ValueError("SIGNATURE_INVALID: ECDSA P-256 signature verification failed")

    return {
        "verified": True,
        "kid": got_kid,
        "task_id": task_id,
        "seq": seq,
    }


def _verify_envelope_v3_sig_only_stdlib(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str,
    expected_owner_hash: str = "",
    *,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
    now_ms: int | None = None,
) -> dict[str, Any]:
    """Pure-stdlib verify-only ChaosEnvelope v3 edge pre-admission check."""
    if not isinstance(envelope_dict, dict):
        raise ValueError("ENVELOPE_MALFORMED: envelope must be a JSON object")

    v = envelope_dict.get("v")
    raw_ver = envelope_dict["version"] if "version" in envelope_dict else _ENVELOPE_V3_VERSION
    alg = envelope_dict.get("alg")
    if (
        not isinstance(v, int)
        or isinstance(v, bool)
        or v != 3
        or not isinstance(raw_ver, str)
        or raw_ver != _ENVELOPE_V3_VERSION
        or not isinstance(alg, str)
        or alg != _ENVELOPE_ALG
    ):
        raise ValueError(f"ALG_UNSUPPORTED: unsupported v3 envelope v={v!r} version={raw_ver!r} alg={alg!r}")

    spki_der, expected_kid = _decode_and_check_owner_spki(owner_pub_spki_b64)
    raw_kid = envelope_dict.get("kid")
    got_kid = raw_kid.strip().lower() if isinstance(raw_kid, str) else ""
    if not got_kid or not _safe_digest_equal(expected_kid, got_kid):
        raise ValueError("KID_MISMATCH: envelope key ID does not match pinned owner SPKI")

    if "owner_hash" in envelope_dict:
        raw_oh = envelope_dict["owner_hash"]
        if not isinstance(raw_oh, str):
            raise ValueError("ENVELOPE_MALFORMED: owner_hash must be a string")
        got_owner_hash = raw_oh.strip().lower()
    else:
        got_owner_hash = ""
    if expected_owner_hash:
        exp_oh = expected_owner_hash.strip().lower()
        if not got_owner_hash or not _safe_digest_equal(exp_oh, got_owner_hash):
            raise ValueError("OWNER_HASH_MISMATCH: owner identity digest mismatch")

    try:
        issued_at_ms = _require_json_int(envelope_dict["issued_at_ms"], "issued_at_ms")
        expires_at_ms = _require_json_int(envelope_dict["expires_at_ms"], "expires_at_ms")
        seq = _require_json_int(envelope_dict["seq"], "seq")
        if seq < 0:
            raise ValueError("ENVELOPE_MALFORMED: seq must be non-negative")
        raw_task_id = envelope_dict["task_id"]
        if not isinstance(raw_task_id, str):
            raise ValueError("task_id must be a string")
        task_id = raw_task_id.strip()
        raw_session_id = envelope_dict["session_id"] if "session_id" in envelope_dict else "default"
        if not isinstance(raw_session_id, str):
            raise ValueError("session_id must be a string")
        session_id = raw_session_id.strip()
        raw_nick = envelope_dict["target_nickname"]
        raw_slot = envelope_dict["target_slot"]
        raw_dev_spki = envelope_dict["target_device_spki_sha256"]
        raw_steps_sha = envelope_dict["steps_sha256"]
        if not all(isinstance(x, str) for x in (raw_nick, raw_slot, raw_dev_spki, raw_steps_sha)):
            raise ValueError("v3 routing and digest fields must be strings")
        target_nickname = raw_nick.strip().lower()
        target_slot = raw_slot.strip().lower()
        target_dev_spki = raw_dev_spki.strip().lower()
        steps_sha256 = raw_steps_sha.strip().lower()
        raw_preauth = envelope_dict["batch_preauthorized"]
        if not isinstance(raw_preauth, bool):
            raise ValueError("batch_preauthorized must be a boolean")
        batch_preauthorized = raw_preauth
    except (KeyError, ValueError, TypeError) as exc:
        msg = str(exc)
        if msg.startswith("ENVELOPE_MALFORMED: "):
            raise ValueError(msg) from exc
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {msg}") from exc

    if (
        not task_id
        or not target_nickname
        or target_slot not in VALID_DEVICE_SLOTS
        or not _HEX64_RE.fullmatch(target_dev_spki)
        or not _HEX64_RE.fullmatch(steps_sha256)
    ):
        raise ValueError("ENVELOPE_MALFORMED: invalid v3 envelope field lengths, hex digest, or slot")

    if revoked_spkis is not None:
        rev_norm = {s.strip().lower() for s in revoked_spkis if isinstance(s, str) and s.strip()}
        if target_dev_spki in rev_norm:
            raise ValueError("DEVICE_SPKI_REVOKED: target device SPKI has been revoked")

    raw_phase = envelope_dict.get("phase")
    env_phase: str | None = None
    if raw_phase is not None:
        if not isinstance(raw_phase, str):
            raise ValueError("ENVELOPE_MALFORMED: envelope phase must be a string")
        env_phase = raw_phase.strip().upper()
        if env_phase not in _VALID_CAMPAIGN_PHASES:
            raise ValueError(f"ENVELOPE_MALFORMED: invalid envelope phase: {raw_phase!r}")

    curr_ms = int(round(time.time() * 1000)) if now_ms is None else _require_json_int(now_ms, "now_ms")
    raw_campaign_lease = envelope_dict.get("campaign_lease")
    lease_expires_at_ms: int | None = None
    if raw_campaign_lease is not None:
        lease_expires_at_ms = _validate_campaign_lease_header_stdlib(
            raw_campaign_lease,
            env_phase or "EXECUTE_SILENTLY",
            env_steps_sha256=steps_sha256,
            now_ms=curr_ms,
        )

    ttl = expires_at_ms - issued_at_ms
    ttl_bound = _MAX_CAMPAIGN_LEASE_TTL_MS if raw_campaign_lease is not None else _MAX_ENVELOPE_TTL_MS
    if ttl <= 0 or ttl > ttl_bound:
        raise ValueError(
            f"TTL_WINDOW_INVALID: envelope TTL {ttl}ms outside allowed (0, {ttl_bound}]ms window"
        )
    if lease_expires_at_ms is not None and expires_at_ms > lease_expires_at_ms:
        raise ValueError("TTL_WINDOW_INVALID: envelope expires_at_ms exceeds CampaignApprovalLease expires_at_ms")
    if curr_ms > expires_at_ms:
        raise ValueError("TTL_EXPIRED: envelope has expired")
    if issued_at_ms > curr_ms + _MAX_FUTURE_SKEW_MS:
        raise ValueError("CLOCK_SKEW_EXCEEDED: envelope issued_at_ms exceeds +30s future clock-skew bound")

    try:
        nonce_b64 = envelope_dict["nonce_b64"]
        nonce_bytes = _decode_strict_b64(nonce_b64, "nonce_b64", max_b64_len=256)
        iv_bytes = _decode_strict_b64(envelope_dict["iv_b64"], "iv_b64", exact_b64_len=16)
        tag = _decode_strict_b64(envelope_dict["tag_b64"], "tag_b64", exact_b64_len=24)
        aad_bytes = _decode_strict_b64(envelope_dict["aad_b64"], "aad_b64", max_b64_len=16384)
        sig_der = _decode_strict_b64(envelope_dict["sig_b64"], "sig_b64", max_b64_len=128)
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {exc}") from exc

    if len(nonce_bytes) < 16 or len(iv_bytes) != 12 or len(tag) != 16:
        raise ValueError("ENVELOPE_MALFORMED: invalid nonce, IV, or tag length")

    r, s = _decode_ecdsa_der_sig(sig_der)
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        raise ValueError("SIGNATURE_INVALID: ECDSA signature scalars out of range")

    expected_aad = _build_canonical_aad_v3_stdlib(
        v=3,
        alg=_ENVELOPE_ALG,
        kid=got_kid,
        owner_hash=got_owner_hash,
        target_nickname=target_nickname,
        target_slot=target_slot,
        target_device_spki_sha256=target_dev_spki,
        batch_preauthorized=batch_preauthorized,
        steps_sha256=steps_sha256,
        session_id=session_id,
        task_id=task_id,
        issued_at_ms=issued_at_ms,
        expires_at_ms=expires_at_ms,
        seq=seq,
        nonce_b64=nonce_b64,
        phase=env_phase,
        campaign_lease=raw_campaign_lease,
    )
    if not hmac.compare_digest(expected_aad, aad_bytes):
        raise ValueError("AAD_TAMPERED: v3 envelope header fields do not match canonical AAD")

    try:
        ciphertext = _decode_strict_b64(
            envelope_dict["ciphertext_b64"],
            "ciphertext_b64",
            max_b64_len=_MAX_CIPHERTEXT_B64_LEN,
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise ValueError(f"ENVELOPE_MALFORMED: invalid v3 envelope field encoding: {exc}") from exc

    transcript = _build_sig_transcript(_SIG_DOMAIN_PREFIX_V3, aad_bytes, iv_bytes, ciphertext, tag)
    if not _ecdsa_p256_verify_stdlib(spki_der, transcript, sig_der):
        raise ValueError("SIGNATURE_INVALID: ECDSA P-256 signature verification failed")

    out: dict[str, Any] = {
        "verified": True,
        "v": 3,
        "kid": got_kid,
        "task_id": task_id,
        "target_nickname": target_nickname,
        "target_slot": target_slot,
        "batch_preauthorized": batch_preauthorized,
        "steps_sha256": steps_sha256,
        "seq": seq,
    }
    if env_phase is not None:
        out["phase"] = env_phase
    if isinstance(raw_campaign_lease, dict):
        out["campaign_lease"] = copy.deepcopy(raw_campaign_lease)
    return out


def verify_blind_envelope_at_edge(
    envelope_dict: dict[str, Any],
    owner_pub_spki_b64: str = "",
    expected_owner_hash: str = "",
    now_ms: int | None = None,
    revoked_spkis: set[str] | frozenset[str] | list[str] | None = None,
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
    owner_hash = (expected_owner_hash or os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "")).strip()
    eff_revoked: set[str] | frozenset[str] | list[str] | None = revoked_spkis
    if eff_revoked is None:
        raw_rev = os.environ.get("CHAOS_REVOKED_SPKIS", "").strip()
        if raw_rev:
            parsed_rev: set[str] = set()
            for tok in raw_rev.split(","):
                pin = tok.strip().lower()
                if not pin:
                    continue
                if not _HEX64_RE.fullmatch(pin):
                    raise ValueError("CHAOS_REVOKED_SPKIS contains invalid non-64-hex SPKI pin")
                parsed_rev.add(pin)
            eff_revoked = parsed_rev
    if _chaos_crypto is not None:
        if is_chaos_envelope_v3(envelope_dict):
            return _chaos_crypto.verify_envelope_v3_signature_only(
                envelope_dict,
                owner_pub_spki_b64=spki,
                expected_owner_hash=owner_hash,
                revoked_spkis=eff_revoked,
                now_ms=now_ms,
            )
        return _chaos_crypto.verify_envelope_signature_only(
            envelope_dict,
            owner_pub_spki_b64=spki,
            expected_owner_hash=owner_hash,
            now_ms=now_ms,
        )
    if is_chaos_envelope_v3(envelope_dict):
        return _verify_envelope_v3_sig_only_stdlib(
            envelope_dict,
            owner_pub_spki_b64=spki,
            expected_owner_hash=owner_hash,
            revoked_spkis=eff_revoked,
            now_ms=now_ms,
        )
    return _verify_envelope_v2_sig_only_stdlib(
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


def _require_e2ee_v2_enabled() -> bool:
    return os.environ.get("CHAOS_REQUIRE_E2EE_V2", "").strip().lower() in ("1", "true", "yes")


def _strict_ws_reconnect_enabled() -> bool:
    return os.environ.get("CHAOS_STRICT_WS_RECONNECT", "").strip().lower() in ("1", "true", "yes")


def _require_strict_int(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, not boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"-?[0-9]+", stripped):
            return int(stripped)
    raise ValueError(f"{name} must be an integer")


def _opt_strict_bool(obj: dict[str, Any], key: str, default: bool) -> bool:
    if key not in obj or obj[key] is None:
        return default
    val = obj[key]
    if isinstance(val, bool):
        return val
    raise ValueError(f"{key} must be a boolean")


def _opt_strict_phase(obj: dict[str, Any], key: str = "phase") -> str:
    if key not in obj or obj[key] is None:
        return ""
    val = obj[key]
    if not isinstance(val, str):
        raise ValueError(f"{key} must be a string")
    clean = val.strip().upper()
    if clean and clean not in _VALID_CAMPAIGN_PHASES:
        raise ValueError(f"Invalid {key}: {val!r}")
    return clean


def _max_campaign_leases() -> int:
    raw = os.environ.get("CHAOS_MAX_CAMPAIGN_LEASES", "").strip()
    if not raw:
        return 512
    try:
        val = int(raw)
    except ValueError:
        return 512
    return max(16, min(4096, val))


def _max_active_connections() -> int:
    raw = os.environ.get("CHAOS_MAX_ACTIVE_CONNECTIONS", "").strip()
    if not raw:
        return 128
    try:
        val = int(raw)
    except ValueError:
        return 128
    return max(8, min(1024, val))


def _safe_digest_equal(a: Any, b: Any) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _drive_query_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _track_bg_task(state: RelayState, task: asyncio.Task[Any]) -> None:
    state._bg_tasks.add(task)
    task.add_done_callback(state._bg_tasks.discard)


class CampaignBudgetConflictError(ValueError):
    """Raised when a duplicate upfront approval or 2nd campaign lease is attempted (HTTP 409)."""

    def __init__(self, message: str) -> None:
        self.code = "APPROVAL_BUDGET_EXCEEDED"
        super().__init__(message)


class UnleasedMutationForbiddenError(ValueError):
    """Raised when a mutating /rpc lacks an active CampaignApprovalLease (HTTP 403)."""

    def __init__(self, message: str = "UNLEASED_MUTATION_FORBIDDEN: mutating /rpc requires CampaignApprovalLease") -> None:
        self.code = "UNLEASED_MUTATION_FORBIDDEN"
        super().__init__(message)


class Phase0MutationForbiddenError(ValueError):
    """Raised when a Phase 0 INVESTIGATE request contains mutating opcodes (HTTP 403)."""

    def __init__(self, message: str) -> None:
        self.code = "PHASE0_MUTATION_FORBIDDEN"
        super().__init__(message)


class CampaignLedgerFullError(RuntimeError):
    """Raised when active unexpired campaign leases reach capacity (HTTP 503)."""

    def __init__(self, message: str = "CAMPAIGN_LEDGER_FULL: active campaign capacity reached") -> None:
        self.code = "CAMPAIGN_LEDGER_FULL"
        super().__init__(message)


class _WsProtocolError(ValueError):
    """Raised on RFC 6455 framing violations requiring close status 1002."""


def _snapshot_lease_rec(rec: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy({k: v for k, v in rec.items() if k != "executed_waves"})


class CampaignLeaseLedger:
    """
    In-memory TTL-bounded ledger tracking active CampaignApprovalLease entries keyed by
    `(device_id, campaign_id)`. Enforces MAX_APPROVALS=1, monotonic wave_index, and
    identical plan_digest_sha256 across waves.
    """

    def __init__(self, max_entries: int | None = None) -> None:
        self._max_entries = (
            _max_campaign_leases()
            if max_entries is None
            else min(4096, max(16, int(max_entries)))
        )
        self._entries: dict[tuple[str, str], dict[str, Any]] = {}
        self._active_session_campaign: dict[str, str] = {}

    def _drop_entry(self, key: tuple[str, str]) -> None:
        rec = self._entries.pop(key, None)
        if rec and rec.get("session_key"):
            if self._active_session_campaign.get(rec["session_key"]) == key[1]:
                self._active_session_campaign.pop(rec["session_key"], None)

    def _evict_expired(self, now_ms: int) -> None:
        expired = [k for k, v in self._entries.items() if now_ms > int(v.get("expires_at_ms", 0))]
        for k in expired:
            self._drop_entry(k)

    def _parse_and_validate_lease_fields(
        self,
        lease_dict: dict[str, Any],
        *,
        ts: int,
        require_steps_sha: bool,
        conflict_on_window: bool,
    ) -> tuple[str, str, str, int, int, int, int]:
        cid = str(lease_dict.get("campaign_id") or "").strip()
        pdig = str(lease_dict.get("plan_digest_sha256") or "").strip().lower()
        lease_steps_sha = str(lease_dict.get("steps_sha256") or "").strip().lower()
        wave_idx = _require_strict_int(lease_dict.get("wave_index", 0), "wave_index")
        max_waves = _require_strict_int(lease_dict.get("max_waves", 16), "max_waves")
        raw_issued = lease_dict.get("issued_at_ms")
        if "issued_at_ms" not in lease_dict or not isinstance(raw_issued, int) or isinstance(raw_issued, bool):
            raise ValueError("campaign_lease issued_at_ms must be an integer")
        issued_at_ms = raw_issued
        expires_at_ms = _require_strict_int(lease_dict.get("expires_at_ms", 0), "expires_at_ms")
        max_budget = _require_strict_int(lease_dict.get("max_approval_budget", 1), "max_approval_budget")
        consumed = _require_strict_int(lease_dict.get("approvals_consumed", 1), "approvals_consumed")
        mid_pol = str(lease_dict.get("mid_run_approval_policy") or "")
        post_pol = str(lease_dict.get("post_run_approval_policy") or "")

        if not _HEX64_RE.fullmatch(pdig):
            if require_steps_sha:
                raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex plan/steps digests")
            raise ValueError("campaign_lease missing valid campaign_id (<=128 chars) or 64-hex plan_digest_sha256")
        if not cid or len(cid) > 128:
            raise ValueError("campaign_lease missing valid campaign_id (<=128 chars) or 64-hex plan_digest_sha256")
        if max_budget != 1 or consumed != 1 or mid_pol != "FORBIDDEN" or post_pol != "FORBIDDEN":
            raise CampaignBudgetConflictError(
                "APPROVAL_BUDGET_EXCEEDED: MAX_APPROVALS=1 and mid/post FORBIDDEN required"
            )
        if "schema_version" in lease_dict and not isinstance(lease_dict["schema_version"], str):
            raise ValueError("CAMPAIGN_LEASE_INVALID: schema_version must be a string")
        if lease_dict.get("unexpected_policy") != "SKIP_AND_DEFER_TO_END_REPORT":
            raise ValueError("CAMPAIGN_LEASE_INVALID: unexpected_policy must be SKIP_AND_DEFER_TO_END_REPORT")
        if issued_at_ms < 0:
            raise ValueError("TTL_WINDOW_INVALID: CampaignApprovalLease issued_at_ms must be >= 0")
        ttl = expires_at_ms - issued_at_ms
        win_exc = CampaignBudgetConflictError if conflict_on_window else ValueError
        win_prefix = "APPROVAL_BUDGET_EXCEEDED: " if conflict_on_window else ""
        if ttl <= 0 or ttl > _MAX_CAMPAIGN_LEASE_TTL_MS:
            raise win_exc(
                f"{win_prefix}TTL_WINDOW_INVALID: CampaignApprovalLease TTL {ttl}ms outside (0, {_MAX_CAMPAIGN_LEASE_TTL_MS}]ms"
            )
        if issued_at_ms > ts + _MAX_FUTURE_SKEW_MS:
            raise win_exc(
                f"{win_prefix}CLOCK_SKEW_EXCEEDED: CampaignApprovalLease issued_at_ms exceeds +30s future clock-skew bound"
            )
        if ts > expires_at_ms:
            raise win_exc(f"{win_prefix}CampaignApprovalLease has expired")
        if max_waves < 1 or max_waves > 64:
            raise win_exc(f"{win_prefix}max_waves ({max_waves}) out of [1, 64]")
        if wave_idx < 0 or wave_idx >= max_waves:
            raise win_exc(f"{win_prefix}wave_index {wave_idx} out of [0, {max_waves})")
        return cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms

    def register_or_verify_wave(
        self,
        lease_dict: dict[str, Any],
        *,
        device_id: str = "mobile",
        session_id: str = "",
        now_ms: int | None = None,
        source: str = "endpoint",
        allow_pre_registered_once: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(lease_dict, dict):
            raise ValueError("campaign_lease must be a JSON object")
        if not isinstance(session_id, str) or len(session_id.strip()) > 256:
            raise ValueError("session_id must be a string of at most 256 characters")
        clean_sid = session_id.strip()
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)

        cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms = (
            self._parse_and_validate_lease_fields(
                lease_dict,
                ts=ts,
                require_steps_sha=False,
                conflict_on_window=False,
            )
        )

        dev_key = (device_id or "mobile").strip().lower()
        sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
        if sess_key:
            active_cid = self._active_session_campaign.get(sess_key)
            if active_cid and active_cid != cid:
                raise CampaignBudgetConflictError(
                    f"APPROVAL_BUDGET_EXCEEDED: active session '{sess_key}' already locked to campaign '{active_cid}'"
                )

        key = (dev_key, cid)
        existing = self._entries.get(key)
        if existing is not None and existing.get("session_key") and sess_key != existing["session_key"]:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' is locked to a different session"
            )
        if lease_steps_sha and not _HEX64_RE.fullmatch(lease_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease steps_sha256 must be 64 lowercase hex chars")
        if existing is None:
            if wave_idx != 0:
                raise ValueError(f"First wave for campaign '{cid}' must have wave_index=0, got {wave_idx}")
            if len(self._entries) >= self._max_entries:
                raise CampaignLedgerFullError(
                    f"CAMPAIGN_LEDGER_FULL: active campaign capacity ({self._max_entries}) reached"
                )
            rec: dict[str, Any] = {
                "campaign_id": cid,
                "plan_digest_sha256": pdig,
                "steps_sha256": lease_steps_sha,
                "issued_at_ms": issued_at_ms,
                "expires_at_ms": expires_at_ms,
                "max_waves": max_waves,
                "last_wave_index": 0,
                "approvals_consumed": 1,
                "session_key": sess_key,
                "pre_registered_wave0": (source == "endpoint"),
                "executed_waves": set() if source == "endpoint" else {0},
            }
            self._entries[key] = rec
            if sess_key:
                self._active_session_campaign[sess_key] = cid
            return _snapshot_lease_rec(rec)

        bind_session = not existing.get("session_key") and bool(sess_key)
        if issued_at_ms != int(existing["issued_at_ms"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: issued_at_ms mismatch on wave {wave_idx} for '{cid}'"
            )
        if expires_at_ms != int(existing["expires_at_ms"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: expires_at_ms mismatch on wave {wave_idx} for '{cid}'"
            )
        if not _safe_digest_equal(existing["plan_digest_sha256"], pdig):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: plan_digest_sha256 mismatch on wave {wave_idx} for '{cid}'"
            )
        existing_steps_sha = str(existing.get("steps_sha256") or "").strip().lower()
        if wave_idx >= 1 and not lease_steps_sha:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: wave {wave_idx} for '{cid}' requires non-empty steps_sha256"
            )
        if existing_steps_sha and (not lease_steps_sha or not _safe_digest_equal(existing_steps_sha, lease_steps_sha)):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: steps_sha256 mismatch or missing on wave {wave_idx} for '{cid}'"
            )
        bind_steps_sha = lease_steps_sha if (not existing_steps_sha and lease_steps_sha) else ""
        if max_waves != int(existing["max_waves"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: max_waves mismatch on wave {wave_idx} for '{cid}'"
            )
        if (
            allow_pre_registered_once
            and wave_idx == 0
            and int(existing["last_wave_index"]) == 0
            and existing.get("pre_registered_wave0")
            and 0 not in existing.get("executed_waves", set())
        ):
            if bind_session:
                existing["session_key"] = sess_key
                self._active_session_campaign[sess_key] = cid
            if bind_steps_sha:
                existing["steps_sha256"] = bind_steps_sha
            existing.setdefault("executed_waves", set()).add(0)
            return _snapshot_lease_rec(existing)
        if wave_idx == 0:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: duplicate upfront approval lease registration for campaign '{cid}'"
            )
        if wave_idx <= int(existing["last_wave_index"]) or wave_idx >= int(existing["max_waves"]):
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: non-monotonic or out-of-range wave_index={wave_idx}"
            )
        if bind_session:
            existing["session_key"] = sess_key
            self._active_session_campaign[sess_key] = cid
        if bind_steps_sha:
            existing["steps_sha256"] = bind_steps_sha
        existing["last_wave_index"] = wave_idx
        existing.setdefault("executed_waves", set()).add(wave_idx)
        return _snapshot_lease_rec(existing)

    def verify_active_step_lease(
        self,
        lease_dict: dict[str, Any],
        *,
        device_id: str = "mobile",
        session_id: str = "",
        now_ms: int | None = None,
        approved_steps: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Verify an active lease for an individual /rpc step within the current wave."""
        if not isinstance(lease_dict, dict):
            raise ValueError("campaign_lease must be a JSON object")
        if not isinstance(session_id, str) or len(session_id.strip()) > 256:
            raise ValueError("session_id must be a string of at most 256 characters")
        clean_sid = session_id.strip()
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)
        dev_key = (device_id or "mobile").strip().lower()
        cid = str(lease_dict.get("campaign_id") or "").strip()
        lease_steps_sha = str(lease_dict.get("steps_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(lease_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex steps_sha256")
        sess_key = f"{dev_key}:{clean_sid}" if clean_sid else ""
        if sess_key:
            active_cid = self._active_session_campaign.get(sess_key)
            if active_cid and active_cid != cid:
                raise CampaignBudgetConflictError(
                    f"APPROVAL_BUDGET_EXCEEDED: active session '{sess_key}' already locked to campaign '{active_cid}'"
                )
        existing = self._entries.get((dev_key, cid))
        if existing is None:
            approved_digests: set[str] | None = None
            if isinstance(approved_steps, list):
                approved_digests = {
                    hashlib.sha256(
                        json.dumps(s, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                    ).hexdigest()
                    for s in approved_steps
                    if isinstance(s, dict)
                }
            self.register_or_verify_wave(
                lease_dict,
                device_id=device_id,
                session_id=session_id,
                now_ms=ts,
                source="rpc",
            )
            existing = self._entries[(dev_key, cid)]
            existing["steps_sha256"] = lease_steps_sha
            if approved_digests is not None:
                existing["approved_step_digests"] = approved_digests
            return _snapshot_lease_rec(existing)
        if existing.get("session_key") and sess_key != existing["session_key"]:
            raise CampaignBudgetConflictError(
                f"APPROVAL_BUDGET_EXCEEDED: campaign '{cid}' is locked to a different session"
            )
        bind_session = not existing.get("session_key") and bool(sess_key)
        _cid, pdig, lease_steps_sha, wave_idx, max_waves, issued_at_ms, expires_at_ms = (
            self._parse_and_validate_lease_fields(
                lease_dict,
                ts=ts,
                require_steps_sha=True,
                conflict_on_window=True,
            )
        )
        if issued_at_ms != int(existing["issued_at_ms"]):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: issued_at_ms mismatch")
        if expires_at_ms != int(existing["expires_at_ms"]):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: expired or mismatched lease TTL")
        if not _safe_digest_equal(existing["plan_digest_sha256"], pdig):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: plan_digest_sha256 mismatch")
        existing_steps_sha = str(existing.get("steps_sha256") or "").strip().lower()
        if not existing_steps_sha or not _safe_digest_equal(existing_steps_sha, lease_steps_sha):
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: steps_sha256 drift or unbound lease")
        if max_waves != int(existing["max_waves"]) or wave_idx < int(existing["last_wave_index"]) or wave_idx >= max_waves:
            raise CampaignBudgetConflictError("APPROVAL_BUDGET_EXCEEDED: invalid wave progression")
        if bind_session:
            existing["session_key"] = sess_key
            self._active_session_campaign[sess_key] = cid
        existing["last_wave_index"] = wave_idx
        return _snapshot_lease_rec(existing)

    def get_active_entry(
        self,
        campaign_id: str,
        *,
        device_id: str = "mobile",
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        ts = int(now_ms if now_ms is not None else round(time.time() * 1000))
        self._evict_expired(ts)
        key = ((device_id or "mobile").strip().lower(), str(campaign_id or "").strip())
        rec = self._entries.get(key)
        return _snapshot_lease_rec(rec) if rec is not None else None

    def has_active_lease(self, campaign_id: str, *, device_id: str = "mobile", now_ms: int | None = None) -> bool:
        return self.get_active_entry(campaign_id, device_id=device_id, now_ms=now_ms) is not None


_FALLBACK_READONLY_OPS: frozenset[str] = frozenset({
    "ping", "start_bg", "session.open", "launch", "app.launch",
    "wait_ms", "ui.wait_ms", "ui.wait_idle", "tree", "ui.tree",
    "swipe", "ui.swipe", "screenshot", "ui.screenshot",
    "stop_bg", "session.close",
    "ui.assert_header", "ui.scroll_until_visible", "ui.wait_tree_settle", "ui.observe_state",
})

_FALLBACK_DESKTOP_EXTRA_READONLY_OPS: frozenset[str] = frozenset({
    "desktop.window_list", "desktop.readiness", "browser.open", "browser.dom", "browser.close",
})

_FALLBACK_ALLOWED_MOBILE_V3: frozenset[str] = _FALLBACK_READONLY_OPS | frozenset({
    "tap", "ui.tap", "type", "ui.type", "ui.replace_text", "deeplink", "app.deeplink",
    "key", "ui.key", "ui.if_present_tap", "guide.annotate", "guide.clear",
})

_FALLBACK_MOBILE_READONLY_OPS: frozenset[str] = _FALLBACK_READONLY_OPS

_FALLBACK_MUTATING_OPS: frozenset[str] = frozenset({
    "tap", "ui.tap", "long_press", "type", "ui.type", "ui.replace_text",
    "deeplink", "app.deeplink", "key", "ui.key", "keyevent", "clipboard.set",
    "shell", "file.write", "browser.act", "browser.navigate",
    "desktop.focus_window", "cli.exec_scoped",
})


def _finite_coord_float(val: Any) -> float:
    if isinstance(val, bool):
        raise ValueError("bool coordinate forbidden")
    f = float(val)
    if not math.isfinite(f):
        raise ValueError("non-finite coordinate forbidden")
    return f


def _strict_duration_ms(val: Any) -> int:
    if isinstance(val, bool):
        raise ValueError("bool duration_ms forbidden")
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError("non-integral or non-finite duration_ms")
        return int(val)
    raise ValueError("invalid duration_ms type")


def _fallback_check_readonly_step(step: Any) -> bool:
    try:
        _validate_phase0_step_fallback(step, 0, slot="mobile")
        return True
    except Phase0MutationForbiddenError:
        return False


def _fallback_validate_mobile_task(doc: dict[str, Any]) -> None:
    if not isinstance(doc, dict):
        raise ValueError("CWE78_CMD_REJECTED: task payload must be an object")
    try:
        _reject_forbidden_step_keys(doc, "payload")
    except Phase0MutationForbiddenError as exc:
        raise ValueError(f"CWE78_CMD_REJECTED: {exc}") from exc

    containers = [k for k in ("steps", "item_groups", "waves") if k in doc]
    if len(containers) > 1 or ("cmd" in doc and containers):
        raise ValueError("PAYLOAD_INVALID: Task payload cannot mix 'cmd', 'steps', 'item_groups', or 'waves'")
    has_action = False

    def _chk_step(s: Any, label: str) -> None:
        if not isinstance(s, dict):
            raise ValueError(f"CWE78_CMD_REJECTED: {label} must be an object")
        try:
            _reject_forbidden_step_keys(s, label)
        except Phase0MutationForbiddenError as exc:
            raise ValueError(f"CWE78_CMD_REJECTED: {exc}") from exc
        if label != "cmd":
            nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in s.keys())
            if nested:
                raise ValueError(f"PAYLOAD_INVALID: nested container key(s) forbidden in {label}: {sorted(nested)}")
        scmd = str(s.get("cmd") or "").strip()
        if not scmd:
            raise ValueError(f"CWE78_CMD_REJECTED: missing 'cmd' in {label}")
        scmd_l = scmd.lower()
        if scmd_l.startswith(("browser.", "desktop.")) or scmd_l == "cli.exec_scoped":
            raise ValueError(f"SLOT_CMD_FORBIDDEN: desktop command '{scmd}' forbidden on mobile slot in {label}")
        if scmd not in _FALLBACK_ALLOWED_MOBILE_V3:
            raise ValueError(f"CWE78_CMD_REJECTED: disallowed command '{scmd}' in {label}")

    def _chk_groups(groups: Any, label: str) -> None:
        if not isinstance(groups, list) or not groups:
            raise ValueError(f"CWE78_CMD_REJECTED: {label} must be a non-empty list")
        for g_idx, grp in enumerate(groups):
            if not isinstance(grp, dict):
                raise ValueError(f"CWE78_CMD_REJECTED: {label}[{g_idx}] must be an object")
            try:
                _reject_forbidden_step_keys(grp, f"{label}[{g_idx}]")
            except Phase0MutationForbiddenError as exc:
                raise ValueError(f"CWE78_CMD_REJECTED: {exc}") from exc
            g_steps = grp.get("steps")
            if not isinstance(g_steps, list) or not g_steps:
                raise ValueError(f"CWE78_CMD_REJECTED: {label}[{g_idx}].steps must be non-empty")
            for s_idx, step in enumerate(g_steps):
                _chk_step(step, f"{label}[{g_idx}].steps[{s_idx}]")
            rec = grp.get("recovery_nav")
            if rec is not None:
                if not isinstance(rec, list) or not all(_fallback_check_readonly_step(r) for r in rec):
                    raise ValueError(f"PHASE0_MUTATION_FORBIDDEN: invalid recovery_nav in {label}[{g_idx}]")

    if "cmd" in doc:
        _chk_step(doc, "cmd")
    if "steps" in doc:
        raw_steps = doc.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise ValueError("CWE78_CMD_REJECTED: 'steps' must be a non-empty list")
        for idx, s in enumerate(raw_steps):
            _chk_step(s, f"steps[{idx}]")
    if "item_groups" in doc:
        _chk_groups(doc.get("item_groups"), "item_groups")
    if "waves" in doc:
        raw_waves = doc.get("waves")
        if not isinstance(raw_waves, list) or not raw_waves:
            raise ValueError("CWE78_CMD_REJECTED: waves must be non-empty")
        for w_idx, w in enumerate(raw_waves):
            if not isinstance(w, dict):
                raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}] must be an object")
            try:
                _reject_forbidden_step_keys(w, f"waves[{w_idx}]")
            except Phase0MutationForbiddenError as exc:
                raise ValueError(f"CWE78_CMD_REJECTED: {exc}") from exc
            sc = w.get("scroll_steps")
            if sc is not None and (not isinstance(sc, list) or not all(_fallback_check_readonly_step(r) for r in sc)):
                raise ValueError(f"PHASE0_MUTATION_FORBIDDEN: invalid scroll_steps in waves[{w_idx}]")
            has_g = w.get("item_groups") is not None
            has_s = w.get("steps") is not None
            if has_g and has_s:
                raise ValueError(f"PAYLOAD_INVALID: waves[{w_idx}] cannot mix item_groups and steps")
            if has_g:
                _chk_groups(w["item_groups"], f"waves[{w_idx}].item_groups")
            elif has_s:
                if not isinstance(w["steps"], list) or not w["steps"]:
                    raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}].steps must be non-empty")
                for s_idx, s in enumerate(w["steps"]):
                    _chk_step(s, f"waves[{w_idx}].steps[{s_idx}]")
            else:
                raise ValueError(f"CWE78_CMD_REJECTED: waves[{w_idx}] must contain item_groups or steps")
        has_action = True
    if not has_action and any(k in doc for k in ("cmd", "steps", "item_groups")):
        has_action = True
    if not has_action and not (isinstance(doc.get("goal"), str) and doc["goal"].strip()):
        raise ValueError("CWE78_CMD_REJECTED: task payload must contain an action or goal")


def _validate_phase0_step_fallback(step: dict[str, Any], idx: int, *, slot: str | None = None) -> None:
    if not isinstance(step, dict):
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: step {idx} must be a JSON object")
    _reject_forbidden_step_keys(step, f"Phase 0 step {idx}")
    nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in step.keys())
    if nested:
        raise Phase0MutationForbiddenError(
            f"PHASE0_MUTATION_FORBIDDEN: nested action container key(s) in Phase 0 step {idx}: {sorted(nested)}"
        )
    cmd = str(step.get("cmd") or "").strip().lower()
    if not cmd:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: Phase 0 step {idx} missing 'cmd'")
    allowed_ops = (
        _FALLBACK_READONLY_OPS
        if (slot or "").strip().lower() == "mobile"
        else (_FALLBACK_READONLY_OPS | _FALLBACK_DESKTOP_EXTRA_READONLY_OPS)
    )
    if cmd in _FALLBACK_MUTATING_OPS or cmd not in allowed_ops:
        raise Phase0MutationForbiddenError(
            f"PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly opcode '{cmd}' rejected in step {idx}"
        )
    if cmd in ("swipe", "ui.swipe"):
        try:
            if all(k in step for k in ("x1", "y1", "x2", "y2")):
                dx = _finite_coord_float(step["x2"]) - _finite_coord_float(step["x1"])
                dy = _finite_coord_float(step["y2"]) - _finite_coord_float(step["y1"])
            elif "dx" in step or "dy" in step:
                dx = _finite_coord_float(step.get("dx", 0.0))
                dy = _finite_coord_float(step.get("dy", 0.0))
            else:
                dx = 0.0
                dy = 0.0
            dur_ms = _strict_duration_ms(step.get("duration_ms", 0))
            dist = math.hypot(dx, dy)
        except (TypeError, ValueError, OverflowError) as exc:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: Phase 0 scroll swipe step {idx} has invalid coordinates or duration_ms"
            ) from exc
        if not (math.isfinite(dx) and math.isfinite(dy) and math.isfinite(dist)):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: Phase 0 scroll swipe step {idx} has non-finite coordinates"
            )
        if dist < MIN_SCROLL_SWIPE_DIST_PX or dur_ms < MIN_SCROLL_SWIPE_DURATION_MS:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: swipe step {idx} rejected "
                f"(dist={dist:.1f}px < {MIN_SCROLL_SWIPE_DIST_PX}, duration_ms={dur_ms} < {MIN_SCROLL_SWIPE_DURATION_MS})"
            )


def _is_mutating_rpc_payload(payload: dict[str, Any], *, slot: str | None = "mobile") -> bool:
    if not isinstance(payload, dict):
        return True
    if _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in payload.keys()):
        return True
    if _chaos_crypto is not None:
        try:
            _chaos_crypto.validate_phase0_investigate_steps([payload], slot=slot)
            return False
        except _chaos_crypto.ReadOnlyViolationError:
            return True
    try:
        _validate_phase0_step_fallback(payload, 0, slot=slot)
        return False
    except Phase0MutationForbiddenError:
        return True


def _canonical_steps_sha256_fallback(steps_list: list[Any]) -> str:
    canonical = json.dumps(steps_list, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _canonical_plan_digest_sha256_fallback(approved_items: Any) -> str:
    canonical = json.dumps(
        approved_items if approved_items is not None else [],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _node_matches_fallback(node: Any, target: str) -> bool:
    if isinstance(node, str):
        return target in node
    if isinstance(node, dict):
        for key in ("id", "text", "desc", "contentDescription", "content_description", "resource_id"):
            val = node.get(key)
            if val is not None and target in str(val):
                return True
    return False


def _check_empty_bool_precondition(
    pre: dict[str, Any],
    obs: dict[str, Any],
    *,
    pre_key: str,
    bool_key: str,
    len_key: str,
    text_key: str,
    mismatch_code: str,
    expected_summary: dict[str, Any],
) -> tuple[bool, str | None]:
    exp_empty = bool(pre[pre_key])
    expected_summary[bool_key] = exp_empty
    if bool_key in obs:
        if not isinstance(obs[bool_key], bool):
            return False, mismatch_code
        obs_empty = obs[bool_key]
    elif len_key in obs:
        try:
            obs_empty = _require_strict_int(obs[len_key], len_key) == 0
        except ValueError:
            return False, mismatch_code
    elif text_key in obs:
        obs_empty = len(str(obs.get(text_key) or "")) == 0
    else:
        return False, mismatch_code
    if obs_empty != exp_empty:
        return False, mismatch_code
    return True, None


def _evaluate_item_preconditions_fallback(
    preconditions: dict[str, Any] | None,
    observed_state: dict[str, Any] | None,
) -> tuple[bool, str | None, dict[str, Any], dict[str, Any]]:
    pre = dict(preconditions or {})
    obs = dict(observed_state or {})
    if not pre:
        return True, None, {}, obs
    expected_summary: dict[str, Any] = {}
    if "expect_package" in pre:
        exp_pkg = str(pre["expect_package"] or "").strip()
        expected_summary["package"] = exp_pkg
        if str(obs.get("package") or "").strip() != exp_pkg:
            return False, "PRECONDITION_MISMATCH:expect_package", expected_summary, obs
    if "expect_header" in pre:
        exp_hdr = str(pre["expect_header"] or "").strip()
        expected_summary["header"] = exp_hdr
        if str(obs.get("header") or "").strip() != exp_hdr:
            return False, "PRECONDITION_MISMATCH:expect_header", expected_summary, obs
    if "expect_empty_composer" in pre:
        ok, err = _check_empty_bool_precondition(
            pre,
            obs,
            pre_key="expect_empty_composer",
            bool_key="composer_empty",
            len_key="composer_text_len",
            text_key="composer_text",
            mismatch_code="PRECONDITION_MISMATCH:expect_empty_composer",
            expected_summary=expected_summary,
        )
        if not ok:
            return False, err, expected_summary, obs
    if "forbid_unread_drift" in pre and bool(pre["forbid_unread_drift"]):
        expected_summary["unread_badge_delta"] = 0
        if "unread_badge_delta" not in obs and "unread_drift" not in obs:
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
        try:
            delta = _require_strict_int(obs.get("unread_badge_delta", 0), "unread_badge_delta")
        except ValueError:
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
        if delta != 0 or bool(obs.get("unread_drift", False)):
            return False, "PRECONDITION_MISMATCH:forbid_unread_drift", expected_summary, obs
    if "expect_node_present" in pre:
        needle = str(pre["expect_node_present"] or "").strip()
        expected_summary["node_present"] = needle
        raw_nodes = obs.get("present_nodes") if "present_nodes" in obs else obs.get("nodes")
        if not needle or not isinstance(raw_nodes, list) or not any(_node_matches_fallback(n, needle) for n in raw_nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_present", expected_summary, obs
    if "expect_node_absent" in pre:
        needle = str(pre["expect_node_absent"] or "").strip()
        expected_summary["node_absent"] = needle
        raw_nodes = obs.get("present_nodes") if "present_nodes" in obs else obs.get("nodes")
        if not needle or not isinstance(raw_nodes, list) or any(_node_matches_fallback(n, needle) for n in raw_nodes):
            return False, "PRECONDITION_MISMATCH:expect_node_absent", expected_summary, obs
    if "expect_window_title" in pre:
        exp_title = str(pre["expect_window_title"] or "").strip()
        expected_summary["window_title"] = exp_title
        if str(obs.get("window_title") or "").strip() != exp_title:
            return False, "PRECONDITION_MISMATCH:expect_window_title", expected_summary, obs
    if "expect_focused_role" in pre:
        exp_role = str(pre["expect_focused_role"] or "").strip()
        expected_summary["focused_role"] = exp_role
        if str(obs.get("focused_role") or "").strip() != exp_role:
            return False, "PRECONDITION_MISMATCH:expect_focused_role", expected_summary, obs
    if "expect_empty_input" in pre:
        ok, err = _check_empty_bool_precondition(
            pre,
            obs,
            pre_key="expect_empty_input",
            bool_key="input_empty",
            len_key="input_text_len",
            text_key="input_text",
            mismatch_code="PRECONDITION_MISMATCH:expect_empty_input",
            expected_summary=expected_summary,
        )
        if not ok:
            return False, err, expected_summary, obs
    if "expect_element_text" in pre:
        exp_txt = str(pre["expect_element_text"] or "").strip()
        expected_summary["element_text"] = exp_txt
        if str(obs.get("element_text") or "").strip() != exp_txt:
            return False, "PRECONDITION_MISMATCH:expect_element_text", expected_summary, obs
    return True, None, expected_summary, obs


def _lease_err_code(msg: str) -> str:
    if "PHASE0_MUTATION_FORBIDDEN" in msg:
        return "PHASE0_MUTATION_FORBIDDEN"
    if "CWE78_CMD_REJECTED" in msg:
        return "CWE78_CMD_REJECTED"
    if "SLOT_CMD_FORBIDDEN" in msg:
        return "SLOT_CMD_FORBIDDEN"
    if "STEPS_DIGEST_MISMATCH" in msg or "PAYLOAD_INVALID" in msg:
        return "STEPS_DIGEST_MISMATCH"
    if "PLAN_DIGEST_MISMATCH" in msg:
        return "PLAN_DIGEST_MISMATCH"
    return "UNLEASED_MUTATION_FORBIDDEN"


def _campaign_error_response(
    exc: Exception,
    *,
    error_prefix: str = "",
    prefer_exc_code: bool = False,
) -> tuple[int, str, dict[str, Any]]:
    msg = str(exc)
    if isinstance(exc, CampaignLedgerFullError):
        return 503, "Service Unavailable", {"ok": False, "error_code": "CAMPAIGN_LEDGER_FULL", "error": msg}
    if isinstance(exc, CampaignBudgetConflictError):
        return 409, "Conflict", {"ok": False, "error_code": "APPROVAL_BUDGET_EXCEEDED", "error": msg}
    err_code = getattr(exc, "code", _lease_err_code(msg)) if prefer_exc_code else _lease_err_code(msg)
    return 403, "Forbidden", {"ok": False, "error_code": err_code, "error": f"{error_prefix}{msg}"}


def _verify_plaintext_rpc_step_digest(
    payload: dict[str, Any],
    lease_obj: dict[str, Any],
    ledger_rec: dict[str, Any] | None = None,
) -> None:
    """Bind plaintext /rpc payload to campaign_lease.steps_sha256 (or pre-verified approved_step_digests)."""
    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /rpc campaign_lease requires 64-hex steps_sha256")
    rpc_step = {
        k: v
        for k, v in payload.items()
        if k not in ("campaign_lease", "target_nickname", "session_id", "timeout_ms", "phase", "contains_mutations")
    }
    single_sha = (
        _chaos_crypto.compute_steps_sha256([rpc_step])
        if _chaos_crypto is not None
        else _canonical_steps_sha256_fallback([rpc_step])
    )
    if _safe_digest_equal(lease_steps_sha, single_sha):
        return
    approved_digests = (ledger_rec or {}).get("approved_step_digests")
    if isinstance(approved_digests, set):
        step_sha = hashlib.sha256(
            json.dumps(rpc_step, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        if step_sha in approved_digests:
            return
    raise ValueError("STEPS_DIGEST_MISMATCH: /rpc payload does not match campaign_lease.steps_sha256")


def _validate_plaintext_container_keys(doc: dict[str, Any], label: str, *, require_list_steps: bool = False) -> None:
    seen_containers: list[str] = []
    for k, v in doc.items():
        ks = str(k)
        kn = ks.strip().lower()
        if kn not in _ACTION_CONTAINER_KEYS:
            continue
        if kn == "waves":
            raise ValueError(f"PAYLOAD_INVALID: Unsupported 'waves' container on {label}.")
        if ks != kn:
            raise ValueError(f"PAYLOAD_INVALID: Non-canonical container key {ks!r} on {label}.")
        seen_containers.append(kn)
        if kn == "item_groups" and not isinstance(v, list):
            raise ValueError("PAYLOAD_INVALID: 'item_groups' must be a JSON array.")
        if kn == "steps" and require_list_steps and not isinstance(v, list):
            raise ValueError("PAYLOAD_INVALID: 'steps' must be a JSON array.")
    has_cmd = any(str(k).strip().lower() == "cmd" for k in doc.keys())
    if len(seen_containers) > 1 and not has_cmd:
        raise ValueError(f"PAYLOAD_INVALID: {label} cannot mix container key(s) {seen_containers}.")
    if has_cmd and seen_containers:
        raise ValueError(f"PAYLOAD_INVALID: {label} cannot mix 'cmd' with container key(s) {seen_containers}.")


def _reject_nested_containers_in_doc(doc: dict[str, Any], label: str = "payload") -> None:
    def _chk_val(val: Any, v_label: str, depth: int = 0) -> None:
        if depth > 16:
            raise ValueError(f"PAYLOAD_INVALID: excessive nesting depth in {v_label}")
        if isinstance(val, dict):
            nested = _ACTION_CONTAINER_KEYS.intersection(str(k).strip().lower() for k in val.keys())
            if nested:
                raise ValueError(
                    f"PAYLOAD_INVALID: nested action container key(s) forbidden in {v_label}: {sorted(nested)}"
                )
            for dk, dv in val.items():
                if isinstance(dv, (dict, list)):
                    _chk_val(dv, f"{v_label}.{dk}", depth + 1)
        elif isinstance(val, list):
            for idx, item in enumerate(val):
                if isinstance(item, (dict, list)):
                    _chk_val(item, f"{v_label}[{idx}]", depth + 1)

    def _chk_groups(groups: Any, g_label: str) -> None:
        if isinstance(groups, list):
            for g_idx, grp in enumerate(groups):
                if isinstance(grp, dict):
                    bad_grp = {"item_groups", "waves"}.intersection(
                        str(k).strip().lower() for k in grp.keys()
                    )
                    if bad_grp:
                        raise ValueError(
                            f"PAYLOAD_INVALID: nested action container key(s) forbidden in {g_label}[{g_idx}]: {sorted(bad_grp)}"
                        )
                    for gk, gv in grp.items():
                        gkn = str(gk).strip().lower()
                        if gkn == "steps" and isinstance(gv, list):
                            for s_idx, step in enumerate(gv):
                                _chk_val(step, f"{g_label}[{g_idx}].steps[{s_idx}]")
                        elif gkn == "recovery_nav" and isinstance(gv, list):
                            for r_idx, rstep in enumerate(gv):
                                _chk_val(rstep, f"{g_label}[{g_idx}].recovery_nav[{r_idx}]")

    for tk, tv in doc.items():
        tkn = str(tk).strip().lower()
        if tkn == "steps" and isinstance(tv, list):
            for idx, step in enumerate(tv):
                _chk_val(step, f"{label}.steps[{idx}]")
        elif tkn == "item_groups" and isinstance(tv, list):
            _chk_groups(tv, f"{label}.item_groups")
        elif tkn == "waves" and isinstance(tv, list):
            for w_idx, w in enumerate(tv):
                if isinstance(w, dict):
                    if any(str(k).strip().lower() == "waves" for k in w.keys()):
                        raise ValueError(
                            f"PAYLOAD_INVALID: nested action container key(s) forbidden in {label}.waves[{w_idx}]: ['waves']"
                        )
                    for wk, wv in w.items():
                        wkn = str(wk).strip().lower()
                        if wkn == "steps" and isinstance(wv, list):
                            for s_idx, step in enumerate(wv):
                                _chk_val(step, f"{label}.waves[{w_idx}].steps[{s_idx}]")
                        elif wkn == "scroll_steps" and isinstance(wv, list):
                            for s_idx, step in enumerate(wv):
                                _chk_val(step, f"{label}.waves[{w_idx}].scroll_steps[{s_idx}]")
                        elif wkn == "item_groups" and isinstance(wv, list):
                            _chk_groups(wv, f"{label}.waves[{w_idx}].item_groups")


def _verify_plaintext_lease_digests(
    doc: dict[str, Any],
    lease_obj: dict[str, Any],
) -> None:
    """Verify steps_sha256 (and plan_digest_sha256 when approved_items given) on plaintext /batch or Drive tasks."""
    norm_keys = {str(k).strip().lower() for k in doc.keys()}
    containers = [k for k in ("steps", "item_groups", "waves") if k in norm_keys]
    if len(containers) > 1 or ("cmd" in norm_keys and containers):
        mixed = ["cmd", *containers] if "cmd" in norm_keys else containers
        raise ValueError(f"STEPS_DIGEST_MISMATCH: payload cannot mix action containers {mixed}")
    if "waves" in norm_keys:
        raise ValueError("STEPS_DIGEST_MISMATCH: unsupported plaintext 'waves' container")
    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: campaign_lease requires 64-hex steps_sha256")
    if isinstance(doc.get("item_groups"), list):
        if not doc["item_groups"]:
            raise ValueError("PAYLOAD_INVALID: 'item_groups' must be a non-empty JSON array")
        if _chaos_crypto is not None:
            _chaos_crypto.validate_task_commands_v3({"item_groups": doc["item_groups"]}, "mobile")
            actual_steps_sha = _chaos_crypto.compute_steps_sha256({"item_groups": doc["item_groups"]})
        else:
            actual_steps_sha = _canonical_steps_sha256_fallback(doc["item_groups"])
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: item_groups digest does not match campaign_lease.steps_sha256")
    elif isinstance(doc.get("steps"), list):
        if _chaos_crypto is not None:
            actual_steps_sha = _chaos_crypto.compute_steps_sha256({"steps": doc["steps"]})
        else:
            actual_steps_sha = _canonical_steps_sha256_fallback(doc["steps"])
        if not _safe_digest_equal(lease_steps_sha, actual_steps_sha):
            raise ValueError("STEPS_DIGEST_MISMATCH: steps digest does not match campaign_lease.steps_sha256")
    if "approved_items" in doc:
        pdig = str(lease_obj.get("plan_digest_sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(pdig):
            raise ValueError("PLAN_DIGEST_MISMATCH: campaign_lease requires 64-hex plan_digest_sha256")
        actual_pdig = (
            _chaos_crypto.compute_plan_digest_sha256(doc["approved_items"])
            if _chaos_crypto is not None
            else _canonical_plan_digest_sha256_fallback(doc["approved_items"])
        )
        if not _safe_digest_equal(pdig, actual_pdig):
            raise ValueError("PLAN_DIGEST_MISMATCH: approved_items digest does not match campaign_lease.plan_digest_sha256")


def _reject_forbidden_step_keys(obj: Any, label: str = "payload", *, _depth: int = 0) -> None:
    if _depth > 16:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: excessive nesting in {label}")
    if isinstance(obj, dict):
        bad = _FORBIDDEN_PAYLOAD_KEYS.intersection(str(k).strip().lower() for k in obj.keys())
        if bad:
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: forbidden key(s) in {label}: {sorted(bad)}"
            )
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                _reject_forbidden_step_keys(v, f"{label}.{k}", _depth=_depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                _reject_forbidden_step_keys(item, f"{label}[{idx}]", _depth=_depth + 1)


def _resolve_envelope_session_id(outer: dict[str, Any], env_v2: dict[str, Any]) -> str:
    outer_sid = str(outer.get("session_id") or "").strip()
    inner_sid = str(env_v2.get("session_id") or "").strip()
    if outer_sid and not inner_sid and outer is not env_v2:
        raise ValueError("Unsigned outer session_id forbidden when envelope session_id is empty")
    if outer_sid and inner_sid and outer_sid != inner_sid:
        raise ValueError("Conflicting outer and envelope session_id")
    return inner_sid or outer_sid


def _validate_timeout_ms_s(raw: Any) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("Invalid timeout_ms")
    try:
        ms = float(raw)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("Invalid timeout_ms") from exc
    if not math.isfinite(ms) or ms <= 0:
        raise ValueError("Invalid timeout_ms")
    return ms / 1000.0


def _parse_blind_batch_timeout_s(
    outer: dict[str, Any],
    env_v2: dict[str, Any],
    *,
    default_s: float = 30.0,
    max_s: float = MAX_BLIND_BATCH_TIMEOUT_S,
) -> float:
    has_outer = outer is not env_v2 and "timeout_ms" in outer
    has_inner = "timeout_ms" in env_v2
    if not has_outer and not has_inner:
        return min(max_s, max(1.0, float(default_s)))
    outer_s = _validate_timeout_ms_s(outer["timeout_ms"]) if has_outer else None
    inner_s = _validate_timeout_ms_s(env_v2["timeout_ms"]) if has_inner else None
    if outer_s is not None and inner_s is not None and abs(outer_s - inner_s) > 1e-6:
        raise ValueError("Conflicting outer and envelope timeout_ms")
    chosen_s = inner_s if inner_s is not None else outer_s
    assert chosen_s is not None
    return min(max_s, max(1.0, chosen_s))


def _safe_steps_executed(slot_res: dict[str, Any], default: int) -> int:
    raw = slot_res.get("steps_executed")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    return default


def _verify_goal_lease_binding(goal: str, lease_obj: dict[str, Any]) -> None:
    lease_steps_sha = str(lease_obj.get("steps_sha256") or "").strip().lower()
    if not _HEX64_RE.fullmatch(lease_steps_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /goal campaign_lease requires 64-hex steps_sha256")
    goal_step = [{"cmd": "goal", "goal": goal}]
    expected_sha = (
        _chaos_crypto.compute_steps_sha256(goal_step)
        if _chaos_crypto is not None
        else _canonical_steps_sha256_fallback(goal_step)
    )
    if not _safe_digest_equal(lease_steps_sha, expected_sha):
        raise ValueError("STEPS_DIGEST_MISMATCH: /goal text does not match campaign_lease.steps_sha256")


def _reject_mixed_envelope_fields(outer: dict[str, Any], env_v2: dict[str, Any]) -> None:
    """Reject plaintext command/forbidden keys mixed inside or alongside a ChaosEnvelope v2/v3 payload."""
    bad_inner = _DIRECT_ENVELOPE_DISALLOWED_KEYS.intersection(
        str(k).strip().lower() for k in env_v2.keys()
    )
    if bad_inner:
        raise ValueError(
            f"ChaosEnvelope cannot contain plaintext action/forbidden key(s): {sorted(bad_inner)}"
        )
    if outer is not env_v2:
        bad_outer = _DIRECT_ENVELOPE_DISALLOWED_KEYS.intersection(
            str(k).strip().lower() for k in outer.keys()
        )
        if bad_outer:
            raise ValueError(
                f"Envelope wrapper cannot mix plaintext action/forbidden key(s): {sorted(bad_outer)}"
            )
    inner_norm = {str(k).strip().lower() for k in env_v2.keys()}
    outer_norm = {str(k).strip().lower() for k in outer.keys()} if outer is not env_v2 else set()
    if not is_chaos_envelope_v3(env_v2):
        if "campaign_lease" in inner_norm or "phase" in inner_norm:
            raise ValueError("ChaosEnvelope v2 cannot carry campaign_lease or phase")
        if "campaign_lease" in outer_norm or "phase" in outer_norm:
            raise ValueError("ChaosEnvelope v2 wrapper cannot carry campaign_lease or phase")
    elif "campaign_lease" in outer_norm:
        raise ValueError("ChaosEnvelope v3 wrapper cannot carry unsigned outer campaign_lease")


def _normalize_unique_wrapper_keys(doc: dict[str, Any], label: str) -> dict[str, Any]:
    checked = {"chaos_envelope_v2", "chaos_envelope_v3", "target_slot", "phase"}
    out: dict[str, Any] = {}
    for k, v in doc.items():
        ks = str(k)
        kn = ks.strip().lower()
        if kn in out:
            if kn in checked:
                raise ValueError(f"Duplicate normalized key {kn!r} in {label}")
            continue
        out[kn] = v
    return out


def _validate_envelope_wrapper_consistency(outer: dict[str, Any], env: dict[str, Any]) -> None:
    """Reject dual v2+v3 envelope wrappers, duplicate normalized keys, and conflicting target_slot or phase."""
    outer_by_norm = _normalize_unique_wrapper_keys(outer, "envelope wrapper")
    env_by_norm = _normalize_unique_wrapper_keys(env, "envelope")
    if outer_by_norm.get("chaos_envelope_v2") is not None and outer_by_norm.get("chaos_envelope_v3") is not None:
        raise ValueError("Cannot supply both chaos_envelope_v2 and chaos_envelope_v3")
    if outer is not env:
        if "target_slot" in outer_by_norm and outer_by_norm["target_slot"] is not None:
            raw_outer_slot = outer_by_norm["target_slot"]
            if not isinstance(raw_outer_slot, str):
                raise ValueError("Conflicting outer and envelope target_slot")
            if raw_outer_slot.strip().lower() != _resolve_envelope_target_slot(env):
                raise ValueError("Conflicting outer and envelope target_slot")
        if (
            "phase" in outer_by_norm
            and outer_by_norm["phase"] is not None
            and "phase" in env_by_norm
            and env_by_norm["phase"] is not None
        ):
            if str(outer_by_norm["phase"]).strip().upper() != str(env_by_norm["phase"]).strip().upper():
                raise ValueError("Conflicting outer and envelope phase")


def _check_investigate_envelope_guard(outer: dict[str, Any], env: dict[str, Any], phase: str) -> None:
    if phase != "INVESTIGATE":
        return
    try:
        has_mut = _opt_strict_bool(outer, "contains_mutations", False) or _opt_strict_bool(
            env, "contains_mutations", False
        )
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
    if has_mut:
        raise Phase0MutationForbiddenError(
            "PHASE0_MUTATION_FORBIDDEN: INVESTIGATE envelope flagged contains_mutations"
        )
    if outer.get("campaign_lease") is not None or env.get("campaign_lease") is not None:
        raise Phase0MutationForbiddenError(
            "PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease"
        )


def _validate_phase0_relay_payload(payload: dict[str, Any], *, slot: str | None = "mobile") -> None:
    try:
        if _opt_strict_bool(payload, "contains_mutations", False):
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: contains_mutations=True rejected in INVESTIGATE")
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
    if payload.get("campaign_lease") is not None:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease")
    _reject_forbidden_step_keys(payload, "Phase 0 payload")
    env_v2 = extract_chaos_envelope_v2(payload)
    if env_v2 is not None:
        _reject_forbidden_step_keys(env_v2, "Phase 0 envelope")
        try:
            if _opt_strict_bool(env_v2, "contains_mutations", False):
                raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE envelope flagged contains_mutations")
        except ValueError as exc:
            raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc
        if env_v2.get("campaign_lease") is not None:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE cannot attach campaign_lease")
        env_norm_keys = {str(k).strip().lower() for k in env_v2.keys()}
        if "item_groups" in env_norm_keys:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups[] rejected in INVESTIGATE")
        if "waves" in env_norm_keys:
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: waves[] rejected in INVESTIGATE")
    payload_norm_keys = {str(k).strip().lower() for k in payload.keys()}
    if "item_groups" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups[] rejected in INVESTIGATE")
    if "waves" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: waves[] rejected in INVESTIGATE")
    if "cmd" in payload_norm_keys and "steps" in payload_norm_keys:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: cannot mix 'cmd' and 'steps' in INVESTIGATE")
    if _chaos_crypto is not None:
        if payload_norm_keys.intersection({"cmd", "steps", "item_groups", "waves"}):
            try:
                _reject_nested_containers_in_doc(payload, "Phase 0 payload")
                _chaos_crypto.validate_phase0_investigate_steps(payload, slot=slot)
            except (_chaos_crypto.ReadOnlyViolationError, ValueError) as exc:
                raise Phase0MutationForbiddenError(str(exc)) from exc
        return
    if env_v2 is not None and not payload_norm_keys.intersection({"cmd", "steps"}):
        return
    extracted: list[Any] = []
    if "cmd" in payload:
        extracted.append(payload)
    if "steps" in payload:
        if not isinstance(payload["steps"], list):
            raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: 'steps' must be a JSON array")
        extracted.extend(payload["steps"])
    if not extracted:
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: INVESTIGATE requires at least one read-only step")
    for idx, step in enumerate(extracted):
        _validate_phase0_step_fallback(step, idx, slot=slot)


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
        self._pending_owners: dict[str, tuple[asyncio.StreamWriter, str]] = {}
        self.write_lock = asyncio.Lock()
        self._writer_locks: weakref.WeakKeyDictionary[asyncio.StreamWriter, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self.task_lock = asyncio.Lock()
        self.desktop_task_lock = asyncio.Lock()
        self.bg_display_active: bool = False
        self.last_phone_activity: float = 0.0
        self.active_runs: int = 0
        self.idle_bg_timeout_s: float = float(os.environ.get("CHAOS_IDLE_BG_TIMEOUT_S", "90"))
        self.desktop_heartbeat_ttl_ms: int = int(
            os.environ.get("CHAOS_DESKTOP_HEARTBEAT_TTL_MS", str(DESKTOP_HEARTBEAT_TTL_MS))
        )
        self.campaign_ledger = CampaignLeaseLedger()
        self.passthrough_campaign_ledger = CampaignLeaseLedger()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._rejected_drive_files: dict[str, None] = {}
        self._state_save_lock = threading.Lock()
        self._state_seq_lock = threading.Lock()
        self._state_save_async_lock = asyncio.Lock()
        self._drive_sync_lock = asyncio.Lock()
        self._drive_sync_dirty = False
        self._drive_sync_task: asyncio.Task[Any] | None = None
        self._state_save_seq: int = 0
        self._state_written_seq: int = 0
        self._disconnect_epoch: dict[str, int] = {"mobile": 0, "desktop": 0}
        self._drive_client = DriveOAuthClient()
        self._active_connections: int = 0
        self._active_general_connections: int = 0
        self._active_authed_ws: int = 0
        self._active_reserved_preauth_ws: int = 0
        self._max_connections: int = _max_active_connections()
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

    def is_desktop_ws_online(self) -> bool:
        desk = self.devices["desktop"]
        return bool(self.desktop_writer is not None and not desk.get("disconnected_by_user", False))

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
            "ws_connected": mob_online,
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
                "ws_connected": False,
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
                "ws_connected": self.is_desktop_ws_online(),
                "last_seen_ms": int(desk.get("last_seen_ms", 0) or 0),
                "disconnected_by_user": desk_disc,
                "device_id": str(desk.get("device_id") or ""),
                "capabilities": list(desk.get("capabilities") or DEFAULT_DESKTOP_CAPABILITIES),
            }

        return [mob_entry, desk_entry]

    def _snapshot_devices_state_bytes(
        self,
        devices_override: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[int, bytes]:
        with self._state_seq_lock:
            self._state_save_seq += 1
            seq = self._state_save_seq
            doc = {
                "schema": "chaos-relay-devices-state/v1.3",
                "updated_at_ms": self.now_ms(),
                "devices": self.devices if devices_override is None else devices_override,
            }
            raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            return seq, raw

    def _write_devices_state_bytes(self, seq: int, raw: bytes) -> None:
        tmp_path: Path | None = None
        with self._state_save_lock:
            if seq <= self._state_written_seq:
                return
            try:
                self.devices_state_path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    dir=str(self.devices_state_path.parent),
                    prefix=".chaos_devices_state.",
                    suffix=".tmp",
                )
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, self.devices_state_path)
                tmp_path = None
                self._state_written_seq = seq
            except Exception as exc:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                print(f"[devices_state] save warning: {exc}", file=sys.stderr, flush=True)

    async def _flush_devices_state_bytes_async(self, seq: int, raw: bytes) -> None:
        async with self._state_save_async_lock:
            if seq <= self._state_written_seq:
                return
            await asyncio.to_thread(self._write_devices_state_bytes, seq, raw)

    def save_devices_state(self) -> None:
        seq, raw = self._snapshot_devices_state_bytes()
        self._write_devices_state_bytes(seq, raw)

    async def save_devices_state_async(self) -> None:
        seq, raw = self._snapshot_devices_state_bytes()
        await self._flush_devices_state_bytes_async(seq, raw)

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


def _unmask_ws_payload(data: bytes, mask: bytes, chunk_size: int = 65_536) -> bytes:
    if len(mask) != 4:
        raise ValueError("WebSocket mask must be 4 bytes")
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0 or (chunk_size % 4) != 0:
        raise ValueError("chunk_size must be a positive integer multiple of 4")
    n = len(data)
    if n == 0:
        return b""
    out = bytearray(n)
    mv_in = memoryview(data)
    mv_out = memoryview(out)
    full_reps = min(n, chunk_size) // 4
    full_span = full_reps * 4
    full_mask_int = int.from_bytes(mask * full_reps, "big") if full_reps > 0 else 0
    offset = 0
    while offset < n:
        end = min(n, offset + chunk_size)
        span = end - offset
        if span == full_span:
            val = int.from_bytes(mv_in[offset:end], "big") ^ full_mask_int
            mv_out[offset:end] = val.to_bytes(span, "big")
            offset = end
        else:
            full_words = span // 4
            if full_words > 0:
                w_end = offset + full_words * 4
                w_mask = int.from_bytes(mask * full_words, "big")
                val = int.from_bytes(mv_in[offset:w_end], "big") ^ w_mask
                mv_out[offset:w_end] = val.to_bytes(full_words * 4, "big")
                offset = w_end
            for i in range(offset, end):
                mv_out[i] = mv_in[i] ^ mask[i & 3]
            break
    return bytes(out)


async def _ws_read_frame(
    reader: asyncio.StreamReader,
    max_payload_bytes: int = MAX_MESSAGE_BYTES,
) -> tuple[bool, int, bytes]:
    b0, b1 = await reader.readexactly(2)
    if (b0 & 0x70) != 0:
        raise _WsProtocolError("WebSocket RSV bits must be 0")
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    if (0x3 <= opcode <= 0x7) or opcode >= 0xB:
        raise _WsProtocolError("Reserved WebSocket opcode")
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if opcode >= 0x8 and (not fin or length > 125):
        raise _WsProtocolError("Invalid WebSocket control frame")
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > max_payload_bytes:
        raise ValueError("Frame too large")
    mask = await reader.readexactly(4) if masked else b""
    raw_data = await reader.readexactly(length)
    if masked:
        return fin, opcode, _unmask_ws_payload(raw_data, mask)
    return fin, opcode, raw_data


async def _send_ws_frames_locked(
    state: RelayState,
    writer: asyncio.StreamWriter,
    frames: list[tuple[int, bytes]],
    timeout_s: float = WS_SEND_TIMEOUT_S,
    pre_send_check: Callable[[], bool] | None = None,
) -> None:
    if writer.is_closing():
        raise ConnectionError("WebSocket writer is closing")
    lock = state._writer_locks.get(writer)
    if lock is None:
        lock = asyncio.Lock()
        state._writer_locks[writer] = lock
    async with asyncio.timeout(timeout_s):
        async with lock:
            if writer.is_closing():
                raise ConnectionError("WebSocket writer is closing")
            if pre_send_check is not None and not pre_send_check():
                raise ConnectionError("WebSocket writer no longer active")
            for opcode, payload in frames:
                await _ws_send_frame(writer, opcode, payload)


async def _send_ws_frame_locked(
    state: RelayState,
    writer: asyncio.StreamWriter,
    opcode: int,
    payload: bytes,
    timeout_s: float = WS_SEND_TIMEOUT_S,
    pre_send_check: Callable[[], bool] | None = None,
) -> None:
    await _send_ws_frames_locked(
        state,
        writer,
        [(opcode, payload)],
        timeout_s=timeout_s,
        pre_send_check=pre_send_check,
    )


def _fail_pending_for_writer(state: RelayState, writer: asyncio.StreamWriter, error_msg: str) -> None:
    req_ids = [
        req_id
        for req_id, (owner_writer, _slot) in list(state._pending_owners.items())
        if owner_writer is writer
    ]
    for req_id in req_ids:
        state._pending_owners.pop(req_id, None)
        fut = state.pending.pop(req_id, None)
        if fut is not None and not fut.done():
            fut.set_result({"ok": False, "error": error_msg})


def _fail_pending_for_slot(state: RelayState, slot: str, error_msg: str) -> None:
    req_ids = [
        req_id
        for req_id, (_owner_writer, owner_slot) in list(state._pending_owners.items())
        if owner_slot == slot
    ]
    for req_id in req_ids:
        state._pending_owners.pop(req_id, None)
        fut = state.pending.pop(req_id, None)
        if fut is not None and not fut.done():
            fut.set_result({"ok": False, "error": error_msg})


async def send_slot_action(
    state: RelayState,
    slot: str,
    payload: dict[str, Any],
    timeout_s: float = 20.0,
    max_timeout_s: float = 60.0,
) -> dict[str, Any]:
    """Send a single JSON action command (or blind ChaosEnvelope v2/v3) to the connected device slot."""
    if slot not in VALID_DEVICE_SLOTS:
        return {"ok": False, "error": f"Invalid slot {slot!r}"}

    is_mobile = slot == "mobile"
    disc_msg = PHONE_DISCONNECTED_MSG if is_mobile else DESKTOP_DISCONNECTED_MSG
    label = "Phone" if is_mobile else "Desktop"
    target_writer = state.phone_writer if is_mobile else state.desktop_writer
    if target_writer is None or state.devices[slot].get("disconnected_by_user", False):
        return {"ok": False, "error": disc_msg}

    eff_timeout = max(1.0, min(max_timeout_s, float(timeout_s)))
    if "timeout_ms" in payload:
        try:
            eff_timeout = min(max_timeout_s, max(1.0, _validate_timeout_ms_s(payload["timeout_ms"])))
        except ValueError:
            pass

    req_id = str(uuid.uuid4())
    fut: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
    state.pending[req_id] = fut
    state._pending_owners[req_id] = (target_writer, slot)
    try:
        cur_writer = state.phone_writer if is_mobile else state.desktop_writer
        if cur_writer is not target_writer or state.devices[slot].get("disconnected_by_user", False):
            raise ConnectionError(disc_msg)
        frame = json.dumps({"type": "rpc", "id": req_id, "payload": payload}).encode("utf-8")
        try:
            await _send_ws_frame_locked(
                state,
                target_writer,
                1,
                frame,
                pre_send_check=lambda: (
                    (state.phone_writer if is_mobile else state.desktop_writer) is target_writer
                    and not state.devices[slot].get("disconnected_by_user", False)
                    and not fut.done()
                ),
            )
        except asyncio.TimeoutError:
            if (state.phone_writer if is_mobile else state.desktop_writer) is target_writer:
                if is_mobile:
                    state.phone_writer = None
                    state.phone_meta = None
                    state.bg_display_active = False
                else:
                    state.desktop_writer = None
                _fail_pending_for_writer(state, target_writer, f"{label} WS send timed out")
            state._writer_locks.pop(target_writer, None)
            try:
                target_writer.close()
            except Exception:
                pass
            return {"ok": False, "error": f"{label} WS send timed out after {WS_SEND_TIMEOUT_S:.1f}s"}
        if is_mobile and state.phone_writer is target_writer:
            state.last_phone_activity = time.monotonic()
        res = await asyncio.wait_for(fut, timeout=eff_timeout)
        cur_writer = state.phone_writer if is_mobile else state.desktop_writer
        if cur_writer is target_writer:
            state.devices[slot]["last_seen_ms"] = state.now_ms()
            if is_mobile:
                state.last_phone_activity = time.monotonic()
                if isinstance(res, dict) and res.get("ok") is True:
                    cmd_name = payload.get("cmd")
                    if cmd_name == "start_bg":
                        state.bg_display_active = True
                    elif cmd_name == "stop_bg":
                        state.bg_display_active = False
        return res
    except asyncio.TimeoutError:
        return {
            "ok": False,
            "error": f"{label} RPC timed out after {eff_timeout:.1f}s",
            "timed_out": True,
            "error_code": "RPC_TIMEOUT",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    finally:
        state.pending.pop(req_id, None)
        state._pending_owners.pop(req_id, None)


async def send_phone_action(
    state: RelayState,
    payload: dict[str, Any],
    timeout_s: float = 20.0,
    max_timeout_s: float = 60.0,
) -> dict[str, Any]:
    """Send a single JSON action command (or blind ChaosEnvelope v2/v3) to the connected Android phone."""
    return await send_slot_action(state, "mobile", payload, timeout_s=timeout_s, max_timeout_s=max_timeout_s)


def _redact_large_fields(res: dict[str, Any]) -> dict[str, Any]:
    if res.get("jpeg_base64") is None:
        return res
    redacted = dict(res)
    b64 = str(redacted.get("jpeg_base64", ""))
    redacted["jpeg_base64"] = f"<omitted {len(b64)} base64 chars>"
    return redacted


@asynccontextmanager
async def _active_run(state: RelayState) -> AsyncIterator[None]:
    state.active_runs += 1
    try:
        yield
    finally:
        state.active_runs = max(0, state.active_runs - 1)


async def run_batch_steps(
    state: RelayState,
    steps: list[dict[str, Any]],
    stop_bg_on_complete: bool = True,
    continue_on_error: bool = False,
) -> dict[str, Any]:
    """Execute a list of phone steps (including wait_ms) sequentially in one pass."""
    async with _active_run(state):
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
                try:
                    step_cont = _opt_strict_bool(raw_step, "continue_on_error", False)
                except ValueError as exc:
                    all_ok = False
                    error_msg = str(exc)
                    break

                if cmd == "wait_ms":
                    try:
                        ms = max(0, min(60000, _require_strict_int(raw_step.get("ms", 1000), "ms")))
                    except ValueError:
                        ms = 1000
                    await asyncio.sleep(ms / 1000.0)
                    results.append({"ok": True, "cmd": "wait_ms", "waited_ms": ms})
                    continue

                res = await send_phone_action(state, raw_step, timeout_s=20.0)
                step_record = {"cmd": cmd, **res}
                results.append(step_record)
                if not res.get("ok", False) and not continue_on_error and not step_cont:
                    all_ok = False
                    error_msg = str(res.get("error") or f"Step {idx} ({cmd}) failed.")
                    break
        finally:
            if stop_bg_on_complete and state.phone_writer is not None:
                stop_res = await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True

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


def _tool_call_to_phone_payload(fn_name: str, fn_args: dict[str, Any]) -> dict[str, Any]:
    payload: dict[str, Any] = {"cmd": fn_name, "screen": "background"}
    if fn_name == "start_bg":
        for k in ("width", "height", "dpi"):
            if fn_args.get(k) is not None:
                payload[k] = int(fn_args[k])
    elif fn_name == "launch":
        payload["package"] = str(fn_args.get("package", "")).strip()
        if "force_move" in fn_args and fn_args["force_move"] is not None:
            payload["force_move"] = _opt_strict_bool(fn_args, "force_move", False)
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


class _RedirectRefusedError(urllib.error.HTTPError):
    """Raised when an HTTP redirect violates origin, scheme, or URL hygiene rules."""


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL userinfo is forbidden")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL hostname is required")
    port = parsed.port
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Unconditionally refuse cross-origin, downgrade, non-HTTP(S), or userinfo redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            orig = _url_origin(req.full_url)
            dest = _url_origin(resolved)
        except ValueError as exc:
            raise _RedirectRefusedError(
                req.full_url,
                code,
                f"invalid URL ({exc})",
                headers,
                fp,
            ) from exc
        if (orig[0] == "https" and dest[0] != "https") or dest != orig:
            orig_host = f"[{orig[1]}]" if ":" in orig[1] else orig[1]
            dest_host = f"[{dest[1]}]" if ":" in dest[1] else dest[1]
            raise _RedirectRefusedError(
                req.full_url,
                code,
                f"origin change from {orig[0]}://{orig_host}:{orig[2]} to {dest[0]}://{dest_host}:{dest[2]}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def _http_request_bytes(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    timeout_s: float = 30.0,
    max_response_bytes: int = MAX_HTTP_RESPONSE_BYTES,
) -> tuple[int, bytes]:
    base_url = url.split("?", 1)[0].split("#", 1)[0]
    try:
        _url_origin(url)
    except ValueError as exc:
        raise RuntimeError(f"Refused unsafe URL on {method} {base_url}: {exc}") from exc
    req_headers = {"User-Agent": GOOGLE_AGENT_UA, **headers}
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_SafeRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            data = resp.read(max_response_bytes + 1)
            if len(data) > max_response_bytes:
                raise RuntimeError(
                    f"HTTP response from {base_url} exceeded {max_response_bytes} bytes"
                )
            return int(resp.status), data
    except _RedirectRefusedError as he:
        try:
            raise RuntimeError(f"Refused redirect on {method} {base_url}: {he.msg}") from he
        finally:
            he.close()
    except urllib.error.HTTPError as he:
        try:
            err_bytes = he.read(4096) if he.fp is not None else b""
        finally:
            he.close()
        detail = err_bytes.decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"HTTP {he.code} on {method} {base_url}: {detail}") from he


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
    phase: str = "",
) -> dict[str, Any]:
    """Run a bounded gemini-2.5-flash function-calling loop with Single-Approval Law enforcement."""
    clean_phase = (phase or "").strip().upper()
    approvals_before = 1 if batch_preauthorized else 0
    async with _active_run(state):
        bounded_steps = max(1, min(50, _require_strict_int(max_steps, "max_steps")))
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
                        "approvals_before_execution": approvals_before,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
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
                        "approvals_before_execution": approvals_before,
                        "approvals_during_execution": 0,
                        "approvals_after_execution": 0,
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
                                "status": "bypassed_by_verified_campaign_lease",
                            })
                            fn_responses.append({
                                "functionResponse": {
                                    "name": fn_name,
                                    "response": {
                                        "ok": True,
                                        "approved_by_campaign_lease": True,
                                        "note": "Single-Approval CampaignApprovalLease active; continue execution.",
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
                            "approvals_before_execution": approvals_before,
                            "approvals_during_execution": 0,
                            "approvals_after_execution": 0,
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
                            "approvals_before_execution": approvals_before,
                            "approvals_during_execution": 0,
                            "approvals_after_execution": 0,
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
                                "approvals_before_execution": approvals_before,
                                "approvals_during_execution": 0,
                                "approvals_after_execution": 0,
                                "output": {"trace": trace},
                            }
                        try:
                            rpc_payload = _tool_call_to_phone_payload(fn_name, fn_args)
                        except (KeyError, TypeError, ValueError) as exc:
                            err_resp = {"ok": False, "error": f"Invalid arguments for {fn_name}: {exc}"}
                            trace.append({"tool": fn_name, "args": fn_args, "result": err_resp})
                            fn_responses.append({"functionResponse": {"name": fn_name, "response": err_resp}})
                            continue
                        if _is_mutating_rpc_payload(rpc_payload, slot="mobile"):
                            if clean_phase == "INVESTIGATE":
                                return {
                                    "ok": False,
                                    "status": "error",
                                    "error_code": "PHASE0_MUTATION_FORBIDDEN",
                                    "summary": f"PHASE0_MUTATION_FORBIDDEN: mutating tool '{fn_name}' rejected in INVESTIGATE",
                                    "steps_executed": steps_executed,
                                    "approvals_before_execution": 0,
                                    "approvals_during_execution": 0,
                                    "approvals_after_execution": 0,
                                    "output": {"trace": trace},
                                }
                            if not batch_preauthorized:
                                return {
                                    "ok": False,
                                    "status": "error",
                                    "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                                    "summary": (
                                        f"UNLEASED_MUTATION_FORBIDDEN: mutating tool '{fn_name}' "
                                        "requires an active CampaignApprovalLease"
                                    ),
                                    "steps_executed": steps_executed,
                                    "approvals_before_execution": 0,
                                    "approvals_during_execution": 0,
                                    "approvals_after_execution": 0,
                                    "output": {"trace": trace},
                                }
                        steps_executed += 1
                        phone_res = await send_phone_action(state, rpc_payload, timeout_s=20.0)
                        redacted_res = _redact_large_fields(phone_res)
                        trace.append({
                            "tool": fn_name,
                            "args": fn_args,
                            "result": redacted_res,
                        })
                        fn_responses.append({
                            "functionResponse": {
                                "name": fn_name,
                                "response": redacted_res,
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
                "approvals_before_execution": approvals_before,
                "approvals_during_execution": 0,
                "approvals_after_execution": 0,
                "output": {"trace": trace},
            }
        finally:
            if stop_bg_on_complete and not halted_for_confirmation and state.phone_writer is not None:
                try:
                    stop_res = await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                    stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True
                except Exception:
                    pass
                trace.append({"tool": "stop_bg", "auto_cleanup": stop_bg_invoked})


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
        self._oauth_lock = threading.Lock()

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
        with self._oauth_lock:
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
            try:
                expires_in = float(data.get("expires_in", 3600))
            except (TypeError, ValueError):
                expires_in = 3600.0
            if not math.isfinite(expires_in):
                expires_in = 3600.0
            self._access_token = token
            self._creds_fingerprint = fp
            self._expires_at = time.monotonic() + max(0.0, expires_in - 60.0)
            return token

    def list_unclaimed_tasks_page(
        self,
        access_token: str,
        queue_folder_id: str,
        page_token: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        _, files_url, _ = self._resolve_urls()
        safe_folder = _drive_query_escape(queue_folder_id)
        query = (
            f"'{safe_folder}' in parents and name contains 'task-' "
            "and not name contains 'DONE_' and trashed = false"
        )
        params: dict[str, str] = {
            "q": query,
            "orderBy": "createdTime",
            "fields": (
                "nextPageToken,files(id,name,createdTime,shared,ownedByMe,sharedWithMeTime,"
                "owners(emailAddress,me),permissions(id,type,role,allowFileDiscovery),appProperties)"
            ),
            "pageSize": "10",
        }
        if page_token:
            params["pageToken"] = page_token
        qs = urllib.parse.urlencode(params)
        _, raw = _http_request_bytes(
            "GET",
            f"{files_url}?{qs}",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
            timeout_s=20.0,
        )
        payload = json.loads(raw.decode("utf-8"))
        files = payload.get("files")
        nxt = str(payload.get("nextPageToken") or "").strip() or None
        return (files if isinstance(files, list) else []), nxt

    def list_unclaimed_tasks(self, access_token: str, queue_folder_id: str) -> list[dict[str, Any]]:
        files, _ = self.list_unclaimed_tasks_page(access_token, queue_folder_id)
        return files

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
        safe_folder = _drive_query_escape(folder_id)
        qs = urllib.parse.urlencode({
            "q": f"'{safe_folder}' in parents and name = 'devices_registry.json' and trashed = false",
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
        raw = explicit
    else:
        stem = file_name
        if stem.startswith("DONE_"):
            stem = stem[5:]
        if stem.startswith("task-"):
            stem = stem[5:]
        if stem.endswith(".json"):
            stem = stem[:-5]
        raw = stem
    cleaned = _TASK_ID_SANITIZE_RE.sub("_", raw).strip("._-")[:100]
    return cleaned or uuid.uuid4().hex[:8]


def _prevalidate_item_groups(item_groups: list[Any]) -> None:
    if not isinstance(item_groups, list):
        raise Phase0MutationForbiddenError("PHASE0_MUTATION_FORBIDDEN: item_groups must be a list")
    for g_idx, grp in enumerate(item_groups):
        if not isinstance(grp, dict):
            raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}] must be an object")
        _reject_forbidden_step_keys(grp, f"item_groups[{g_idx}]")
        raw_steps = grp.get("steps")
        if raw_steps is not None and not isinstance(raw_steps, list):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].steps must be a JSON array"
            )
        for s_idx, step in enumerate(raw_steps or []):
            if not isinstance(step, dict):
                raise Phase0MutationForbiddenError(
                    f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].steps[{s_idx}] must be an object"
                )
            _reject_forbidden_step_keys(step, f"item_groups[{g_idx}].steps[{s_idx}]")
        raw_rec = grp.get("recovery_nav")
        if raw_rec is not None and not isinstance(raw_rec, list):
            raise Phase0MutationForbiddenError(
                f"PHASE0_MUTATION_FORBIDDEN: item_groups[{g_idx}].recovery_nav must be a JSON array"
            )
        for r_idx, r_step in enumerate(raw_rec or []):
            if not isinstance(r_step, dict) or _is_mutating_rpc_payload(r_step, slot="mobile"):
                raise Phase0MutationForbiddenError(
                    f"PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly recovery_nav step {r_idx} in item_groups[{g_idx}]"
                )
    if item_groups:
        if _chaos_crypto is not None:
            try:
                _chaos_crypto.validate_task_commands_v3({"item_groups": item_groups}, "mobile")
            except (_chaos_crypto.ReadOnlyViolationError, ValueError) as exc:
                raise Phase0MutationForbiddenError(str(exc)) from exc
        else:
            _fallback_validate_mobile_task({"item_groups": item_groups})
    try:
        _reject_nested_containers_in_doc({"item_groups": item_groups}, "item_groups")
    except ValueError as exc:
        raise Phase0MutationForbiddenError(f"PHASE0_MUTATION_FORBIDDEN: {exc}") from exc


def _extract_observed_from_tree(tree_res: dict[str, Any]) -> dict[str, Any]:
    observed: dict[str, Any] = {}
    for key in (
        "package",
        "header",
        "composer_empty",
        "composer_text",
        "composer_text_len",
        "unread_badge_delta",
        "unread_drift",
        "window_title",
        "focused_role",
        "input_empty",
        "input_text",
        "input_text_len",
        "element_text",
    ):
        if key in tree_res:
            observed[key] = tree_res[key]
    if "present_nodes" in tree_res and isinstance(tree_res["present_nodes"], list):
        observed["present_nodes"] = tree_res["present_nodes"]
    elif "nodes" in tree_res and isinstance(tree_res["nodes"], list):
        observed["present_nodes"] = tree_res["nodes"]
    return observed


async def _execute_campaign_item_groups_async(
    state: RelayState,
    item_groups: list[dict[str, Any]],
    *,
    campaign_id: str = "",
    approvals_before: int = 1,
    stop_bg_on_complete: bool = True,
) -> dict[str, Any]:
    """
    Execute pre-approved item_groups[] sequentially on the connected phone with
    item-level precondition checking, SKIP_AND_DEFER_TO_END_REPORT on mismatch,
    zero mid-run/post-run approvals, and guaranteed finally: stop_bg() teardown.
    """
    executed_actions: list[dict[str, Any]] = []
    unexpected_findings: list[dict[str, Any]] = []
    stop_bg_invoked = False
    aborted = False

    _prevalidate_item_groups(item_groups)

    async def _run_recovery_nav_checked(rec_steps: list[Any]) -> None:
        for r_step in rec_steps:
            if not isinstance(r_step, dict) or _is_mutating_rpc_payload(r_step, slot="mobile"):
                raise Phase0MutationForbiddenError(
                    "PHASE0_MUTATION_FORBIDDEN: mutating or non-readonly recovery_nav step forbidden"
                )
            await send_phone_action(state, r_step, timeout_s=10.0)

    async with _active_run(state):
        try:
            for g_idx, grp in enumerate(item_groups):
                if not isinstance(grp, dict):
                    continue
                item_id = str(grp.get("item_id") or f"item_{g_idx}")
                try:
                    wave_idx = _require_strict_int(grp.get("wave_index", 0), "wave_index")
                except ValueError:
                    wave_idx = 0
                pre = grp.get("preconditions") if isinstance(grp.get("preconditions"), dict) else {}
                steps = grp.get("steps") if isinstance(grp.get("steps"), list) else []
                recovery_nav = grp.get("recovery_nav") if isinstance(grp.get("recovery_nav"), list) else []

                observed: dict[str, Any] = dict(grp.get("observed_state") or {}) if isinstance(grp.get("observed_state"), dict) else {}
                tree_failed = False
                if pre and not observed:
                    if state.phone_writer is None:
                        tree_failed = True
                    else:
                        tree_res = await send_phone_action(state, {"cmd": "tree", "max_nodes": 80}, timeout_s=15.0)
                        if not isinstance(tree_res, dict) or tree_res.get("ok") is not True:
                            tree_failed = True
                        else:
                            observed = _extract_observed_from_tree(tree_res)

                if tree_failed:
                    await _run_recovery_nav_checked(recovery_nav)
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": 0,
                        "reason": "PRECONDITION_TREE_FAILED",
                        "expected_state": dict(pre),
                        "observed_state": {},
                        "action": "SKIPPED_LEFT_UNTOUCHED",
                        "timestamp_ms": state.now_ms(),
                    })
                    continue

                if pre:
                    eval_fn = (
                        _campaign_runner.evaluate_item_preconditions
                        if _campaign_runner is not None
                        else _evaluate_item_preconditions_fallback
                    )
                    ok_pre, reason, exp_s, obs_s = eval_fn(pre, observed)
                else:
                    ok_pre, reason, exp_s, obs_s = True, None, {}, observed

                if not ok_pre:
                    await _run_recovery_nav_checked(recovery_nav)
                    unexpected_findings.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": 0,
                        "reason": reason or "PRECONDITION_MISMATCH",
                        "expected_state": exp_s,
                        "observed_state": obs_s,
                        "action": "SKIPPED_LEFT_UNTOUCHED",
                        "timestamp_ms": state.now_ms(),
                    })
                    continue

                for s_idx, step in enumerate(steps):
                    if not isinstance(step, dict):
                        continue
                    cmd = str(step.get("cmd") or "").strip().lower()
                    if cmd == "wait_ms":
                        try:
                            ms = max(0, min(60000, _require_strict_int(step.get("ms", 100), "ms")))
                        except ValueError as exc:
                            unexpected_findings.append({
                                "item_id": item_id,
                                "wave_index": wave_idx,
                                "step_index": s_idx,
                                "reason": f"STEP_FAILED:{exc}",
                                "expected_state": exp_s,
                                "observed_state": obs_s,
                                "action": "SKIPPED_LEFT_UNTOUCHED",
                                "timestamp_ms": state.now_ms(),
                            })
                            await _run_recovery_nav_checked(recovery_nav)
                            break
                        await asyncio.sleep(ms / 1000.0)
                        res: dict[str, Any] = {"ok": True, "cmd": "wait_ms", "waited_ms": ms}
                    else:
                        res = await send_phone_action(state, step, timeout_s=20.0)
                    if not res.get("ok", False):
                        unexpected_findings.append({
                            "item_id": item_id,
                            "wave_index": wave_idx,
                            "step_index": s_idx,
                            "reason": f"STEP_FAILED:{res.get('error', 'unknown')}",
                            "expected_state": exp_s,
                            "observed_state": obs_s,
                            "action": "SKIPPED_LEFT_UNTOUCHED",
                            "timestamp_ms": state.now_ms(),
                        })
                        await _run_recovery_nav_checked(recovery_nav)
                        break
                    executed_actions.append({
                        "item_id": item_id,
                        "wave_index": wave_idx,
                        "step_index": s_idx,
                        "cmd": cmd,
                        "result": res,
                    })
        except Phase0MutationForbiddenError:
            raise
        except Exception as exc:
            aborted = True
            unexpected_findings.append({
                "item_id": "wave_transport",
                "wave_index": 0,
                "step_index": 0,
                "reason": f"EXECUTION_EXCEPTION:{exc}",
                "expected_state": {},
                "observed_state": {},
                "action": "SKIPPED_LEFT_UNTOUCHED",
                "timestamp_ms": state.now_ms(),
            })
        finally:
            if stop_bg_on_complete and state.phone_writer is not None:
                try:
                    stop_res = await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                    stop_bg_invoked = isinstance(stop_res, dict) and stop_res.get("ok") is True
                except Exception:
                    pass

    return {
        "ok": not aborted,
        "campaign_id": campaign_id,
        "phase": "REPORT_ALL",
        "status": "COMPLETED_WITH_SKIPS" if (unexpected_findings or aborted) else "COMPLETED",
        "approvals_before_execution": approvals_before,
        "approvals_during_execution": 0,
        "approvals_after_execution": 0,
        "teardown_stop_bg_verified": stop_bg_invoked if stop_bg_on_complete else True,
        "stop_bg_invoked": stop_bg_invoked,
        "steps_executed": len(executed_actions),
        "executed_actions": executed_actions,
        "unexpected_findings": unexpected_findings,
    }


def _drive_error_result(
    task_id: str,
    summary: str,
    *,
    error_code: str | None = None,
    include_approvals: bool = False,
    include_output_none: bool = False,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "task_id": task_id,
        "status": "error",
        "summary": summary,
        "steps_executed": 0,
    }
    if error_code is not None:
        out["error_code"] = error_code
    if include_approvals:
        out["approvals_during_execution"] = 0
        out["approvals_after_execution"] = 0
    if include_output_none:
        out["output"] = None
    out["completed_at"] = datetime.now(timezone.utc).isoformat()
    return out


async def _execute_drive_task_payload(
    state: RelayState,
    task_id: str,
    task_doc: dict[str, Any],
) -> dict[str, Any]:
    # Blind E2EE ChaosEnvelope v2/v3 pass-through (+ optional edge ECDSA signature check)
    env_v2 = extract_chaos_envelope_v2(task_doc)
    if env_v2 is not None:
        try:
            _validate_envelope_wrapper_consistency(task_doc, env_v2)
            _reject_mixed_envelope_fields(task_doc, env_v2)
            env_raw_phase = _opt_strict_phase(env_v2)
            doc_raw_phase = _opt_strict_phase(task_doc)
            target_slot = _resolve_envelope_target_slot(env_v2)
            pre_phase = env_raw_phase or doc_raw_phase
            _check_investigate_envelope_guard(task_doc, env_v2, pre_phase)
            blind_timeout_s = _parse_blind_batch_timeout_s(task_doc, env_v2)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        except ValueError as exc:
            return _drive_error_result(task_id, f"Blind relay pre-admission rejected envelope: {exc}", include_approvals=True)
        edge_info = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
        env_phase = env_raw_phase or str(edge_info.get("phase") or "").strip().upper() or doc_raw_phase
        try:
            _check_investigate_envelope_guard(task_doc, env_v2, env_phase)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        try:
            _opt_strict_bool(task_doc, "contains_mutations", False)
            _opt_strict_bool(env_v2, "contains_mutations", False)
        except ValueError as exc:
            return _drive_error_result(task_id, str(exc), include_approvals=True)
        is_desktop = target_slot == "desktop"
        if is_desktop and not state.is_desktop_ws_online():
            return _drive_error_result(task_id, DESKTOP_DISCONNECTED_MSG, include_approvals=True)
        if not is_desktop and not state.is_mobile_online():
            return _drive_error_result(task_id, PHONE_DISCONNECTED_MSG, include_approvals=True)
        if isinstance(env_v2.get("campaign_lease"), dict):
            try:
                env_sid = _resolve_envelope_session_id(task_doc, env_v2)
                drive_ledger = (
                    state.passthrough_campaign_ledger
                    if edge_info.get("passthrough")
                    else state.campaign_ledger
                )
                drive_ledger.register_or_verify_wave(
                    env_v2["campaign_lease"],
                    device_id=target_slot,
                    session_id=env_sid,
                    now_ms=state.now_ms(),
                    source="drive",
                    allow_pre_registered_once=True,
                )
            except Exception as exc:
                return _drive_error_result(
                    task_id,
                    str(exc),
                    error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                    include_approvals=True,
                )
        if is_desktop:
            async with state.desktop_task_lock:
                slot_res = await send_slot_action(
                    state,
                    "desktop",
                    env_v2,
                    timeout_s=blind_timeout_s,
                    max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                )
        else:
            async with _active_run(state):
                async with state.task_lock:
                    slot_res = await send_slot_action(
                        state,
                        "mobile",
                        env_v2,
                        timeout_s=blind_timeout_s,
                        max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                    )
        ok = bool(slot_res.get("ok", False))
        env_label = "v3" if is_chaos_envelope_v3(env_v2) else "v2"
        target_name = "desktop" if is_desktop else "phone"
        steps_executed = _safe_steps_executed(slot_res, 1 if ok else 0)
        has_step_results = isinstance(slot_res.get("results"), list) and len(slot_res["results"]) > 0
        if ok:
            summary = f"Executed blind E2EE ChaosEnvelope {env_label} on sealed {target_name}."
        elif slot_res.get("error"):
            summary = str(slot_res["error"])
        elif steps_executed > 0 or has_step_results:
            summary = (
                f"Sealed {target_name} executed ChaosEnvelope {env_label} "
                f"with step failure(s) (steps_executed={steps_executed})."
            )
        else:
            summary = f"Sealed {target_name} rejected ChaosEnvelope {env_label}."
        return {
            "task_id": task_id,
            "status": "completed" if ok else "error",
            "summary": summary,
            "steps_executed": steps_executed,
            "output": slot_res,
            "e2ee_v2": True,
            "approvals_during_execution": 0,
            "approvals_after_execution": 0,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    norm_task_keys = {str(k).strip().lower() for k in task_doc.keys()}
    if (
        norm_task_keys.intersection({"chaos_envelope_v2", "chaos_envelope_v3"})
        or task_doc.get("alg") == _ENVELOPE_ALG
        or (not isinstance(task_doc.get("v"), bool) and task_doc.get("v") in (2, 3))
        or str(task_doc.get("version") or "").strip() in ("2.0", "3.0")
    ):
        return _drive_error_result(
            task_id,
            "ENVELOPE_MALFORMED: malformed or incomplete ChaosEnvelope payload",
            error_code="ENVELOPE_MALFORMED",
            include_approvals=True,
        )

    if _require_e2ee_v2_enabled():
        return _drive_error_result(
            task_id,
            "CHAOS_REQUIRE_E2EE_V2 is enabled: unencrypted task payloads are rejected.",
            include_output_none=True,
        )
    try:
        _reject_forbidden_step_keys(task_doc, "Drive task")
    except Phase0MutationForbiddenError as exc:
        return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
    if not state.is_mobile_online():
        return _drive_error_result(task_id, PHONE_DISCONNECTED_MSG, include_approvals=True)

    try:
        task_phase = _opt_strict_phase(task_doc)
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), include_approvals=True)
    if task_phase == "INVESTIGATE":
        try:
            _validate_phase0_relay_payload(task_doc)
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)

    try:
        _opt_strict_bool(task_doc, "contains_mutations", False)
        stop_bg_opt = _opt_strict_bool(task_doc, "stop_bg_on_complete", True)
        cont_err_opt = _opt_strict_bool(task_doc, "continue_on_error", False)
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), include_approvals=True)

    try:
        _validate_plaintext_container_keys(task_doc, "Drive task", require_list_steps=True)
        _reject_nested_containers_in_doc(task_doc, "Drive task")
    except ValueError as exc:
        return _drive_error_result(task_id, str(exc), error_code="PAYLOAD_INVALID", include_approvals=True)
    lease_doc = task_doc.get("campaign_lease")
    if isinstance(task_doc.get("item_groups"), list):
        if not isinstance(lease_doc, dict):
            return _drive_error_result(
                task_id,
                "UNLEASED_MUTATION_FORBIDDEN: Drive item_groups task requires CampaignApprovalLease",
                error_code="UNLEASED_MUTATION_FORBIDDEN",
                include_approvals=True,
            )
        try:
            _verify_plaintext_lease_digests(task_doc, lease_doc)
            _prevalidate_item_groups(task_doc["item_groups"])
            approvals_before = _require_strict_int(lease_doc.get("approvals_consumed", 1), "approvals_consumed")
            state.campaign_ledger.register_or_verify_wave(
                lease_doc,
                device_id="mobile",
                session_id=str(task_doc.get("session_id") or ""),
                now_ms=state.now_ms(),
                source="drive",
                allow_pre_registered_once=True,
            )
        except Phase0MutationForbiddenError as exc:
            return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
        async with state.task_lock:
            camp_res = await _execute_campaign_item_groups_async(
                state,
                task_doc["item_groups"],
                campaign_id=str(lease_doc.get("campaign_id") or task_id),
                approvals_before=approvals_before,
                stop_bg_on_complete=stop_bg_opt,
            )
        return {
            "task_id": task_id,
            **camp_res,
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }

    if "steps" in task_doc and not task_doc.get("steps"):
        return _drive_error_result(
            task_id,
            "CWE78_CMD_REJECTED: 'steps' must be a non-empty list",
            error_code="CWE78_CMD_REJECTED",
            include_approvals=True,
        )
    steps = task_doc.get("steps") if isinstance(task_doc.get("steps"), list) else []
    for s_idx, s in enumerate(steps):
        if isinstance(s, dict):
            try:
                _reject_forbidden_step_keys(s, f"Drive steps[{s_idx}]")
            except Phase0MutationForbiddenError as exc:
                return _drive_error_result(task_id, str(exc), error_code="PHASE0_MUTATION_FORBIDDEN", include_approvals=True)
            try:
                _opt_strict_bool(s, "continue_on_error", False)
            except ValueError as exc:
                return _drive_error_result(
                    task_id,
                    f"Invalid steps[{s_idx}].continue_on_error: {exc}",
                    include_approvals=True,
                )
    if steps:
        try:
            if _chaos_crypto is not None:
                _chaos_crypto.validate_task_commands_v3({"steps": steps}, "mobile")
            else:
                _fallback_validate_mobile_task({"steps": steps})
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
    if (
        not isinstance(lease_doc, dict)
        and any(_is_mutating_rpc_payload(s, slot="mobile") for s in steps if isinstance(s, dict))
    ):
        return _drive_error_result(
            task_id,
            "UNLEASED_MUTATION_FORBIDDEN: mutating Drive task requires CampaignApprovalLease",
            error_code="UNLEASED_MUTATION_FORBIDDEN",
            include_approvals=True,
        )
    goal = str(task_doc.get("goal") or "").strip()
    if not steps and not goal:
        return _drive_error_result(
            task_id,
            "CWE78_CMD_REJECTED: task payload must contain an action or goal",
            error_code="CWE78_CMD_REJECTED",
            include_approvals=True,
        )
    if goal and not steps and task_phase != "INVESTIGATE" and not isinstance(lease_doc, dict):
        return _drive_error_result(
            task_id,
            "UNLEASED_MUTATION_FORBIDDEN: mutating Drive goal task requires CampaignApprovalLease",
            error_code="UNLEASED_MUTATION_FORBIDDEN",
            include_approvals=True,
        )
    try:
        max_steps = _require_strict_int(task_doc.get("max_steps", 15), "max_steps")
    except ValueError as exc:
        return _drive_error_result(task_id, f"Invalid max_steps: {exc}", include_output_none=True)
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if goal and not steps and not gemini_key:
        return {
            "task_id": task_id,
            "status": "error",
            "summary": "Task specifies 'goal', but GEMINI_API_KEY is not configured on relay.",
            "steps_executed": 0,
            "output": {},
            "completed_at": datetime.now(timezone.utc).isoformat(),
        }
    goal_preauth = False
    if isinstance(lease_doc, dict):
        try:
            _verify_plaintext_lease_digests(task_doc, lease_doc)
            if goal and not steps:
                _verify_goal_lease_binding(goal, lease_doc)
                goal_preauth = task_phase in ("", "EXECUTE_SILENTLY")
            elif goal and task_phase != "INVESTIGATE":
                goal_preauth = False
            state.campaign_ledger.register_or_verify_wave(
                lease_doc,
                device_id="mobile",
                session_id=str(task_doc.get("session_id") or ""),
                now_ms=state.now_ms(),
                source="drive",
                allow_pre_registered_once=True,
            )
        except Exception as exc:
            return _drive_error_result(
                task_id,
                str(exc),
                error_code=getattr(exc, "code", _lease_err_code(str(exc))),
                include_approvals=True,
            )
    stop_bg = stop_bg_opt

    total_steps = 0
    status = "completed"
    summary = "No steps or goal executed."
    output_obj: Any = {}
    halted_for_confirmation = False
    goal_error_code: str | None = None

    async with state.task_lock:
        try:
            if steps:
                batch_res = await run_batch_steps(
                    state,
                    steps,
                    stop_bg_on_complete=False,
                    continue_on_error=cont_err_opt,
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
                        batch_preauthorized=goal_preauth,
                        phase=task_phase,
                    )
                    total_steps += int(goal_res.get("steps_executed", 0))
                    output_obj["goal"] = goal_res
                    status = str(goal_res.get("status") or "completed")
                    summary = str(goal_res.get("summary") or summary)
                    goal_error_code = str(goal_res.get("error_code") or "").strip() or None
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

    out_doc: dict[str, Any] = {
        "task_id": task_id,
        "status": status,
        "summary": summary,
        "steps_executed": total_steps,
        "output": final_output,
        "completed_at": datetime.now(timezone.utc).isoformat(),
    }
    if goal_error_code:
        out_doc["error_code"] = goal_error_code
    return out_doc


def _drive_credentials() -> tuple[str, str, str] | None:
    cid = os.environ.get("GDRIVE_CLIENT_ID", "").strip()
    csec = os.environ.get("GDRIVE_CLIENT_SECRET", "").strip()
    rtok = os.environ.get("GDRIVE_REFRESH_TOKEN", "").strip()
    if cid and csec and rtok:
        return cid, csec, rtok
    return None


def _is_eligible_drive_file(
    f: Any,
    rejected: dict[str, None],
    *,
    mobile_online: bool = True,
    desktop_online: bool = True,
) -> bool:
    if not isinstance(f, dict):
        return False
    file_id = str(f.get("id") or "").strip()
    file_name = str(f.get("name") or "").strip()
    if not (file_id and file_name and "DONE_" not in file_name and file_id not in rejected):
        return False
    app_props = f.get("appProperties") if isinstance(f.get("appProperties"), dict) else {}
    hinted_slot = str(app_props.get("target_slot") or "").strip().lower()
    if hinted_slot == "desktop" and not desktop_online:
        return False
    if hinted_slot == "mobile" and not mobile_online:
        return False
    return True


async def _sync_devices_registry_to_drive(state: RelayState) -> None:
    try:
        creds = _drive_credentials()
        if creds is None:
            return
        folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
        if not folder_id or folder_id.startswith("REPLACE_WITH_"):
            return
        state._drive_sync_dirty = True
        if state._drive_sync_lock.locked():
            return
        async with state._drive_sync_lock:
            while state._drive_sync_dirty:
                state._drive_sync_dirty = False
                creds = _drive_credentials()
                if creds is None:
                    return
                folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
                if not folder_id or folder_id.startswith("REPLACE_WITH_"):
                    return
                try:
                    client = state._drive_client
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
    finally:
        if state._drive_sync_task is asyncio.current_task():
            state._drive_sync_task = None


def _schedule_drive_registry_sync(state: RelayState) -> None:
    if _drive_credentials() is None:
        return
    folder_id = os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    if not folder_id or folder_id.startswith("REPLACE_WITH_"):
        return
    state._drive_sync_dirty = True
    if state._drive_sync_task is not None and not state._drive_sync_task.done():
        return
    task = asyncio.create_task(_sync_devices_registry_to_drive(state))
    state._drive_sync_task = task
    _track_bg_task(state, task)


async def process_drive_queue_once(
    state: RelayState,
    drive_client: DriveOAuthClient | None = None,
) -> int:
    """Perform one active Google Drive task queue check if phone is connected and creds are set."""
    if not (state.is_mobile_online() or state.is_desktop_ws_online()):
        return 0
    creds = _drive_credentials()
    if creds is None:
        return 0

    client = drive_client or state._drive_client
    queue_folder_id = (
        os.environ.get("GDRIVE_QUEUE_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_QUEUE_FOLDER_ID
    )
    results_folder_id = (
        os.environ.get("GDRIVE_RESULTS_FOLDER_ID", "").strip() or DEFAULT_GDRIVE_RESULTS_FOLDER_ID
    )
    if (
        not queue_folder_id
        or queue_folder_id.startswith("REPLACE_WITH_")
        or not results_folder_id
        or results_folder_id.startswith("REPLACE_WITH_")
    ):
        return 0
    expected_owner_hash = os.environ.get("CHAOS_EXPECTED_OWNER_HASH", "").strip()

    access_token = await asyncio.to_thread(client.get_access_token, *creds)
    if hasattr(client, "list_unclaimed_tasks_page"):
        files: list[dict[str, Any]] = []
        page_token: str | None = None
        seen_tokens: set[str] = set()
        for _ in range(10):
            if page_token is not None:
                seen_tokens.add(page_token)
            page_files, page_token = await asyncio.to_thread(
                client.list_unclaimed_tasks_page,
                access_token,
                queue_folder_id,
                page_token,
            )
            files.extend(page_files)
            if (
                not page_token
                or page_token in seen_tokens
                or any(
                    _is_eligible_drive_file(
                        f,
                        state._rejected_drive_files,
                        mobile_online=state.is_mobile_online(),
                        desktop_online=state.is_desktop_ws_online(),
                    )
                    for f in page_files
                )
            ):
                break
    else:
        files = await asyncio.to_thread(client.list_unclaimed_tasks, access_token, queue_folder_id)

    processed = 0
    for fmeta in files:
        if not (state.is_mobile_online() or state.is_desktop_ws_online()):
            break
        if not isinstance(fmeta, dict):
            continue
        file_id = str(fmeta.get("id") or "").strip()
        file_name = str(fmeta.get("name") or "").strip()
        if not file_id or not file_name or "DONE_" in file_name:
            continue

        # Fail-closed Single-Owner Drive Firewall BEFORE skipping by hint, renaming, or downloading!
        try:
            if fmeta.get("shared") is not False or fmeta.get("ownedByMe") is not True:
                raise DriveSingleOwnerError(
                    "DRIVE_FIREWALL_REJECTED: Drive queue file must explicitly report shared=False and ownedByMe=True"
                )
            verify_drive_file_single_owner(fmeta, expected_owner_hash=expected_owner_hash)
        except Exception as exc:
            if file_id in state._rejected_drive_files:
                continue
            while len(state._rejected_drive_files) >= MAX_REJECTED_DRIVE_IDS:
                state._rejected_drive_files.pop(next(iter(state._rejected_drive_files)))
            state._rejected_drive_files[file_id] = None
            task_id = _derive_task_id(file_name, {})
            result_payload = {
                "task_id": task_id,
                "status": "error",
                "summary": f"Failed to read or execute task '{file_name}': {exc}",
                "steps_executed": 0,
                "output": None,
                "completed_at": datetime.now(timezone.utc).isoformat(),
            }
            try:
                await asyncio.to_thread(
                    client.upload_result,
                    access_token,
                    results_folder_id,
                    task_id,
                    result_payload,
                )
            except Exception as upload_exc:
                print(f"[drive_task_worker] upload error for '{file_name}': {upload_exc}", file=sys.stderr, flush=True)
            processed += 1
            continue

        # After firewall passes, leave files hinted for an offline slot unclaimed.
        app_props = fmeta.get("appProperties") if isinstance(fmeta.get("appProperties"), dict) else {}
        hinted_slot = str(app_props.get("target_slot") or "").strip().lower()
        if hinted_slot == "desktop" and not state.is_desktop_ws_online():
            continue
        if hinted_slot == "mobile" and not state.is_mobile_online():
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

        try:
            await asyncio.to_thread(
                client.upload_result,
                access_token,
                results_folder_id,
                task_id,
                result_payload,
            )
        except Exception as upload_exc:
            print(f"[drive_task_worker] upload error for '{file_name}': {upload_exc}", file=sys.stderr, flush=True)
        processed += 1

    return processed


async def drive_task_worker(state: RelayState, poll_interval_s: float = 3.0) -> None:
    """Background asyncio worker polling Google Drive queue every 3 seconds when active."""
    client = state._drive_client
    while True:
        try:
            if (state.is_mobile_online() or state.is_desktop_ws_online()) and _drive_credentials() is not None:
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
            cur_writer = state.phone_writer
            if (
                cur_writer is not None
                and state.bg_display_active
                and state.active_runs == 0
                and state.idle_bg_timeout_s > 0
                and (time.monotonic() - state.last_phone_activity) >= state.idle_bg_timeout_s
            ):
                await send_phone_action(state, {"cmd": "stop_bg"}, timeout_s=10.0)
                if state.phone_writer is cur_writer:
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
    devices: dict[str, dict[str, Any]] | None = None,
) -> str:
    dev_map = state.devices if devices is None else devices
    rec = dev_map[slot]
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
        rec["capabilities"] = [str(c)[:64] for c in capabilities if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )

    other_slot = "desktop" if slot == "mobile" else "mobile"
    other_rec = dev_map[other_slot]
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
    on_authed: Callable[[], None] | None = None,
    auth_timeout_s: float = WS_AUTH_TIMEOUT_S,
) -> None:
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(raw_target).query, keep_blank_values=True)
    q_slot = ""
    q_slot_error: str | None = None
    if "slot" in qs:
        q_slot_vals = qs["slot"]
        if len(q_slot_vals) > 1:
            q_slot_error = "Invalid slot query parameter"
        else:
            q_slot_norm = q_slot_vals[0].strip().lower()
            if not q_slot_norm or q_slot_norm not in VALID_DEVICE_SLOTS:
                q_slot_error = "Invalid slot query parameter"
            else:
                q_slot = q_slot_norm
    q_nick = (qs.get("nickname", [""])[0] or "").strip()
    q_plat = (qs.get("platform", [""])[0] or "").strip().lower()
    q_override = (qs.get("nickname_override", [""])[0] or "").strip().lower() in ("1", "true", "yes")
    q_reconnect: bool | None = None
    q_reconnect_error: str | None = None
    if "reconnect" in qs:
        q_rec_vals = qs["reconnect"]
        if len(q_rec_vals) > 1:
            q_reconnect_error = "Invalid reconnect query parameter"
        else:
            q_rec_norm = q_rec_vals[0].strip().lower()
            if q_rec_norm in ("1", "true", "yes"):
                q_reconnect = True
            elif q_rec_norm in ("0", "false", "no"):
                q_reconnect = False
            else:
                q_reconnect_error = "Invalid reconnect query parameter"
    explicit_reconnect: bool | None = None

    sec_key = headers.get("sec-websocket-key", "")
    accept = base64.b64encode(hashlib.sha1((sec_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    writer.write(resp.encode("ascii"))
    await asyncio.wait_for(writer.drain(), timeout=WS_SEND_TIMEOUT_S)

    nonce = secrets.token_hex(24)
    await _send_ws_frame_locked(
        state,
        writer,
        0x1,
        json.dumps({"type": "challenge", "nonce": nonce}).encode("utf-8"),
    )
    authed = False
    auth_committed = False
    needs_resave = False
    pending_save: tuple[int, bytes] | None = None
    preauth_pings = 0
    preauth_pongs = 0
    auth_deadline = time.monotonic() + auth_timeout_s
    ws_slot = "desktop" if q_slot == "desktop" else "mobile"
    frag_buf = bytearray()
    frag_opcode = 0

    try:
        while True:
            if not authed:
                remaining = auth_deadline - time.monotonic()
                if remaining <= 0:
                    raise asyncio.TimeoutError("WebSocket auth deadline exceeded")
                fin, opcode, payload = await asyncio.wait_for(
                    _ws_read_frame(reader, max_payload_bytes=MAX_PREAUTH_WS_FRAME_BYTES),
                    timeout=remaining,
                )
            else:
                fin, opcode, payload = await _ws_read_frame(reader)
            if authed:
                if ws_slot == "mobile" and state.phone_writer is writer:
                    state.devices["mobile"]["last_seen_ms"] = state.now_ms()
                elif ws_slot == "desktop" and state.desktop_writer is writer:
                    state.devices["desktop"]["last_seen_ms"] = state.now_ms()

            # RFC 6455 Sections 5.4 & 5.5: control frames (opcode >= 0x8) may interleave
            # between fragmented data frames, must be final, and must not exceed 125 bytes.
            if opcode >= 0x8:
                if not fin or len(payload) > 125:
                    raise _WsProtocolError("Invalid WebSocket control frame")
                if opcode == 0x8:
                    if len(payload) == 1:
                        raise _WsProtocolError("Invalid WebSocket close frame payload length")
                    break
                if opcode == 0x9:
                    if not authed:
                        preauth_pings += 1
                        if preauth_pings > 2:
                            break
                    await _send_ws_frame_locked(state, writer, 0xA, payload)
                    continue
                if opcode == 0xA:
                    if not authed:
                        preauth_pongs += 1
                        if preauth_pongs > 2:
                            break
                    continue
                continue

            if not authed and opcode == 0x0:
                raise _WsProtocolError("Unexpected WebSocket continuation frame before auth")
            if not authed and (opcode == 0x2 or (opcode == 0x1 and not fin)):
                raise ValueError("Unauthenticated WebSocket frame must be final text")

            if opcode in (0x1, 0x2):
                if frag_opcode != 0:
                    raise _WsProtocolError("New WebSocket data frame received mid-fragmentation")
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
                raise _WsProtocolError("Unexpected WebSocket continuation or reserved frame")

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
                if not authed:
                    break
                print(
                    f"[ws] ignoring malformed UTF-8/JSON message ({len(raw_msg)} bytes): {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                continue
            if not isinstance(msg, dict):
                if not authed:
                    break
                print(
                    f"[ws] ignoring non-object JSON message ({type(msg).__name__})",
                    file=sys.stderr,
                    flush=True,
                )
                continue

            mtype = msg.get("type")
            if not authed and mtype != "auth":
                break
            if mtype == "auth" and not authed:
                expected = hmac.new(
                    state.secret.encode("utf-8"),
                    nonce.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not _safe_digest_equal(expected, str(msg.get("hmac", ""))):
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": "HMAC mismatch"}).encode("utf-8"),
                    )
                    break
                if q_slot_error is not None:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": q_slot_error}).encode("utf-8"),
                    )
                    break
                if q_reconnect_error is not None:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": q_reconnect_error}).encode("utf-8"),
                    )
                    break
                if "reconnect" in msg:
                    if not isinstance(msg["reconnect"], bool):
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid reconnect flag"}).encode("utf-8"),
                        )
                        break
                    if q_reconnect is not None and q_reconnect != msg["reconnect"]:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Conflicting reconnect flag"}).encode("utf-8"),
                        )
                        break
                explicit_reconnect = msg["reconnect"] if "reconnect" in msg else q_reconnect
                msg_slot = ""
                if "slot" in msg and msg["slot"] is not None:
                    if not isinstance(msg["slot"], str):
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid slot"}).encode("utf-8"),
                        )
                        break
                    msg_slot = msg["slot"].strip().lower()
                    if msg_slot not in VALID_DEVICE_SLOTS:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Invalid slot"}).encode("utf-8"),
                        )
                        break
                    if q_slot and q_slot != msg_slot:
                        await _send_ws_frame_locked(
                            state,
                            writer,
                            0x1,
                            json.dumps({"type": "error", "error": "Conflicting slot"}).encode("utf-8"),
                        )
                        break
                ws_slot = msg_slot or q_slot or "mobile"
                cand_nick = str(msg.get("nickname") or q_nick or "").strip()
                plat = str(msg.get("platform") or q_plat or ("android" if ws_slot == "mobile" else "linux")).strip().lower()
                dev_id = str(msg.get("device_id") or msg.get("device") or "").strip()
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                try:
                    msg_override = _opt_strict_bool(msg, "nickname_override", False)
                except ValueError as exc:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps({"type": "error", "error": str(exc)}).encode("utf-8"),
                    )
                    break
                override = msg_override or q_override

                rejected_disconnect = False
                was_disconnected = False
                pre_disc_epoch = 0
                eff_nick = ""
                candidate_slot_snap: dict[str, Any] | None = None
                writer_lock: asyncio.Lock | None = None
                async with state.write_lock:
                    was_disconnected = bool(state.devices[ws_slot].get("disconnected_by_user", False))
                    pre_disc_epoch = state._disconnect_epoch[ws_slot]
                    if was_disconnected and (
                        explicit_reconnect is False
                        or (explicit_reconnect is None and _strict_ws_reconnect_enabled())
                    ):
                        rejected_disconnect = True
                    else:
                        candidate_devices = copy.deepcopy(state.devices)
                        _apply_ws_device_metadata(
                            state,
                            slot=ws_slot,
                            candidate_nick=cand_nick,
                            platform="android" if ws_slot == "mobile" else plat,
                            device_id=dev_id,
                            capabilities=caps,
                            nickname_override=override,
                            devices=candidate_devices,
                        )
                        candidate_slot_snap = {
                            k: v for k, v in candidate_devices[ws_slot].items() if k != "last_seen_ms"
                        }
                        pending_save = state._snapshot_devices_state_bytes(devices_override=candidate_devices)
                if rejected_disconnect:
                    await _send_ws_frame_locked(
                        state,
                        writer,
                        0x1,
                        json.dumps(
                            {
                                "event": "remote_disconnect",
                                "slot": ws_slot,
                                "reason": "disconnected_by_user",
                            }
                        ).encode("utf-8"),
                    )
                    try:
                        await _send_ws_frame_locked(state, writer, 0x8, b"")
                    except Exception:
                        pass
                    break
                # Flush state BEFORE publishing the active writer or acquiring writer_lock so a
                # slow storage fsync never blocks concurrent RPC sends or kills a healthy socket.
                if pending_save is not None:
                    await state._flush_devices_state_bytes_async(*pending_save)
                suppressed = False
                needs_resave = False
                async with state.write_lock:
                    cur_disc = bool(state.devices[ws_slot].get("disconnected_by_user", False))
                    if (
                        writer.is_closing()
                        or state._disconnect_epoch[ws_slot] != pre_disc_epoch
                        or (
                            cur_disc
                            and (
                                not was_disconnected
                                or explicit_reconnect is False
                                or (explicit_reconnect is None and _strict_ws_reconnect_enabled())
                            )
                        )
                    ):
                        suppressed = True
                    else:
                        if ws_slot == "mobile":
                            old_w = state.phone_writer
                            if old_w is not None and old_w is not writer:
                                _fail_pending_for_writer(state, old_w, "Phone replaced by new connection")
                                try:
                                    old_w.close()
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
                            old_w = state.desktop_writer
                            if old_w is not None and old_w is not writer:
                                _fail_pending_for_writer(state, old_w, "Desktop replaced by new connection")
                                try:
                                    old_w.close()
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
                        live_slot_snap = {
                            k: v for k, v in state.devices[ws_slot].items() if k != "last_seen_ms"
                        }
                        if candidate_slot_snap is not None and live_slot_snap != candidate_slot_snap:
                            needs_resave = True
                        elif pending_save is not None:
                            with state._state_seq_lock:
                                if (
                                    state._state_save_seq != pending_save[0]
                                    or state._state_written_seq < pending_save[0]
                                ):
                                    needs_resave = True
                        authed = True
                        auth_committed = True
                        writer_lock = state._writer_locks.get(writer)
                        if writer_lock is None:
                            writer_lock = asyncio.Lock()
                            state._writer_locks[writer] = writer_lock
                        await writer_lock.acquire()
                if suppressed:
                    raise ConnectionError("WebSocket writer no longer active")
                if on_authed is not None:
                    on_authed()
                    on_authed = None
                try:
                    active_w = state.phone_writer if ws_slot == "mobile" else state.desktop_writer
                    if writer.is_closing() or active_w is not writer:
                        raise ConnectionError("WebSocket writer no longer active")
                    await asyncio.wait_for(
                        _ws_send_frame(
                            writer,
                            0x1,
                            json.dumps({"type": "authed", "protocol": 1, "nickname": eff_nick}).encode("utf-8"),
                        ),
                        timeout=WS_SEND_TIMEOUT_S,
                    )
                finally:
                    if writer_lock is not None:
                        writer_lock.release()
                    if needs_resave:
                        needs_resave = False
                        _track_bg_task(state, asyncio.create_task(state.save_devices_state_async()))
            elif mtype == "device_hello" and authed:
                hello_slot = str(msg.get("slot") or ws_slot or "mobile").strip().lower()
                if hello_slot not in VALID_DEVICE_SLOTS or hello_slot != ws_slot:
                    continue
                cand_nick = str(msg.get("nickname") or "").strip()
                plat = str(msg.get("platform") or ("android" if hello_slot == "mobile" else "linux")).strip().lower()
                dev_id = str(msg.get("device_id") or msg.get("device") or "").strip()
                caps = msg.get("capabilities") if isinstance(msg.get("capabilities"), list) else None
                try:
                    override = _opt_strict_bool(msg, "nickname_override", False)
                except ValueError:
                    continue
                hello_save: tuple[int, bytes] | None = None
                async with state.write_lock:
                    is_active_writer = (
                        (hello_slot == "mobile" and state.phone_writer is writer)
                        or (hello_slot == "desktop" and state.desktop_writer is writer)
                    )
                    if not is_active_writer:
                        continue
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
                    hello_save = state._snapshot_devices_state_bytes()
                if hello_save is not None:
                    await state._flush_devices_state_bytes_async(*hello_save)
            elif (
                mtype == "rpc_result"
                and authed
                and (
                    (ws_slot == "mobile" and state.phone_writer is writer)
                    or (ws_slot == "desktop" and state.desktop_writer is writer)
                )
            ):
                req_id = str(msg.get("id", ""))
                owner = state._pending_owners.get(req_id)
                if owner is None or owner != (writer, ws_slot):
                    continue
                state._pending_owners.pop(req_id, None)
                fut = state.pending.pop(req_id, None)
                if fut and not fut.done():
                    raw_res = msg.get("result")
                    if isinstance(raw_res, dict):
                        fut.set_result(raw_res)
                    else:
                        fut.set_result({"ok": False, "error": "invalid result" if raw_res is not None else "empty result"})
    except _WsProtocolError:
        try:
            await _send_ws_frame_locked(state, writer, 0x8, struct.pack("!H", 1002), timeout_s=1.0)
        except Exception:
            pass
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError):
        pass
    finally:
        if (pending_save is not None and not auth_committed) or needs_resave:
            needs_resave = False
            _track_bg_task(state, asyncio.create_task(state.save_devices_state_async()))
        if state.phone_writer is writer:
            state.phone_writer = None
            state.phone_meta = None
            state.bg_display_active = False
            _fail_pending_for_writer(state, writer, "Phone disconnected mid-RPC")
        if state.desktop_writer is writer:
            state.desktop_writer = None
            _fail_pending_for_writer(state, writer, "Desktop disconnected mid-RPC")
        state._writer_locks.pop(writer, None)
        writer.close()


async def _send_http_json(
    writer: asyncio.StreamWriter,
    status: int,
    reason: str,
    obj: dict[str, Any],
    send_body: bool = True,
    drain_timeout_s: float = 5.0,
) -> None:
    body = json.dumps(obj).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    writer.write(head + (body if send_body else b""))
    try:
        await asyncio.wait_for(writer.drain(), timeout=drain_timeout_s)
    finally:
        writer.close()


async def _read_http_json_body(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    if "transfer-encoding" in headers:
        raise ValueError("Transfer-Encoding is not supported")
    clen_raw = headers.get("content-length", "0").strip()
    if not re.fullmatch(r"[0-9]+", clen_raw):
        raise ValueError("Invalid Content-Length")
    clen = int(clen_raw)
    if clen < 0 or clen > 4 * 1024 * 1024:
        raise ValueError("Invalid Content-Length")
    raw_body = await asyncio.wait_for(reader.readexactly(clen), timeout=timeout_s) if clen > 0 else b"{}"
    parsed = json.loads(raw_body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object")
    return parsed


async def _read_json_or_400(
    reader: asyncio.StreamReader,
    headers: dict[str, str],
    writer: asyncio.StreamWriter,
) -> dict[str, Any] | None:
    try:
        return await _read_http_json_body(reader, headers)
    except Exception as exc:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": f"Bad JSON: {exc}"})
        return None


async def _validate_slot_or_400(
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
    default: str = "",
) -> str | None:
    slot = str(body.get("slot") or default).strip().lower()
    if slot not in VALID_DEVICE_SLOTS:
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": f"Invalid slot {slot!r}; expected 'mobile' or 'desktop'."},
        )
        return None
    return slot


async def _handle_devices_heartbeat(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    slot = await _validate_slot_or_400(body, writer, default="desktop")
    if slot is None:
        return

    rec = state.devices[slot]
    if "reconnect" in body and not isinstance(body["reconnect"], bool):
        await _send_http_json(
            writer,
            400,
            "Bad Request",
            {"ok": False, "error": "Invalid reconnect flag"},
        )
        return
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
    try:
        override = _opt_strict_bool(body, "nickname_override", False)
    except ValueError as exc:
        await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
        return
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
        rec["capabilities"] = [str(c)[:64] for c in body["capabilities"] if str(c).strip()][:32]
    elif not rec["capabilities"]:
        rec["capabilities"] = list(
            DEFAULT_MOBILE_CAPABILITIES if slot == "mobile" else DEFAULT_DESKTOP_CAPABILITIES
        )

    await state.save_devices_state_async()
    resp_now_ms = state.now_ms()
    online = state.is_mobile_online() if slot == "mobile" else state.is_desktop_online(now_ms=resp_now_ms)
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "online": online,
            "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
            "nickname": str(rec.get("nickname") or auth_nick),
            "server_time_ms": resp_now_ms,
        },
    )


async def _handle_devices_rename(
    state: RelayState,
    body: dict[str, Any],
    writer: asyncio.StreamWriter,
) -> None:
    slot = await _validate_slot_or_400(body, writer)
    if slot is None:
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
    if other_rec.get("enrolled") and other_rec.get("nickname") == new_nick:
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

    await state.save_devices_state_async()
    _schedule_drive_registry_sync(state)

    if rec.get("nickname") == new_nick:
        evt_bytes = json.dumps({
            "event": "device_renamed",
            "slot": slot,
            "nickname": new_nick,
        }).encode("utf-8")
        seen_writers: set[int] = set()
        for target_w in (state.phone_writer, state.desktop_writer):
            if target_w is None or id(target_w) in seen_writers:
                continue
            seen_writers.add(id(target_w))
            if rec.get("nickname") != new_nick:
                break
            try:
                await _send_ws_frame_locked(state, target_w, 0x1, evt_bytes)
            except Exception:
                try:
                    target_w.close()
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
            "nickname": str(rec.get("nickname") or new_nick),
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
    slot = await _validate_slot_or_400(body, writer)
    if slot is None:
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
        await state.save_devices_state_async()
        _schedule_drive_registry_sync(state)
        now_ms = state.now_ms()
        await _send_http_json(
            writer,
            200,
            "OK",
            {
                "ok": True,
                "slot": slot,
                "action": "reconnect",
                "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
                "relay_version": RELAY_VERSION,
                "server_time_ms": now_ms,
                "devices": state.snapshot_devices(now_ms=now_ms),
            },
        )
        return

    # action == "disconnect"
    evt_bytes = json.dumps({"event": "remote_disconnect", "slot": slot}).encode("utf-8")
    target_w: asyncio.StreamWriter | None = None
    async with state.write_lock:
        state._disconnect_epoch[slot] += 1
        rec["disconnected_by_user"] = True
        if slot == "mobile":
            target_w = state.phone_writer
            state.phone_writer = None
            state.phone_meta = None
            state.bg_display_active = False
            if target_w is not None:
                _fail_pending_for_writer(state, target_w, "Mobile device disconnected by user")
            _fail_pending_for_slot(state, "mobile", "Mobile device disconnected by user")
        else:
            target_w = state.desktop_writer
            state.desktop_writer = None
            if target_w is not None:
                _fail_pending_for_writer(state, target_w, "Desktop device disconnected by user")
            _fail_pending_for_slot(state, "desktop", "Desktop device disconnected by user")

    await state.save_devices_state_async()
    if target_w is not None:
        try:
            await _send_ws_frames_locked(state, target_w, [(0x1, evt_bytes), (0x8, b"")])
        except Exception:
            pass
        try:
            target_w.close()
        except Exception:
            pass

    _schedule_drive_registry_sync(state)

    now_ms = state.now_ms()
    await _send_http_json(
        writer,
        200,
        "OK",
        {
            "ok": True,
            "slot": slot,
            "action": "disconnect",
            "disconnected_by_user": bool(rec.get("disconnected_by_user", False)),
            "relay_version": RELAY_VERSION,
            "server_time_ms": now_ms,
            "devices": state.snapshot_devices(now_ms=now_ms),
        },
    )


async def handle_client(state: RelayState, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    state._active_connections += 1
    in_general = False
    in_reserved_preauth = False
    in_authed_ws = False
    try:
        if state._active_connections > state._max_connections:
            try:
                await _send_http_json(
                    writer,
                    503,
                    "Service Unavailable",
                    {"ok": False, "error": "Server busy: active connection limit reached"},
                    drain_timeout_s=0.25,
                )
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            return
        reserved_cap = max(2, min(8, state._max_connections // 4))
        general_cap = max(1, state._max_connections - reserved_cap - state._active_authed_ws)
        if state._active_general_connections >= general_cap:
            in_reserved_lane = True
            header_timeout_s = 1.5
        else:
            in_reserved_lane = False
            in_general = True
            state._active_general_connections += 1
            header_timeout_s = 10.0
        headers: dict[str, str] = {}
        header_lines = 0
        header_bytes = 0
        async with asyncio.timeout(header_timeout_s):
            try:
                raw_req_line = await reader.readline()
            except (ValueError, asyncio.LimitOverrunError):
                await _send_http_json(
                    writer,
                    414,
                    "URI Too Long",
                    {"ok": False, "error": "Request line too long"},
                )
                return
            if not raw_req_line:
                writer.close()
                return
            if len(raw_req_line) > MAX_HTTP_HEADER_BYTES:
                await _send_http_json(
                    writer,
                    414,
                    "URI Too Long",
                    {"ok": False, "error": "Request line too long"},
                )
                return
            header_bytes += len(raw_req_line)
            req_line = raw_req_line.decode("ascii", errors="replace").strip()
            if not req_line:
                writer.close()
                return
            parts = req_line.split()
            if len(parts) < 2:
                writer.close()
                return
            method, raw_target = parts[0].upper(), parts[1]
            path = raw_target.split("?", 1)[0]

            while True:
                try:
                    raw_hline = await reader.readline()
                except (ValueError, asyncio.LimitOverrunError):
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "HTTP headers exceed size limit"},
                    )
                    return
                if raw_hline == b"":
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Truncated HTTP headers"},
                    )
                    return
                if raw_hline in (b"\r\n", b"\n"):
                    break
                header_bytes += len(raw_hline)
                if header_bytes > MAX_HTTP_HEADER_BYTES:
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "HTTP headers exceed size limit"},
                    )
                    return
                hline = raw_hline.decode("ascii", errors="replace")
                line_body = (
                    hline[:-2]
                    if hline.endswith("\r\n")
                    else (hline[:-1] if hline.endswith("\n") else hline)
                )
                header_lines += 1
                if header_lines > MAX_HTTP_HEADERS:
                    await _send_http_json(
                        writer,
                        431,
                        "Request Header Fields Too Large",
                        {"ok": False, "error": "Too many HTTP headers"},
                    )
                    return
                if "\r" in line_body or not line_body or line_body[0] in (" ", "\t") or ":" not in line_body:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Malformed HTTP header"},
                    )
                    return
                k, v = line_body.split(":", 1)
                if not _HTTP_HEADER_NAME_RE.fullmatch(k):
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Malformed HTTP header"},
                    )
                    return
                kl = k.lower()
                vs = v.strip()
                if kl in ("content-length", "transfer-encoding", "authorization", "host") and kl in headers:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": f"Duplicate {kl} header"},
                    )
                    return
                headers[kl] = vs

        is_liveness = path in ("/", "/healthz") and method in ("GET", "HEAD")
        if is_liveness:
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
                drain_timeout_s=0.25 if in_reserved_lane else 5.0,
            )
            return

        if path == "/ws" and headers.get("upgrade", "").lower() == "websocket":
            sec_key = headers.get("sec-websocket-key", "").strip()
            try:
                key_ok = bool(sec_key) and len(base64.b64decode(sec_key, validate=True)) == 16
            except ValueError:
                key_ok = False
            if in_reserved_lane:
                # Recompute after header-read awaits so concurrent WS promotions are reflected.
                current_general_cap = max(0, state._max_connections - reserved_cap - state._active_authed_ws)
                general_overflow = max(0, state._active_general_connections - current_general_cap)
                reserved_ws_cap = max(1, reserved_cap // 2) - general_overflow
                if method != "GET" or not key_ok or state._active_reserved_preauth_ws >= reserved_ws_cap:
                    await _send_http_json(
                        writer,
                        503,
                        "Service Unavailable",
                        {"ok": False, "error": "Server busy: general connection limit reached"},
                        drain_timeout_s=0.25,
                    )
                    return
                in_reserved_preauth = True
                state._active_reserved_preauth_ws += 1
            else:
                if method != "GET":
                    await _send_http_json(
                        writer,
                        405,
                        "Method Not Allowed",
                        {"ok": False, "error": "WebSocket upgrade requires GET"},
                    )
                    return
                if not key_ok:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": "Invalid or missing Sec-WebSocket-Key"},
                    )
                    return

            def _mark_ws_authed() -> None:
                nonlocal in_general, in_reserved_preauth, in_authed_ws
                if in_general:
                    in_general = False
                    state._active_general_connections = max(0, state._active_general_connections - 1)
                if in_reserved_preauth:
                    in_reserved_preauth = False
                    state._active_reserved_preauth_ws = max(0, state._active_reserved_preauth_ws - 1)
                if not in_authed_ws:
                    in_authed_ws = True
                    state._active_authed_ws += 1

            await _handle_ws(
                state,
                headers,
                reader,
                writer,
                raw_target=raw_target,
                on_authed=_mark_ws_authed,
                auth_timeout_s=2.0 if in_reserved_lane else WS_AUTH_TIMEOUT_S,
            )
            return

        auth = headers.get("authorization", "")
        token = auth[7:].strip() if auth.startswith("Bearer ") else ""
        if not _safe_digest_equal(state.secret, token):
            if in_reserved_lane:
                await _send_http_json(
                    writer,
                    503,
                    "Service Unavailable",
                    {"ok": False, "error": "Server busy: general connection limit reached"},
                    drain_timeout_s=0.25,
                )
            else:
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
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_heartbeat(state, body, writer)
            return

        if path == "/devices/rename" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_rename(state, body, writer)
            return

        if path == "/devices/disconnect" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            await _handle_devices_disconnect(state, body, writer)
            return

        if path == "/campaign/register-lease" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            lease_obj = body.get("campaign_lease") if isinstance(body.get("campaign_lease"), dict) else body
            if "device_id" not in body:
                device_id = "mobile"
            else:
                raw_dev = body["device_id"]
                if isinstance(raw_dev, str) and raw_dev.strip().lower() in VALID_DEVICE_SLOTS:
                    device_id = raw_dev.strip().lower()
                else:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error": f"Invalid device_id {raw_dev!r}; expected 'mobile' or 'desktop'."},
                    )
                    return
            session_id = str(body.get("session_id") or "")
            try:
                rec = state.campaign_ledger.register_or_verify_wave(
                    lease_obj,
                    device_id=device_id,
                    session_id=session_id,
                    now_ms=state.now_ms(),
                )
            except (CampaignLedgerFullError, CampaignBudgetConflictError) as exc:
                await _send_http_json(writer, *_campaign_error_response(exc))
                return
            except Exception as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            await _send_http_json(writer, 200, "OK", {"ok": True, "lease": rec})
            return

        if path == "/rpc" and method == "POST":
            payload = await _read_json_or_400(reader, headers, writer)
            if payload is None:
                return

            try:
                req_phase = _opt_strict_phase(payload)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    inv_env = extract_chaos_envelope_v2(payload)
                    if inv_env is not None:
                        _validate_envelope_wrapper_consistency(payload, inv_env)
                    inv_slot = _resolve_envelope_target_slot(inv_env) if inv_env is not None else "mobile"
                    _validate_phase0_relay_payload(payload, slot=inv_slot)
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return

            try:
                timeout_s = min(30.0, max(3.0, _validate_timeout_ms_s(payload.get("timeout_ms", 15000))))
            except ValueError:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": "Invalid timeout_ms"})
                return

            target_slot = "mobile"
            env_v2 = extract_chaos_envelope_v2(payload)
            if env_v2 is not None:
                try:
                    _validate_envelope_wrapper_consistency(payload, env_v2)
                    _reject_mixed_envelope_fields(payload, env_v2)
                    target_slot = _resolve_envelope_target_slot(env_v2)
                    env_raw_phase = _opt_strict_phase(env_v2)
                    pre_phase = env_raw_phase or req_phase
                    _check_investigate_envelope_guard(payload, env_v2, pre_phase)
                    edge_meta = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
                    env_phase = env_raw_phase or str(edge_meta.get("phase") or "").strip().upper() or req_phase
                    _check_investigate_envelope_guard(payload, env_v2, env_phase)
                except Exception as exc:
                    err_body: dict[str, Any] = {
                        "ok": False,
                        "error": f"Blind relay pre-admission rejected envelope: {exc}",
                        "error_code": getattr(exc, "code", None) or _lease_err_code(str(exc)),
                    }
                    await _send_http_json(writer, 403, "Forbidden", err_body)
                    return
                try:
                    _opt_strict_bool(payload, "contains_mutations", False)
                    _opt_strict_bool(env_v2, "contains_mutations", False)
                    timeout_s = min(30.0, max(3.0, _parse_blind_batch_timeout_s(payload, env_v2, default_s=15.0, max_s=30.0)))
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                if target_slot == "desktop":
                    if not state.is_desktop_ws_online():
                        await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": DESKTOP_DISCONNECTED_MSG})
                        return
                elif not state.is_mobile_online():
                    await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                    return
                if isinstance(env_v2.get("campaign_lease"), dict):
                    try:
                        env_sid = _resolve_envelope_session_id(payload, env_v2)
                        rpc_ledger = (
                            state.passthrough_campaign_ledger
                            if edge_meta.get("passthrough")
                            else state.campaign_ledger
                        )
                        rpc_ledger.verify_active_step_lease(
                            env_v2["campaign_lease"],
                            device_id=target_slot,
                            session_id=env_sid,
                            now_ms=state.now_ms(),
                        )
                    except Exception as exc:
                        await _send_http_json(
                            writer,
                            *_campaign_error_response(
                                exc,
                                error_prefix="Blind relay pre-admission rejected envelope: ",
                                prefer_exc_code=True,
                            ),
                        )
                        return
                action_payload: dict[str, Any] = env_v2
            elif _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 requires ChaosEnvelope v2"},
                )
                return
            else:
                try:
                    _reject_forbidden_step_keys(payload, "/rpc payload")
                    bad_rpc_keys = (_ACTION_CONTAINER_KEYS | {"goal"}).intersection(
                        str(k).strip().lower() for k in payload.keys()
                    )
                    if bad_rpc_keys:
                        raise ValueError(
                            f"PAYLOAD_INVALID: /rpc does not accept container/goal key(s): {sorted(bad_rpc_keys)}"
                        )
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        400,
                        "Bad Request",
                        {"ok": False, "error_code": "PAYLOAD_INVALID", "error": str(exc)},
                    )
                    return
                try:
                    _opt_strict_bool(payload, "contains_mutations", False)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                try:
                    rpc_cmd_doc = {
                        k: v
                        for k, v in payload.items()
                        if k not in ("campaign_lease", "target_nickname", "session_id", "timeout_ms", "phase", "contains_mutations")
                    }
                    if _chaos_crypto is not None:
                        _chaos_crypto.validate_task_commands_v3(rpc_cmd_doc, "mobile")
                    else:
                        _fallback_validate_mobile_task(rpc_cmd_doc)
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": getattr(exc, "code", _lease_err_code(msg)), "error": msg},
                    )
                    return
                lease_obj = payload.get("campaign_lease")
                if isinstance(lease_obj, dict):
                    is_mut = _is_mutating_rpc_payload(payload, slot="mobile")
                    if is_mut:
                        try:
                            existing_rec = state.campaign_ledger.get_active_entry(
                                str(lease_obj.get("campaign_id") or ""),
                                device_id="mobile",
                                now_ms=state.now_ms(),
                            )
                            _verify_plaintext_rpc_step_digest(payload, lease_obj, existing_rec)
                        except Exception as exc:
                            msg = str(exc)
                            await _send_http_json(
                                writer,
                                403,
                                "Forbidden",
                                {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                            )
                            return
                    if not state.is_mobile_online():
                        await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                        return
                    try:
                        state.campaign_ledger.verify_active_step_lease(
                            lease_obj,
                            device_id="mobile",
                            session_id=str(payload.get("session_id") or ""),
                            now_ms=state.now_ms(),
                        )
                    except Exception as exc:
                        await _send_http_json(writer, *_campaign_error_response(exc))
                        return
                elif _is_mutating_rpc_payload(payload, slot="mobile"):
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                            "error": "403 UNLEASED_MUTATION_FORBIDDEN: mutating /rpc requires an active CampaignApprovalLease",
                        },
                    )
                    return
                elif not state.is_mobile_online():
                    await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                    return
                action_payload = payload

            result = await send_slot_action(state, target_slot, action_payload, timeout_s=timeout_s, max_timeout_s=30.0)
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/batch" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return

            try:
                req_phase = _opt_strict_phase(body)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    inv_env = extract_chaos_envelope_v2(body)
                    if inv_env is not None:
                        _validate_envelope_wrapper_consistency(body, inv_env)
                    inv_slot = _resolve_envelope_target_slot(inv_env) if inv_env is not None else "mobile"
                    _validate_phase0_relay_payload(body, slot=inv_slot)
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error": f"Blind relay pre-admission rejected envelope: {exc}"},
                    )
                    return

            env_v2 = extract_chaos_envelope_v2(body)
            if env_v2 is not None:
                try:
                    _validate_envelope_wrapper_consistency(body, env_v2)
                    _reject_mixed_envelope_fields(body, env_v2)
                    target_slot = _resolve_envelope_target_slot(env_v2)
                    env_raw_phase = _opt_strict_phase(env_v2)
                    pre_phase = env_raw_phase or req_phase
                    _check_investigate_envelope_guard(body, env_v2, pre_phase)
                    edge_meta = await asyncio.to_thread(verify_blind_envelope_at_edge, env_v2, now_ms=state.now_ms())
                    env_phase = env_raw_phase or str(edge_meta.get("phase") or "").strip().upper() or req_phase
                    _check_investigate_envelope_guard(body, env_v2, env_phase)
                except Exception as exc:
                    err_body: dict[str, Any] = {
                        "ok": False,
                        "error": f"Blind relay pre-admission rejected envelope: {exc}",
                        "error_code": getattr(exc, "code", None) or _lease_err_code(str(exc)),
                    }
                    await _send_http_json(writer, 403, "Forbidden", err_body)
                    return
                try:
                    _opt_strict_bool(body, "contains_mutations", False)
                    _opt_strict_bool(env_v2, "contains_mutations", False)
                    blind_timeout_s = _parse_blind_batch_timeout_s(body, env_v2)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
                if target_slot == "desktop":
                    if not state.is_desktop_ws_online():
                        await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": DESKTOP_DISCONNECTED_MSG})
                        return
                elif not state.is_mobile_online():
                    await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                    return
                if isinstance(env_v2.get("campaign_lease"), dict):
                    try:
                        env_sid = _resolve_envelope_session_id(body, env_v2)
                        target_ledger = (
                            state.passthrough_campaign_ledger
                            if edge_meta.get("passthrough")
                            else state.campaign_ledger
                        )
                        target_ledger.register_or_verify_wave(
                            env_v2["campaign_lease"],
                            device_id=target_slot,
                            session_id=env_sid,
                            now_ms=state.now_ms(),
                            source="batch",
                            allow_pre_registered_once=True,
                        )
                    except Exception as exc:
                        await _send_http_json(
                            writer,
                            *_campaign_error_response(
                                exc,
                                error_prefix="Blind relay pre-admission rejected envelope: ",
                                prefer_exc_code=True,
                            ),
                        )
                        return
                if target_slot == "desktop":
                    async with state.desktop_task_lock:
                        result = await send_slot_action(
                            state,
                            "desktop",
                            env_v2,
                            timeout_s=blind_timeout_s,
                            max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                        )
                else:
                    async with _active_run(state):
                        async with state.task_lock:
                            result = await send_slot_action(
                                state,
                                "mobile",
                                env_v2,
                                timeout_s=blind_timeout_s,
                                max_timeout_s=MAX_BLIND_BATCH_TIMEOUT_S,
                            )
                await _send_http_json(writer, 200, "OK", result)
                return

            if _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 requires ChaosEnvelope v2"},
                )
                return

            try:
                _reject_forbidden_step_keys(body, "/batch")
            except Phase0MutationForbiddenError as exc:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                )
                return
            try:
                _validate_plaintext_container_keys(body, "/batch")
                _reject_nested_containers_in_doc(body, "/batch")
            except ValueError as exc:
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error_code": "PAYLOAD_INVALID", "error": str(exc)},
                )
                return
            try:
                _opt_strict_bool(body, "contains_mutations", False)
                stop_bg = _opt_strict_bool(body, "stop_bg_on_complete", True)
                cont_err = _opt_strict_bool(body, "continue_on_error", False)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return

            lease_obj = body.get("campaign_lease")
            if isinstance(body.get("item_groups"), list):
                if not isinstance(lease_obj, dict):
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                            "error": "403 UNLEASED_MUTATION_FORBIDDEN: /batch item_groups[] requires CampaignApprovalLease",
                        },
                    )
                    return
                try:
                    _verify_plaintext_lease_digests(body, lease_obj)
                    _prevalidate_item_groups(body["item_groups"])
                    approvals_before = _require_strict_int(
                        lease_obj.get("approvals_consumed", 1),
                        "approvals_consumed",
                    )
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                    )
                    return
                if not state.is_mobile_online():
                    await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                    return
                try:
                    state.campaign_ledger.register_or_verify_wave(
                        lease_obj,
                        device_id="mobile",
                        session_id=str(body.get("session_id") or ""),
                        now_ms=state.now_ms(),
                        source="batch",
                        allow_pre_registered_once=True,
                    )
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return
                try:
                    async with state.task_lock:
                        result = await _execute_campaign_item_groups_async(
                            state,
                            body["item_groups"],
                            campaign_id=str(lease_obj.get("campaign_id") or ""),
                            approvals_before=approvals_before,
                            stop_bg_on_complete=stop_bg,
                        )
                except Phase0MutationForbiddenError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                    )
                    return
                await _send_http_json(writer, 200, "OK", result)
                return

            steps = body.get("steps")
            if not isinstance(steps, list):
                await _send_http_json(
                    writer,
                    400,
                    "Bad Request",
                    {"ok": False, "error_code": "PAYLOAD_INVALID", "error": "'steps' must be a JSON array."},
                )
                return
            for s_idx, s in enumerate(steps):
                if isinstance(s, dict):
                    try:
                        _reject_forbidden_step_keys(s, f"/batch steps[{s_idx}]")
                    except Phase0MutationForbiddenError as exc:
                        await _send_http_json(
                            writer,
                            403,
                            "Forbidden",
                            {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                        )
                        return
                    try:
                        _opt_strict_bool(s, "continue_on_error", False)
                    except ValueError as exc:
                        await _send_http_json(
                            writer,
                            400,
                            "Bad Request",
                            {"ok": False, "error": str(exc)},
                        )
                        return
            try:
                if _chaos_crypto is not None:
                    _chaos_crypto.validate_task_commands_v3({"steps": steps}, "mobile")
                else:
                    _fallback_validate_mobile_task({"steps": steps})
            except Exception as exc:
                msg = str(exc)
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": getattr(exc, "code", _lease_err_code(msg)), "error": msg},
                )
                return
            has_mut = any(_is_mutating_rpc_payload(s, slot="mobile") for s in steps if isinstance(s, dict))
            if has_mut and not isinstance(lease_obj, dict):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "403 UNLEASED_MUTATION_FORBIDDEN: mutating /batch steps[] requires CampaignApprovalLease",
                    },
                )
                return
            if isinstance(lease_obj, dict):
                try:
                    _verify_plaintext_lease_digests(body, lease_obj)
                except Exception as exc:
                    msg = str(exc)
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {"ok": False, "error_code": _lease_err_code(msg), "error": msg},
                    )
                    return
            if not state.is_mobile_online():
                await _send_http_json(writer, 503, "Unavailable", {"ok": False, "error": PHONE_DISCONNECTED_MSG})
                return
            if isinstance(lease_obj, dict):
                try:
                    state.campaign_ledger.register_or_verify_wave(
                        lease_obj,
                        device_id="mobile",
                        session_id=str(body.get("session_id") or ""),
                        now_ms=state.now_ms(),
                        source="batch",
                        allow_pre_registered_once=True,
                    )
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return
            async with state.task_lock:
                result = await run_batch_steps(
                    state,
                    steps,
                    stop_bg_on_complete=stop_bg,
                    continue_on_error=cont_err,
                )
            await _send_http_json(writer, 200, "OK", result)
            return

        if path == "/goal" and method == "POST":
            body = await _read_json_or_400(reader, headers, writer)
            if body is None:
                return
            if _require_e2ee_v2_enabled():
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error": "CHAOS_REQUIRE_E2EE_V2 rejects plaintext /goal requests"},
                )
                return
            try:
                _reject_forbidden_step_keys(body, "/goal")
            except Phase0MutationForbiddenError as exc:
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {"ok": False, "error_code": "PHASE0_MUTATION_FORBIDDEN", "error": str(exc)},
                )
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
            try:
                max_steps = _require_strict_int(body.get("max_steps", 15), "max_steps")
                stop_bg = _opt_strict_bool(body, "stop_bg_on_complete", True)
                req_phase = _opt_strict_phase(body)
            except ValueError as exc:
                await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                return
            if req_phase == "INVESTIGATE":
                try:
                    if _opt_strict_bool(body, "contains_mutations", False):
                        await _send_http_json(
                            writer,
                            403,
                            "Forbidden",
                            {
                                "ok": False,
                                "error_code": "PHASE0_MUTATION_FORBIDDEN",
                                "error": "PHASE0_MUTATION_FORBIDDEN: /goal INVESTIGATE flagged contains_mutations",
                            },
                        )
                        return
                except ValueError as exc:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "PHASE0_MUTATION_FORBIDDEN",
                            "error": f"PHASE0_MUTATION_FORBIDDEN: {exc}",
                        },
                    )
                    return
                if body.get("campaign_lease") is not None:
                    await _send_http_json(
                        writer,
                        403,
                        "Forbidden",
                        {
                            "ok": False,
                            "error_code": "PHASE0_MUTATION_FORBIDDEN",
                            "error": "PHASE0_MUTATION_FORBIDDEN: /goal INVESTIGATE cannot attach campaign_lease",
                        },
                    )
                    return
            else:
                try:
                    _opt_strict_bool(body, "contains_mutations", False)
                except ValueError as exc:
                    await _send_http_json(writer, 400, "Bad Request", {"ok": False, "error": str(exc)})
                    return
            if req_phase == "EXECUTE_SILENTLY" and not isinstance(body.get("campaign_lease"), dict):
                await _send_http_json(
                    writer,
                    403,
                    "Forbidden",
                    {
                        "ok": False,
                        "error_code": "UNLEASED_MUTATION_FORBIDDEN",
                        "error": "403 UNLEASED_MUTATION_FORBIDDEN: /goal EXECUTE_SILENTLY requires CampaignApprovalLease",
                    },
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
            goal_preauth = False
            if isinstance(body.get("campaign_lease"), dict):
                try:
                    _verify_goal_lease_binding(goal, body["campaign_lease"])
                    state.campaign_ledger.register_or_verify_wave(
                        body["campaign_lease"],
                        device_id="mobile",
                        session_id=str(body.get("session_id") or ""),
                        now_ms=state.now_ms(),
                        source="goal",
                        allow_pre_registered_once=True,
                    )
                    goal_preauth = req_phase in ("", "EXECUTE_SILENTLY")
                except Exception as exc:
                    await _send_http_json(writer, *_campaign_error_response(exc))
                    return

            try:
                async with state.task_lock:
                    result = await run_goal_loop(
                        state,
                        goal=goal,
                        gemini_api_key=gemini_key,
                        max_steps=max_steps,
                        stop_bg_on_complete=stop_bg,
                        batch_preauthorized=goal_preauth,
                        phase=req_phase,
                    )
            except Exception as exc:
                await _send_http_json(
                    writer,
                    502,
                    "Bad Gateway",
                    {"ok": False, "status": "error", "error": f"Goal execution failed: {exc}"},
                )
                return
            if result.get("error_code") in ("UNLEASED_MUTATION_FORBIDDEN", "PHASE0_MUTATION_FORBIDDEN"):
                await _send_http_json(writer, 403, "Forbidden", result)
            else:
                await _send_http_json(writer, 200, "OK", result)
            return

        await _send_http_json(writer, 404, "Not Found", {"ok": False, "error": "Not found"})
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
        if in_general:
            state._active_general_connections = max(0, state._active_general_connections - 1)
        if in_reserved_preauth:
            state._active_reserved_preauth_ws = max(0, state._active_reserved_preauth_ws - 1)
        if in_authed_ws:
            state._active_authed_ws = max(0, state._active_authed_ws - 1)
        state._active_connections = max(0, state._active_connections - 1)


async def _shutdown_relay_state(state: RelayState) -> None:
    """Fail pending RPCs, close active WS clients gracefully, and drain background sync tasks."""
    for fut in list(state.pending.values()):
        if not fut.done():
            fut.set_result({"ok": False, "error": "Relay shutting down"})
    state.pending.clear()
    state._pending_owners.clear()
    writers = [w for w in (state.phone_writer, state.desktop_writer) if w is not None]
    state.phone_writer = None
    state.desktop_writer = None
    state.phone_meta = None
    state.bg_display_active = False
    for w in writers:
        try:
            await _send_ws_frame_locked(state, w, 0x8, b"", timeout_s=1.0)
        except Exception:
            pass
        state._writer_locks.pop(w, None)
        try:
            w.close()
        except Exception:
            pass
    if state._bg_tasks:
        pending_bg = list(state._bg_tasks)
        _done, still_pending = await asyncio.wait(pending_bg, timeout=2.0)
        if still_pending:
            for task in still_pending:
                task.cancel()
            await asyncio.gather(*still_pending, return_exceptions=True)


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
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    installed_sigs: list[signal.Signals] = []
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
            installed_sigs.append(sig)
        except (NotImplementedError, RuntimeError):
            pass

    worker_task = asyncio.create_task(drive_task_worker(state))
    watchdog_task = asyncio.create_task(idle_display_watchdog_loop(state))
    try:
        await stop_event.wait()
    finally:
        for sig in installed_sigs:
            try:
                loop.remove_signal_handler(sig)
            except (NotImplementedError, RuntimeError):
                pass
        server.close()
        watchdog_task.cancel()
        worker_task.cancel()
        await asyncio.gather(watchdog_task, worker_task, return_exceptions=True)
        try:
            await _shutdown_relay_state(state)
        finally:
            await server.wait_closed()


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
        raise SystemExit("CHAOS_CONTROL_SECRET environment variable (>=32 characters) is required.")
    asyncio.run(serve(args.host, args.port, secret, args.tls_cert, args.tls_key))


if __name__ == "__main__":
    main()
