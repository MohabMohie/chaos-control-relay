#!/usr/bin/env python3
"""Standalone stdlib edge crypto, ChaosEnvelope v2/v3, and HTTP redirect hardening tests."""

from __future__ import annotations

import ast
import asyncio
import base64
import copy
import http.server
import json
import os
import socketserver
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import chaos_control_relay as relay
from tests.test_relay_hardening import _open_authed_ws, _wait_until
from tests.test_relay_v1_1 import TEST_SECRET, _http_call, _ws_client_frame

SPKI_B64 = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEghY7aWx7JAxFPOVA1I6y/rjkv+IxFsdzS02nC+QVwEWo"
    "UOT7FMWXgsCFMKmzVeLZfOWtZ66rUxJFzU3dQ++o3Q=="
)
OWNER_HASH = "1111111111111111111111111111111111111111111111111111111111111111"
NOW_MS = 1800000000000

ENV_V2: dict[str, Any] = {
    "version": "2.0",
    "v": 2,
    "alg": "ECDSA-P256+AES-256-GCM",
    "kid": "c10bc7e48a55ecb649080f8de3f88c9176fc59f1fa337bcb74bfa5e43f636175",
    "owner_hash": "1111111111111111111111111111111111111111111111111111111111111111",
    "session_id": "sess-v2-alpha",
    "task_id": "vec-v2-u",
    "issued_at_ms": 1800000000000,
    "expires_at_ms": 1800000120000,
    "seq": 1,
    "nonce_b64": "rc0Zw9Ja3Ruesmv8m8P/6w==",
    "iv_b64": "sLaTPhtk3TZWMCKY",
    "aad_b64": "eyJhbGciOiJFQ0RTQS1QMjU2K0FFUy0yNTYtR0NNIiwiZXhwaXJlc19hdF9tcyI6MTgwMDAwMDEyMDAwMCwiaXNzdWVkX2F0X21zIjoxODAwMDAwMDAwMDAwLCJraWQiOiJjMTBiYzdlNDhhNTVlY2I2NDkwODBmOGRlM2Y4OGM5MTc2ZmM1OWYxZmEzMzdiY2I3NGJmYTVlNDNmNjM2MTc1Iiwibm9uY2VfYjY0IjoicmMwWnc5SmEzUnVlc212OG04UC82dz09Iiwib3duZXJfaGFzaCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJzZXEiOjEsInNlc3Npb25faWQiOiJzZXNzLXYyLWFscGhhIiwidGFza19pZCI6InZlYy12Mi11IiwidiI6Mn0=",
    "ciphertext_b64": "Yyuxglk4ArxVDvZr36M=",
    "tag_b64": "j36GNWQVIN6tBNwLQzHBTg==",
    "sig_b64": "MEUCIQCcQhAza4H+MKy7ZdPXccLO5DuRIk5NvscV/K1KMk4rbgIgCTU5kB5aZ1ib9p+T745j50bvJqVHVNacHx51To3mImE=",
}

ENV_V2_UNI: dict[str, Any] = {
    "version": "2.0",
    "v": 2,
    "alg": "ECDSA-P256+AES-256-GCM",
    "kid": "c10bc7e48a55ecb649080f8de3f88c9176fc59f1fa337bcb74bfa5e43f636175",
    "owner_hash": "1111111111111111111111111111111111111111111111111111111111111111",
    "session_id": "sess-v2-\u03b1",
    "task_id": "vec-v2-\u00fc",
    "issued_at_ms": 1800000000000,
    "expires_at_ms": 1800000120000,
    "seq": 3,
    "nonce_b64": "GA09bg92hcomG4pkRgU43g==",
    "iv_b64": "F1D9quRjqPzzlKAY",
    "aad_b64": "eyJhbGciOiJFQ0RTQS1QMjU2K0FFUy0yNTYtR0NNIiwiZXhwaXJlc19hdF9tcyI6MTgwMDAwMDEyMDAwMCwiaXNzdWVkX2F0X21zIjoxODAwMDAwMDAwMDAwLCJraWQiOiJjMTBiYzdlNDhhNTVlY2I2NDkwODBmOGRlM2Y4OGM5MTc2ZmM1OWYxZmEzMzdiY2I3NGJmYTVlNDNmNjM2MTc1Iiwibm9uY2VfYjY0IjoiR0EwOWJnOTJoY29tRzRwa1JnVTQzZz09Iiwib3duZXJfaGFzaCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJzZXEiOjMsInNlc3Npb25faWQiOiJzZXNzLXYyLVx1MDNiMSIsInRhc2tfaWQiOiJ2ZWMtdjItXHUwMGZjIiwidiI6Mn0=",
    "ciphertext_b64": "pqgLtrAbF5h9J+Ig3BA=",
    "tag_b64": "Dm8MMGYycfj68Dteu4mUGw==",
    "sig_b64": "MEUCIQDOoAm3511KP3EXNO1KPQATVBq11n1nkG/wGJyY20r4VwIgTitD3dujhxQwJka8FTZBc9KTF2hJMuEvRK/mZNusgS0=",
}

ENV_V3: dict[str, Any] = {
    "version": "3.0",
    "v": 3,
    "alg": "ECDSA-P256+AES-256-GCM",
    "kid": "c10bc7e48a55ecb649080f8de3f88c9176fc59f1fa337bcb74bfa5e43f636175",
    "owner_hash": "1111111111111111111111111111111111111111111111111111111111111111",
    "target_nickname": "phone_1",
    "target_slot": "mobile",
    "target_device_spki_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
    "batch_preauthorized": True,
    "steps_sha256": "c0d32e267435e3ba72335202efb5db87ebfd728e557570ed2641b039fce5b610",
    "session_id": "sess-v3-\u03b1",
    "task_id": "vec-v3-\u00fc",
    "issued_at_ms": 1800000000000,
    "expires_at_ms": 1800000300000,
    "seq": 2,
    "nonce_b64": "5dObL0HQ58BzcgMj1DabGQ==",
    "iv_b64": "D6ypFEkJyyFUx4l5",
    "aad_b64": "eyJhbGciOiJFQ0RTQS1QMjU2K0FFUy0yNTYtR0NNIiwiYmF0Y2hfcHJlYXV0aG9yaXplZCI6dHJ1ZSwiY2FtcGFpZ25fbGVhc2UiOnsiYXBwcm92YWxzX2NvbnN1bWVkIjoxLCJjYW1wYWlnbl9pZCI6ImNhbXAtdmVjLTEiLCJleHBpcmVzX2F0X21zIjoxODAwMDAwMzAwMDAwLCJpc3N1ZWRfYXRfbXMiOjE4MDAwMDAwMDAwMDAsIm1heF9hcHByb3ZhbF9idWRnZXQiOjEsIm1heF93YXZlcyI6NCwibWlkX3J1bl9hcHByb3ZhbF9wb2xpY3kiOiJGT1JCSURERU4iLCJwbGFuX2RpZ2VzdF9zaGEyNTYiOiJjMGQzMmUyNjc0MzVlM2JhNzIzMzUyMDJlZmI1ZGI4N2ViZmQ3MjhlNTU3NTcwZWQyNjQxYjAzOWZjZTViNjEwIiwicG9zdF9ydW5fYXBwcm92YWxfcG9saWN5IjoiRk9SQklEREVOIiwic2NoZW1hX3ZlcnNpb24iOiIzLjIiLCJzdGVwc19zaGEyNTYiOiJjMGQzMmUyNjc0MzVlM2JhNzIzMzUyMDJlZmI1ZGI4N2ViZmQ3MjhlNTU3NTcwZWQyNjQxYjAzOWZjZTViNjEwIiwidW5leHBlY3RlZF9wb2xpY3kiOiJTS0lQX0FORF9ERUZFUl9UT19FTkRfUkVQT1JUIiwid2F2ZV9pbmRleCI6MH0sImV4cGlyZXNfYXRfbXMiOjE4MDAwMDAzMDAwMDAsImlzc3VlZF9hdF9tcyI6MTgwMDAwMDAwMDAwMCwia2lkIjoiYzEwYmM3ZTQ4YTU1ZWNiNjQ5MDgwZjhkZTNmODhjOTE3NmZjNTlmMWZhMzM3YmNiNzRiZmE1ZTQzZjYzNjE3NSIsIm5vbmNlX2I2NCI6IjVkT2JMMEhRNThCemNnTWoxRGFiR1E9PSIsIm93bmVyX2hhc2giOiIxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwicGhhc2UiOiJFWEVDVVRFX1NJTEVOVExZIiwic2VxIjoyLCJzZXNzaW9uX2lkIjoic2Vzcy12My3OsSIsInN0ZXBzX3NoYTI1NiI6ImMwZDMyZTI2NzQzNWUzYmE3MjMzNTIwMmVmYjVkYjg3ZWJmZDcyOGU1NTc1NzBlZDI2NDFiMDM5ZmNlNWI2MTAiLCJ0YXJnZXRfZGV2aWNlX3Nwa2lfc2hhMjU2IjoiMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiIsInRhcmdldF9uaWNrbmFtZSI6InBob25lXzEiLCJ0YXJnZXRfc2xvdCI6Im1vYmlsZSIsInRhc2tfaWQiOiJ2ZWMtdjMtw7wiLCJ2IjozfQ==",
    "ciphertext_b64": "MQ5cYvdlVqsFuAEmgKbS3QWRSQ21qHEvHLY=",
    "tag_b64": "rls+izLdew1MmT6BjfRzuA==",
    "sig_b64": "MEUCIQDW7TKgecKFR0kHUOFOK5SRMWV0wSjFV1nUIaUNe8Q6UQIgU9lxA53SJaJpNBXmcW3LDAZSSY4b8rK0Bb6H7RVB9yo=",
    "schema_version": "3.2",
    "phase": "EXECUTE_SILENTLY",
    "campaign_lease": {
        "approvals_consumed": 1,
        "campaign_id": "camp-vec-1",
        "expires_at_ms": 1800000300000,
        "issued_at_ms": 1800000000000,
        "max_approval_budget": 1,
        "max_waves": 4,
        "mid_run_approval_policy": "FORBIDDEN",
        "plan_digest_sha256": "c0d32e267435e3ba72335202efb5db87ebfd728e557570ed2641b039fce5b610",
        "post_run_approval_policy": "FORBIDDEN",
        "schema_version": "3.2",
        "steps_sha256": "c0d32e267435e3ba72335202efb5db87ebfd728e557570ed2641b039fce5b610",
        "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        "wave_index": 0,
    },
}

ENV_V3_DESK: dict[str, Any] = {
    "version": "3.0",
    "v": 3,
    "alg": "ECDSA-P256+AES-256-GCM",
    "kid": "c10bc7e48a55ecb649080f8de3f88c9176fc59f1fa337bcb74bfa5e43f636175",
    "owner_hash": "1111111111111111111111111111111111111111111111111111111111111111",
    "target_nickname": "rog",
    "target_slot": "desktop",
    "target_device_spki_sha256": "4444444444444444444444444444444444444444444444444444444444444444",
    "batch_preauthorized": False,
    "steps_sha256": "3fbb4ba53a08a77d6424955d903cf1a267dde368e688987ebeb8169a609e0e08",
    "session_id": "sess-desk-1",
    "task_id": "vec-v3-desk",
    "issued_at_ms": 1800000000000,
    "expires_at_ms": 1800000120000,
    "seq": 4,
    "nonce_b64": "Onu07HYqzEs+7R8XiCjB4Q==",
    "iv_b64": "xq+TAuY470SSNSf8",
    "aad_b64": "eyJhbGciOiJFQ0RTQS1QMjU2K0FFUy0yNTYtR0NNIiwiYmF0Y2hfcHJlYXV0aG9yaXplZCI6ZmFsc2UsImV4cGlyZXNfYXRfbXMiOjE4MDAwMDAxMjAwMDAsImlzc3VlZF9hdF9tcyI6MTgwMDAwMDAwMDAwMCwia2lkIjoiYzEwYmM3ZTQ4YTU1ZWNiNjQ5MDgwZjhkZTNmODhjOTE3NmZjNTlmMWZhMzM3YmNiNzRiZmE1ZTQzZjYzNjE3NSIsIm5vbmNlX2I2NCI6Ik9udTA3SFlxekVzKzdSOFhpQ2pCNFE9PSIsIm93bmVyX2hhc2giOiIxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwicGhhc2UiOiJJTlZFU1RJR0FURSIsInNlcSI6NCwic2Vzc2lvbl9pZCI6InNlc3MtZGVzay0xIiwic3RlcHNfc2hhMjU2IjoiM2ZiYjRiYTUzYTA4YTc3ZDY0MjQ5NTVkOTAzY2YxYTI2N2RkZTM2OGU2ODg5ODdlYmViODE2OWE2MDllMGUwOCIsInRhcmdldF9kZXZpY2Vfc3BraV9zaGEyNTYiOiI0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0IiwidGFyZ2V0X25pY2tuYW1lIjoicm9nIiwidGFyZ2V0X3Nsb3QiOiJkZXNrdG9wIiwidGFza19pZCI6InZlYy12My1kZXNrIiwidiI6M30=",
    "ciphertext_b64": "9rccr5ehSj33fQOVNLMxn44oxONqCXA1j3w84MPXfrq9j9XbW+4Gi7o=",
    "tag_b64": "gYWn63EgGbFnhFMQsNaq7g==",
    "sig_b64": "MEUCIQDaUdATd+gZpZJEq/KJsqDrUUZqby1XdDao03gdX5buKwIgBU+Jm5OHisZy0QXiD3XPgitlBwHsz7X/mHvJwV/49ME=",
    "schema_version": "3.2",
    "phase": "INVESTIGATE",
}


def _clone(obj: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(obj)


def _flip_b64_bit(b64_str: str, index: int = -1, mask: int = 0x01) -> str:
    raw = bytearray(base64.b64decode(b64_str.encode("ascii"), validate=True))
    raw[index] ^= mask
    return base64.b64encode(bytes(raw)).decode("ascii")


def _build_noncanonical_der_sig_b64(valid_sig_b64: str) -> str:
    raw = base64.b64decode(valid_sig_b64.encode("ascii"), validate=True)
    assert raw[0] == 0x30 and raw[2] == 0x02
    r_len = raw[3]
    r_bytes = raw[4 : 4 + r_len]
    s_pos = 4 + r_len
    assert raw[s_pos] == 0x02
    s_len = raw[s_pos + 1]
    s_bytes = raw[s_pos + 2 : s_pos + 2 + s_len]
    assert s_bytes[0] < 0x80, "expected positive leading byte on s to add non-canonical 0x00"
    bad_s = b"\x00" + s_bytes
    body = b"\x02" + bytes([len(r_bytes)]) + r_bytes + b"\x02" + bytes([len(bad_s)]) + bad_s
    return base64.b64encode(b"\x30" + bytes([len(body)]) + body).decode("ascii")


def _build_overlong_der_int_b64() -> str:
    return base64.b64encode(b"\x30\x07\x02\x81\x01\x01\x02\x01\x01").decode("ascii")


def _build_overlong_der_seq_b64(valid_sig_b64: str) -> str:
    raw = base64.b64decode(valid_sig_b64.encode("ascii"), validate=True)
    return base64.b64encode(b"\x30\x81" + bytes([raw[1]]) + raw[2:]).decode("ascii")


def _build_indefinite_der_sig_b64(valid_sig_b64: str) -> str:
    raw = base64.b64decode(valid_sig_b64.encode("ascii"), validate=True)
    return base64.b64encode(b"\x30\x80" + raw[2:] + b"\x00\x00").decode("ascii")


def _build_off_curve_spki_b64(valid_spki_b64: str) -> str:
    raw = bytearray(base64.b64decode(valid_spki_b64.encode("ascii"), validate=True))
    assert len(raw) == 91
    raw[-1] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _mutate_b64_pad_bits(b64_str: str) -> str:
    assert b64_str.endswith("="), "expected padded base64 string"
    idx = len(b64_str) - b64_str.count("=") - 1
    assert idx >= 0
    val = _B64_ALPHABET.index(b64_str[idx])
    mutated = b64_str[:idx] + _B64_ALPHABET[val ^ 0x01] + b64_str[idx + 1 :]
    assert mutated != b64_str
    return mutated


def _encode_der_int(val: int) -> bytes:
    raw = b"\x00" if val == 0 else val.to_bytes((val.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _encode_der_sig_b64(r: int, s: int) -> str:
    body = _encode_der_int(r) + _encode_der_int(s)
    return base64.b64encode(b"\x30" + bytes([len(body)]) + body).decode("ascii")


def _recompute_aad_b64(env: dict[str, Any]) -> str:
    if env.get("v") == 3:
        aad_bytes = relay._build_canonical_aad_v3_stdlib(
            v=3,
            alg=env["alg"],
            kid=env["kid"].strip().lower(),
            owner_hash=env["owner_hash"].strip().lower(),
            target_nickname=env["target_nickname"].strip().lower(),
            target_slot=env["target_slot"].strip().lower(),
            target_device_spki_sha256=env["target_device_spki_sha256"].strip().lower(),
            batch_preauthorized=bool(env["batch_preauthorized"]),
            steps_sha256=env["steps_sha256"].strip().lower(),
            session_id=env["session_id"].strip(),
            task_id=env["task_id"].strip(),
            issued_at_ms=env["issued_at_ms"],
            expires_at_ms=env["expires_at_ms"],
            seq=env["seq"],
            nonce_b64=env["nonce_b64"].strip(),
            phase=env.get("phase"),
            campaign_lease=env.get("campaign_lease"),
        )
    else:
        aad_bytes = relay._build_canonical_aad_v2_stdlib(
            v=2,
            alg=env["alg"],
            kid=env["kid"].strip().lower(),
            owner_hash=env["owner_hash"].strip().lower(),
            session_id=env["session_id"].strip(),
            task_id=env["task_id"].strip(),
            issued_at_ms=env["issued_at_ms"],
            expires_at_ms=env["expires_at_ms"],
            seq=env["seq"],
            nonce_b64=env["nonce_b64"].strip(),
        )
    return base64.b64encode(aad_bytes).decode("ascii")


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class EdgeCryptoStandaloneTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ.pop("OWNER_ECDSA_SPKI_B64", None)
        os.environ.pop("CHAOS_EXPECTED_OWNER_HASH", None)
        os.environ.pop("CHAOS_REVOKED_SPKIS", None)
        patcher = mock.patch.object(relay, "_chaos_crypto", None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._saved_env)

    def _verify(self, env: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        params: dict[str, Any] = {
            "owner_pub_spki_b64": SPKI_B64,
            "expected_owner_hash": OWNER_HASH,
            "now_ms": NOW_MS,
        }
        params.update(kwargs)
        return relay.verify_blind_envelope_at_edge(env, **params)

    def test_valid_env_v2_and_unicode_aad_parity(self) -> None:
        for env in (ENV_V2, ENV_V2_UNI):
            with self.subTest(task_id=env["task_id"]):
                meta = self._verify(_clone(env))
                self.assertIs(meta["verified"], True)
                self.assertEqual(meta["kid"], env["kid"])
                self.assertEqual(meta["task_id"], env["task_id"])
                self.assertEqual(meta["seq"], env["seq"])

        # Exact TTL and clock-skew boundaries remain accepted.
        at_expiry = self._verify(_clone(ENV_V2), now_ms=ENV_V2["expires_at_ms"])
        self.assertIs(at_expiry["verified"], True)
        at_skew = self._verify(_clone(ENV_V2), now_ms=ENV_V2["issued_at_ms"] - 30_000)
        self.assertIs(at_skew["verified"], True)

    def test_valid_env_v3_and_desktop_utf8_aad_parity(self) -> None:
        meta = self._verify(_clone(ENV_V3))
        self.assertIs(meta["verified"], True)
        self.assertEqual(meta["v"], 3)
        self.assertEqual(meta["kid"], ENV_V3["kid"])
        self.assertEqual(meta["task_id"], ENV_V3["task_id"])
        self.assertEqual(meta["seq"], ENV_V3["seq"])
        self.assertEqual(meta["target_nickname"], "phone_1")
        self.assertEqual(meta["target_slot"], "mobile")
        self.assertIs(meta["batch_preauthorized"], True)
        self.assertEqual(meta["steps_sha256"], ENV_V3["steps_sha256"])
        self.assertEqual(meta["phase"], "EXECUTE_SILENTLY")
        self.assertEqual(meta["campaign_lease"], ENV_V3["campaign_lease"])

        desk = self._verify(_clone(ENV_V3_DESK))
        self.assertIs(desk["verified"], True)
        self.assertEqual(desk["v"], 3)
        self.assertEqual(desk["kid"], ENV_V3_DESK["kid"])
        self.assertEqual(desk["task_id"], ENV_V3_DESK["task_id"])
        self.assertEqual(desk["seq"], ENV_V3_DESK["seq"])
        self.assertEqual(desk["target_nickname"], "rog")
        self.assertEqual(desk["target_slot"], "desktop")
        self.assertIs(desk["batch_preauthorized"], False)
        self.assertEqual(desk["steps_sha256"], ENV_V3_DESK["steps_sha256"])
        self.assertEqual(desk["phase"], "INVESTIGATE")
        self.assertIsNone(desk.get("campaign_lease"))

    def test_empty_spki_retains_passthrough(self) -> None:
        for env in (ENV_V2, ENV_V3):
            with self.subTest(task_id=env["task_id"]):
                res = relay.verify_blind_envelope_at_edge(_clone(env))
                self.assertIs(res["verified"], False)
                self.assertIs(res["passthrough"], True)
                self.assertEqual(res["task_id"], env["task_id"])

    def test_tampered_fields_rejected(self) -> None:
        for base in (ENV_V2, ENV_V3):
            cases = {
                "sig_b64": {**_clone(base), "sig_b64": _flip_b64_bit(base["sig_b64"])},
                "ciphertext_b64": {**_clone(base), "ciphertext_b64": _flip_b64_bit(base["ciphertext_b64"])},
                "aad_b64": {**_clone(base), "aad_b64": _flip_b64_bit(base["aad_b64"])},
                "task_id": {**_clone(base), "task_id": f"{base['task_id']}-tampered"},
            }
            for label, mutated in cases.items():
                with self.subTest(v=base["v"], field=label):
                    with self.assertRaises(ValueError):
                        self._verify(mutated)

    def test_kid_and_owner_hash_mismatch_and_non_ascii(self) -> None:
        for base in (ENV_V2, ENV_V3):
            with self.subTest(v=base["v"], case="kid_mismatch"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(base), "kid": "0" * 64})
            with self.subTest(v=base["v"], case="env_owner_hash_mismatch"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(base), "owner_hash": "9" * 64})
            with self.subTest(v=base["v"], case="expected_owner_hash_mismatch"):
                with self.assertRaises(ValueError):
                    self._verify(_clone(base), expected_owner_hash="9" * 64)

        non_ascii_cases = [
            ("expected_owner_hash", _clone(ENV_V2), {"expected_owner_hash": "\u00e9" * 64}),
            ("env_owner_hash", {**_clone(ENV_V2), "owner_hash": "\u0645" * 32}, {}),
            ("env_kid", {**_clone(ENV_V2), "kid": "\u06a9" + ENV_V2["kid"][1:]}, {}),
            ("v3_expected_owner_hash", _clone(ENV_V3), {"expected_owner_hash": "\u00e9" * 64}),
            ("v3_env_kid", {**_clone(ENV_V3), "kid": "\u06a9" + ENV_V3["kid"][1:]}, {}),
        ]
        for label, env, kw in non_ascii_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError) as ctx:
                    self._verify(env, **kw)
                self.assertNotIsInstance(ctx.exception, UnicodeEncodeError)

    def test_ttl_clock_skew_and_boolean_integer_fields(self) -> None:
        for base in (ENV_V2, ENV_V3):
            with self.subTest(v=base["v"], case="expired_ttl"):
                with self.assertRaises(ValueError):
                    self._verify(_clone(base), now_ms=base["expires_at_ms"] + 1)
            with self.subTest(v=base["v"], case="future_skew"):
                with self.assertRaises(ValueError):
                    self._verify(_clone(base), now_ms=base["issued_at_ms"] - 30_001)
            for field in ("issued_at_ms", "expires_at_ms", "seq", "v"):
                for bad_val in (True, False):
                    with self.subTest(v=base["v"], field=field, val=bad_val):
                        with self.assertRaises(ValueError):
                            self._verify({**_clone(base), field: bad_val})

    def test_malformed_spki_rejected(self) -> None:
        raw_spki = base64.b64decode(SPKI_B64.encode("ascii"), validate=True)
        bad_prefix_tag = bytearray(raw_spki)
        bad_prefix_tag[26] = 0x03
        bad_prefix_oid = bytearray(raw_spki)
        bad_prefix_oid[10] ^= 0x01
        cases = {
            "bad_point_tag": base64.b64encode(bytes(bad_prefix_tag)).decode("ascii"),
            "bad_oid_prefix": base64.b64encode(bytes(bad_prefix_oid)).decode("ascii"),
            "truncated_90": base64.b64encode(raw_spki[:-1]).decode("ascii"),
            "truncated_10": base64.b64encode(raw_spki[:10]).decode("ascii"),
            "trailing_byte_92": base64.b64encode(raw_spki + b"\x00").decode("ascii"),
            "off_curve_point": _build_off_curve_spki_b64(SPKI_B64),
        }
        for label, bad_spki in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._verify(_clone(ENV_V2), owner_pub_spki_b64=bad_spki)

    def test_malformed_der_signature_rejected(self) -> None:
        raw_sig = base64.b64decode(ENV_V2["sig_b64"].encode("ascii"), validate=True)
        cases = {
            "trailing_byte": base64.b64encode(raw_sig + b"\x00").decode("ascii"),
            "trailing_inside_seq": base64.b64encode(b"\x30\x07\x02\x01\x01\x02\x01\x01\x00").decode("ascii"),
            "noncanonical_leading_zero": _build_noncanonical_der_sig_b64(ENV_V2["sig_b64"]),
            "overlong_int_length": _build_overlong_der_int_b64(),
            "overlong_seq_length": _build_overlong_der_seq_b64(ENV_V2["sig_b64"]),
            "indefinite_length": _build_indefinite_der_sig_b64(ENV_V2["sig_b64"]),
            "negative_r": base64.b64encode(b"\x30\x06\x02\x01\x80\x02\x01\x01").decode("ascii"),
            "negative_s": base64.b64encode(b"\x30\x06\x02\x01\x01\x02\x01\x80").decode("ascii"),
            "empty_r": base64.b64encode(b"\x30\x05\x02\x00\x02\x01\x01").decode("ascii"),
            "empty_s": base64.b64encode(b"\x30\x05\x02\x01\x01\x02\x00").decode("ascii"),
            "wrong_seq_tag": base64.b64encode(b"\x31\x06\x02\x01\x01\x02\x01\x01").decode("ascii"),
            "wrong_int_tag": base64.b64encode(b"\x30\x06\x03\x01\x01\x02\x01\x01").decode("ascii"),
            "r_zero": _encode_der_sig_b64(0, 1),
            "s_zero": _encode_der_sig_b64(1, 0),
            "r_eq_n": _encode_der_sig_b64(relay._P256_N, 1),
            "s_eq_n": _encode_der_sig_b64(1, relay._P256_N),
        }
        structural_keys = (
            "trailing_byte",
            "trailing_inside_seq",
            "noncanonical_leading_zero",
            "overlong_int_length",
            "overlong_seq_length",
            "indefinite_length",
            "negative_r",
            "negative_s",
            "empty_r",
            "empty_s",
            "wrong_seq_tag",
            "wrong_int_tag",
        )
        for label, bad_sig in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), "sig_b64": bad_sig})
                if label in structural_keys:
                    with self.assertRaises(ValueError):
                        relay._decode_ecdsa_der_sig(base64.b64decode(bad_sig.encode("ascii"), validate=True))

    def test_oversized_sig_b64_rejected_before_der_ecdsa(self) -> None:
        oversized = base64.b64encode(b"\x30" * 100).decode("ascii")
        self.assertGreater(len(oversized), 128)
        for base in (ENV_V2, ENV_V3):
            with self.subTest(v=base["v"]):
                with (
                    mock.patch.object(relay, "_decode_ecdsa_der_sig") as der_mock,
                    mock.patch.object(relay, "_ecdsa_p256_verify_stdlib") as ecdsa_mock,
                ):
                    with self.assertRaises(ValueError):
                        self._verify({**_clone(base), "sig_b64": oversized})
                    der_mock.assert_not_called()
                    ecdsa_mock.assert_not_called()

    def test_p256_jacobian_and_scalar_edge_cases(self) -> None:
        p = relay._P256_P
        g = (relay._P256_GX, relay._P256_GY)
        neg_g = (g[0], (-g[1]) % p)

        def _to_affine(pt: tuple[int, int, int]) -> tuple[int, int] | None:
            x, y, z = pt
            if z == 0:
                return None
            inv_z = pow(z, -1, p)
            inv_z2 = (inv_z * inv_z) % p
            inv_z3 = (inv_z2 * inv_z) % p
            return ((x * inv_z2) % p, (y * inv_z3) % p)

        doubled_via_add = _to_affine(relay._p256_jac_add(g[0], g[1], 1, g[0], g[1], 1))
        two_g = relay._p256_scalar_mul(2, g)
        self.assertIsNotNone(doubled_via_add)
        self.assertEqual(doubled_via_add, two_g)
        self.assertEqual(relay._p256_add_affine(g, g), two_g)
        self.assertTrue(relay._p256_is_on_curve(doubled_via_add))

        self.assertEqual(relay._p256_jac_add(g[0], g[1], 1, neg_g[0], neg_g[1], 1)[2], 0)
        self.assertIsNone(relay._p256_add_affine(g, neg_g))

        self.assertEqual(relay._p256_jac_double(g[0], 0, 1)[2], 0)
        self.assertEqual(relay._p256_jac_double(g[0], g[1], 0)[2], 0)
        self.assertEqual(relay._p256_jac_add(1, 1, 0, g[0], g[1], 1), (g[0], g[1], 1))
        self.assertEqual(relay._p256_jac_add(g[0], g[1], 1, 1, 1, 0), (g[0], g[1], 1))

        self.assertIsNone(relay._p256_scalar_mul(relay._P256_N, g))
        self.assertIsNone(relay._p256_scalar_mul(0, g))
        self.assertEqual(relay._p256_scalar_mul(relay._P256_N - 1, g), neg_g)

    def test_malformed_base64_rejected(self) -> None:
        self.assertEqual(relay._decode_strict_b64("AA==", "test_field"), b"\x00")
        with self.assertRaises(ValueError):
            relay._decode_strict_b64("AB==", "test_field")
        for bad_nl in ("A\n==", "A\r\n="):
            with self.subTest(case="direct_newline", val=bad_nl):
                with self.assertRaises(ValueError):
                    relay._decode_strict_b64(bad_nl, "test_field")

        for field in ("sig_b64", "ciphertext_b64", "aad_b64", "iv_b64", "nonce_b64", "tag_b64"):
            orig = ENV_V2[field]
            with self.subTest(field=field, case="invalid_char"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), field: "!" + orig[1:]})
            with self.subTest(field=field, case="bad_padding"):
                bad_pad = orig.rstrip("=") if orig.endswith("=") else orig + "="
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), field: bad_pad})
            with self.subTest(field=field, case="embedded_newline"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), field: orig[:4] + "\n" + orig[5:]})
            with self.subTest(field=field, case="embedded_crlf"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), field: orig[:4] + "\r\n" + orig[6:]})

        for field in ("sig_b64", "tag_b64"):
            with self.subTest(field=field, case="nonzero_pad_bits"):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V2), field: _mutate_b64_pad_bits(ENV_V2[field])})

        for label, bad_spki in (
            ("invalid_char", "!" + SPKI_B64[1:]),
            ("bad_padding", SPKI_B64.rstrip("=")),
            ("nonzero_pad_bits", _mutate_b64_pad_bits(SPKI_B64)),
            ("embedded_newline", SPKI_B64[:4] + "\n" + SPKI_B64[5:]),
        ):
            with self.subTest(field="owner_pub_spki_b64", case=label):
                with self.assertRaises(ValueError):
                    self._verify(_clone(ENV_V2), owner_pub_spki_b64=bad_spki)

    def test_seq_ttl_owner_hash_and_phase_edge_rejections(self) -> None:
        for base in (ENV_V2, ENV_V3):
            neg_seq = {**_clone(base), "seq": -1}
            neg_seq["aad_b64"] = _recompute_aad_b64(neg_seq)
            with self.subTest(v=base["v"], case="neg_seq"):
                with self.assertRaises(ValueError):
                    self._verify(neg_seq)

            for delta in (0, -1):
                bad_ttl = {**_clone(base), "expires_at_ms": base["issued_at_ms"] + delta}
                bad_ttl["aad_b64"] = _recompute_aad_b64(bad_ttl)
                with self.subTest(v=base["v"], case=f"ttl_{delta}"):
                    with self.assertRaisesRegex(ValueError, "TTL_WINDOW_INVALID"):
                        self._verify(bad_ttl)

            for bad_oh in (123, None):
                for exp_oh in (OWNER_HASH, ""):
                    with self.subTest(v=base["v"], owner_hash=bad_oh, expected=exp_oh):
                        with self.assertRaises(ValueError):
                            self._verify({**_clone(base), "owner_hash": bad_oh}, expected_owner_hash=exp_oh)

        # v3 TTL > 300_000 without campaign_lease is rejected even with phase="INVESTIGATE".
        desk_long = {**_clone(ENV_V3_DESK), "expires_at_ms": ENV_V3_DESK["issued_at_ms"] + 300_001}
        desk_long["aad_b64"] = _recompute_aad_b64(desk_long)
        with self.assertRaisesRegex(ValueError, "TTL_WINDOW_INVALID"):
            self._verify(desk_long)

        desk_no_phase_long = _clone(ENV_V3_DESK)
        desk_no_phase_long.pop("phase", None)
        desk_no_phase_long["expires_at_ms"] = desk_no_phase_long["issued_at_ms"] + 300_001
        desk_no_phase_long["aad_b64"] = _recompute_aad_b64(desk_no_phase_long)
        with self.assertRaisesRegex(ValueError, "TTL_WINDOW_INVALID"):
            self._verify(desk_no_phase_long)

        for bad_phase in ("BOGUS", "", 123):
            with self.subTest(case="invalid_phase", phase=bad_phase):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V3_DESK), "phase": bad_phase})

        inv_with_lease = {**_clone(ENV_V3), "phase": "INVESTIGATE"}
        inv_with_lease["aad_b64"] = _recompute_aad_b64(inv_with_lease)
        with self.assertRaisesRegex(ValueError, "INVESTIGATE|CAMPAIGN_LEASE_INVALID"):
            self._verify(inv_with_lease)

    def test_v3_revoked_spki_and_invalid_v3_fields(self) -> None:
        target_sha = ENV_V3["target_device_spki_sha256"]
        os.environ["CHAOS_REVOKED_SPKIS"] = target_sha
        with self.assertRaises(ValueError):
            self._verify(_clone(ENV_V3))
        os.environ.pop("CHAOS_REVOKED_SPKIS", None)

        with self.assertRaises(ValueError):
            self._verify(_clone(ENV_V3), revoked_spkis={target_sha})

        bad_cases = [
            ("invalid_target_slot", {"target_slot": "tablet"}),
            ("non_hex_target_spki_sha256", {"target_device_spki_sha256": "z" * 64}),
            ("short_target_spki_sha256", {"target_device_spki_sha256": "abcd"}),
            ("int_batch_preauthorized", {"batch_preauthorized": 1}),
            ("str_batch_preauthorized", {"batch_preauthorized": "true"}),
        ]
        for label, patch in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    self._verify({**_clone(ENV_V3), **patch})

    def test_validate_campaign_lease_header_stdlib_rejections(self) -> None:
        base_lease = _clone(ENV_V3["campaign_lease"])
        env_steps_sha = ENV_V3["steps_sha256"]

        # Baseline valid lease and exact TTL/skew boundaries pass.
        relay._validate_campaign_lease_header_stdlib(
            base_lease,
            "EXECUTE_SILENTLY",
            env_steps_sha256=env_steps_sha,
            now_ms=NOW_MS,
        )
        relay._validate_campaign_lease_header_stdlib(
            base_lease,
            "EXECUTE_SILENTLY",
            env_steps_sha256=env_steps_sha,
            now_ms=base_lease["expires_at_ms"],
        )
        relay._validate_campaign_lease_header_stdlib(
            base_lease,
            "EXECUTE_SILENTLY",
            env_steps_sha256=env_steps_sha,
            now_ms=base_lease["issued_at_ms"] - 30_000,
        )

        # INVESTIGATE cannot carry a campaign_lease.
        with self.assertRaises(ValueError):
            relay._validate_campaign_lease_header_stdlib(
                _clone(base_lease),
                "INVESTIGATE",
                env_steps_sha256=env_steps_sha,
                now_ms=NOW_MS,
            )

        # Expired, future-skewed, and steps_sha256 mismatch rejected.
        with self.assertRaises(ValueError):
            relay._validate_campaign_lease_header_stdlib(
                _clone(base_lease),
                "EXECUTE_SILENTLY",
                env_steps_sha256=env_steps_sha,
                now_ms=base_lease["expires_at_ms"] + 1,
            )
        with self.assertRaises(ValueError):
            relay._validate_campaign_lease_header_stdlib(
                _clone(base_lease),
                "EXECUTE_SILENTLY",
                env_steps_sha256=env_steps_sha,
                now_ms=base_lease["issued_at_ms"] - 30_001,
            )
        with self.assertRaises(ValueError):
            relay._validate_campaign_lease_header_stdlib(
                _clone(base_lease),
                "EXECUTE_SILENTLY",
                env_steps_sha256="f" * 64,
                now_ms=NOW_MS,
            )

        missing_budget = _clone(base_lease)
        missing_budget.pop("max_approval_budget")
        missing_steps = _clone(base_lease)
        missing_steps.pop("steps_sha256")

        bad_leases = {
            "missing_budget": missing_budget,
            "missing_steps_sha256": missing_steps,
            "budget_zero": {**_clone(base_lease), "max_approval_budget": 0},
            "budget_two": {**_clone(base_lease), "max_approval_budget": 2},
            "budget_bool": {**_clone(base_lease), "max_approval_budget": True},
            "approvals_consumed_zero": {**_clone(base_lease), "approvals_consumed": 0},
            "approvals_consumed_two": {**_clone(base_lease), "approvals_consumed": 2},
            "approvals_consumed_bool": {**_clone(base_lease), "approvals_consumed": True},
            "bad_mid_run_policy": {**_clone(base_lease), "mid_run_approval_policy": "ASK"},
            "bad_post_run_policy": {**_clone(base_lease), "post_run_approval_policy": "ASK"},
            "bad_unexpected_policy": {**_clone(base_lease), "unexpected_policy": "ABORT"},
            "max_waves_zero": {**_clone(base_lease), "max_waves": 0},
            "max_waves_negative": {**_clone(base_lease), "max_waves": -1},
            "max_waves_bool": {**_clone(base_lease), "max_waves": True},
            "wave_index_oob": {**_clone(base_lease), "wave_index": 4, "max_waves": 4},
            "ttl_over_900s": {
                **_clone(base_lease),
                "expires_at_ms": base_lease["issued_at_ms"] + 900_001,
            },
        }
        for label, lease in bad_leases.items():
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    relay._validate_campaign_lease_header_stdlib(
                        lease,
                        "EXECUTE_SILENTLY",
                        env_steps_sha256=env_steps_sha,
                        now_ms=NOW_MS,
                    )

    def test_no_private_key_or_decrypt_symbols_in_relay_source(self) -> None:
        source = Path(relay.__file__).read_text(encoding="utf-8")
        self.assertNotIn("BEGIN PRIVATE KEY", source)
        self.assertNotIn("BEGIN EC PRIVATE KEY", source)
        tree = ast.parse(source)
        forbidden = ("aes_gcm_decrypt", "decrypt_envelope", "ecdsa_sign", "sign_envelope", "private_key")
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lower_name = node.name.lower()
                for token in forbidden:
                    self.assertNotIn(token, lower_name, f"Unexpected symbol {node.name} in relay")


class EdgeCryptoHttpIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._saved_env = dict(os.environ)
        os.environ["OWNER_ECDSA_SPKI_B64"] = SPKI_B64
        os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH
        os.environ.pop("CHAOS_REVOKED_SPKIS", None)
        self.fake_now_ms = NOW_MS

        crypto_patch = mock.patch.object(relay, "_chaos_crypto", None)
        crypto_patch.start()
        self.addCleanup(crypto_patch.stop)
        time_patch = mock.patch("time.time", side_effect=lambda: self.fake_now_ms / 1000.0)
        time_patch.start()
        self.addCleanup(time_patch.stop)

        self._td = tempfile.TemporaryDirectory()
        self.state = relay.RelayState(
            TEST_SECRET,
            devices_state_path=Path(self._td.name) / "devices.json",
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
                    if msg.get("type") == "rpc":
                        payload = msg["payload"]
                        cmds.append(payload)
                        reply = {
                            "type": "rpc_result",
                            "id": msg["id"],
                            "result": {"ok": True, "echo_task_id": payload.get("task_id")},
                        }
                        writer.write(_ws_client_frame(0x1, json.dumps(reply).encode("utf-8")))
                        await writer.drain()
            except (asyncio.IncompleteReadError, asyncio.CancelledError, ConnectionError) as exc:
                self.assertIsNotNone(exc)
            finally:
                writer.close()

        self._tasks.append(asyncio.create_task(_loop()))

    async def _connect_phone(self, key_bytes: bytes) -> tuple[list[dict[str, Any]], asyncio.StreamWriter]:
        cmds: list[dict[str, Any]] = []
        reader, writer = await _open_authed_ws("127.0.0.1", self.port, TEST_SECRET, key_bytes=key_bytes)
        self._spawn_phone_echo(reader, writer, cmds)
        await _wait_until(self.state.is_mobile_online)
        return cmds, writer

    async def _exercise_endpoint_edge_checks(self, route: str, ws_key: bytes) -> list[dict[str, Any]]:
        cmds, writer = await self._connect_phone(ws_key)
        try:
            code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V2))
            self.assertEqual(code, 200)
            self.assertIs(body.get("ok"), True)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["task_id"], ENV_V2["task_id"])
            self.assertEqual(cmds[0]["sig_b64"], ENV_V2["sig_b64"])

            tampered = {**_clone(ENV_V2), "sig_b64": _flip_b64_bit(ENV_V2["sig_b64"])}
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", tampered)
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)

            self.fake_now_ms = ENV_V2["expires_at_ms"] + 1
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V2))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            self.fake_now_ms = NOW_MS

            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = "9" * 64
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V2))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH

            os.environ["OWNER_ECDSA_SPKI_B64"] = "not-valid-spki"
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V2))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            return cmds
        finally:
            writer.close()

    async def _exercise_v3_endpoint_edge_checks(
        self,
        route: str,
        ws_key: bytes,
        *,
        register_lease: bool,
    ) -> list[dict[str, Any]]:
        cmds, writer = await self._connect_phone(ws_key)
        revoked_csv = f"  {'a' * 64} , {ENV_V3['target_device_spki_sha256'].upper()} , {'B' * 64}  "
        try:
            if register_lease:
                reg_code, _ = await asyncio.to_thread(
                    _http_call,
                    "POST",
                    f"{self.base_url}/campaign/register-lease",
                    {
                        "campaign_lease": _clone(ENV_V3["campaign_lease"]),
                        "device_id": "mobile",
                        "session_id": ENV_V3["session_id"],
                    },
                )
                self.assertEqual(reg_code, 200)

            code, body = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3))
            self.assertEqual(code, 200)
            self.assertIs(body.get("ok"), True)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["task_id"], ENV_V3["task_id"])
            self.assertEqual(cmds[0]["sig_b64"], ENV_V3["sig_b64"])

            os.environ["CHAOS_REVOKED_SPKIS"] = revoked_csv
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            os.environ.pop("CHAOS_REVOKED_SPKIS", None)

            tampered = {**_clone(ENV_V3), "sig_b64": _flip_b64_bit(ENV_V3["sig_b64"])}
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", tampered)
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)

            self.fake_now_ms = ENV_V3["expires_at_ms"] + 1
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            self.fake_now_ms = NOW_MS

            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = "9" * 64
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH

            os.environ["OWNER_ECDSA_SPKI_B64"] = "not-valid-spki"
            code, _ = await asyncio.to_thread(_http_call, "POST", f"{self.base_url}{route}", _clone(ENV_V3))
            self.assertEqual(code, 403)
            self.assertEqual(len(cmds), 1)
            return cmds
        finally:
            writer.close()

    async def test_rpc_edge_verification_end_to_end(self) -> None:
        cmds = await self._exercise_endpoint_edge_checks("/rpc", b"edge-rpc-ws-key!")
        self.assertEqual(len(cmds), 1)

    async def test_batch_edge_verification_end_to_end(self) -> None:
        cmds = await self._exercise_endpoint_edge_checks("/batch", b"edge-batch-key!!")
        self.assertEqual(len(cmds), 1)

    async def test_rpc_v3_edge_verification_end_to_end(self) -> None:
        cmds = await self._exercise_v3_endpoint_edge_checks("/rpc", b"edge-rpc-v3-key!", register_lease=True)
        self.assertEqual(len(cmds), 1)

    async def test_batch_v3_edge_verification_end_to_end(self) -> None:
        cmds = await self._exercise_v3_endpoint_edge_checks("/batch", b"edge-bat-v3-key!", register_lease=False)
        self.assertEqual(len(cmds), 1)

    async def test_drive_task_payload_edge_verification_end_to_end(self) -> None:
        cmds, writer = await self._connect_phone(b"edge-drive-key!!")
        try:
            res = await relay._execute_drive_task_payload(self.state, "edge-drive-ok", _clone(ENV_V2))
            self.assertEqual(res["status"], "completed")
            self.assertIs(res.get("e2ee_v2"), True)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["task_id"], ENV_V2["task_id"])

            tampered = {**_clone(ENV_V2), "sig_b64": _flip_b64_bit(ENV_V2["sig_b64"])}
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-tampered", tampered)
            self.assertEqual(len(cmds), 1)

            self.fake_now_ms = ENV_V2["expires_at_ms"] + 1
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-expired", _clone(ENV_V2))
            self.assertEqual(len(cmds), 1)
            self.fake_now_ms = NOW_MS

            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = "9" * 64
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-owner", _clone(ENV_V2))
            self.assertEqual(len(cmds), 1)
            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH

            os.environ["OWNER_ECDSA_SPKI_B64"] = "not-valid-spki"
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-spki", _clone(ENV_V2))
            self.assertEqual(len(cmds), 1)
        finally:
            writer.close()

    async def test_drive_task_payload_v3_edge_verification_end_to_end(self) -> None:
        cmds, writer = await self._connect_phone(b"edge-drv-v3-key!")
        revoked_csv = f"  {'a' * 64} , {ENV_V3['target_device_spki_sha256'].upper()} , {'B' * 64}  "
        try:
            res = await relay._execute_drive_task_payload(self.state, "edge-drive-v3-ok", _clone(ENV_V3))
            self.assertEqual(res["status"], "completed")
            self.assertIs(res.get("e2ee_v2"), True)
            self.assertEqual(len(cmds), 1)
            self.assertEqual(cmds[0]["task_id"], ENV_V3["task_id"])

            os.environ["CHAOS_REVOKED_SPKIS"] = revoked_csv
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-v3-revoked", _clone(ENV_V3))
            self.assertEqual(len(cmds), 1)
            os.environ.pop("CHAOS_REVOKED_SPKIS", None)

            tampered = {**_clone(ENV_V3), "sig_b64": _flip_b64_bit(ENV_V3["sig_b64"])}
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-v3-tampered", tampered)
            self.assertEqual(len(cmds), 1)

            self.fake_now_ms = ENV_V3["expires_at_ms"] + 1
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-v3-expired", _clone(ENV_V3))
            self.assertEqual(len(cmds), 1)
            self.fake_now_ms = NOW_MS

            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = "9" * 64
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-v3-owner", _clone(ENV_V3))
            self.assertEqual(len(cmds), 1)
            os.environ["CHAOS_EXPECTED_OWNER_HASH"] = OWNER_HASH

            os.environ["OWNER_ECDSA_SPKI_B64"] = "not-valid-spki"
            with self.assertRaises(ValueError):
                await relay._execute_drive_task_payload(self.state, "edge-drive-v3-spki", _clone(ENV_V3))
            self.assertEqual(len(cmds), 1)
        finally:
            writer.close()


class HttpRedirectHardeningTests(unittest.TestCase):
    def _start_servers(self) -> tuple[
        _ThreadingHTTPServer,
        threading.Thread,
        _ThreadingHTTPServer,
        threading.Thread,
        list[tuple[str, dict[str, str]]],
    ]:
        target_hits: list[tuple[str, dict[str, str]]] = []

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                target_hits.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                body = b"target-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                if clen > 0:
                    self.rfile.read(clen)
                target_hits.append((f"POST:{self.path}", {k.lower(): v for k, v in self.headers.items()}))
                body = b"target-post-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_b = _ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
        port_b = srv_b.server_address[1]

        class RedirectHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                if self.path == "/cross":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port_b}/stolen")
                    self.end_headers()
                    return
                if self.path == "/same":
                    port_a = self.server.server_address[1]
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port_a}/ok")
                    self.end_headers()
                    return
                unsafe_map = {
                    "/bad-file": "file:///etc/passwd",
                    "/bad-ftp": f"ftp://127.0.0.1:{port_b}/stolen",
                    "/bad-userinfo": f"http://u@127.0.0.1:{port_b}/stolen",
                    "/bad-url": "http://127.0.0.1:99999/bad",
                }
                if self.path in unsafe_map:
                    self.send_response(302)
                    self.send_header("Location", unsafe_map[self.path])
                    self.end_headers()
                    return
                if self.path == "/spoof-500-cred":
                    body = b"upstream-cred-body"
                    self.send_response(500, "Refused credentialed redirect")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/spoof-500-plain":
                    body = b"upstream-plain-body"
                    self.send_response(500, "Refused redirect")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = b"same-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                clen = int(self.headers.get("Content-Length", "0"))
                if clen > 0:
                    self.rfile.read(clen)
                if self.path == "/post-302":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{port_b}/stolen")
                    self.end_headers()
                    return
                if self.path == "/post-307":
                    self.send_response(307)
                    self.send_header("Location", f"http://127.0.0.1:{port_b}/stolen")
                    self.end_headers()
                    return
                body = b"post-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv_a = _ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread_b = threading.Thread(target=lambda: srv_b.serve_forever(poll_interval=0.02), daemon=True)
        thread_a = threading.Thread(target=lambda: srv_a.serve_forever(poll_interval=0.02), daemon=True)
        thread_b.start()
        thread_a.start()
        return srv_a, thread_a, srv_b, thread_b, target_hits

    @staticmethod
    def _stop_server(srv: _ThreadingHTTPServer, thread: threading.Thread) -> None:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)

    def test_cross_origin_redirect_refused_with_auth_headers(self) -> None:
        srv_a, thread_a, srv_b, thread_b, target_hits = self._start_servers()
        try:
            url_cross = f"http://127.0.0.1:{srv_a.server_address[1]}/cross"
            for hdrs in (
                {"Authorization": "Bearer secret-token"},
                {"x-goog-api-key": "super-key"},
                {"X-Goog-Api-Key": "super-key"},
            ):
                with self.subTest(headers=list(hdrs.keys())):
                    with self.assertRaises((RuntimeError, urllib.error.HTTPError)):
                        relay._http_request_bytes("GET", url_cross, hdrs)
            self.assertEqual(target_hits, [])
        finally:
            self._stop_server(srv_a, thread_a)
            self._stop_server(srv_b, thread_b)

    def test_same_origin_redirect_and_unauthed_request_succeed(self) -> None:
        srv_a, thread_a, srv_b, thread_b, target_hits = self._start_servers()
        try:
            port_a = srv_a.server_address[1]
            status, data = relay._http_request_bytes(
                "GET",
                f"http://127.0.0.1:{port_a}/same",
                {"Authorization": "Bearer secret-token"},
            )
            self.assertEqual(status, 200)
            self.assertEqual(data, b"same-ok")

            status_u, data_u = relay._http_request_bytes("GET", f"http://127.0.0.1:{port_a}/ok", {})
            self.assertEqual(status_u, 200)
            self.assertEqual(data_u, b"same-ok")
            self.assertEqual(target_hits, [])
        finally:
            self._stop_server(srv_a, thread_a)
            self._stop_server(srv_b, thread_b)

    def test_post_body_redirect_refused_without_auth_header(self) -> None:
        srv_a, thread_a, srv_b, thread_b, target_hits = self._start_servers()
        try:
            port_a = srv_a.server_address[1]
            oauth_body = b"client_secret=dummy-secret&refresh_token=dummy-refresh"
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            for path in ("/post-302", "/post-307"):
                with self.subTest(path=path):
                    with self.assertRaises((RuntimeError, urllib.error.HTTPError)):
                        relay._http_request_bytes("POST", f"http://127.0.0.1:{port_a}{path}", headers, body=oauth_body)
            self.assertEqual(target_hits, [])
        finally:
            self._stop_server(srv_a, thread_a)
            self._stop_server(srv_b, thread_b)

    def test_unsafe_redirect_targets_refused(self) -> None:
        srv_a, thread_a, srv_b, thread_b, target_hits = self._start_servers()
        try:
            port_a = srv_a.server_address[1]
            for path in ("/bad-file", "/bad-ftp", "/bad-userinfo", "/bad-url"):
                for hdrs in ({"Authorization": "Bearer secret-token"}, {}):
                    with self.subTest(path=path, has_auth=bool(hdrs)):
                        with self.assertRaises((RuntimeError, urllib.error.HTTPError)):
                            relay._http_request_bytes("GET", f"http://127.0.0.1:{port_a}{path}", hdrs)
            self.assertEqual(target_hits, [])
        finally:
            self._stop_server(srv_a, thread_a)
            self._stop_server(srv_b, thread_b)

        handler = relay._SafeRedirectHandler()
        direct_cases = (
            ("https_to_http_auth", "https://example.com/a", {"Authorization": "Bearer x"}, "http://example.com/a"),
            ("https_to_http_noauth", "https://example.com/a", {}, "http://example.com/a"),
            ("file_scheme", "https://example.com/a", {"Authorization": "Bearer x"}, "file:///etc/passwd"),
            ("ftp_scheme", "https://example.com/a", {}, "ftp://example.com/x"),
            ("userinfo", "http://example.com/a", {}, "http://u@example.com/x"),
            ("invalid_url", "https://example.com/a", {"Authorization": "Bearer x"}, "http://example.com:99999/x"),
        )
        for label, orig_url, hdrs, new_url in direct_cases:
            with self.subTest(case=label):
                req = urllib.request.Request(orig_url, headers=hdrs, method="GET")
                with self.assertRaises((RuntimeError, urllib.error.HTTPError, ValueError)):
                    handler.redirect_request(req, None, 302, "Found", {}, new_url)

    def test_upstream_http_500_does_not_spoof_refused_redirect(self) -> None:
        srv_a, thread_a, srv_b, thread_b, target_hits = self._start_servers()
        try:
            port_a = srv_a.server_address[1]
            for path, sentinel in (
                ("/spoof-500-cred", "upstream-cred-body"),
                ("/spoof-500-plain", "upstream-plain-body"),
            ):
                with self.subTest(path=path):
                    with self.assertRaises(RuntimeError) as ctx:
                        relay._http_request_bytes("GET", f"http://127.0.0.1:{port_a}{path}", {})
                    msg = str(ctx.exception)
                    self.assertIn("HTTP 500", msg)
                    self.assertIn(sentinel, msg)
            self.assertEqual(target_hits, [])
        finally:
            self._stop_server(srv_a, thread_a)
            self._stop_server(srv_b, thread_b)

    def test_url_origin_uppercase_and_default_ports(self) -> None:
        self.assertEqual(relay._url_origin("HTTP://EXAMPLE.COM:80/a"), ("http", "example.com", 80))
        self.assertEqual(relay._url_origin("http://example.com/b"), ("http", "example.com", 80))
        self.assertEqual(relay._url_origin("HTTPS://API.EXAMPLE.COM:443/x"), ("https", "api.example.com", 443))
        self.assertEqual(relay._url_origin("https://api.example.com/y"), ("https", "api.example.com", 443))
        self.assertNotEqual(relay._url_origin("https://example.com/a"), relay._url_origin("http://example.com/a"))
        self.assertNotEqual(relay._url_origin("https://example.com:8443/a"), relay._url_origin("https://example.com/a"))

    def test_issue_19_edge_crypto_and_ledger_strictness(self) -> None:
        self.assertFalse(relay._safe_digest_equal(None, "abc"))
        self.assertFalse(relay._safe_digest_equal("abc", 123))
        self.assertFalse(relay._safe_digest_equal("\ud800", "\ud800"))

        # assert-justified: v2 canonical AAD uses ensure_ascii=True so surrogates escape to valid ASCII JSON
        v2_aad = relay._build_canonical_aad_v2_stdlib(
            v=2,
            alg=relay._ENVELOPE_ALG,
            kid="a" * 64,
            owner_hash="",
            session_id="s",
            task_id="\ud800",
            issued_at_ms=NOW_MS,
            expires_at_ms=NOW_MS + 1000,
            seq=1,
            nonce_b64="AAAAAAAAAAAAAAAAAAAAAA==",
        )
        self.assertIn(b"\\ud800", v2_aad)
        with self.assertRaises(ValueError):
            relay._build_canonical_aad_v3_stdlib(
                v=3,
                alg=relay._ENVELOPE_ALG,
                kid="a" * 64,
                owner_hash="",
                target_nickname="rog",
                target_slot="desktop",
                target_device_spki_sha256="b" * 64,
                steps_sha256="c" * 64,
                batch_preauthorized=False,
                session_id="s",
                task_id="\ud800",
                issued_at_ms=NOW_MS,
                expires_at_ms=NOW_MS + 1000,
                seq=1,
                nonce_b64="AAAAAAAAAAAAAAAAAAAAAA==",
            )

        with self.assertRaises(ValueError):
            relay._opt_strict_phase({"phase": "INVALID_PHASE"})

        # owner_hash: null rejected on both v2 and v3 edge verifiers.
        for fn, base in (
            (relay._verify_envelope_v2_sig_only_stdlib, ENV_V2),
            (relay._verify_envelope_v3_sig_only_stdlib, ENV_V3),
        ):
            bad = _clone(base)
            bad["owner_hash"] = None
            with self.subTest(verifier=fn.__name__):
                with self.assertRaises(ValueError):
                    fn(bad, SPKI_B64, "", now_ms=NOW_MS)

        base_lease = {
            "campaign_id": "strict-19",
            "plan_digest_sha256": "a" * 64,
            "steps_sha256": "b" * 64,
            "issued_at_ms": NOW_MS - 1000,
            "expires_at_ms": NOW_MS + 60_000,
            "wave_index": 0,
            "max_waves": 3,
            "max_approval_budget": 1,
            "approvals_consumed": 1,
            "mid_run_approval_policy": "FORBIDDEN",
            "post_run_approval_policy": "FORBIDDEN",
            "unexpected_policy": "SKIP_AND_DEFER_TO_END_REPORT",
        }
        exp_ms = relay._validate_campaign_lease_header_stdlib(
            _clone(base_lease), "EXECUTE_SILENTLY", env_steps_sha256="b" * 64, now_ms=NOW_MS
        )
        self.assertEqual(exp_ms, base_lease["expires_at_ms"])

        for label, patch in (
            ("neg_issued", {"issued_at_ms": -1}),
            ("bad_schema_ver", {"schema_version": 123}),
        ):
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    relay._validate_campaign_lease_header_stdlib(
                        {**_clone(base_lease), **patch},
                        "EXECUTE_SILENTLY",
                        env_steps_sha256="b" * 64,
                        now_ms=NOW_MS,
                    )

        # Envelope expires_at_ms cannot exceed campaign_lease.expires_at_ms.
        env_v3_over = _clone(ENV_V3)
        env_v3_over["campaign_lease"] = {
            **_clone(base_lease),
            "steps_sha256": env_v3_over["steps_sha256"],
            "expires_at_ms": env_v3_over["expires_at_ms"] - 1,
        }
        with self.assertRaises(ValueError) as over_ctx:
            relay._verify_envelope_v3_sig_only_stdlib(env_v3_over, SPKI_B64, OWNER_HASH, now_ms=NOW_MS)
        self.assertIn("exceeds CampaignApprovalLease expires_at_ms", str(over_ctx.exception))

        ledger = relay.CampaignLeaseLedger()
        with self.assertRaises(ValueError):
            ledger.register_or_verify_wave({**_clone(base_lease), "unexpected_policy": "ABORT"}, now_ms=NOW_MS)
        with self.assertRaises(ValueError):
            ledger.register_or_verify_wave({**_clone(base_lease), "schema_version": 123}, now_ms=NOW_MS)
        with self.assertRaises(ValueError):
            ledger.register_or_verify_wave({**_clone(base_lease), "issued_at_ms": -1}, now_ms=NOW_MS)
        ledger.register_or_verify_wave(_clone(base_lease), now_ms=NOW_MS, source="batch")
        with self.assertRaises(relay.CampaignBudgetConflictError):
            ledger.register_or_verify_wave(
                {**_clone(base_lease), "wave_index": 1, "steps_sha256": ""},
                now_ms=NOW_MS,
                source="batch",
            )


if __name__ == "__main__":
    unittest.main()
