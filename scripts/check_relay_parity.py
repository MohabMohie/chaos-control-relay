#!/usr/bin/env python3
"""
check_relay_parity.py - Pure-stdlib, read-only AST validator and parity checker
for chaos_control_relay.py.

Never imports or executes the target file and never writes or modifies files.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path
from typing import Any

REQUIRED_SYMBOLS: tuple[str, ...] = (
    "CampaignLeaseLedger",
    "RelayState",
    "DriveOAuthClient",
    "verify_drive_file_single_owner",
    "verify_blind_envelope_at_edge",
    "send_slot_action",
    "send_phone_action",
    "run_batch_steps",
    "run_goal_loop",
    "process_drive_queue_once",
    "drive_task_worker",
    "idle_display_watchdog_loop",
    "handle_client",
)

REQUIRED_ROUTES: tuple[str, ...] = (
    "/healthz",
    "/ws",
    "/health",
    "/devices",
    "/devices/heartbeat",
    "/devices/rename",
    "/devices/disconnect",
    "/campaign/register-lease",
    "/rpc",
    "/batch",
    "/goal",
)

_ALLOWED_LOCAL_IMPORTS: frozenset[str] = frozenset({"core", "security"})
_PRIVATE_KEY_MARKERS: tuple[str, ...] = (
    "-----BEGIN " + "PRIVATE KEY-----",
    "-----BEGIN EC " + "PRIVATE KEY-----",
)


def _extract_top_str_const(stmt: ast.stmt, name: str) -> str | None:
    value: ast.expr | None = None
    if isinstance(stmt, ast.Assign):
        if any(isinstance(t, ast.Name) and t.id == name for t in stmt.targets):
            value = stmt.value
    elif isinstance(stmt, ast.AnnAssign):
        if isinstance(stmt.target, ast.Name) and stmt.target.id == name:
            value = stmt.value
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value
    return None


def analyze_relay(path: Path) -> dict[str, Any]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    version: str | None = None
    blind_e2ee_profile: str | None = None
    functions: list[str] = []
    classes: list[str] = []
    routes: set[str] = set()
    required_route_set = frozenset(REQUIRED_ROUTES)

    for stmt in tree.body:
        if version is None:
            found = _extract_top_str_const(stmt, "VERSION")
            if found is not None:
                version = found
        if blind_e2ee_profile is None:
            found = _extract_top_str_const(stmt, "BLIND_E2EE_PROFILE")
            if found is not None:
                blind_e2ee_profile = found

        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(stmt.name)
            if stmt.name == "handle_client":
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str):
                        if node.value in required_route_set:
                            routes.add(node.value)
        elif isinstance(stmt, ast.ClassDef):
            classes.append(stmt.name)

    has_input_call = False
    external_imports: set[str] = set()
    stdlib_names = sys.stdlib_module_names

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "input":
                has_input_call = True
            elif (
                isinstance(func, ast.Attribute)
                and func.attr == "input"
                and isinstance(func.value, ast.Name)
                and func.value.id == "builtins"
            ):
                has_input_call = True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib_names and top not in _ALLOWED_LOCAL_IMPORTS:
                    external_imports.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib_names and top not in _ALLOWED_LOCAL_IMPORTS:
                    external_imports.add(top)

    has_private_key_marker = any(marker in source for marker in _PRIVATE_KEY_MARKERS)

    return {
        "path": str(path),
        "version": version,
        "blind_e2ee_profile": blind_e2ee_profile,
        "functions": sorted(set(functions)),
        "classes": sorted(set(classes)),
        "routes": sorted(routes),
        "has_input_call": has_input_call,
        "has_private_key_marker": has_private_key_marker,
        "external_imports": sorted(external_imports),
    }


def check_parity(relay_path: Path, upstream_path: Path | None = None) -> dict[str, Any]:
    relay = analyze_relay(relay_path)
    relay_symbols = set(relay["functions"]) | set(relay["classes"])
    relay_routes = set(relay["routes"])

    errors: list[str] = []
    missing_symbols = [sym for sym in REQUIRED_SYMBOLS if sym not in relay_symbols]
    if missing_symbols:
        errors.append(f"missing required symbols: {', '.join(missing_symbols)}")

    missing_routes = [route for route in REQUIRED_ROUTES if route not in relay_routes]
    if missing_routes:
        errors.append(f"missing required routes: {', '.join(missing_routes)}")

    if relay["has_input_call"]:
        errors.append("forbidden input() call detected")

    if relay["has_private_key_marker"]:
        errors.append("private key marker detected")

    if relay["external_imports"]:
        errors.append(f"unexpected external imports: {', '.join(relay['external_imports'])}")

    upstream: dict[str, Any] | None = None
    drift: list[str] = []

    if upstream_path is not None:
        upstream = analyze_relay(upstream_path)
        if relay["version"] != upstream["version"]:
            drift.append(f"version mismatch: relay={relay['version']!r} upstream={upstream['version']!r}")
        if relay["blind_e2ee_profile"] != upstream["blind_e2ee_profile"]:
            drift.append(
                "blind_e2ee_profile mismatch: "
                f"relay={relay['blind_e2ee_profile']!r} upstream={upstream['blind_e2ee_profile']!r}"
            )

        required_symbol_set = set(REQUIRED_SYMBOLS)
        upstream_symbols = set(upstream["functions"]) | set(upstream["classes"])
        relay_shared_symbols = relay_symbols & required_symbol_set
        upstream_shared_symbols = upstream_symbols & required_symbol_set
        missing_shared_symbols = sorted(upstream_shared_symbols - relay_shared_symbols)
        extra_shared_symbols = sorted(relay_shared_symbols - upstream_shared_symbols)
        if missing_shared_symbols:
            drift.append(f"missing shared symbols vs upstream: {', '.join(missing_shared_symbols)}")
        if extra_shared_symbols:
            drift.append(f"extra shared symbols vs upstream: {', '.join(extra_shared_symbols)}")

        upstream_routes = set(upstream["routes"])
        missing_shared_routes = sorted(upstream_routes - relay_routes)
        extra_shared_routes = sorted(relay_routes - upstream_routes)
        if missing_shared_routes:
            drift.append(f"missing shared routes vs upstream: {', '.join(missing_shared_routes)}")
        if extra_shared_routes:
            drift.append(f"extra shared routes vs upstream: {', '.join(extra_shared_routes)}")

    if errors:
        status = "standalone_fail"
        ok = False
    elif drift:
        status = "drift"
        ok = False
    else:
        status = "ok"
        ok = True

    return {
        "ok": ok,
        "status": status,
        "relay": relay,
        "upstream": upstream,
        "errors": errors,
        "drift": drift,
    }


def main(argv: list[str] | None = None) -> int:
    default_relay = Path(__file__).resolve().parents[1] / "chaos_control_relay.py"
    ap = argparse.ArgumentParser(
        description="Read-only AST validator and upstream parity checker for chaos_control_relay.py."
    )
    ap.add_argument("--relay", type=Path, default=default_relay, help="Path to standalone relay Python file")
    ap.add_argument("--upstream", type=Path, default=None, help="Optional upstream relay Python file to compare")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    relay_path = args.relay.expanduser()
    upstream_path = args.upstream.expanduser() if args.upstream is not None else None

    try:
        result = check_parity(relay_path, upstream_path=upstream_path)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except SyntaxError as exc:
        print(f"ERROR: syntax error while parsing relay file: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"status: {result['status']}")
        for err in result["errors"]:
            print(f"ERROR: {err}")
        for item in result["drift"]:
            print(f"DRIFT: {item}")

    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
