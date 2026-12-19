#!/usr/bin/env python3
"""
check_relay_parity.py - Pure-stdlib, read-only AST validator and parity checker
for chaos_control_relay.py.

Never imports or executes the target file and never writes or modifies files.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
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
_PRIVATE_KEY_RE: re.Pattern[str] = re.compile(
    "-----" + "BEGIN " + r"(?:[A-Z0-9 ]+ )?" + "PRIVATE " + "KEY" + r"(?: BLOCK)?-----"
)


def _resolve_str_expr(expr: ast.expr | None, str_consts: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.Name):
        return str_consts.get(expr.id)
    return None


def _update_top_str_consts(stmt: ast.stmt, str_consts: dict[str, str]) -> None:
    targets: list[ast.expr]
    value: ast.expr | None
    if isinstance(stmt, ast.Assign):
        targets = stmt.targets
        value = stmt.value
    elif isinstance(stmt, ast.AnnAssign):
        targets = [stmt.target]
        value = stmt.value
    else:
        return

    resolved = _resolve_str_expr(value, str_consts)
    for target in targets:
        if isinstance(target, ast.Name):
            if resolved is not None:
                str_consts[target.id] = resolved
            else:
                str_consts.pop(target.id, None)


def _extract_routes_from_func(func_node: ast.FunctionDef | ast.AsyncFunctionDef, str_consts: dict[str, str]) -> set[str]:
    routes: set[str] = set()
    for node in ast.walk(func_node):
        if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1):
            continue
        if not (isinstance(node.left, ast.Name) and node.left.id == "path"):
            continue
        op = node.ops[0]
        comp = node.comparators[0]
        if isinstance(op, ast.Eq):
            val = _resolve_str_expr(comp, str_consts)
            if val is not None and val.startswith("/"):
                routes.add(val)
        elif isinstance(op, ast.In) and isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
            for elt in comp.elts:
                val = _resolve_str_expr(elt, str_consts)
                if val is not None and val.startswith("/"):
                    routes.add(val)
    return routes


def analyze_relay(path: Path) -> dict[str, Any]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))

    str_consts: dict[str, str] = {}
    functions: list[str] = []
    classes: list[str] = []
    handle_client_nodes: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    for stmt in tree.body:
        _update_top_str_consts(stmt, str_consts)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions.append(stmt.name)
            if stmt.name == "handle_client":
                handle_client_nodes.append(stmt)
        elif isinstance(stmt, ast.ClassDef):
            classes.append(stmt.name)

    version = str_consts.get("VERSION")
    blind_e2ee_profile = str_consts.get("BLIND_E2EE_PROFILE")
    routes: set[str] = set()
    for hc_node in handle_client_nodes:
        routes.update(_extract_routes_from_func(hc_node, str_consts))

    guarded_imports: set[ast.AST] = set()
    input_aliases: set[str] = set()
    calls: list[ast.Call] = []
    external_imports: set[str] = set()
    stdlib_names = sys.stdlib_module_names

    for node in ast.walk(tree):
        if isinstance(node, ast.Try) and node.handlers:
            for body_stmt in node.body:
                for sub in ast.walk(body_stmt):
                    if isinstance(sub, (ast.Import, ast.ImportFrom)):
                        guarded_imports.add(sub)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "builtins":
            for alias in node.names:
                if alias.name == "input":
                    input_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.Call):
            calls.append(node)

    has_input_call = False
    for node in calls:
        func = node.func
        if isinstance(func, ast.Name) and (func.id == "input" or func.id in input_aliases):
            has_input_call = True
            break
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "input"
            and isinstance(func.value, ast.Name)
            and func.value.id == "builtins"
        ):
            has_input_call = True
            break

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top not in stdlib_names and not (top in _ALLOWED_LOCAL_IMPORTS and node in guarded_imports):
                    external_imports.add(top)
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0:
                external_imports.add(f"{'.' * node.level}{node.module or ''}")
            elif node.module:
                top = node.module.split(".", 1)[0]
                if top not in stdlib_names and not (top in _ALLOWED_LOCAL_IMPORTS and node in guarded_imports):
                    external_imports.add(top)

    has_private_key_marker = _PRIVATE_KEY_RE.search(source) is not None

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


def _is_constant_name(name: str) -> bool:
    stripped = name.lstrip("_")
    return bool(stripped) and stripped == stripped.upper() and any(ch.isalpha() for ch in stripped)


def _compute_symbol_digests(tree: ast.Module) -> tuple[dict[str, str], set[str]]:
    digests: dict[str, str] = {}
    const_names: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
            digests[stmt.name] = hashlib.sha256(dumped).hexdigest()
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and _is_constant_name(target.id):
                    dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
                    digests[target.id] = hashlib.sha256(dumped).hexdigest()
                    const_names.add(target.id)
        elif (
            isinstance(stmt, ast.AnnAssign)
            and stmt.value is not None
            and isinstance(stmt.target, ast.Name)
            and _is_constant_name(stmt.target.id)
        ):
            dumped = ast.dump(stmt, include_attributes=False).encode("utf-8")
            digests[stmt.target.id] = hashlib.sha256(dumped).hexdigest()
            const_names.add(stmt.target.id)
    return digests, const_names


def check_parity(
    relay_path: Path,
    upstream_path: Path | None = None,
    *,
    all_symbols: bool = False,
    include_private: bool = False,
) -> dict[str, Any]:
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

        if all_symbols:
            relay_non_private = {
                sym for sym in relay_symbols if not sym.startswith("_") and sym not in required_symbol_set
            }
            upstream_non_private = {
                sym for sym in upstream_symbols if not sym.startswith("_") and sym not in required_symbol_set
            }
            missing_non_private = sorted(upstream_non_private - relay_non_private)
            extra_non_private = sorted(relay_non_private - upstream_non_private)
            if missing_non_private:
                drift.append(f"missing non-private symbols vs upstream: {', '.join(missing_non_private)}")
            if extra_non_private:
                drift.append(f"extra non-private symbols vs upstream: {', '.join(extra_non_private)}")

        if include_private:
            relay_private = {sym for sym in relay_symbols if sym.startswith("_")}
            upstream_private = {sym for sym in upstream_symbols if sym.startswith("_")}
            missing_private = sorted(upstream_private - relay_private)
            extra_private = sorted(relay_private - upstream_private)
            if missing_private:
                drift.append(f"missing private symbols vs upstream: {', '.join(missing_private)}")
            if extra_private:
                drift.append(f"extra private symbols vs upstream: {', '.join(extra_private)}")
            relay_digests, relay_consts = _compute_symbol_digests(
                ast.parse(relay_path.read_text(encoding="utf-8"), filename=str(relay_path))
            )
            upstream_digests, upstream_consts = _compute_symbol_digests(
                ast.parse(upstream_path.read_text(encoding="utf-8"), filename=str(upstream_path))
            )
            missing_consts = sorted(upstream_consts - relay_consts)
            extra_consts = sorted(relay_consts - upstream_consts)
            if missing_consts:
                drift.append(f"missing constants vs upstream: {', '.join(missing_consts)}")
            if extra_consts:
                drift.append(f"extra constants vs upstream: {', '.join(extra_consts)}")
            shared_names = sorted(set(relay_digests) & set(upstream_digests))
            changed_bodies = [name for name in shared_names if relay_digests[name] != upstream_digests[name]]
            if changed_bodies:
                drift.append(f"modified symbol definitions vs upstream: {', '.join(changed_bodies)}")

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
    ap.add_argument(
        "--all-symbols",
        action="store_true",
        help="With --upstream, also report deltas across all non-private top-level symbols",
    )
    ap.add_argument(
        "--include-private",
        action="store_true",
        help="With --upstream, also report private (_-prefixed) symbol deltas and normalized AST definition drift",
    )
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    args = ap.parse_args(argv)

    relay_path = args.relay.expanduser()
    upstream_path = args.upstream.expanduser() if args.upstream is not None else None
    if (args.all_symbols or args.include_private) and upstream_path is None:
        ap.error("--all-symbols and --include-private require --upstream")

    try:
        result = check_parity(
            relay_path,
            upstream_path=upstream_path,
            all_symbols=args.all_symbols,
            include_private=args.include_private,
        )
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except SyntaxError as exc:
        label = (
            "upstream"
            if upstream_path is not None and exc.filename == str(upstream_path) and exc.filename != str(relay_path)
            else "relay"
        )
        print(f"ERROR: syntax error while parsing {label} file: {exc}", file=sys.stderr)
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
