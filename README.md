> **Deprecated & Archived — Moved to Monorepo:** This standalone relay repository is archived (read-only) for live deployment continuity during cutover. All development and canonical relay releases now live in [`AutomatestHQ/chaos-control/relay-server`](https://github.com/AutomatestHQ/chaos-control/tree/main/relay-server). Switch Render deploys to `AutomatestHQ/chaos-control` with `Blueprint Path: relay-server/render.yaml` (`rootDir: relay-server`).

# ChaosControl Cloud Relay (`v1.3.0`)

Zero-dependency Python 3.11+ `asyncio` WebSocket & HTTPS relay for **ChaosControl** (`org.automatest.chaoscontrol`), featuring live 2-slot multi-device presence (`mobile` + `desktop`), remote device rename & disconnect controls, ADR-003 Single-Upfront-Approval Law (`MAX_APPROVALS = 1`, `CampaignApprovalLease`, `ChaosEnvelope v3.2`), a multi-step batch runner, a bounded Gemini 2.5 Flash function-calling goal runner, blind E2EE `ChaosEnvelope v2/v3` pass-through, and an automated Google Drive Task Queue Worker.

## HTTP & WebSocket Endpoints

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET/HEAD /healthz` (or `/`) | Public | Render liveness probe (`{"status": "ok", "service": "chaos-control-relay", "version": "1.3.0", ...}`). |
| `WS /ws` | HMAC-SHA256 | Outbound Android/desktop tunnel (`challenge` -> `auth` -> `authed`, `device_hello`, `rpc` / `rpc_result`, and `device_renamed` / `remote_disconnect` events). Cross-slot `device_hello` updates are rejected; pre-auth timeout is `15s`. |
| `GET /health` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns mobile & desktop online state, device metadata, and Drive/Gemini/E2EE readiness flags. |
| `GET /devices` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns live `mobile` and `desktop` slot records (`online`, `last_seen_ms`, `nickname`, `platform`, `disconnected_by_user`). |
| `POST /devices/heartbeat` | `Bearer <CHAOS_CONTROL_SECRET>` | Updates paired device presence (`45s` desktop TTL), returns authoritative server nickname and `disconnected_by_user` state. |
| `POST /devices/rename` | `Bearer <CHAOS_CONTROL_SECRET>` | Validates `^[a-z0-9][a-z0-9_-]{1,23}$`, blocks slot collisions (`HTTP 409`), persists state, and notifies connected WS clients. |
| `POST /devices/disconnect` | `Bearer <CHAOS_CONTROL_SECRET>` | Remotely disconnects or re-enables (`action: "disconnect" \| "reconnect"`) `mobile` or `desktop` slot. |
| `POST /campaign/register-lease` | `Bearer <CHAOS_CONTROL_SECRET>` | Registers or validates a single-approval `CampaignApprovalLease` (`MAX_APPROVALS = 1`, `400` on invalid format, `409 APPROVAL_BUDGET_EXCEEDED` on duplicate/budget/digest mismatch, `503 CAMPAIGN_LEDGER_FULL` when full). |
| `POST /rpc` | `Bearer <CHAOS_CONTROL_SECRET>` | Sends a single phone action or blind `ChaosEnvelope v2/v3` (`target_slot="desktop"` direct WS routing applies to `ChaosEnvelope v3`; `v2` always routes to `mobile`; sends concurrently per writer lock). Mutating plaintext actions require an active `campaign_lease` matching `steps_sha256` (`403 UNLEASED_MUTATION_FORBIDDEN`); full ledger returns `503 CAMPAIGN_LEDGER_FULL`. |
| `POST /batch` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs blind `ChaosEnvelope v2/v3` (`target_slot="desktop"` direct WS routing applies to `ChaosEnvelope v3`; `v2` always routes to `mobile`), leased `item_groups[]` (with precondition checks and `SKIP_AND_DEFER_TO_END_REPORT`), or `steps[]` sequentially (including `wait_ms`). Enforces `CHAOS_REQUIRE_E2EE_V2` and fails closed with `503 CAMPAIGN_LEDGER_FULL` when ledger capacity is reached. |
| `POST /goal` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"goal": "...", "max_steps": 15, "stop_bg_on_complete": true}` via `gemini-2.5-flash` tool calling. Enforces Phase 0 read-only rules, lease requirement for mutations, `CHAOS_REQUIRE_E2EE_V2`, and fail-closed `503 CAMPAIGN_LEDGER_FULL`. |

## Environment Variables (Render -> Environment)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `CHAOS_CONTROL_SECRET` | **Yes** | — | Shared `>= 32` character secret used for Bearer HTTP auth and WebSocket HMAC-SHA256 authentication. |
| `GEMINI_API_KEY` | Optional | — | Enables `POST /goal` and Drive `goal` tasks using `gemini-2.5-flash`. |
| `GDRIVE_CLIENT_ID` | Optional | — | Google OAuth2 Client ID enabling the 3-second Google Drive task queue worker when a phone is connected. |
| `GDRIVE_CLIENT_SECRET` | Optional | — | Google OAuth2 Client Secret paired with `GDRIVE_CLIENT_ID`. |
| `GDRIVE_REFRESH_TOKEN` | Optional | — | Google OAuth2 Refresh Token with Drive access to the queue and results folders. |
| `GDRIVE_QUEUE_FOLDER_ID` | Optional | `REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID` | Private single-owner Google Drive folder ID polled for unclaimed `task-*.json` files (single-owner check runs before `DONE_` rename). |
| `GDRIVE_RESULTS_FOLDER_ID` | Optional | `REPLACE_WITH_GDRIVE_RESULTS_FOLDER_ID` | Private Google Drive folder ID where `result-<task_id>.json` outputs are uploaded via multipart REST API. |
| `CHAOS_REQUIRE_E2EE_V2` | Optional | `false` | When truthy (`1`/`true`/`yes`), rejects plaintext `/rpc`, `/batch`, `/goal`, and Drive task payloads (`403`). |
| `OWNER_ECDSA_SPKI_B64` | Optional | — | Owner ECDSA P-256 SPKI for edge signature and TTL pre-admission of `ChaosEnvelope v2/v3`. Verified standalone via pure-stdlib verify-only NIST P-256 (zero external deps, zero private keys, zero AES decryption keys). |
| `CHAOS_REVOKED_SPKIS` | Optional | — | Comma-separated 64-hex revoked target device SPKI SHA-256 pins rejected at the relay edge for `ChaosEnvelope v3`. |
| `CHAOS_EXPECTED_OWNER_HASH` | Optional | — | Expected PBKDF2-SHA256 owner hash enforced by the Drive single-owner metadata firewall and edge envelope check. |
| `CHAOS_OWNER_PBKDF2_SALT_B64` | Optional | — | Base64 PBKDF2 salt used to derive `owner_hash` from Drive `owners[0].emailAddress` when `appProperties.owner_hash` is absent. |
| `CHAOS_IDLE_BG_TIMEOUT_S` | Optional | `90` | Idle VirtualDisplay auto-release timeout in seconds. |
| `CHAOS_DESKTOP_HEARTBEAT_TTL_MS` | Optional | `45000` | Desktop heartbeat staleness TTL in milliseconds. |
| `CHAOS_DEFAULT_MOBILE_NICKNAME` | Optional | `s25` | Default nickname assigned to the `mobile` slot. |
| `CHAOS_DEVICES_STATE_FILE` | Optional | `<tempdir>/chaos_devices_state.json` | Optional path for persisting enrolled device metadata across restarts. On Render free-tier ephemeral storage, mount a Render persistent disk and point this variable there if state must survive restarts. |
| `CHAOS_MAX_CAMPAIGN_LEASES` | Optional | `512` | Clamped to `16..4096`. Active unexpired lease cap enforced fail-closed by `CampaignLeaseLedger` (`503 CAMPAIGN_LEDGER_FULL`). |
| `CHAOS_STRICT_WS_RECONNECT` | Optional | `false` | When truthy (`1`/`true`/`yes`), refuses WebSocket reconnects for a remotely disconnected slot unless the client passes `?reconnect=1` (or `"reconnect": true` in auth). Defaults to `false` for coordinated Android `?reconnect=1` rollout. |
| `CHAOS_MAX_ACTIVE_CONNECTIONS` | Optional | `128` | Clamped to `8..1024`. Caps concurrent HTTP/WS client handlers (with a bounded reserved lane for `/`, `/healthz`, `/ws`, and Bearer HTTP) to bound memory on `512 MB` Render containers. |
| `PORT` | Optional | `10000` | Default HTTP/WebSocket listen port used when `--port` is not specified. |
| `CHAOS_GEMINI_API_URL` | Optional | `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent` | Optional override endpoint URL for Gemini `generateContent` calls. |
| `CHAOS_OAUTH_TOKEN_URL` | Optional | `https://oauth2.googleapis.com/token` | Optional override endpoint URL for Google OAuth2 token exchange. |
| `CHAOS_GDRIVE_FILES_URL` | Optional | `https://www.googleapis.com/drive/v3/files` | Optional override endpoint URL for Google Drive REST v3 file listing/metadata calls. |
| `CHAOS_GDRIVE_UPLOAD_URL` | Optional | `https://www.googleapis.com/upload/drive/v3/files` | Optional override endpoint URL for Google Drive REST v3 multipart uploads. |

## Routing & Hardening Notes

- **Desktop Direct WS Routing (`target_slot="desktop"`):** Applies to blind `ChaosEnvelope v3` (`v2` always routes to `mobile`) and requires an active authenticated desktop WebSocket (`is_desktop_ws_online()`). Heartbeat-only desktop presence (`POST /devices/heartbeat`) returns `503` on `/rpc` and `/batch` (and an error result on Drive tasks). In-flight RPCs are bound to the originating `(writer, slot)` pair; `desktop_task_lock` isolates `/batch` and Drive desktop dispatches from mobile `task_lock` runs (`/rpc` sends concurrently per writer lock).
- **Passthrough Ledger Isolation:** When `OWNER_ECDSA_SPKI_B64` is unset (`passthrough=True`), unverified blind envelopes register/verify against `state.passthrough_campaign_ledger` rather than `state.campaign_ledger` so unverified traffic cannot pollute or evict verified campaign slots.
- **Blind Batch Timeout Budget & Partial Diagnostics:** Blind `POST /batch` and Drive envelope dispatches accept a strictly validated, finite, positive `timeout_ms` budget (outer wrapper or envelope, rejecting conflicts, booleans, non-finite, or `<= 0` values) clamped to `[1.0, 60.0]s` without mutating the signed envelope or breaking zero-knowledge blindness. On Drive, post-admission step failures (`steps_executed > 0` or non-empty `results` with `ok: false` and no top-level `error`) report accurate `v2`/`v3` execution-failure summaries and preserve `steps_executed` and `output` rather than reporting cryptographic rejection.
- **Fail-Closed Lease Ledger (`CampaignLeaseLedger`):** Tracks active unexpired leases up to `CHAOS_MAX_CAMPAIGN_LEASES` (`16..4096`, default `512`). When full, lease registration and verification fail closed with `503 CAMPAIGN_LEDGER_FULL` instead of evicting live approvals.
- **Persistence & Async `os.fsync()` Offload:** `save_devices_state_async()` snapshots device metadata under sequence numbers, coalesces stale flushes, writes a `0o600` temp file with `os.fsync()` and atomic `os.replace()` via `asyncio.to_thread()` so disk syncs do not stall the event loop. Set `CHAOS_DEVICES_STATE_FILE` onto a Render persistent disk if device nicknames/disconnect flags must persist across free-tier restarts.
- **Pre-Auth WS/HTTP DoS Caps:** Pre-auth WebSocket frames are capped at `4096` bytes (`15s` auth timeout; `2s` in the reserved lane). HTTP request lines/headers are capped at `16 KiB` total and `128` header lines (`414`/`431`), and total concurrent sockets are capped by `CHAOS_MAX_ACTIVE_CONNECTIONS` (`8..1024`, default `128`) with a reserved lane (`max(2, min(8, cap // 4))`, `1.5s` header timeout, pre-auth WS sub-cap `max(1, reserved // 2)`) that preserves headroom for `/` & `/healthz` probes, valid `/ws` upgrades, and Bearer-authenticated HTTP (note: long-running Bearer requests share that lane, and authenticated WS sockets deduct from general-lane capacity).
- **Redirect Credential Hardening:** Outbound HTTP calls reject non-HTTP(S) schemes, URL userinfo, HTTPS downgrades, and cross-origin redirects (`_SafeRedirectHandler`) so bearer tokens and OAuth credentials are never forwarded across origins.

## Standalone Contract, Cross-Repo Sync & Tests

Before reconciling changes between this repository and `AutomatestHQ/chaos-control/relay-server/chaos_control_relay.py`, treat the intended change owner as the single source of truth for that edit and run the drift check with `--include-private` so private helper and inline AST body changes cannot pass unnoticed. Keep `CHAOS_STRICT_WS_RECONNECT` defaulting to `false` until the coordinated Android `?reconnect=1` rollout lands.

```bash
python3 scripts/check_relay_parity.py
python3 scripts/check_relay_parity.py --upstream <path> --all-symbols --include-private
python3 -m unittest discover -s tests -v
```
