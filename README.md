# ChaosControl Cloud Relay (`v1.3.0`)

Zero-dependency Python 3.11+ `asyncio` WebSocket & HTTPS relay for **ChaosControl** (`org.automatest.chaoscontrol`), featuring live 2-slot multi-device presence (`mobile` + `desktop`), remote device rename & disconnect controls, ADR-003 Single-Upfront-Approval Law (`MAX_APPROVALS = 1`, `CampaignApprovalLease`, `ChaosEnvelope v3.2`), a multi-step batch runner, a bounded Gemini 2.5 Flash function-calling goal runner, blind E2EE `ChaosEnvelope v2/v3` pass-through, and an automated Google Drive Task Queue Worker.

## HTTP & WebSocket Endpoints

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /healthz` (or `/`) | Public | Render liveness probe (`{"status": "ok", "service": "chaos-control-relay", "version": "1.3.0", ...}`). |
| `WS /ws` | HMAC-SHA256 | Outbound Android/desktop tunnel (`challenge` -> `auth` -> `authed`, `device_hello`, `rpc` / `rpc_result`, and `device_renamed` / `remote_disconnect` events). Cross-slot `device_hello` updates are rejected; pre-auth timeout is `15s`. |
| `GET /health` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns mobile & desktop online state, device metadata, and Drive/Gemini/E2EE readiness flags. |
| `GET /devices` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns live `mobile` and `desktop` slot records (`online`, `last_seen_ms`, `nickname`, `platform`, `disconnected_by_user`). |
| `POST /devices/heartbeat` | `Bearer <CHAOS_CONTROL_SECRET>` | Updates paired device presence (`45s` desktop TTL), returns authoritative server nickname and `disconnected_by_user` state. |
| `POST /devices/rename` | `Bearer <CHAOS_CONTROL_SECRET>` | Validates `^[a-z0-9][a-z0-9_-]{1,23}$`, blocks slot collisions (`HTTP 409`), persists state, and notifies connected WS clients. |
| `POST /devices/disconnect` | `Bearer <CHAOS_CONTROL_SECRET>` | Remotely disconnects or re-enables (`action: "disconnect" \| "reconnect"`) `mobile` or `desktop` slot. |
| `POST /campaign/register-lease` | `Bearer <CHAOS_CONTROL_SECRET>` | Registers or validates a single-approval `CampaignApprovalLease` (`MAX_APPROVALS = 1`, `409 APPROVAL_BUDGET_EXCEEDED` on duplicate/budget/digest violations). |
| `POST /rpc` | `Bearer <CHAOS_CONTROL_SECRET>` | Sends a single phone action or blind `ChaosEnvelope v2/v3`. Mutating plaintext actions require an active `campaign_lease` matching `steps_sha256` (`403 UNLEASED_MUTATION_FORBIDDEN`). |
| `POST /batch` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs blind `ChaosEnvelope v2/v3`, leased `item_groups[]` (with precondition checks and `SKIP_AND_DEFER_TO_END_REPORT`), or `steps[]` sequentially (including `wait_ms`). Enforces `CHAOS_REQUIRE_E2EE_V2`. |
| `POST /goal` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"goal": "...", "max_steps": 15, "stop_bg_on_complete": true}` via `gemini-2.5-flash` tool calling. Enforces Phase 0 read-only rules, lease requirement for mutations, and `CHAOS_REQUIRE_E2EE_V2`. |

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
| `CHAOS_DEVICES_STATE_FILE` | Optional | `<tempdir>/chaos_devices_state.json` | Optional path for persisting enrolled device metadata across restarts. |

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
