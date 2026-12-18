# ChaosControl Cloud Relay (`v1.3.0`)

Zero-dependency Python 3.11+ `asyncio` WebSocket & HTTPS relay for **ChaosControl** (`org.automatest.chaoscontrol`), featuring live 2-slot multi-device presence (`mobile` + `desktop`), remote device rename & disconnect controls, a multi-step batch runner, a bounded Gemini 2.5 Flash function-calling goal runner with human-in-the-loop safety gates, blind E2EE `ChaosEnvelope v2/v3` pass-through, and an automated Google Drive Task Queue Worker.

## HTTP & WebSocket Endpoints

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /healthz` (or `/`) | Public | Render liveness probe (`{"status": "ok", "service": "chaos-control-relay", "version": "1.3.0", ...}`). |
| `WS /ws` | HMAC-SHA256 | Outbound Android phone tunnel (`challenge` -> `auth` -> `authed`, `device_hello`, `rpc` / `rpc_result`, and `device_renamed` / `remote_disconnect` events). |
| `GET /health` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns mobile & desktop online state, device metadata, and Drive/Gemini worker readiness flags. |
| `GET /devices` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns live `mobile` and `desktop` slot records (`online`, `last_seen_ms`, `nickname`, `platform`, `disconnected_by_user`). |
| `POST /devices/heartbeat` | `Bearer <CHAOS_CONTROL_SECRET>` | Updates paired desktop presence (`45s` TTL), returns authoritative server nickname and `disconnected_by_user` state. |
| `POST /devices/rename` | `Bearer <CHAOS_CONTROL_SECRET>` | Validates `^[a-z0-9][a-z0-9_-]{1,23}$`, blocks slot collisions (`HTTP 409`), persists state, and notifies connected WS clients. |
| `POST /devices/disconnect` | `Bearer <CHAOS_CONTROL_SECRET>` | Remotely disconnects or re-enables (`action: "disconnect" \| "reconnect"`) `mobile` or `desktop` slot. |
| `POST /rpc` | `Bearer <CHAOS_CONTROL_SECRET>` | Sends a single phone action or blind `ChaosEnvelope v2/v3`. |
| `POST /batch` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"steps": [...], "stop_bg_on_complete": true}` sequentially in one pass (including `{"cmd": "wait_ms", "ms": 2000}`). |
| `POST /goal` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"goal": "...", "max_steps": 15, "stop_bg_on_complete": true}` via `gemini-2.5-flash` tool calling. |

## Environment Variables (Render -> Environment)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `CHAOS_CONTROL_SECRET` | **Yes** | — | Shared `>= 32` hex character secret used for Bearer HTTP auth and phone WebSocket HMAC-SHA256 authentication. |
| `GEMINI_API_KEY` | Optional | — | Enables `POST /goal` and Drive `goal` tasks using `gemini-2.5-flash`. |
| `GDRIVE_CLIENT_ID` | Optional | — | Google OAuth2 Client ID enabling the 3-second Google Drive task queue worker when a phone is connected. |
| `GDRIVE_CLIENT_SECRET` | Optional | — | Google OAuth2 Client Secret paired with `GDRIVE_CLIENT_ID`. |
| `GDRIVE_REFRESH_TOKEN` | Optional | — | Google OAuth2 Refresh Token with Drive access to the queue and results folders. |
| `GDRIVE_QUEUE_FOLDER_ID` | Optional | `<set-in-render-env>` | Google Drive folder ID polled for unclaimed `task-*.json` files (renamed atomically to `DONE_task-*.json` upon claim). |
| `GDRIVE_RESULTS_FOLDER_ID` | Optional | `<set-in-render-env>` | Google Drive folder ID where `result-<task_id>.json` outputs are uploaded via multipart REST API. |

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
