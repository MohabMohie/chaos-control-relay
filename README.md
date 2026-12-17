# ChaosControl Cloud Relay (`v1.1.0`)

Zero-dependency Python 3.11+ `asyncio` WebSocket & HTTPS relay for **ChaosControl** (`org.automatest.chaoscontrol`), featuring a multi-step batch runner, a bounded Gemini 2.5 Flash function-calling goal runner with human-in-the-loop safety gates, and an automated Google Drive Task Queue Worker.

## HTTP & WebSocket Endpoints

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /healthz` (or `/`) | Public | Render liveness probe (`{"status": "ok", "service": "chaos-control-relay", "version": "1.1.0"}`). |
| `WS /ws` | HMAC-SHA256 | Outbound Android phone tunnel (`challenge` -> `auth` -> `authed`, plus `rpc` / `rpc_result` frames). |
| `GET /health` | `Bearer <CHAOS_CONTROL_SECRET>` | Returns phone connection state, device metadata, and Drive/Gemini worker readiness flags. |
| `POST /rpc` | `Bearer <CHAOS_CONTROL_SECRET>` | Sends a single phone action (`start_bg`, `stop_bg`, `launch`, `deeplink`, `tree`, `tap`, `swipe`, `type`, `key`, `screenshot`, `ping`). |
| `POST /batch` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"steps": [...], "stop_bg_on_complete": true}` sequentially in one pass (including `{"cmd": "wait_ms", "ms": 2000}`). |
| `POST /goal` | `Bearer <CHAOS_CONTROL_SECRET>` | Runs `{"goal": "...", "max_steps": 15, "stop_bg_on_complete": true}` via `gemini-2.5-flash` tool calling; halts with `{"status": "confirmation_required", ...}` before irreversible actions. |

## Environment Variables (Render -> Environment)

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `CHAOS_CONTROL_SECRET` | **Yes** | — | Shared `>= 32` hex character secret used for Bearer HTTP auth and phone WebSocket HMAC-SHA256 authentication. |
| `GEMINI_API_KEY` | Optional | — | Enables `POST /goal` and Drive `goal` tasks using `gemini-2.5-flash` (`generativelanguage.googleapis.com`). |
| `GDRIVE_CLIENT_ID` | Optional | — | Google OAuth2 Client ID enabling the 3-second Google Drive task queue worker when a phone is connected. |
| `GDRIVE_CLIENT_SECRET` | Optional | — | Google OAuth2 Client Secret paired with `GDRIVE_CLIENT_ID`. |
| `GDRIVE_REFRESH_TOKEN` | Optional | — | Google OAuth2 Refresh Token with Drive access to the queue and results folders. |
| `GDRIVE_QUEUE_FOLDER_ID` | Optional | `1qL_aufKwW_Fd4bmLSjfWhLkphwDLSiO8` | Google Drive folder ID polled for unclaimed `task-*.json` files (renamed atomically to `DONE_task-*.json` upon claim). |
| `GDRIVE_RESULTS_FOLDER_ID` | Optional | `1ukXLk60hdinr93L9-30LLFsH3heh3IW-` | Google Drive folder ID where `result-<task_id>.json` outputs are uploaded via multipart REST API. |

## Extracting Google Drive Env Vars Locally from `rclone`

On your Linux workstation where `rclone` is already authenticated with Google Drive, print Render-ready `.env` lines locally (zero secrets committed):

```bash
python3 scripts/print_render_drive_env.py
```

Copy the printed `KEY=VALUE` block into **Render Dashboard -> `chaos-control` -> Environment -> Add from .env** (plus `GEMINI_API_KEY` if using `goal` tasks).

## Running Unit Tests

```bash
python3 -m unittest discover -s tests -v
```
