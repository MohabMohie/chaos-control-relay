# chaos-control-relay

Zero-dependency Python 3 `asyncio` WebSocket & JSON-RPC relay for **ChaosControl** (*by Automatest*).

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `python3 chaos_control_relay.py`
- **Health Check Path:** `/healthz`
- **Required Env Var:** `CHAOS_CONTROL_SECRET` (256-bit hex secret)
