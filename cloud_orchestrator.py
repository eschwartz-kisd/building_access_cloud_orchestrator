import os, hmac, hashlib, json, time
from typing import Dict
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)

# Shared secret for both kiosk registration and Retell→cloud requests
SECRET = os.getenv("SIGNAL_SECRET", "change-me")
# Optional: require a short time window to prevent replay
ALLOWED_SKEW_SEC = int(os.getenv("ALLOWED_SKEW_SEC", "60"))

# Connected kiosks: kiosk_id -> websocket
sockets: Dict[str, WebSocket] = {}

# --- Helpers ---
def hmac_sha256_hex(secret: str, message: str) -> str:
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()

async def send_to_kiosk(kiosk_id: str, payload: dict):
    ws = sockets.get(kiosk_id)
    if not ws:
        raise HTTPException(404, f"kiosk {kiosk_id} offline")
    await ws.send_text(json.dumps(payload))

# --- Kiosk WebSocket (edge connects out) ---
@app.get("/health")
def health():
    return {"ok": True}

@app.websocket("/ws/kiosk")
async def kiosk_ws(ws: WebSocket):
    await ws.accept()
    kiosk_id = None
    try:
        # Expect first message: {"kiosk_id":"...", "auth":"<hmac>", "ts": 1731379200}
        init = json.loads(await ws.receive_text())
        kiosk_id = init.get("kiosk_id")
        auth = init.get("auth", "")
        ts = int(init.get("ts", 0))
        if not kiosk_id or not auth or ts <= 0:
            await ws.close(code=4001)
            return
        if abs(time.time() - ts) > ALLOWED_SKEW_SEC:
            await ws.close(code=4002)
            return
        expected = hmac_sha256_hex(SECRET, f"{kiosk_id}:{ts}")
        if not hmac.compare_digest(auth, expected):
            await ws.close(code=4003)
            return

        sockets[kiosk_id] = ws
        # Optional: notify dashboard/log
        print(f"[cloud] kiosk connected: {kiosk_id}; total={len(sockets)}")

        while True:
            # Keepalive or future messages from kiosk
            await ws.receive_text()

    except WebSocketDisconnect:
        pass
    except Exception as e:
        print("[cloud] kiosk ws error:", e)
    finally:
        if kiosk_id and sockets.get(kiosk_id) is ws:
            sockets.pop(kiosk_id, None)
            print(f"[cloud] kiosk disconnected: {kiosk_id}; total={len(sockets)}")

    return {"ok": True}

# --- Public endpoint for Retell / any backend ---
# Example: POST /retell/escalate?kiosk_id=kiosk-01&token=...&ts=...
@app.post("/retell/escalate")
async def retell_escalate(request: Request):
    params = dict(request.query_params)
    kiosk_id = params.get("kiosk_id")
    token = params.get("token")
    ts = int(params.get("ts", "0"))


    if not kiosk_id or not token or ts <= 0:
        raise HTTPException(400, "missing kiosk_id/token/ts")
    if abs(time.time() - ts) > ALLOWED_SKEW_SEC:
        raise HTTPException(401, "timestamp too old")


    # token is HMAC(secret, kiosk_id:ts)
    expected = hmac_sha256_hex(SECRET, f"{kiosk_id}:{ts}")
    if not hmac.compare_digest(token, expected):
        raise HTTPException(401, "bad token")


    await send_to_kiosk(kiosk_id, {"type": "escalate"})
    return {"ok": True}
