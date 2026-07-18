"""
Kidi Studio Portal — single-file, admin-embedded edition.

Run:  python main.py

What happens:
  1. The local server starts.
  2. A Cloudflare Tunnel starts automatically (if `cloudflared` is installed
     or sitting next to this file) — this is what gives your friends a
     real https:// link without you opening any router ports.
  3. A native app window opens (via pywebview) already logged in as you,
     the Owner — no username or password, ever, for you.
  4. Inside that window, the Owner Control tab shows your friend link as
     both text and a QR code the moment the tunnel is ready.

Friends never see a login form either — they open your link and type in
the one-time access token you generated for them in Owner Control. That
token *is* their password, so only share it privately, one per person.
"""

import os
import re
import io
import sys
import time
import socket
import shutil
import secrets
import sqlite3
import subprocess
import threading
import datetime as dt
from pathlib import Path
from typing import Optional

import jwt  # PyJWT
import qrcode
from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect, Request, Response,
    HTTPException, Depends, UploadFile, File, Query
)
from fastapi.responses import RedirectResponse, JSONResponse
import uvicorn

# ------------------------------------------------------------------
# CONFIG
# ------------------------------------------------------------------
OWNER_USERNAME = os.environ.get("OWNER_USERNAME", "owner")  # your display name in chat
SECRET_KEY = os.environ.get("SECRET_KEY", secrets.token_hex(32))
TOKEN_HOURS = 24 * 14  # how long a login stays valid before re-auth is needed

HOST = "127.0.0.1"
PORT = 8000

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "kidi.db"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

MAX_UPLOAD_MB = 200
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,24}$")

# A fresh, single-use secret generated at process start. Only this
# process's own embedded window ever presents it — it never travels
# over the Cloudflare link, so it can't leak to a friend or a stranger.
ADMIN_BOOT = {"token": secrets.token_urlsafe(32), "used": False}

# Filled in by the Cloudflare Tunnel watcher thread once the tunnel is live.
TUNNEL_STATE = {"url": None, "status": "starting"}

# ------------------------------------------------------------------
# DATABASE
# ------------------------------------------------------------------

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL DEFAULT 'member',
        banned INTEGER NOT NULL DEFAULT 0,
        muted INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_seen TEXT
    );
    CREATE TABLE IF NOT EXISTS access_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        token TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0,
        redeemed_user_id INTEGER,
        last_login TEXT
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room TEXT NOT NULL DEFAULT 'general',
        username TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT NOT NULL,
        deleted INTEGER NOT NULL DEFAULT 0,
        read_by TEXT DEFAULT NULL
    );
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        stored_name TEXT NOT NULL,
        original_name TEXT NOT NULL,
        uploader TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        actor TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT,
        created_at TEXT NOT NULL
    );
    """)
    conn.commit()

    # The Owner row is re-asserted as role='owner' on every startup, so
    # nothing in the database can ever quietly change who the Owner is.
    row = conn.execute("SELECT id FROM users WHERE username=?", (OWNER_USERNAME,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO users (username, role, created_at) VALUES (?,?,?)",
            (OWNER_USERNAME, "owner", now())
        )
    else:
        conn.execute("UPDATE users SET role='owner' WHERE username=?", (OWNER_USERNAME,))
    conn.commit()
    migrate_db(conn)
    conn.commit()
    conn.close()


def migrate_db(conn):
    """Safe additive migrations — never drops existing data."""
    msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
    if "msg_type" not in msg_cols:
        conn.execute("ALTER TABLE messages ADD COLUMN msg_type TEXT NOT NULL DEFAULT 'text'")
    if "file_id" not in msg_cols:
        conn.execute("ALTER TABLE messages ADD COLUMN file_id INTEGER")
    if "read_by" not in msg_cols:
        conn.execute("ALTER TABLE messages ADD COLUMN read_by TEXT DEFAULT NULL")

    file_cols = {r[1] for r in conn.execute("PRAGMA table_info(files)").fetchall()}
    if "mime_type" not in file_cols:
        conn.execute("ALTER TABLE files ADD COLUMN mime_type TEXT DEFAULT 'application/octet-stream'")


def now() -> str:
    return dt.datetime.utcnow().isoformat()


def log_action(actor: str, action: str, target: str = None):
    conn = get_conn()
    conn.execute(
        "INSERT INTO audit_log (actor, action, target, created_at) VALUES (?,?,?,?)",
        (actor, action, target, now())
    )
    conn.commit()
    conn.close()


def unique_username(desired: str) -> str:
    """Turns a friend's display name into a free, valid username."""
    base = re.sub(r"[^a-zA-Z0-9_.-]", "", desired.strip()) or "friend"
    base = base[:20]
    conn = get_conn()
    candidate = base
    i = 1
    while conn.execute("SELECT id FROM users WHERE username=?", (candidate,)).fetchone():
        i += 1
        candidate = f"{base}{i}"
    conn.close()
    return candidate


# ------------------------------------------------------------------
# JWT + AUTH
# ------------------------------------------------------------------

def create_token(username: str) -> str:
    payload = {
        "sub": username,
        "exp": dt.datetime.utcnow() + dt.timedelta(hours=TOKEN_HOURS),
        "iat": dt.datetime.utcnow(),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def decode_token(token: str) -> Optional[str]:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


def get_user_row(username: str):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    return row


def set_login_cookie(response: Response, username: str):
    token = create_token(username)
    response.set_cookie(
        "access_token", token, httponly=True, samesite="lax",
        max_age=TOKEN_HOURS * 3600,
    )


def current_user(request: Request) -> sqlite3.Row:
    token = request.cookies.get("access_token")
    if not token:
        raise HTTPException(401, "Not logged in")
    username = decode_token(token)
    if not username:
        raise HTTPException(401, "Session expired, please reopen your link")
    row = get_user_row(username)
    if row is None:
        raise HTTPException(401, "Account no longer exists")
    if row["banned"]:
        raise HTTPException(403, "This account has been banned by the Owner")
    return row


def require_owner(user: sqlite3.Row = Depends(current_user)) -> sqlite3.Row:
    if user["role"] != "owner":
        raise HTTPException(403, "Owner permission required")
    return user


def public_user(row: sqlite3.Row) -> dict:
    return {
        "username": row["username"],
        "role": row["role"],
        "muted": bool(row["muted"]),
        "banned": bool(row["banned"]),
        "created_at": row["created_at"],
    }


def detect_msg_type(mime: str, filename: str) -> str:
    mime = (mime or "").lower()
    ext = Path(filename).suffix.lower()
    if mime.startswith("image/"):
        return "gif" if ext == ".gif" or "gif" in mime else "image"
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("audio/"):
        return "voice" if "webm" in mime or ext in (".webm", ".ogg", ".opus") else "audio"
    if mime == "application/pdf" or ext == ".pdf":
        return "pdf"
    if ext == ".zip" or mime in ("application/zip", "application/x-zip-compressed"):
        return "zip"
    return "document"


def message_payload(row: sqlite3.Row, file_row: Optional[sqlite3.Row] = None) -> dict:
    keys = row.keys()
    d = {
        "id": row["id"],
        "room": row["room"],
        "username": row["username"],
        "content": row["content"],
        "msg_type": row["msg_type"] if "msg_type" in keys else "text",
        "file_id": row["file_id"] if "file_id" in keys else None,
        "created_at": row["created_at"],
        "read_by": row["read_by"] if "read_by" in keys else None,
    }
    if file_row:
        fkeys = file_row.keys()
        d["file"] = {
            "id": file_row["id"],
            "original_name": file_row["original_name"],
            "size_bytes": file_row["size_bytes"],
            "mime_type": file_row["mime_type"] if "mime_type" in fkeys else "application/octet-stream",
        }
    return d


# ------------------------------------------------------------------
# QR CODE (pure-python matrix -> inline SVG, no image library needed)
# ------------------------------------------------------------------

def qr_svg(data: str, box: int = 6) -> str:
    qr = qrcode.QRCode(border=2)
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    size = len(matrix)
    px = size * box
    rects = []
    for y, row in enumerate(matrix):
        for x, val in enumerate(row):
            if val:
                rects.append(f'<rect x="{x*box}" y="{y*box}" width="{box}" height="{box}"/>')
    return (
        f'<svg viewBox="0 0 {px} {px}" xmlns="http://www.w3.org/2000/svg" '
        f'width="200" height="200" role="img" aria-label="QR code for portal link">'
        f'<rect width="{px}" height="{px}" fill="#ffffff"/>'
        f'<g fill="#0b0d10">{"".join(rects)}</g></svg>'
    )


# ------------------------------------------------------------------
# REALTIME CONNECTION MANAGER
# ------------------------------------------------------------------

class ConnectionManager:
    def __init__(self):
        self.active: dict[str, list[WebSocket]] = {}
        self.live_users: dict[str, dict[str, str]] = {}  # username -> {sdp_offer, ice_candidates}

    async def connect(self, username: str, ws: WebSocket):
        await ws.accept()
        ws.username = username
        self.active.setdefault(username, []).append(ws)
        await self.broadcast_presence()

    def disconnect(self, username: str, ws: WebSocket):
        conns = self.active.get(username, [])
        if ws in conns:
            conns.remove(ws)
        if not conns and username in self.active:
            del self.active[username]
        # Remove from live users
        if username in self.live_users:
            del self.live_users[username]

    def online_usernames(self) -> list[str]:
        return list(self.active.keys())

    async def broadcast(self, payload: dict, exclude_username: Optional[str] = None):
        dead = []
        for uname, sockets in self.active.items():
            if uname == exclude_username:
                continue
            for ws in sockets:
                try:
                    await ws.send_json(payload)
                except Exception:
                    dead.append((uname, ws))
        for uname, ws in dead:
            self.disconnect(uname, ws)

    async def force_disconnect(self, username: str, reason: str):
        for ws in list(self.active.get(username, [])):
            try:
                await ws.send_json({"type": "kicked", "reason": reason})
                await ws.close()
            except Exception:
                pass
        self.active.pop(username, None)
        await self.broadcast_presence()

    async def broadcast_presence(self):
        await self.broadcast({"type": "presence", "online": self.online_usernames()})

    async def add_live_user(self, username: str, sdp_offer: str):
        self.live_users[username] = {"sdp_offer": sdp_offer, "ice_candidates": []}
        await self.broadcast({
            "type": "live_user_added",
            "username": username,
            "sdp_offer": sdp_offer
        })

    async def remove_live_user(self, username: str):
        if username in self.live_users:
            del self.live_users[username]
        await self.broadcast({
            "type": "live_user_removed",
            "username": username
        })

    async def add_ice_candidate(self, username: str, candidate: str, target_user: str):
        await self.broadcast({
            "type": "ice_candidate",
            "from_user": username,
            "to_user": target_user,
            "candidate": candidate
        }, exclude_username=username)

    def get_live_users(self) -> list[str]:
        return list(self.live_users.keys())


manager = ConnectionManager()

# ------------------------------------------------------------------
# APP
# ------------------------------------------------------------------

FRONTEND_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover">
<title>Kidi Studio Portal</title>
<style>
  :root{
    --bg:#080a0c;
    --surface:rgba(18,21,26,0.78);
    --surface-2:rgba(255,255,255,0.04);
    --border:rgba(255,255,255,0.08);
    --text:#eef1f3;
    --text-dim:#8b939c;
    --accent:#4ecdc4;
    --accent-glow:rgba(78,205,196,0.22);
    --mine:#1a4d47;
    --theirs:#161b22;
    --danger:#ff5c5c;
    --radius:18px;
    --blur:blur(18px);
  }
  *{box-sizing:border-box;-webkit-tap-highlight-color:transparent;-webkit-user-select:none;user-select:none;}
  html,body{height:100%;margin:0;touch-action:manipulation;}
  body{
    background:
      radial-gradient(1200px 600px at 10% -10%, #152028 0%, transparent 55%),
      radial-gradient(900px 500px at 100% 0%, #102018 0%, transparent 50%),
      var(--bg);
    color:var(--text);
    font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
    overflow:hidden;
    -webkit-touch-callout:none;
  }
  input,textarea{-webkit-user-select:text;user-select:text;}
  #app{height:100%;position:relative;}

  .screen{
    position:absolute;inset:0;display:flex;align-items:center;justify-content:center;
    padding:24px;transition:opacity .35s ease, transform .35s ease;
  }
  .screen.hidden{opacity:0;pointer-events:none;transform:translateY(8px);}
  .glass-card{
    width:min(420px,100%);padding:32px 28px;border-radius:22px;
    background:var(--surface);border:1px solid var(--border);
    backdrop-filter:var(--blur);box-shadow:0 24px 80px rgba(0,0,0,.45);
  }
  .glass-card h1{margin:0 0 6px;font-size:22px;font-weight:700;letter-spacing:-.02em;}
  .glass-card .sub{margin:0 0 24px;color:var(--text-dim);font-size:14px;line-height:1.5;}
  .field{margin-bottom:16px;}
  .field label{display:block;font-size:12px;color:var(--text-dim);margin-bottom:8px;font-weight:500;}
  .field input{
    width:100%;padding:13px 14px;border-radius:14px;border:1px solid var(--border);
    background:rgba(0,0,0,.28);color:var(--text);font-size:15px;outline:none;
    transition:border-color .2s, box-shadow .2s;
  }
  .field input:focus{border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow);}
  .btn-primary{
    width:100%;padding:13px;border:none;border-radius:14px;background:var(--accent);
    color:#062824;font-weight:700;font-size:15px;cursor:pointer;position:relative;overflow:hidden;
    transition:transform .12s, filter .15s;
  }
  .btn-primary:hover{filter:brightness(1.06);}
  .btn-primary:active{transform:scale(.98);}
  .btn-primary .ripple{
    position:absolute;border-radius:50%;transform:scale(0);animation:ripple .55s ease-out;
    background:rgba(255,255,255,.35);pointer-events:none;
  }
  @keyframes ripple{to{transform:scale(4);opacity:0;}}
  .error-msg{color:var(--danger);font-size:13px;min-height:18px;margin:-6px 0 12px;}

  #main-screen{display:none;height:100%;flex-direction:column;}
  #main-screen.show{display:flex;animation:fadeIn .4s ease;}
  @keyframes fadeIn{from{opacity:0}to{opacity:1}}
  .topbar{
    height:56px;flex:none;display:flex;align-items:center;justify-content:space-between;
    padding:0 18px;border-bottom:1px solid var(--border);
    background:rgba(8,10,12,.72);backdrop-filter:var(--blur);
  }
  .brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px;}
  .brand svg{color:var(--accent);}
  .topbar-right{display:flex;align-items:center;gap:10px;}
  .pill{font-size:11px;padding:5px 10px;border-radius:999px;background:var(--accent-glow);color:var(--accent);font-weight:700;}
  .icon-btn{
    width:38px;height:38px;border-radius:12px;border:1px solid var(--border);
    background:transparent;color:var(--text-dim);cursor:pointer;display:flex;
    align-items:center;justify-content:center;transition:background .15s,color .15s;
  }
  .icon-btn:hover{background:var(--accent-glow);color:var(--accent);}
  .online-users{
    display:flex;align-items:center;gap:6px;font-size:12px;color:var(--text-dim);
    max-width:200px;overflow:hidden;
  }
  .online-users .avatar{
    width:24px;height:24px;border-radius:50%;background:var(--accent-glow);
    color:var(--accent);display:flex;align-items:center;justify-content:center;
    font-size:10px;font-weight:700;border:1px solid var(--border);
  }
  .online-users .plus{
    width:24px;height:24px;border-radius:50%;background:var(--surface-2);
    color:var(--text-dim);display:flex;align-items:center;justify-content:center;
    font-size:14px;font-weight:700;border:1px solid var(--border);
  }
  #users-panel{
    position:fixed;top:56px;left:0;bottom:0;width:280px;background:var(--surface);
    border-right:1px solid var(--border);backdrop-filter:var(--blur);
    transform:translateX(-100%);transition:transform .3s cubic-bezier(.4,0,.2,1);
    z-index:100;padding:20px;overflow-y:auto;
  }
  #users-panel.show{transform:translateX(0);}
  #users-panel h3{
    font-size:14px;color:var(--text-dim);text-transform:uppercase;
    letter-spacing:.08em;margin:0 0 16px;
  }
  .user-item{
    display:flex;align-items:center;gap:12px;padding:12px;border-radius:12px;
    background:var(--surface-2);margin-bottom:8px;
  }
  .user-item .avatar{
    width:40px;height:40px;border-radius:50%;background:var(--accent-glow);
    color:var(--accent);display:flex;align-items:center;justify-content:center;
    font-size:14px;font-weight:700;border:1px solid var(--border);
  }
  .user-item .info{flex:1;}
  .user-item .name{font-weight:600;font-size:14px;}
  .user-item .status{font-size:11px;color:var(--text-dim);}
  .user-item .online-dot{
    width:8px;height:8px;border-radius:50%;background:var(--accent);
  }
  #users-overlay{
    position:fixed;inset:0;background:rgba(0,0,0,.5);opacity:0;pointer-events:none;
    transition:opacity .3s;z-index:99;
  }
  #users-overlay.show{opacity:1;pointer-events:auto;}
  #url-preview{
    position:absolute;left:14px;right:14px;bottom:100px;padding:12px 14px;
    border-radius:14px;background:var(--surface);border:1px solid var(--border);
    backdrop-filter:var(--blur);display:none;z-index:30;
  }
  #url-preview.show{display:block;}
  #url-preview .domain{
    font-size:13px;color:var(--accent);font-weight:600;margin-bottom:4px;
  }
  #url-preview .url{font-size:11px;color:var(--text-dim);word-break:break-all;}
  #emoji-picker{
    position:absolute;left:14px;right:14px;bottom:100px;padding:12px 14px;
    border-radius:14px;background:var(--surface);border:1px solid var(--border);
    backdrop-filter:var(--blur);display:none;z-index:30;max-height:200px;overflow-y:auto;
  }
  #emoji-picker.show{display:block;}
  #emoji-picker .emoji-grid{
    display:grid;grid-template-columns:repeat(8,1fr);gap:8px;
  }
  #emoji-picker .emoji-btn{
    font-size:20px;background:transparent;border:none;cursor:pointer;
    padding:4px;border-radius:8px;transition:background .15s;
  }
  #emoji-picker .emoji-btn:hover{background:var(--surface-2);}
  #live-video-btn{
    position:relative;
  }
  #live-video-btn .live-badge{
    position:absolute;top:-4px;right:-4px;background:var(--danger);
    color:#fff;font-size:8px;font-weight:700;padding:2px 4px;
    border-radius:4px;border:1px solid var(--bg);
  }
  #video-preview{
    position:fixed;top:70px;right:20px;width:160px;height:120px;
    border-radius:16px;background:#000;border:2px solid var(--accent);
    overflow:hidden;z-index:50;display:none;box-shadow:0 8px 32px rgba(0,0,0,.5);
  }
  #video-preview.show{display:block;}
  #video-preview video{width:100%;height:100%;object-fit:cover;}
  #video-preview .close{
    position:absolute;top:8px;right:8px;width:24px;height:24px;border-radius:50%;
    background:rgba(0,0,0,.6);color:#fff;border:none;cursor:pointer;
    display:flex;align-items:center;justify-content:center;font-size:14px;
  }
  #live-videos-container{
    position:fixed;top:70px;right:20px;width:320px;max-height:400px;
    background:var(--surface);border:1px solid var(--border);border-radius:16px;
    backdrop-filter:var(--blur);z-index:50;display:none;overflow-y:auto;
    padding:12px;box-shadow:0 8px 32px rgba(0,0,0,.5);
  }
  #live-videos-container.show{display:block;}
  #live-videos-container h3{
    font-size:12px;color:var(--text-dim);text-transform:uppercase;
    letter-spacing:.08em;margin:0 0 12px;padding:0 4px;
  }
  .live-video-item{
    position:relative;margin-bottom:12px;border-radius:12px;overflow:hidden;
    background:#000;border:1px solid var(--border);
  }
  .live-video-item video{
    width:100%;height:180px;object-fit:cover;display:block;
  }
  .live-video-item .controls{
    position:absolute;top:8px;right:8px;display:flex;gap:4px;
  }
  .live-video-item .control-btn{
    width:28px;height:28px;border-radius:50%;background:rgba(0,0,0,.6);
    color:#fff;border:none;cursor:pointer;display:flex;align-items:center;
    justify-content:center;font-size:12px;transition:background .15s;
  }
  .live-video-item .control-btn:hover{background:rgba(0,0,0,.8);}
  .live-video-item .control-btn.close-btn{background:var(--danger);}
  .live-video-item .control-btn.show-btn{background:var(--accent);}
  .live-video-item .overlay{
    position:absolute;bottom:0;left:0;right:0;padding:8px 12px;
    background:linear-gradient(transparent,rgba(0,0,0,.8));
  }
  .live-video-item .username{
    color:#fff;font-size:12px;font-weight:600;
  }
  .live-video-item .live-indicator{
    position:absolute;top:8px;left:8px;background:var(--danger);
    color:#fff;font-size:9px;font-weight:700;padding:2px 6px;
    border-radius:4px;display:flex;align-items:center;gap:4px;
  }
  .live-video-item .live-indicator::before{
    content:"";width:5px;height:5px;border-radius:50%;background:#fff;
    animation:livePulse 1.5s infinite;
  }
  .live-video-item.hidden{display:none;}
  .hidden-users-list{
    margin-top:8px;padding:8px;background:var(--surface-2);border-radius:8px;
  }
  .hidden-users-list h4{
    font-size:11px;color:var(--text-dim);margin:0 0 6px;text-transform:uppercase;
  }
  .hidden-user-item{
    display:flex;align-items:center;justify-content:space-between;
    padding:6px 8px;border-radius:6px;margin-bottom:4px;background:var(--surface);
  }
  .hidden-user-item .username{font-size:12px;color:var(--text);}
  .hidden-user-item .show-btn{
    font-size:10px;padding:4px 8px;border-radius:4px;background:var(--accent);
    color:#fff;border:none;cursor:pointer;font-weight:600;
  }
  #live-videos-container .close-container{
    position:absolute;top:12px;right:12px;width:24px;height:24px;border-radius:50%;
    background:rgba(0,0,0,.6);color:#fff;border:none;cursor:pointer;
    display:flex;align-items:center;justify-content:center;font-size:14px;
  }
  .video-call-msg{
    background:rgba(0,0,0,.3);border-radius:16px;overflow:hidden;
    margin-top:8px;position:relative;
  }
  .video-call-msg video{
    width:100%;max-height:300px;object-fit:cover;display:block;
  }
  .video-call-msg .overlay{
    position:absolute;bottom:0;left:0;right:0;padding:8px 12px;
    background:linear-gradient(transparent,rgba(0,0,0,.8));
  }
  .video-call-msg .username{
    color:#fff;font-size:12px;font-weight:600;
  }
  .video-call-msg .live-indicator{
    position:absolute;top:8px;left:8px;background:var(--danger);
    color:#fff;font-size:10px;font-weight:700;padding:3px 8px;
    border-radius:4px;display:flex;align-items:center;gap:4px;
  }
  .video-call-msg .live-indicator::before{
    content:"";width:6px;height:6px;border-radius:50%;background:#fff;
    animation:livePulse 1.5s infinite;
  }
  @keyframes livePulse{
    0%,100%{opacity:1;}50%{opacity:.3;}
  }
  .fade-in{animation:fadeIn .3s ease forwards;}
  .slide-in-left{animation:slideInLeft .3s ease forwards;}
  .slide-out-left{animation:slideOutLeft .3s ease forwards;}
  .scale-in{animation:scaleIn .2s ease forwards;}
  .bounce-in{animation:bounceIn .4s ease forwards;}
  @keyframes fadeIn{from{opacity:0}to{opacity:1}}
  @keyframes slideInLeft{from{transform:translateX(-20px);opacity:0}to{transform:translateX(0);opacity:1}}
  @keyframes slideOutLeft{from{transform:translateX(0);opacity:1}to{transform:translateX(-20px);opacity:0}}
  @keyframes scaleIn{from{transform:scale(.9);opacity:0}to{transform:scale(1);opacity:1}}
  @keyframes bounceIn{
    0%{transform:scale(.3);opacity:0}
    50%{transform:scale(1.05);opacity:1}
    70%{transform:scale(.9)}
    100%{transform:scale(1)}
  }

  #body-row{flex:1;display:flex;min-height:0;}
  .sidenav{
    width:220px;flex:none;border-right:1px solid var(--border);padding:16px 12px;
    display:flex;flex-direction:column;gap:6px;background:rgba(8,10,12,.35);
  }
  .nav-btn{
    display:flex;align-items:center;gap:10px;padding:11px 14px;border-radius:14px;
    border:none;background:transparent;color:var(--text-dim);font-size:14px;cursor:pointer;
    transition:background .15s,color .15s;
  }
  .nav-btn svg{width:18px;height:18px;flex:none;}
  .nav-btn.active{background:var(--accent-glow);color:var(--accent);}
  .nav-btn:hover:not(.active){background:var(--surface-2);}

  .view{flex:1;min-width:0;display:none;flex-direction:column;position:relative;}
  .view.show{display:flex;}

  #chat-messages{
    flex:1;overflow-y:auto;padding:20px 16px 8px;display:flex;flex-direction:column;gap:10px;
    scroll-behavior:smooth;
  }
  .bubble-wrap{
    display:flex;flex-direction:column;max-width:min(78%,520px);
    animation:msgIn .28s ease;position:relative;
  }
  .bubble-wrap.mine{align-self:flex-end;align-items:flex-end;}
  .bubble-wrap.theirs{align-self:flex-start;align-items:flex-start;}
  @keyframes msgIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
  .bubble-meta{font-size:11px;color:var(--text-dim);margin-bottom:4px;padding:0 6px;}
  .bubble{
    padding:10px 14px;border-radius:18px;line-height:1.45;font-size:14px;word-break:break-word;
    border:1px solid transparent;position:relative;overflow:hidden;
  }
  .bubble-wrap.mine .bubble{background:linear-gradient(135deg,#1f5f58,var(--mine));border-bottom-right-radius:6px;}
  .bubble-wrap.theirs .bubble{background:var(--theirs);border:1px solid var(--border);border-bottom-left-radius:6px;}
  .bubble-text{white-space:pre-wrap;}
  .bubble-text a{color:var(--accent);text-decoration:none;}
  .bubble-text a:hover{text-decoration:underline;}
  .bubble img,.bubble video{max-width:100%;border-radius:12px;display:block;margin-top:4px;}
  .bubble audio{width:240px;max-width:100%;margin-top:4px;}
  .doc-card{
    display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:12px;
    background:rgba(0,0,0,.22);margin-top:4px;cursor:pointer;
  }
  .doc-card svg{flex:none;color:var(--accent);}
  .doc-name{font-weight:600;font-size:13px;}
  .doc-size{font-size:11px;color:var(--text-dim);}
  .download-btn{
    display:inline-flex;align-items:center;gap:6px;padding:6px 10px;border-radius:8px;
    background:var(--accent-glow);color:var(--accent);font-size:11px;font-weight:700;
    border:1px solid rgba(78,205,196,.3);cursor:pointer;margin-top:6px;transition:background .15s;
  }
  .download-btn:hover{background:rgba(78,205,196,.35);}
  .download-btn svg{width:14px;height:14px;}
  .read-receipt{
    font-size:10px;color:var(--text-dim);margin-top:4px;padding:0 6px;
  }
  .read-receipt .read{color:var(--accent);}

  .system-msg{text-align:center;color:var(--text-dim);font-size:12px;padding:8px;}

  #typing-indicator{
    min-height:22px;padding:0 18px 6px;font-size:12px;color:var(--text-dim);
    display:flex;align-items:center;gap:6px;
  }
  .typing-dots span{
    display:inline-block;width:5px;height:5px;border-radius:50%;background:var(--accent);
    animation:typingBounce 1.2s infinite ease-in-out;
  }
  .typing-dots span:nth-child(2){animation-delay:.15s;}
  .typing-dots span:nth-child(3){animation-delay:.3s;}
  @keyframes typingBounce{0%,80%,100%{transform:translateY(0);opacity:.4}40%{transform:translateY(-4px);opacity:1}}

  #composer{
    flex:none;padding:12px 14px calc(12px + env(safe-area-inset-bottom));
    border-top:1px solid var(--border);background:rgba(8,10,12,.78);backdrop-filter:var(--blur);
  }
  .composer-inner{
    display:flex;align-items:flex-end;gap:8px;padding:8px 10px;border-radius:20px;
    background:rgba(255,255,255,.04);border:1px solid var(--border);
  }
  .composer-btn{
    width:40px;height:40px;border:none;border-radius:14px;background:transparent;
    color:var(--text-dim);cursor:pointer;display:flex;align-items:center;justify-content:center;
    flex:none;transition:background .15s,color .15s,transform .12s;
  }
  .composer-btn:hover{background:var(--accent-glow);color:var(--accent);}
  .composer-btn:active{transform:scale(.94);}
  .composer-btn.recording{background:rgba(255,92,92,.18);color:var(--danger);animation:pulseRec 1s infinite;}
  @keyframes pulseRec{0%,100%{box-shadow:0 0 0 0 rgba(255,92,92,.35)}50%{box-shadow:0 0 0 8px rgba(255,92,92,0)}}
  #chat-input{
    flex:1;min-height:40px;max-height:120px;padding:10px 4px;border:none;background:transparent;
    color:var(--text);font-size:15px;outline:none;resize:none;line-height:1.4;font-family:inherit;
  }
  #file-input-hidden{display:none;}
  #upload-progress{
    height:3px;background:rgba(255,255,255,.08);border-radius:99px;overflow:hidden;margin-top:8px;display:none;
  }
  #upload-progress.show{display:block;}
  #upload-progress span{display:block;height:100%;width:0;background:var(--accent);transition:width .2s;}

  #rec-overlay{
    position:absolute;left:14px;right:14px;bottom:78px;padding:12px 14px;border-radius:16px;
    background:rgba(18,21,26,.92);border:1px solid var(--border);backdrop-filter:var(--blur);
    display:none;align-items:center;gap:12px;z-index:20;
  }
  #rec-overlay.show{display:flex;}
  .rec-wave{display:flex;gap:3px;align-items:flex-end;height:24px;}
  .rec-wave i{display:block;width:3px;background:var(--danger);border-radius:99px;animation:wave .8s infinite ease-in-out;}
  .rec-wave i:nth-child(2){animation-delay:.1s;height:16px;}
  .rec-wave i:nth-child(3){animation-delay:.2s;height:20px;}
  .rec-wave i:nth-child(4){animation-delay:.3s;height:14px;}
  @keyframes wave{0%,100%{height:8px}50%{height:22px}}

  #ctx-menu{
    position:fixed;z-index:999;display:none;min-width:160px;padding:6px;border-radius:12px;
    background:rgba(18,21,26,.96);border:1px solid var(--border);backdrop-filter:var(--blur);
    box-shadow:0 12px 40px rgba(0,0,0,.45);
  }
  #ctx-menu.show{display:block;}
  #ctx-menu button{
    width:100%;text-align:left;padding:10px 12px;border:none;border-radius:8px;
    background:transparent;color:var(--text);font-size:13px;cursor:pointer;
  }
  #ctx-menu button:hover{background:rgba(255,255,255,.06);color:var(--danger);}

  .swipe-host{position:relative;overflow:hidden;touch-action:pan-y;transition:transform .2s ease;}
  .swipe-actions{
    position:absolute;right:0;top:0;bottom:0;width:72px;display:flex;align-items:center;justify-content:center;
    background:linear-gradient(90deg,transparent,var(--danger));opacity:0;transition:opacity .2s;pointer-events:none;
  }
  .swipe-host.reveal .swipe-actions{opacity:1;pointer-events:auto;}
  .bubble-wrap.deleting{animation:deleteOut .35s ease forwards;}
  @keyframes deleteOut{to{opacity:0;transform:translateX(-40px) scale(.96);max-height:0;margin:0;padding:0}}

  #admin-view{padding:20px;overflow-y:auto;gap:20px;}
  .share-card,.stat-card,.admin-row{
    background:var(--surface);border:1px solid var(--border);border-radius:16px;
  }
  .share-card{display:flex;gap:20px;padding:20px;flex-wrap:wrap;align-items:center;}
  .share-qr{background:#fff;border-radius:12px;padding:8px;}
  .stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;}
  .stat-card{padding:14px;}
  .stat-card .val{font-size:22px;font-weight:800;color:var(--accent);}
  .stat-card .lbl{font-size:11px;color:var(--text-dim);}
  .admin-section h3{font-size:12px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.08em;margin:0 0 10px;}
  .admin-row{display:flex;align-items:center;justify-content:space-between;padding:12px 14px;margin-bottom:8px;gap:10px;flex-wrap:wrap;}
  .token-banner{
    display:none;padding:14px;border-radius:14px;background:var(--accent-glow);border:1px solid rgba(78,205,196,.35);
    margin-bottom:14px;gap:10px;align-items:center;justify-content:space-between;
  }
  .token-banner.show{display:flex;}
  .token-banner code{font-size:18px;font-weight:800;letter-spacing:.12em;color:var(--accent);}
  .tag{font-size:10px;padding:3px 8px;border-radius:999px;font-weight:700;background:var(--accent-glow);color:var(--accent);}
  .tag.revoked,.tag.banned{background:rgba(255,92,92,.15);color:var(--danger);}
  .tag.pending{background:rgba(242,168,59,.15);color:#f2a83b;}
  .tag.muted{background:rgba(242,168,59,.15);color:#f2a83b;}
  .ghost-btn,.small-btn{
    padding:8px 14px;border-radius:10px;border:1px solid var(--border);background:transparent;
    color:var(--accent);font-size:12px;font-weight:700;cursor:pointer;
  }
  .small-btn.danger{color:var(--danger);}
  .small-btn.danger:hover{border-color:var(--danger);}

  .mobile-tabbar{
    display:none;flex:none;border-top:1px solid var(--border);
    background:rgba(8,10,12,.88);backdrop-filter:var(--blur);
    padding:6px 4px calc(6px + env(safe-area-inset-bottom));
  }
  @media (max-width:760px){
    .sidenav{display:none;}
    .mobile-tabbar{display:flex;}
    .mobile-tabbar .nav-btn{flex:1;flex-direction:column;font-size:11px;padding:8px 0;}
    .bubble-wrap{max-width:88%;}
  }
  ::-webkit-scrollbar{width:7px;}
  ::-webkit-scrollbar-thumb{background:#2a3038;border-radius:99px;}
</style>
</head>
<body>
<div id="app">

  <div id="join-screen" class="screen">
    <div class="glass-card">
      <h1>Kidi Studio</h1>
      <p class="sub">Enter the access token you were given.</p>
      <div class="field">
        <label>Access token</label>
        <input id="join-token" placeholder="e.g. 9F3A2B1C" autocomplete="off" spellcheck="false">
      </div>
      <div class="error-msg" id="join-error"></div>
      <button class="btn-primary" id="join-btn">Continue</button>
    </div>
  </div>

  <div id="name-screen" class="screen hidden">
    <div class="glass-card">
      <h1>Welcome</h1>
      <p class="sub">What should we call you in chat?</p>
      <div class="field">
        <label>Your name</label>
        <input id="join-name" placeholder="e.g. Alex" maxlength="24" autocomplete="name">
      </div>
      <div class="error-msg" id="name-error"></div>
      <button class="btn-primary" id="name-btn">Continue to chat</button>
    </div>
  </div>

  <div id="main-screen">
    <header class="topbar">
      <div class="brand">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/></svg>
        Kidi Studio
      </div>
      <button class="icon-btn" id="users-panel-btn" title="Connected users">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
      </button>
      <div class="topbar-right">
        <span id="me-name" style="font-size:13px;color:var(--text-dim);"></span>
        <button class="icon-btn" id="logout-btn" title="Log out" style="display:none;">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
        </button>
      </div>
    </header>

    <div id="body-row">
      <nav class="sidenav">
        <button data-view="chat" class="nav-btn active">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/></svg>
          Chat
        </button>
        <button data-view="admin" class="nav-btn" id="nav-admin" style="display:none;">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          Owner Control
        </button>
      </nav>

      <main class="view show" id="chat-view">
        <div id="chat-messages"></div>
        <div id="typing-indicator"></div>
        <div id="rec-overlay">
          <div class="rec-wave"><i></i><i></i><i></i><i></i></div>
          <span style="font-size:13px;color:var(--text-dim);">Recording — release to send, drag away to cancel</span>
        </div>
        <div id="composer">
          <div id="upload-progress"><span></span></div>
          <div class="composer-inner">
            <input type="file" id="file-input-hidden" multiple>
            <button class="composer-btn" id="emoji-btn" title="Emoji">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-22 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>
            </button>
            <button class="composer-btn" id="live-video-btn" title="Go live">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2" ry="2"/></svg>
              <span class="live-badge">L</span>
            </button>
            <button class="composer-btn" id="attach-btn" title="Attach file">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66L9.64 16.9a2 2 0 0 1-2.83-2.83l8.49-8.49"/></svg>
            </button>
            <textarea id="chat-input" rows="1" placeholder="Message"></textarea>
            <button class="composer-btn" id="mic-btn" title="Hold to record">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="23"/><line x1="8" y1="23" x2="16" y2="23"/></svg>
            </button>
            <button class="composer-btn" id="send-btn" title="Send">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>
            </button>
          </div>
        </div>
      </main>

      <main class="view" id="admin-view">
        <div class="admin-section">
          <h3>Portal link</h3>
          <div class="share-card">
            <div class="share-qr" id="share-qr">…</div>
            <div style="flex:1;min-width:220px;">
              <h3 style="margin:0 0 6px;font-size:14px;">Your live portal link</h3>
              <p style="margin:0 0 12px;font-size:13px;color:var(--text-dim);">Anyone with this link still needs a personal access token to get in.</p>
              <div style="display:flex;gap:8px;">
                <input id="tunnel-link" readonly value="starting tunnel…" style="flex:1;padding:10px 12px;border-radius:10px;border:1px solid var(--border);background:#0e1114;color:var(--accent);font-family:monospace;font-size:12px;">
                <button class="ghost-btn" id="copy-link-btn">Copy</button>
              </div>
              <div id="tunnel-status" style="font-size:12px;color:#f2a83b;margin-top:8px;"></div>
            </div>
          </div>
        </div>

        <div class="admin-section">
          <h3>Server overview</h3>
          <div class="stat-grid" id="stat-grid"></div>
        </div>

        <div class="admin-section">
          <h3>Access tokens</h3>
          <button class="ghost-btn" id="gen-token-btn" style="margin-bottom:12px;">Generate token</button>
          <div class="token-banner" id="token-banner">
            <code id="new-token-value"></code>
            <button class="small-btn" id="copy-token-btn">Copy</button>
          </div>
          <div id="token-list"></div>
        </div>

        <div class="admin-section">
          <h3>Members</h3>
          <div id="admin-user-list"></div>
        </div>

        <div class="admin-section">
          <h3>Live Video Control</h3>
          <div id="live-users-control"></div>
        </div>
      </main>
    </div>

    <div class="mobile-tabbar">
      <button data-view="chat" class="nav-btn active" id="mobile-chat-btn" style="display:none;">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a4 4 0 0 1-4 4H8l-5 3V7a4 4 0 0 1 4-4h10a4 4 0 0 1 4 4z"/></svg>
        Chat
      </button>
      <button data-view="admin" class="nav-btn" id="nav-admin-mobile" style="display:none;">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        Owner
      </button>
    </div>
  </div>

  <div id="ctx-menu"><button id="ctx-delete">Delete for everyone</button></div>
  
  <div id="users-overlay"></div>
  <div id="users-panel">
    <h3>Connected Users</h3>
    <div id="users-list"></div>
  </div>
  
  <div id="url-preview">
    <div class="domain"></div>
    <div class="url"></div>
  </div>
  
  <div id="emoji-picker">
    <div class="emoji-grid"></div>
  </div>
  
  <div id="video-preview">
    <video id="preview-video" autoplay muted playsinline></video>
    <button class="close">×</button>
  </div>
  
  <div id="live-videos-container">
    <button class="close-container">×</button>
    <h3>Live Users</h3>
    <div id="live-videos-list"></div>
    <div id="hidden-users-list" class="hidden-users-list" style="display:none;">
      <h4>Hidden</h4>
      <div id="hidden-users-items"></div>
    </div>
  </div>
</div>

<script>
let ME = null;
let SOCKET = null;
let currentRoom = "general";
let tunnelPollTimer = null;
let pendingToken = null;
let typingTimer = null;
let typingIdleTimer = null;
let mediaRecorder = null;
let recChunks = [];
let recCancelled = false;
let ctxMessageId = null;
let localVideoStream = null;
let isVideoLive = false;
let peerConnections = {};  // username -> RTCPeerConnection
let hiddenLiveUsers = new Set();  // Users whose video is hidden

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: "include", ...opts });
  if (!res.ok) {
    let msg = "Request failed";
    try { msg = (await res.json()).detail || msg; } catch (e) {}
    throw new Error(typeof msg === "string" ? msg : "Request failed");
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res;
}
async function apiJson(path, method, body) {
  return api(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

function ripple(e) {
  const btn = e.currentTarget;
  const r = document.createElement("span");
  r.className = "ripple";
  const rect = btn.getBoundingClientRect();
  const size = Math.max(rect.width, rect.height);
  r.style.width = r.style.height = size + "px";
  r.style.left = (e.clientX - rect.left - size / 2) + "px";
  r.style.top = (e.clientY - rect.top - size / 2) + "px";
  btn.appendChild(r);
  setTimeout(() => r.remove(), 600);
}
$$(".btn-primary").forEach(b => b.addEventListener("click", ripple));

function showScreen(id) {
  ["join-screen", "name-screen"].forEach(s => {
    const el = $("#" + s);
    if (!el) return;
    el.classList.toggle("hidden", s !== id);
  });
}

$("#join-btn").onclick = async () => {
  $("#join-error").textContent = "";
  const token = $("#join-token").value.trim();
  if (!token) { $("#join-error").textContent = "Enter your access token"; return; }
  try {
    const res = await apiJson("/api/auth/validate-token", "POST", { token });
    pendingToken = token;
    if (res.needs_name) {
      $("#join-screen").classList.add("hidden");
      showScreen("name-screen");
    } else {
      ME = await apiJson("/api/auth/complete-login", "POST", { token });
      enterApp();
    }
  } catch (e) { $("#join-error").textContent = e.message; }
};
$("#join-token").addEventListener("keydown", e => { if (e.key === "Enter") $("#join-btn").click(); });

$("#name-btn").onclick = async () => {
  $("#name-error").textContent = "";
  const name = $("#join-name").value.trim();
  if (!name) { $("#name-error").textContent = "Enter your name"; return; }
  try {
    ME = await apiJson("/api/auth/complete-login", "POST", { token: pendingToken, name });
    $("#name-screen").classList.add("hidden");
    enterApp();
  } catch (e) { $("#name-error").textContent = e.message; }
};
$("#join-name").addEventListener("keydown", e => { if (e.key === "Enter") $("#name-btn").click(); });

$("#logout-btn").onclick = async () => {
  await api("/api/auth/logout", { method: "POST" });
  if (SOCKET) SOCKET.close();
  location.href = "/";
};

async function enterApp() {
  showScreen("");
  $("#main-screen").classList.add("show");
  $("#me-name").textContent = ME.username;
  const showAdmin = ME.role === "owner";
  $("#nav-admin").style.display = showAdmin ? "flex" : "none";
  $("#nav-admin-mobile").style.display = showAdmin ? "flex" : "none";
  $("#logout-btn").style.display = showAdmin ? "flex" : "none";
  connectSocket();
  await loadHistory();
}

$$(".nav-btn").forEach(btn => btn.addEventListener("click", () => showView(btn.dataset.view)));
function showView(view) {
  $$(".view").forEach(v => v.classList.remove("show"));
  $("#" + view + "-view").classList.add("show");
  $$(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === view));
  
  // Hide mobile chat button when in chat view
  const mobileChatBtn = $("#mobile-chat-btn");
  if (mobileChatBtn) {
    mobileChatBtn.style.display = view === "chat" ? "none" : "flex";
  }
  
  if (view === "admin") { loadAdmin(); startTunnelPolling(); }
  else stopTunnelPolling();
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}
function linkify(text) {
  return escapeHtml(text).replace(
    /(https?:\/\/[^\s<]+)/g,
    (url) => {
      // Check if it's a video URL
      const videoPatterns = [
        /youtube\.com\/watch\?v=([^&]+)/,
        /youtu\.be\/([^?]+)/,
        /vimeo\.com\/(\d+)/,
        /dailymotion\.com\/video\/([^_]+)/
      ];
      
      for (const pattern of videoPatterns) {
        const match = url.match(pattern);
        if (match) {
          let embedUrl = '';
          if (url.includes('youtube') || url.includes('youtu.be')) {
            const videoId = match[1];
            embedUrl = `https://www.youtube.com/embed/${videoId}`;
          } else if (url.includes('vimeo')) {
            const videoId = match[1];
            embedUrl = `https://player.vimeo.com/video/${videoId}`;
          } else if (url.includes('dailymotion')) {
            const videoId = match[1];
            embedUrl = `https://www.dailymotion.com/embed/video/${videoId}`;
          }
          
          return `<a href="${url}" target="_blank" rel="noopener">${url}</a><br><iframe 
            src="${embedUrl}" 
            frameborder="0" 
            allow="accelerometer; autoplay; clipboard-write; encrypted-media; gyroscope; picture-in-picture" 
            allowfullscreen
            style="width:100%;max-width:400px;height:225px;border-radius:12px;margin-top:8px;background:#000;">
          </iframe>`;
        }
      }
      
      return `<a href="${url}" target="_blank" rel="noopener">${url}</a>`;
    }
  );
}
function fmtBytes(b) {
  if (b < 1024) return b + " B";
  if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
  return (b / 1048576).toFixed(1) + " MB";
}
function fileUrl(id) { return `/api/files/${id}/download`; }

function downloadFile(url, filename) {
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
}

function bubbleContent(m) {
  const type = m.msg_type || "text";
  if (type === "text" || type === "link") {
    return `<div class="bubble-text">${linkify(m.content || "")}</div>`;
  }
  if (!m.file) return `<div class="bubble-text">${escapeHtml(m.content || "")}</div>`;
  const f = m.file;
  const url = fileUrl(f.id);
  if (type === "image") return `<img src="${url}" alt="${escapeHtml(f.original_name)}" loading="lazy"><button class="download-btn" onclick="downloadFile('${url}','${escapeHtml(f.original_name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download
  </button>`;
  if (type === "gif") return `<img src="${url}" alt="${escapeHtml(f.original_name)}" loading="lazy" style="max-width:100%;border-radius:12px;display:block;margin-top:4px;"><button class="download-btn" onclick="downloadFile('${url}','${escapeHtml(f.original_name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download GIF
  </button>`;
  if (type === "video") return `<video src="${url}" controls playsinline></video><button class="download-btn" onclick="downloadFile('${url}','${escapeHtml(f.original_name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download
  </button>`;
  if (type === "voice" || type === "audio") return `<audio src="${url}" controls></audio><button class="download-btn" onclick="downloadFile('${url}','${escapeHtml(f.original_name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download
  </button>`;
  const icon = type === "pdf" ? "PDF" : type === "zip" ? "ZIP" : "DOC";
  return `<div class="doc-card" onclick="window.open('${url}','_blank')">
    <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
    <div><div class="doc-name">${escapeHtml(f.original_name)}</div><div class="doc-size">${icon} · ${fmtBytes(f.size_bytes)}</div></div>
  </div><button class="download-btn" onclick="downloadFile('${url}','${escapeHtml(f.original_name)}')">
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
    Download
  </button>`;
}

function appendMessage(m) {
  const wrap = document.createElement("div");
  wrap.className = "bubble-wrap " + (m.username === ME.username ? "mine" : "theirs") + " bounce-in";
  wrap.dataset.id = m.id;
  const time = new Date((m.created_at || "").replace("Z","") + "Z").toLocaleTimeString([], { hour:"2-digit", minute:"2-digit" });
  let readReceipt = "";
  if (m.username === ME.username && m.read_by) {
    const readers = m.read_by.split(",").filter(r => r !== ME.username);
    if (readers.length > 0) {
      readReceipt = `<div class="read-receipt"><span class="read">✓ Read by ${readers.length}</span></div>`;
    }
  }
  wrap.innerHTML = `
    <div class="swipe-host">
      <div class="bubble-meta">${m.username === ME.username ? "You" : escapeHtml(m.username)} · ${time}</div>
      <div class="bubble">${bubbleContent(m)}</div>
      ${readReceipt}
      <div class="swipe-actions"><button class="small-btn" style="color:#fff;border-color:transparent;background:var(--danger);">Delete</button></div>
    </div>`;
  bindMessageInteractions(wrap, m.id);
  $("#chat-messages").appendChild(wrap);
  $("#chat-messages").scrollTop = $("#chat-messages").scrollHeight;
  
  // Send read receipt for messages from others
  if (m.username !== ME.username && SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({ type: "read_receipt", message_id: m.id }));
  }
}

function bindMessageInteractions(wrap, id) {
  const host = wrap.querySelector(".swipe-host");
  const bubble = wrap.querySelector(".bubble");
  bubble.addEventListener("contextmenu", e => {
    e.preventDefault();
    ctxMessageId = id;
    const menu = $("#ctx-menu");
    menu.style.left = e.clientX + "px";
    menu.style.top = e.clientY + "px";
    menu.classList.add("show");
  });
  host.querySelector(".swipe-actions button").onclick = () => deleteMessage(id, wrap);

  let startX = 0, currentX = 0, tracking = false;
  host.addEventListener("touchstart", e => {
    startX = e.touches[0].clientX;
    tracking = true;
  }, { passive: true });
  host.addEventListener("touchmove", e => {
    if (!tracking) return;
    currentX = e.touches[0].clientX - startX;
    if (currentX < 0) {
      host.style.transform = `translateX(${Math.max(currentX, -80)}px)`;
      host.classList.toggle("reveal", currentX < -30);
    }
  }, { passive: true });
  host.addEventListener("touchend", () => {
    if (!tracking) return;
    tracking = false;
    if (currentX < -120) deleteMessage(id, wrap);
    else {
      host.style.transform = "";
      host.classList.remove("reveal");
    }
    currentX = 0;
  });
}

document.addEventListener("click", () => $("#ctx-menu").classList.remove("show"));
$("#ctx-delete").onclick = async () => {
  if (!ctxMessageId) return;
  const el = document.querySelector(`.bubble-wrap[data-id="${ctxMessageId}"]`);
  await deleteMessage(ctxMessageId, el);
  $("#ctx-menu").classList.remove("show");
};

async function deleteMessage(id, el) {
  try {
    await api(`/api/messages/${id}`, { method: "DELETE" });
    if (el) {
      el.classList.add("deleting");
      setTimeout(() => el.remove(), 350);
    }
  } catch (e) { appendSystem(e.message); }
}

function appendSystem(text) {
  const row = document.createElement("div");
  row.className = "system-msg";
  row.textContent = text;
  $("#chat-messages").appendChild(row);
}

async function loadHistory() {
  const msgs = await api(`/api/messages?room=${currentRoom}`);
  $("#chat-messages").innerHTML = "";
  msgs.forEach(appendMessage);
}

function connectSocket() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  SOCKET = new WebSocket(`${proto}//${location.host}/ws`);
  SOCKET.onmessage = (ev) => {
    const data = JSON.parse(ev.data);
    if (data.type === "message") appendMessage(data);
    else if (data.type === "message_deleted") {
      const el = document.querySelector(`.bubble-wrap[data-id="${data.id}"]`);
      if (el) { el.classList.add("deleting"); setTimeout(() => el.remove(), 350); }
    }
    else if (data.type === "message_updated") {
      const el = document.querySelector(`.bubble-wrap[data-id="${data.id}"]`);
      if (el) {
        const existing = document.querySelector(`.bubble-wrap[data-id="${data.id}"] .read-receipt`);
        if (existing) existing.remove();
        if (data.username === ME.username && data.read_by) {
          const readers = data.read_by.split(",").filter(r => r !== ME.username);
          if (readers.length > 0) {
            const receipt = document.createElement("div");
            receipt.className = "read-receipt";
            receipt.innerHTML = `<span class="read">✓ Read by ${readers.length}</span>`;
            el.querySelector(".bubble").after(receipt);
          }
        }
      }
    }
    else if (data.type === "typing") showTyping(data);
    else if (data.type === "presence") updateOnlineUsers(data.online);
    else if (data.type === "video_call_started") appendVideoCallMessage(data);
    else if (data.type === "video_call_ended") removeVideoCallMessage(data.username);
    else if (data.type === "video_call_closed") removeVideoCallMessage(data.username);
    else if (data.type === "live_user_added") handleLiveUserAdded(data);
    else if (data.type === "live_user_removed") handleLiveUserRemoved(data);
    else if (data.type === "live_answer") handleLiveAnswer(data);
    else if (data.type === "ice_candidate") handleIceCandidate(data);
    else if (data.type === "error") appendSystem(data.message);
    else if (data.type === "kicked") { appendSystem(data.reason); SOCKET.close(); }
  };
  SOCKET.onclose = () => setTimeout(() => { if (ME) connectSocket(); }, 2000);
}

function appendVideoCallMessage(data) {
  const wrap = document.createElement("div");
  wrap.className = "bubble-wrap " + (data.username === ME.username ? "mine" : "theirs") + " scale-in";
  wrap.dataset.videoUser = data.username;
  wrap.innerHTML = `
    <div class="bubble-meta">${data.username === ME.username ? "You" : escapeHtml(data.username)} · Live</div>
    <div class="video-call-msg">
      <div class="live-indicator">LIVE</div>
      <div class="overlay">
        <div class="username">${escapeHtml(data.username)}</div>
      </div>
    </div>`;
  if (ME.role === "owner" && data.username !== ME.username) {
    const closeBtn = document.createElement("button");
    closeBtn.className = "small-btn danger";
    closeBtn.textContent = "Close";
    closeBtn.style.marginTop = "8px";
    closeBtn.onclick = () => closeUserVideoCall(data.username);
    wrap.querySelector(".video-call-msg").after(closeBtn);
  }
  $("#chat-messages").appendChild(wrap);
  $("#chat-messages").scrollTop = $("#chat-messages").scrollHeight;
}

function removeVideoCallMessage(username) {
  const el = document.querySelector(`.bubble-wrap[data-video-user="${username}"]`);
  if (el) {
    el.classList.add("deleting");
    setTimeout(() => el.remove(), 350);
  }
}

function closeUserVideoCall(username) {
  if (SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({
      type: "close_video_call",
      target_user: username,
      room: currentRoom
    }));
  }
}

function showTyping(data) {
  if (data.username === ME.username) return;
  const el = $("#typing-indicator");
  if (data.state === "start") {
    el.innerHTML = `<span>${escapeHtml(data.username)} is typing</span><span class="typing-dots"><span></span><span></span><span></span></span>`;
    clearTimeout(typingTimer);
    typingTimer = setTimeout(() => { el.innerHTML = ""; }, 3500);
  } else el.innerHTML = "";
}

function updateOnlineUsers(online) {
  const container = $("#users-list");
  if (!container) return;
  let html = "";
  online.forEach(u => {
    const initial = u.charAt(0).toUpperCase();
    const isMe = u === ME.username;
    html += `
      <div class="user-item">
        <div class="avatar">${initial}</div>
        <div class="info">
          <div class="name">${escapeHtml(u)}${isMe ? " (You)" : ""}</div>
          <div class="status">Online</div>
        </div>
        <div class="online-dot"></div>
      </div>`;
  });
  container.innerHTML = html || "<div class='system-msg'>No users online</div>";
}

$("#users-panel-btn").onclick = () => {
  $("#users-panel").classList.add("show");
  $("#users-overlay").classList.add("show");
};
$("#users-overlay").onclick = () => {
  $("#users-panel").classList.remove("show");
  $("#users-overlay").classList.remove("show");
};

// Emoji picker
const emojis = ["😀","😃","😄","😁","😆","😅","😂","🤣","😊","😇","🙂","🙃","😉","😌","😍","🥰","😘","😗","😙","😚","😋","😛","😜","🤪","😝","🤑","🤗","🤭","🤫","🤔","🤐","🤨","😐","😑","😶","😏","😒","🙄","😬","🤥","😌","😔","😪","🤤","😴","😷","🤒","🤕","🤢","🤮","🤧","🥵","🥶","🥴","😵","🤯","🤠","🥳","😎","🤓","🧐","😕","😟","🙁","😮","😯","😲","😳","🥺","😦","😧","😨","😰","😥","😢","😭","😱","😖","😣","😞","😓","😩","😫","🥱","😤","😡","😠","🤬","😈","👿","💀","☠️","💩","🤡","👹","👺","👻","👽","👾","🤖","😺","😸","😹","😻","😼","😽","🙀","😿","😾","🙈","🙉","🙊","💋","💌","💘","💝","💖","💗","💓","💞","💕","💟","❣️","💔","❤️","🧡","💛","💚","💙","💜","🖤","🤍","🤎","💯","💢","💥","💫","💦","💨","🕳️","💣","💬","👁️‍🗨️","🗨️","🗯️","💭","💤","👋","🤚","🖐️","✋","🖖","👌","🤏","✌️","🤞","🤟","🤘","🤙","👈","👉","👆","🖕","👇","☝️","👍","👎","✊","👊","🤛","🤜","👏","🙌","👐","🤲","🤝","🙏","✍️","💅","🤳","💪","🦾","🦿","🦵","🦶","👂","🦻","👃","🧠","🦷","🦴","👀","👁️","👅","👄","👶","🧒","👦","👧","🧑","👱","👨","🧔","👩","🧓","👴","👵","🙍","🙎","🙅","🙆","💁","🙋","🧏","🙇","🤦","🤷","👨‍⚕️","👩‍⚕️","👨‍🎓","👩‍🎓","👨‍🏫","👩‍🏫","👨‍⚖️","👩‍⚖️","👨‍🌾","👩‍🌾","👨‍🍳","👩‍🍳","👨‍🔧","👩‍🔧","👨‍🏭","👩‍🏭","👨‍💼","👩‍💼","👨‍🔬","👩‍🔬","👨‍💻","👩‍💻","👨‍🎤","👩‍🎤","👨‍🎨","👩‍🎨","👨‍✈️","👩‍✈️","👨‍🚀","👩‍🚀","👨‍🚒","👩‍🚒","👮","🕵️","💂","👷","🤴","👸","👳","👲","🧕","🤵","👰","🤰","🤱","👼","🎅","🤶","🦸","🦹","🧙","🧚","🧛","🧜","🧝","🧞","🧟","💆","💇","🚶","🧍","🧎","🏃","💃","🕺","👯","🧖","🧘","🧗","🧘‍♂️","🧘‍♀️","🏋️","🤸","⛹️","🤾","🏌️","🏇","🏄","🚣","🏊","⛷️","🏂","🏋️‍♂️","🏋️‍♀️","🤼","🤸‍♂️","🤸‍♀️","⛹️‍♂️","⛹️‍♀️","🤺","🤾‍♂️","🤾‍♀️","🏌️‍♂️","🏌️‍♀️","🏇‍♂️","🏇‍♀️","🏄‍♂️","🏄‍♀️","🚣‍♂️","🚣‍♀️","🏊‍♂️","🏊‍♀️","⛷️‍♂️","⛷️‍♀️","🏂‍♂️","🏂‍♀️","🏌️","🏇","🏄","🚣","🏊","⛷️","🏂","🧘","🛀","🛌","👭","👫","👬","💏","💑","👪","🗣️","👤","👥","👣","🐵","🐒","🦍","🦧","🐶","🐕","🦮","🐕‍🦺","🐩","🐺","🦊","🦝","🐱","🐈","🐈‍⬛","🦁","🐯","🐅","🐆","🐴","🐎","🦄","🦓","🦌","🐮","🐂","🐃","🐄","🐷","🐖","🐗","🐽","🐏","🐑","🐐","🐪","🐫","🦙","🦒","🐘","🦏","🦛","🐭","🐁","🐀","🐹","🐰","🐇","🐿️","🦔","🦇","🐻","🐻‍❄️","🐨","🐼","🦥","🦦","🦨","🦘","🦡","🐾","🦃","🐔","🐓","🐣","🐤","🐥","🐦","🐧","🕊️","🦅","🦆","🦢","🦉","🦩","🦚","🦜","🐸","🐊","🐢","🦎","🐍","🐲","🐉","🦕","🦖","🐳","🐋","🐬","🦭","🐟","🐠","🐡","🦈","🐙","🐚","🐌","🦋","🐛","🐜","🐝","🐞","🦗","🕷️","🕸️","🦂","🦟","🦠","💐","🌸","💮","🏵️","🌹","🥀","🌺","🌻","🌼","🌷","🌱","🌲","🌳","🌴","🌵","🌾","🌿","☘️","🍀","🍁","🍂","🍃","🍇","🍈","🍉","🍊","🍋","🍌","🍍","🥭","🍎","🍏","🍐","🍑","🍒","🍓","🥝","🍅","🥥","🥑","🍆","🥔","🥕","🌽","🌶️","🥒","🥬","🥦","🧄","🧅","🍄","🥜","🌰","🍞","🥐","🥖","🥨","🥯","🥞","🧇","🧀","🍖","🍗","🥩","🥓","🍔","🍟","🍕","🌭","🥪","🌮","🌯","🥙","🧆","🥚","🍳","🥘","🍲","🥣","🥗","🍿","🧈","🧂","🥫","🍱","🍘","🍙","🍚","🍛","🍜","🍝","🍠","🍢","🍣","🍤","🍥","🥮","🍡","🥟","🥠","🥡","🦀","🦞","🦐","🦑","🦪","🍦","🍧","🍨","🍩","🍪","🎂","🍰","🧁","🥧","🍫","🍬","🍭","🍮","🍯","🍼","🥛","☕","🍵","🍶","🍾","🍷","🍸","🍹","🍺","🍻","🥂","🥃","🥤","🧃","🧉","🧊","🥢","🍽️","🍴","🥄","🔪","🏺","🌍","🌎","🌏","🌐","🗺️","🗾","🧭","🏔️","⛰️","🌋","🗻","🏕️","🏖️","🏜️","🏝️","🏞️","🏟️","🏛️","🏗️","🧱","🏘️","🏚️","🏠","🏡","🏢","🏣","🏤","🏥","🏦","🏨","🏩","🏪","🏫","🏬","🏭","🏯","🏰","💒","🗼","🗽","⛪","🕌","🛕","🕍","⛩️","🕋","⛲","⛺","🌁","🌂","☔","⛱️","⚡","❄️","☃️","☄️","🔥","💧","🌊"];

const emojiGrid = $("#emoji-picker .emoji-grid");
emojis.forEach(emoji => {
  const btn = document.createElement("button");
  btn.className = "emoji-btn";
  btn.textContent = emoji;
  btn.onclick = () => {
    $("#chat-input").value += emoji;
    $("#emoji-picker").classList.remove("show");
    $("#chat-input").focus();
  };
  emojiGrid.appendChild(btn);
});

$("#emoji-btn").onclick = () => {
  $("#emoji-picker").classList.toggle("show");
  $("#url-preview").classList.remove("show");
};

function notifyTyping(state) {
  if (!SOCKET || SOCKET.readyState !== 1) return;
  SOCKET.send(JSON.stringify({ type: "typing", state, room: currentRoom }));
}

$("#chat-input").addEventListener("input", () => {
  $("#chat-input").style.height = "auto";
  $("#chat-input").style.height = Math.min($("#chat-input").scrollHeight, 120) + "px";
  notifyTyping("start");
  clearTimeout(typingIdleTimer);
  typingIdleTimer = setTimeout(() => notifyTyping("stop"), 1200);
  
  // URL detection
  const text = $("#chat-input").value;
  const urlMatch = text.match(/https?:\/\/[^\s<]+/i);
  const urlPreview = $("#url-preview");
  if (urlMatch) {
    try {
      const url = new URL(urlMatch[0]);
      const domain = url.hostname;
      urlPreview.querySelector(".domain").textContent = domain;
      urlPreview.querySelector(".url").textContent = urlMatch[0];
      urlPreview.classList.add("show");
    } catch (e) {
      urlPreview.classList.remove("show");
    }
  } else {
    urlPreview.classList.remove("show");
  }
});
$("#chat-input").addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMessage(); }
});

async function uploadFile(file, onProgress) {
  const fd = new FormData();
  fd.append("file", file);
  const xhr = new XMLHttpRequest();
  return new Promise((resolve, reject) => {
    xhr.open("POST", "/api/files/upload");
    xhr.withCredentials = true;
    xhr.upload.onprogress = e => {
      if (e.lengthComputable && onProgress) onProgress(e.loaded / e.total);
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve(JSON.parse(xhr.responseText));
      else {
        try { reject(new Error(JSON.parse(xhr.responseText).detail)); }
        catch { reject(new Error("Upload failed")); }
      }
    };
    xhr.onerror = () => reject(new Error("Upload failed"));
    xhr.send(fd);
  });
}

async function sendFileMessage(fileMeta, caption) {
  if (!SOCKET || SOCKET.readyState !== 1) return;
  SOCKET.send(JSON.stringify({
    type: "message",
    room: currentRoom,
    msg_type: fileMeta.msg_type,
    file_id: fileMeta.id,
    content: caption || fileMeta.original_name,
  }));
}

$("#attach-btn").onclick = () => $("#file-input-hidden").click();
$("#file-input-hidden").addEventListener("change", async e => {
  const files = Array.from(e.target.files || []);
  e.target.value = "";
  for (const file of files) {
    const bar = $("#upload-progress");
    bar.classList.add("show");
    const span = bar.querySelector("span");
    span.style.width = "0%";
    try {
      const meta = await uploadFile(file, p => { span.style.width = (p * 100) + "%"; });
      await sendFileMessage(meta);
    } catch (err) { appendSystem(err.message); }
    finally { setTimeout(() => { bar.classList.remove("show"); span.style.width = "0%"; }, 400); }
  }
});

async function sendMessage() {
  const val = $("#chat-input").value.trim();
  if (!val || !SOCKET || SOCKET.readyState !== 1) return;
  const isLink = /^https?:\/\//i.test(val);
  SOCKET.send(JSON.stringify({
    type: "message",
    content: val,
    room: currentRoom,
    msg_type: isLink ? "link" : "text",
  }));
  $("#chat-input").value = "";
  $("#chat-input").style.height = "auto";
  notifyTyping("stop");
}
$("#send-btn").onclick = sendMessage;

const micBtn = $("#mic-btn");
micBtn.addEventListener("pointerdown", startRecording);
micBtn.addEventListener("pointerup", stopRecording);
micBtn.addEventListener("pointerleave", cancelRecording);
micBtn.addEventListener("pointercancel", cancelRecording);

// Live video functionality
$("#live-video-btn").onclick = async () => {
  if (isVideoLive) {
    stopVideoCall();
  } else {
    await startVideoCall();
  }
};

$("#video-preview .close").onclick = stopVideoCall;

async function startVideoCall() {
  try {
    // 4K resolution support with fallback
    const constraints = {
      video: {
        facingMode: "user",
        width: { ideal: 3840, max: 3840 },
        height: { ideal: 2160, max: 2160 }
      },
      audio: false
    };
    
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia(constraints);
    } catch (fallbackErr) {
      // Fallback to HD
      stream = await navigator.mediaDevices.getUserMedia({ 
        video: { facingMode: "user", width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: false 
      });
    }
    
    localVideoStream = stream;
    const previewVideo = $("#preview-video");
    previewVideo.srcObject = stream;
    $("#video-preview").classList.add("show");
    $("#live-videos-container").classList.add("show");
    isVideoLive = true;
    
    // Create peer connection and send offer
    await createPeerConnectionAndSendOffer();
    
    // Send video call message to chat
    if (SOCKET && SOCKET.readyState === 1) {
      SOCKET.send(JSON.stringify({
        type: "video_call_started",
        username: ME.username,
        room: currentRoom
      }));
    }
  } catch (err) {
    appendSystem("Camera access denied: " + err.message);
  }
}

async function createPeerConnectionAndSendOffer() {
  const pc = new RTCPeerConnection({
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' }
    ]
  });
  
  // Add local stream tracks
  localVideoStream.getTracks().forEach(track => {
    pc.addTrack(track, localVideoStream);
  });
  
  // Handle ICE candidates
  pc.onicecandidate = (event) => {
    if (event.candidate && SOCKET && SOCKET.readyState === 1) {
      SOCKET.send(JSON.stringify({
        type: "ice_candidate",
        target_user: "all",
        candidate: JSON.stringify(event.candidate)
      }));
    }
  };
  
  // Create and send offer
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  
  peerConnections[ME.username] = pc;
  
  if (SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({
      type: "live_offer",
      sdp_offer: JSON.stringify(offer)
    }));
  }
}

function stopVideoCall() {
  if (localVideoStream) {
    localVideoStream.getTracks().forEach(track => track.stop());
    localVideoStream = null;
  }
  
  // Close all peer connections
  Object.values(peerConnections).forEach(pc => pc.close());
  peerConnections = {};
  
  $("#video-preview").classList.remove("show");
  $("#preview-video").srcObject = null;
  $("#live-videos-container").classList.remove("show");
  isVideoLive = false;
  
  // Clear live videos list
  $("#live-videos-list").innerHTML = "";
  $("#hidden-users-items").innerHTML = "";
  hiddenLiveUsers.clear();
  
  // Send video call ended message
  if (SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({
      type: "video_call_ended",
      username: ME.username,
      room: currentRoom
    }));
  }
}

async function handleLiveUserAdded(data) {
  if (data.username === ME.username) return;
  
  const pc = new RTCPeerConnection({
    iceServers: [
      { urls: 'stun:stun.l.google.com:19302' },
      { urls: 'stun:stun1.l.google.com:19302' }
    ]
  });
  
  peerConnections[data.username] = pc;
  
  // Handle incoming tracks
  pc.ontrack = (event) => {
    addLiveVideoElement(data.username, event.streams[0]);
  };
  
  // Handle ICE candidates
  pc.onicecandidate = (event) => {
    if (event.candidate && SOCKET && SOCKET.readyState === 1) {
      SOCKET.send(JSON.stringify({
        type: "ice_candidate",
        target_user: data.username,
        candidate: JSON.stringify(event.candidate)
      }));
    }
  };
  
  // Set remote description (offer)
  const offer = JSON.parse(data.sdp_offer);
  await pc.setRemoteDescription(new RTCSessionDescription(offer));
  
  // Create and send answer
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  
  if (SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({
      type: "live_answer",
      target_user: data.username,
      sdp_answer: JSON.stringify(answer)
    }));
  }
}

async function handleLiveAnswer(data) {
  if (data.to_user !== ME.username) return;
  
  const pc = peerConnections[data.from_user];
  if (pc) {
    const answer = JSON.parse(data.sdp_answer);
    await pc.setRemoteDescription(new RTCSessionDescription(answer));
  }
}

async function handleIceCandidate(data) {
  if (data.to_user !== ME.username && data.to_user !== "all") return;
  
  const username = data.from_user;
  const pc = peerConnections[username];
  if (pc) {
    const candidate = JSON.parse(data.candidate);
    await pc.addIceCandidate(new RTCIceCandidate(candidate));
  }
}

function handleLiveUserRemoved(data) {
  const pc = peerConnections[data.username];
  if (pc) {
    pc.close();
    delete peerConnections[data.username];
  }
  
  // Remove video element
  const videoItem = document.querySelector(`.live-video-item[data-username="${data.username}"]`);
  if (videoItem) {
    videoItem.remove();
  }
  
  // Remove from hidden list
  hiddenLiveUsers.delete(data.username);
  updateHiddenUsersList();
}

function addLiveVideoElement(username, stream) {
  if (document.querySelector(`.live-video-item[data-username="${username}"]`)) return;
  
  const item = document.createElement("div");
  item.className = "live-video-item scale-in";
  item.dataset.username = username;
  
  const video = document.createElement("video");
  video.autoplay = true;
  video.playsInline = true;
  video.muted = false;
  video.srcObject = stream;
  
  const controls = document.createElement("div");
  controls.className = "controls";
  
  const closeBtn = document.createElement("button");
  closeBtn.className = "control-btn close-btn";
  closeBtn.innerHTML = "×";
  closeBtn.title = "Hide video";
  closeBtn.onclick = () => hideLiveVideo(username);
  
  controls.appendChild(closeBtn);
  
  const overlay = document.createElement("div");
  overlay.className = "overlay";
  overlay.innerHTML = `<div class="username">${escapeHtml(username)}</div>`;
  
  const liveIndicator = document.createElement("div");
  liveIndicator.className = "live-indicator";
  liveIndicator.textContent = "LIVE";
  
  item.appendChild(video);
  item.appendChild(liveIndicator);
  item.appendChild(controls);
  item.appendChild(overlay);
  
  $("#live-videos-list").appendChild(item);
  $("#live-videos-container").classList.add("show");
}

function hideLiveVideo(username) {
  hiddenLiveUsers.add(username);
  const videoItem = document.querySelector(`.live-video-item[data-username="${username}"]`);
  if (videoItem) {
    videoItem.classList.add("hidden");
  }
  updateHiddenUsersList();
}

function showLiveVideo(username) {
  hiddenLiveUsers.delete(username);
  const videoItem = document.querySelector(`.live-video-item[data-username="${username}"]`);
  if (videoItem) {
    videoItem.classList.remove("hidden");
  }
  updateHiddenUsersList();
}

function updateHiddenUsersList() {
  const container = $("#hidden-users-list");
  const itemsContainer = $("#hidden-users-items");
  
  if (hiddenLiveUsers.size === 0) {
    container.style.display = "none";
    itemsContainer.innerHTML = "";
    return;
  }
  
  container.style.display = "block";
  itemsContainer.innerHTML = "";
  
  hiddenLiveUsers.forEach(username => {
    const item = document.createElement("div");
    item.className = "hidden-user-item";
    item.innerHTML = `
      <span class="username">${escapeHtml(username)}</span>
      <button class="show-btn" onclick="showLiveVideo('${escapeHtml(username)}')">Show</button>
    `;
    itemsContainer.appendChild(item);
  });
}

$("#live-videos-container .close-container").onclick = () => {
  $("#live-videos-container").classList.remove("show");
};

async function startRecording(e) {
  e.preventDefault();
  recCancelled = false;
  try {
    // iOS compatibility: use specific constraints
    const constraints = {
      audio: {
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
        sampleRate: 44100
      }
    };
    
    // Try with specific constraints first, fallback to basic
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia(constraints);
    } catch (fallbackErr) {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    }
    
    recChunks = [];
    
    // Use supported MIME type for iOS
    let options = { mimeType: 'audio/webm' };
    if (!MediaRecorder.isTypeSupported('audio/webm')) {
      options = { mimeType: 'audio/mp4' };
    }
    if (!MediaRecorder.isTypeSupported(options.mimeType)) {
      options = {};
    }
    
    mediaRecorder = new MediaRecorder(stream, options);
    mediaRecorder.ondataavailable = ev => { if (ev.data.size) recChunks.push(ev.data); };
    mediaRecorder.start();
    micBtn.classList.add("recording");
    $("#rec-overlay").classList.add("show");
  } catch (err) {
    appendSystem("Microphone access denied: " + err.message);
  }
}
function cancelRecording() {
  if (!mediaRecorder) return;
  recCancelled = true;
  mediaRecorder.stop();
  mediaRecorder.stream.getTracks().forEach(t => t.stop());
  mediaRecorder = null;
  micBtn.classList.remove("recording");
  $("#rec-overlay").classList.remove("show");
}
async function stopRecording() {
  if (!mediaRecorder || recCancelled) return;
  const mr = mediaRecorder;
  micBtn.classList.remove("recording");
  $("#rec-overlay").classList.remove("show");
  await new Promise(res => { mr.onstop = res; mr.stop(); });
  mr.stream.getTracks().forEach(t => t.stop());
  mediaRecorder = null;
  const blob = new Blob(recChunks, { type: "audio/webm" });
  if (blob.size < 800) return;
  const file = new File([blob], `voice-${Date.now()}.webm`, { type: "audio/webm" });
  try {
    const meta = await uploadFile(file);
    meta.msg_type = "voice";
    await sendFileMessage(meta, "Voice message");
  } catch (err) { appendSystem(err.message); }
}

function startTunnelPolling() {
  stopTunnelPolling();
  loadTunnelInfo();
  tunnelPollTimer = setInterval(loadTunnelInfo, 4000);
}
function stopTunnelPolling() {
  if (tunnelPollTimer) clearInterval(tunnelPollTimer);
  tunnelPollTimer = null;
}
async function loadTunnelInfo() {
  const info = await api("/api/admin/public-url");
  if (info.url) {
    $("#tunnel-link").value = info.url;
    $("#share-qr").innerHTML = info.qr_svg;
    $("#tunnel-status").textContent = "";
  } else {
    $("#tunnel-link").value = "waiting for Cloudflare Tunnel…";
    $("#share-qr").textContent = "…";
    $("#tunnel-status").textContent = info.status === "cloudflared not found"
      ? "Install cloudflared — see README."
      : "Starting tunnel…";
  }
}
$("#copy-link-btn").onclick = () => {
  navigator.clipboard.writeText($("#tunnel-link").value);
  $("#copy-link-btn").textContent = "Copied!";
  setTimeout(() => { $("#copy-link-btn").textContent = "Copy"; }, 1500);
};

async function loadAdmin() {
  const stats = await api("/api/admin/stats");
  $("#stat-grid").innerHTML = `
    <div class="stat-card"><div class="val">${stats.online_users}</div><div class="lbl">Online now</div></div>
    <div class="stat-card"><div class="val">${stats.total_users}</div><div class="lbl">Total members</div></div>
    <div class="stat-card"><div class="val">${stats.total_messages}</div><div class="lbl">Messages sent</div></div>
    <div class="stat-card"><div class="val">${fmtBytes(stats.storage_bytes)}</div><div class="lbl">Storage used</div></div>`;

  const tokens = await api("/api/admin/tokens");
  const tlist = $("#token-list");
  tlist.innerHTML = "";
  if (!tokens.length) tlist.innerHTML = `<div class="system-msg">No tokens yet.</div>`;
  tokens.forEach(t => {
    const row = document.createElement("div");
    row.className = "admin-row";
    const stateTag = t.revoked
      ? '<span class="tag revoked">revoked</span>'
      : (t.redeemed_username ? `<span class="tag">used by ${escapeHtml(t.redeemed_username)}</span>` : '<span class="tag pending">unused</span>');
    row.innerHTML = `
      <div><code style="color:var(--accent);font-size:13px;letter-spacing:.08em;">${t.token}</code> ${stateTag}</div>
      ${t.revoked ? "" : `<button class="small-btn" data-revoke="${t.id}">Revoke</button>`}`;
    tlist.appendChild(row);
  });
  $$("[data-revoke]").forEach(b => b.onclick = async () => {
    if (!confirm("Revoke this token?")) return;
    await api(`/api/admin/tokens/${b.dataset.revoke}/revoke`, { method: "POST" });
    loadAdmin();
  });

  const users = await api("/api/admin/users");
  const list = $("#admin-user-list");
  list.innerHTML = "";
  users.forEach(u => {
    if (u.role === "owner") return;
    const row = document.createElement("div");
    row.className = "admin-row";
    row.innerHTML = `
      <div>${escapeHtml(u.username)} ${u.banned ? '<span class="tag banned">banned</span>' : ""} ${u.muted ? '<span class="tag muted">muted</span>' : ""}</div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="small-btn" data-act="mute" data-u="${u.username}">${u.muted ? "Unmute" : "Mute"}</button>
        <button class="small-btn" data-act="kick" data-u="${u.username}">Kick</button>
        <button class="small-btn" data-act="ban" data-u="${u.username}">${u.banned ? "Unban" : "Ban"}</button>
        <button class="small-btn danger" data-act="delete" data-u="${u.username}">Delete</button>
      </div>`;
    list.appendChild(row);
  });
  $$("[data-act]").forEach(b => b.onclick = () => adminAction(b.dataset.act, b.dataset.u, b.textContent.trim()));
  
  // Update live users control
  updateLiveUsersControl();
}

function updateLiveUsersControl() {
  const liveUsers = Object.keys(peerConnections);
  const container = $("#live-users-control");
  if (!container) return;
  
  let html = "";
  
  if (liveUsers.length === 0) {
    html = "<div class='system-msg'>No users currently live</div>";
  } else {
    liveUsers.forEach(username => {
      if (username !== ME.username) {
        html += `
          <div class="admin-row">
            <div>${escapeHtml(username)} <span class="tag pending">Live</span></div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <button class="small-btn danger" onclick="stopUserLive('${escapeHtml(username)}')">Stop Live</button>
              <button class="small-btn" data-act="mute" data-u="${username}">Mute</button>
              <button class="small-btn danger" data-act="ban" data-u="${username}">Ban</button>
            </div>
          </div>`;
      }
    });
  }
  
  container.innerHTML = html;
  
  // Re-bind event listeners for new buttons
  $$("[data-act]").forEach(b => b.onclick = () => adminAction(b.dataset.act, b.dataset.u, b.textContent.trim()));
}

function stopUserLive(username) {
  if (SOCKET && SOCKET.readyState === 1) {
    SOCKET.send(JSON.stringify({
      type: "close_video_call",
      target_user: username,
      room: currentRoom
    }));
  }
  appendSystem(`Stopped live video for ${username}`);
  updateLiveUsersControl();
}

async function adminAction(act, username, label) {
  if (act === "delete" && !confirm(`Delete ${username}?`)) return;
  if (act === "mute") await api(`/api/admin/users/${username}/${label === "Unmute" ? "unmute" : "mute"}`, { method: "POST" });
  else if (act === "ban") await api(`/api/admin/users/${username}/${label === "Unban" ? "unban" : "ban"}`, { method: "POST" });
  else if (act === "kick") await api(`/api/admin/users/${username}/kick`, { method: "POST" });
  else if (act === "delete") await api(`/api/admin/users/${username}`, { method: "DELETE" });
  loadAdmin();
}

$("#gen-token-btn").onclick = async () => {
  const res = await apiJson("/api/admin/tokens", "POST", {});
  $("#new-token-value").textContent = res.token;
  $("#token-banner").classList.add("show");
  loadAdmin();
};
$("#copy-token-btn").onclick = () => {
  navigator.clipboard.writeText($("#new-token-value").textContent);
  $("#copy-token-btn").textContent = "Copied!";
  setTimeout(() => { $("#copy-token-btn").textContent = "Copy"; }, 1500);
};

(async function boot() {
  try { ME = await api("/api/me"); enterApp(); }
  catch (e) { showScreen("join-screen"); }
})();
</script>
</body>
</html>
"""

app = FastAPI(title="Kidi Studio Portal")
init_db()


# ---------------------- OWNER AUTO-LOGIN (embedded window only) ----------------------

@app.get("/")
def serve_frontend(admin_boot: Optional[str] = Query(default=None)):
    if admin_boot and not ADMIN_BOOT["used"] and secrets.compare_digest(admin_boot, ADMIN_BOOT["token"]):
        ADMIN_BOOT["used"] = True  # single-use: burned immediately, win or lose
        redirect = RedirectResponse(url="/", status_code=307)
        set_login_cookie(redirect, OWNER_USERNAME)
        log_action(OWNER_USERNAME, "owner auto-login (embedded window)")
        return redirect
    return Response(content=FRONTEND_HTML, media_type="text/html")


@app.get("/api/me")
def me(user: sqlite3.Row = Depends(current_user)):
    return public_user(user)


@app.post("/api/auth/logout")
def logout():
    response = JSONResponse({"ok": True})
    response.delete_cookie("access_token")
    return response


# ---------------------- FRIEND TOKEN LOGIN ----------------------

def _get_access_token_row(token: str):
    conn = get_conn()
    row = conn.execute("SELECT * FROM access_tokens WHERE token=?", (token,)).fetchone()
    conn.close()
    return row


@app.post("/api/auth/validate-token")
def validate_token(payload: dict):
    token = str(payload.get("token", "")).strip()
    if not token:
        raise HTTPException(400, "Enter your access token")
    row = _get_access_token_row(token)
    if row is None or row["revoked"]:
        raise HTTPException(401, "That token is invalid or has been revoked")
    return {
        "valid": True,
        "needs_name": row["redeemed_user_id"] is None,
    }


@app.post("/api/auth/complete-login")
def complete_login(payload: dict):
    token = str(payload.get("token", "")).strip()
    name = str(payload.get("name", "")).strip()
    if not token:
        raise HTTPException(400, "Missing token")

    conn = get_conn()
    row = conn.execute("SELECT * FROM access_tokens WHERE token=?", (token,)).fetchone()
    if row is None or row["revoked"]:
        conn.close()
        raise HTTPException(401, "That token is invalid or has been revoked")

    if row["redeemed_user_id"]:
        user = conn.execute("SELECT * FROM users WHERE id=?", (row["redeemed_user_id"],)).fetchone()
        if user is None:
            conn.close()
            raise HTTPException(401, "Linked account no longer exists")
        if user["banned"]:
            conn.close()
            raise HTTPException(403, "This account has been banned by the Owner")
        username = user["username"]
    else:
        if not name or len(name) > 24:
            conn.close()
            raise HTTPException(400, "Enter your name (max 24 characters)")
        username = unique_username(name)
        cur = conn.execute(
            "INSERT INTO users (username, role, created_at) VALUES (?,?,?)",
            (username, "member", now())
        )
        conn.execute(
            "UPDATE access_tokens SET redeemed_user_id=?, display_name=? WHERE id=?",
            (cur.lastrowid, name, row["id"])
        )

    conn.execute("UPDATE access_tokens SET last_login=? WHERE id=?", (now(), row["id"]))
    conn.execute("UPDATE users SET last_seen=? WHERE username=?", (now(), username))
    conn.commit()
    conn.close()

    resp = JSONResponse(public_user(get_user_row(username)))
    set_login_cookie(resp, username)
    return resp


@app.post("/api/auth/token-login")
def token_login(payload: dict):
    """Legacy single-step login — kept for backward compatibility."""
    token = str(payload.get("token", "")).strip()
    if not token:
        raise HTTPException(400, "Enter your access token")
    row = _get_access_token_row(token)
    if row is None or row["revoked"]:
        raise HTTPException(401, "That token is invalid or has been revoked")
    if row["redeemed_user_id"] is None:
        raise HTTPException(400, "Name required")
    return complete_login({"token": token})


# ---------------------- CHAT ----------------------

@app.get("/api/messages")
def get_messages(room: str = "general", before_id: Optional[int] = None, limit: int = 50,
                  user: sqlite3.Row = Depends(current_user)):
    limit = max(1, min(limit, 100))
    conn = get_conn()
    if before_id:
        rows = conn.execute(
            "SELECT * FROM messages WHERE room=? AND id<? AND deleted=0 ORDER BY id DESC LIMIT ?",
            (room, before_id, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM messages WHERE room=? AND deleted=0 ORDER BY id DESC LIMIT ?",
            (room, limit)
        ).fetchall()
    out = []
    for r in rows:
        file_row = None
        if r["file_id"]:
            file_row = conn.execute("SELECT * FROM files WHERE id=?", (r["file_id"],)).fetchone()
        out.append(message_payload(r, file_row))
    conn.close()
    out.reverse()
    return out


@app.delete("/api/messages/{message_id}")
async def delete_message(message_id: int, user: sqlite3.Row = Depends(current_user)):
    conn = get_conn()
    row = conn.execute("SELECT * FROM messages WHERE id=? AND deleted=0", (message_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(404, "Message not found")
    if user["role"] != "owner" and row["username"] != user["username"]:
        conn.close()
        raise HTTPException(403, "You can only delete your own messages")
    conn.execute("UPDATE messages SET deleted=1 WHERE id=?", (message_id,))
    conn.commit()
    conn.close()
    log_action(user["username"], "deleted message for everyone", str(message_id))
    await manager.broadcast({"type": "message_deleted", "id": message_id})
    return {"ok": True}


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    token = ws.cookies.get("access_token", "")
    username = decode_token(token)
    if not username:
        await ws.close(code=4001)
        return
    row = get_user_row(username)
    if row is None or row["banned"]:
        await ws.close(code=4003)
        return

    await manager.connect(username, ws)
    try:
        while True:
            data = await ws.receive_json()
            msg_type = data.get("type")

            fresh = get_user_row(username)
            if fresh is None or fresh["banned"]:
                await ws.close(code=4003)
                break

            if msg_type == "message":
                if fresh["muted"]:
                    await ws.send_json({"type": "error", "message": "You are muted by the Owner"})
                    continue

                content = str(data.get("content", "")).strip()[:4000]
                room = str(data.get("room", "general"))[:64]
                message_kind = str(data.get("msg_type", "text"))[:32]
                file_id = data.get("file_id")

                if message_kind == "text" and not content:
                    continue
                if message_kind != "text" and not file_id:
                    continue

                conn = get_conn()
                file_row = None
                if file_id:
                    file_row = conn.execute("SELECT * FROM files WHERE id=?", (int(file_id),)).fetchone()
                    if file_row is None:
                        conn.close()
                        continue
                    if not content:
                        content = file_row["original_name"]

                cur = conn.execute(
                    "INSERT INTO messages (room, username, content, created_at, msg_type, file_id) VALUES (?,?,?,?,?,?)",
                    (room, username, content, now(), message_kind, file_id)
                )
                conn.commit()
                msg_id = cur.lastrowid
                msg_row = conn.execute("SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone()
                payload = message_payload(msg_row, file_row)
                payload["type"] = "message"
                conn.close()
                await manager.broadcast(payload)

            elif msg_type == "typing":
                await manager.broadcast({
                    "type": "typing", "username": username,
                    "room": data.get("room", "general"), "state": data.get("state", "start"),
                }, exclude_username=username)
            
            elif msg_type == "read_receipt":
                msg_id = data.get("message_id")
                if msg_id:
                    conn = get_conn()
                    row = conn.execute("SELECT read_by FROM messages WHERE id=? AND deleted=0", (msg_id,)).fetchone()
                    if row:
                        current_read = row["read_by"] or ""
                        readers = set(current_read.split(",")) if current_read else set()
                        readers.add(username)
                        conn.execute("UPDATE messages SET read_by=? WHERE id=?", (",".join(readers), msg_id))
                        conn.commit()
                        msg_row = conn.execute("SELECT * FROM messages WHERE id=?", (msg_id,)).fetchone()
                        payload = message_payload(msg_row)
                        payload["type"] = "message_updated"
                        conn.close()
                        await manager.broadcast(payload)
                    else:
                        conn.close()
            
            elif msg_type == "video_call_started":
                await manager.broadcast({
                    "type": "video_call_started",
                    "username": username,
                    "room": data.get("room", "general"),
                })
            
            elif msg_type == "video_call_ended":
                await manager.broadcast({
                    "type": "video_call_ended",
                    "username": username,
                    "room": data.get("room", "general"),
                })
            
            elif msg_type == "close_video_call":
                if fresh["role"] == "owner":
                    target = data.get("target_user")
                    await manager.broadcast({
                        "type": "video_call_closed",
                        "username": target,
                        "room": data.get("room", "general"),
                    })
            
            elif msg_type == "live_offer":
                sdp_offer = data.get("sdp_offer")
                if sdp_offer:
                    await manager.add_live_user(username, sdp_offer)
            
            elif msg_type == "live_answer":
                target_user = data.get("target_user")
                sdp_answer = data.get("sdp_answer")
                if target_user and sdp_answer:
                    await manager.broadcast({
                        "type": "live_answer",
                        "from_user": username,
                        "to_user": target_user,
                        "sdp_answer": sdp_answer
                    }, exclude_username=username)
            
            elif msg_type == "ice_candidate":
                target_user = data.get("target_user")
                candidate = data.get("candidate")
                if target_user and candidate:
                    await manager.add_ice_candidate(username, candidate, target_user)

    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(username, ws)
        await manager.broadcast_presence()


# ---------------------- FILES ----------------------

@app.post("/api/files/upload")
async def upload_file(file: UploadFile = File(...), user: sqlite3.Row = Depends(current_user)):
    if user["muted"]:
        raise HTTPException(403, "You are muted by the Owner and cannot upload")

    contents = await file.read()
    size_mb = len(contents) / (1024 * 1024)
    if size_mb > MAX_UPLOAD_MB:
        raise HTTPException(413, f"File exceeds the {MAX_UPLOAD_MB}MB limit")

    ext = Path(file.filename or "file").suffix
    stored_name = f"{secrets.token_hex(16)}{ext}"
    (UPLOAD_DIR / stored_name).write_bytes(contents)

    mime = file.content_type or "application/octet-stream"
    detected = detect_msg_type(mime, file.filename or "")

    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO files (stored_name, original_name, uploader, size_bytes, created_at, mime_type) VALUES (?,?,?,?,?,?)",
        (stored_name, file.filename, user["username"], len(contents), now(), mime)
    )
    conn.commit()
    file_id = cur.lastrowid
    conn.close()
    return {
        "id": file_id,
        "original_name": file.filename,
        "size_bytes": len(contents),
        "mime_type": mime,
        "msg_type": detected,
    }


@app.get("/api/files")
def list_files(user: sqlite3.Row = Depends(current_user)):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM files ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/api/files/{file_id}/download")
def download_file(file_id: int, user: sqlite3.Row = Depends(current_user)):
    from fastapi.responses import FileResponse
    conn = get_conn()
    row = conn.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(404, "File not found")
    path = UPLOAD_DIR / row["stored_name"]
    if not path.exists():
        raise HTTPException(404, "File missing on disk")
    return FileResponse(path, filename=row["original_name"])


@app.delete("/api/files/{file_id}")
def delete_file(file_id: int, user: sqlite3.Row = Depends(current_user)):
    conn = get_conn()
    row = conn.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    if row is None:
        conn.close()
        raise HTTPException(404, "File not found")
    if user["role"] != "owner" and row["uploader"] != user["username"]:
        conn.close()
        raise HTTPException(403, "You can only delete your own files")
    (UPLOAD_DIR / row["stored_name"]).unlink(missing_ok=True)
    conn.execute("DELETE FROM files WHERE id=?", (file_id,))
    conn.commit()
    conn.close()
    log_action(user["username"], "deleted file", row["original_name"])
    return {"ok": True}


# ---------------------- OWNER / ADMIN ----------------------

@app.get("/api/admin/public-url")
def admin_public_url(owner: sqlite3.Row = Depends(require_owner)):
    url = TUNNEL_STATE["url"]
    return {
        "status": TUNNEL_STATE["status"],
        "url": url,
        "qr_svg": qr_svg(url) if url else None,
    }


@app.get("/api/admin/users")
def admin_list_users(owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM users ORDER BY created_at").fetchall()
    conn.close()
    online = set(manager.online_usernames())
    out = []
    for r in rows:
        d = public_user(r)
        d["online"] = r["username"] in online
        out.append(d)
    return out


@app.get("/api/admin/tokens")
def admin_list_tokens(owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    rows = conn.execute("""
        SELECT t.*, u.username AS redeemed_username
        FROM access_tokens t LEFT JOIN users u ON u.id = t.redeemed_user_id
        ORDER BY t.created_at DESC
    """).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/admin/tokens")
def admin_create_token(payload: dict, owner: sqlite3.Row = Depends(require_owner)):
    token = secrets.token_hex(6).upper()
    conn = get_conn()
    conn.execute(
        "INSERT INTO access_tokens (token, display_name, created_at) VALUES (?,?,?)",
        (token, "", now())
    )
    conn.commit()
    conn.close()
    log_action(owner["username"], "created access token", token)
    return {"token": token, "display_name": ""}


@app.post("/api/admin/tokens/{token_id}/revoke")
def admin_revoke_token(token_id: int, owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    conn.execute("UPDATE access_tokens SET revoked=1 WHERE id=?", (token_id,))
    conn.commit()
    conn.close()
    log_action(owner["username"], "revoked access token", str(token_id))
    return {"ok": True}


def _guard_target(owner: sqlite3.Row, target: str):
    if target == owner["username"]:
        raise HTTPException(400, "The Owner account cannot be moderated")


@app.post("/api/admin/users/{target}/ban")
async def admin_ban(target: str, owner: sqlite3.Row = Depends(require_owner)):
    _guard_target(owner, target)
    conn = get_conn()
    conn.execute("UPDATE users SET banned=1 WHERE username=?", (target,))
    conn.commit()
    conn.close()
    await manager.force_disconnect(target, "You have been banned by the Owner")
    log_action(owner["username"], "banned", target)
    return {"ok": True}


@app.post("/api/admin/users/{target}/unban")
def admin_unban(target: str, owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    conn.execute("UPDATE users SET banned=0 WHERE username=?", (target,))
    conn.commit()
    conn.close()
    log_action(owner["username"], "unbanned", target)
    return {"ok": True}


@app.post("/api/admin/users/{target}/mute")
def admin_mute(target: str, owner: sqlite3.Row = Depends(require_owner)):
    _guard_target(owner, target)
    conn = get_conn()
    conn.execute("UPDATE users SET muted=1 WHERE username=?", (target,))
    conn.commit()
    conn.close()
    log_action(owner["username"], "muted", target)
    return {"ok": True}


@app.post("/api/admin/users/{target}/unmute")
def admin_unmute(target: str, owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    conn.execute("UPDATE users SET muted=0 WHERE username=?", (target,))
    conn.commit()
    conn.close()
    log_action(owner["username"], "unmuted", target)
    return {"ok": True}


@app.post("/api/admin/users/{target}/kick")
async def admin_kick(target: str, owner: sqlite3.Row = Depends(require_owner)):
    _guard_target(owner, target)
    await manager.force_disconnect(target, "You have been disconnected by the Owner")
    log_action(owner["username"], "kicked", target)
    return {"ok": True}


@app.delete("/api/admin/users/{target}")
async def admin_delete_user(target: str, owner: sqlite3.Row = Depends(require_owner)):
    _guard_target(owner, target)
    conn = get_conn()
    conn.execute("DELETE FROM users WHERE username=?", (target,))
    conn.commit()
    conn.close()
    await manager.force_disconnect(target, "Your account was removed by the Owner")
    log_action(owner["username"], "deleted user", target)
    return {"ok": True}


@app.delete("/api/admin/messages/{message_id}")
def admin_delete_message(message_id: int, owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    conn.execute("UPDATE messages SET deleted=1 WHERE id=?", (message_id,))
    conn.commit()
    conn.close()
    log_action(owner["username"], "deleted message", str(message_id))
    return {"ok": True}


@app.get("/api/admin/stats")
def admin_stats(owner: sqlite3.Row = Depends(require_owner)):
    conn = get_conn()
    users_count = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    msgs_count = conn.execute("SELECT COUNT(*) c FROM messages WHERE deleted=0").fetchone()["c"]
    files_count = conn.execute("SELECT COUNT(*) c FROM files").fetchone()["c"]
    files_size = conn.execute("SELECT COALESCE(SUM(size_bytes),0) s FROM files").fetchone()["s"]
    conn.close()
    return {
        "total_users": users_count,
        "online_users": len(manager.online_usernames()),
        "total_messages": msgs_count,
        "total_files": files_count,
        "storage_bytes": files_size,
        "server_time": now(),
    }


@app.get("/api/admin/logs")
def admin_logs(owner: sqlite3.Row = Depends(require_owner), limit: int = 100):
    conn = get_conn()
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ------------------------------------------------------------------
# CLOUDFLARE TUNNEL — launched automatically, no account required
# ------------------------------------------------------------------

def find_cloudflared() -> Optional[str]:
    exe = shutil.which("cloudflared") or shutil.which("cloudflared.exe")
    if exe:
        return exe
    local = BASE_DIR / ("cloudflared.exe" if os.name == "nt" else "cloudflared")
    return str(local) if local.exists() else None


def run_cloudflare_tunnel():
    exe = find_cloudflared()
    if not exe:
        TUNNEL_STATE["status"] = "cloudflared not found"
        print("[tunnel] cloudflared.exe not found next to main.py or on PATH.")
        print("[tunnel] Friends can't reach you remotely until you install it — see README.")
        return

    try:
        proc = subprocess.Popen(
            [exe, "tunnel", "--url", f"http://{HOST}:{PORT}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
    except Exception as e:
        TUNNEL_STATE["status"] = f"failed to start: {e}"
        return

    url_pattern = re.compile(r"https://[a-zA-Z0-9\-]+\.trycloudflare\.com")
    for line in proc.stdout:
        match = url_pattern.search(line)
        if match and not TUNNEL_STATE["url"]:
            TUNNEL_STATE["url"] = match.group(0)
            TUNNEL_STATE["status"] = "ready"
            print(f"[tunnel] Friends can join at: {TUNNEL_STATE['url']}")


def wait_for_local_server(timeout=15) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((HOST, PORT), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def run_uvicorn():
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


# ------------------------------------------------------------------
# ENTRYPOINT — starts server + tunnel, opens your admin window
# ------------------------------------------------------------------

if __name__ == "__main__":
    print(f"Owner: {OWNER_USERNAME}  (this is your permanent, password-free identity)")

    threading.Thread(target=run_uvicorn, daemon=True).start()
    threading.Thread(target=run_cloudflare_tunnel, daemon=True).start()

    if not wait_for_local_server():
        print("Server did not start in time. Check the console output above for errors.")
        sys.exit(1)

    boot_url = f"http://{HOST}:{PORT}/?admin_boot={ADMIN_BOOT['token']}"

    try:
        import webview
        window = webview.create_window(
            "Kidi Studio Portal — Owner Console",
            boot_url, width=1280, height=800, min_size=(900, 600),
        )
        webview.start()
    except ImportError:
        print("pywebview isn't installed, so opening in your default browser instead.")
        print("Run:  pip install pywebview   for the real embedded app window.")
        import webbrowser
        webbrowser.open(boot_url)
        print("Press Ctrl+C here to stop the server.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
