"""VynaaKH invitation system. PostgreSQL in production; SQLite only for tests/local dev.
Owner secrets are server configuration. Keys/session tokens are never stored in plaintext.
"""
from __future__ import annotations
import calendar
import hashlib
import hmac
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

router = APIRouter(prefix="/license", tags=["VynaaKH membership"])
DIR = Path(__file__).resolve().parent
NO_CACHE = {"Cache-Control": "no-store, private", "X-Content-Type-Options": "nosniff"}
LOG = logging.getLogger(__name__)
SCHEMA_LOCK = threading.Lock()
INITIALIZED: set[str] = set()
# In-memory throttle for the single-worker Render service. Not a distributed WAF.
LIMIT_LOCK = threading.Lock()
LIMITS = defaultdict(deque)
OFFLINE_SECONDS = 24 * 3600
SESSION_SECONDS = 30 * 86400
OWNER_SESSION_SECONDS = 8 * 3600
Unit = Literal["hours", "days", "weeks", "months", "years", "lifetime"]

def now() -> int:
    return int(time.time())

def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

def settings():
    url = os.getenv("LICENSE_DATABASE_URL", "").strip()
    password = os.getenv("LICENSE_OWNER_PASSWORD", "")
    if not url or len(password) < 24:
        raise HTTPException(503, "Membership is not configured. Owner must set database and a strong password.")
    if url.startswith("sqlite:///"):
        if os.getenv("LICENSE_LOCAL_TEST") != "true":
            raise HTTPException(503, "Persistent PostgreSQL is required in production.")
    elif not url.startswith(("postgresql://", "postgres://")):
        raise HTTPException(503, "Unsupported member database.")
    return url, password

DDL = (
    """CREATE TABLE IF NOT EXISTS vynaa_licenses (
    id TEXT PRIMARY KEY, key_hash TEXT UNIQUE NOT NULL, label TEXT NOT NULL,
    duration INTEGER NOT NULL, unit TEXT NOT NULL, created_at BIGINT NOT NULL,
    activated_at BIGINT, expires_at BIGINT, device_hash TEXT, revoked INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS vynaa_member_sessions (
    token_hash TEXT PRIMARY KEY, key_id TEXT NOT NULL REFERENCES vynaa_licenses(id) ON DELETE CASCADE,
    expires_at BIGINT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS vynaa_owner_sessions (
    token_hash TEXT PRIMARY KEY, owner_hash TEXT NOT NULL, expires_at BIGINT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS vynaa_device_info (
    key_id TEXT PRIMARY KEY REFERENCES vynaa_licenses(id) ON DELETE CASCADE,
    device_name TEXT NOT NULL, last_seen BIGINT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS vynaa_sessions_key ON vynaa_member_sessions(key_id)",
)

class DB:
    def __init__(self, conn, sqlite: bool):
        self.conn = conn
        self.sqlite = sqlite
    def execute(self, query, params=()):
        return self.conn.execute(query if self.sqlite else query.replace("?", "%s"), params)
    def lock_clause(self):
        return "" if self.sqlite else " FOR UPDATE"

@contextmanager
def db():
    url, _ = settings()
    conn = None
    try:
        is_sqlite = url.startswith("sqlite:///")
        if is_sqlite:
            conn = sqlite3.connect(url[len("sqlite:///"):], timeout=10, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
        else:
            import psycopg
            from psycopg.rows import dict_row
            conn = psycopg.connect(url, connect_timeout=10, sslmode="require", row_factory=dict_row)
        wrapper = DB(conn, is_sqlite)
        with SCHEMA_LOCK:
            if url not in INITIALIZED:
                for statement in DDL:
                    wrapper.execute(statement)
                conn.commit()
                INITIALIZED.add(url)
        if is_sqlite:
            conn.execute("BEGIN IMMEDIATE")
        yield wrapper
        conn.commit()
    except HTTPException:
        if conn: conn.rollback()
        raise
    except Exception:
        if conn: conn.rollback()
        LOG.warning("Membership database operation failed", exc_info=False)
        raise HTTPException(503, "Membership database unavailable. Try again later.")
    finally:
        if conn: conn.close()

def throttle(request: Request, group: str, per_ip: int, total: int):
    ip = request.client.host if request.client else "unknown"
    t = time.monotonic()
    with LIMIT_LOCK:
        for k in list(LIMITS):
            q = LIMITS[k]
            while q and q[0] < t - 60: q.popleft()
            if not q: LIMITS.pop(k, None)
        for k, n in ((group + ":ip:" + ip, per_ip), (group + ":global", total)):
            if len(LIMITS[k]) >= n:
                raise HTTPException(429, "Too many attempts. Wait one minute.")
        LIMITS[group + ":ip:" + ip].append(t)
        LIMITS[group + ":global"].append(t)

def bearer(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer ") or len(authorization) > 240:
        raise HTTPException(401, "Sign in first.")
    return authorization[7:]

def owner(token: str = Depends(bearer)):
    _, password = settings()
    with db() as conn:
        row = conn.execute("SELECT * FROM vynaa_owner_sessions WHERE token_hash=?", (digest(token),)).fetchone()
        if not row or row["expires_at"] <= now() or not hmac.compare_digest(row["owner_hash"], digest(password)):
            raise HTTPException(401, "Owner session expired. Sign in again.")
    return token

def member(request: Request, token: str = Depends(bearer)):
    t = now()
    with db() as conn:
        row = conn.execute("""SELECT k.*, s.expires_at AS session_end FROM vynaa_member_sessions s
            JOIN vynaa_licenses k ON s.key_id=k.id WHERE s.token_hash=?""", (digest(token),)).fetchone()
        if not row or row["session_end"] <= t or row["revoked"] or (row["expires_at"] is not None and row["expires_at"] <= t):
            raise HTTPException(401, "Key expired, revoked, or session ended.")
        # Roll session expiry for active browsers; never extend the license itself.
        end = min(t + SESSION_SECONDS, row["expires_at"] or t + SESSION_SECONDS)
        if row["session_end"] < end - 3600:
            conn.execute("UPDATE vynaa_member_sessions SET expires_at=? WHERE token_hash=?", (end,digest(token)))
        observe_device(conn, row["id"], request, t)
        return grant(row, t)

def describe_device(ua: str) -> str:
    ua = ua[:512]
    if "Android" in ua:
        model = re.search(r"Android [^;)]*;\s*([^;)]{1,90}?)(?:\s+Build/|\))", ua)
        os_name = "Android" + (" · " + model.group(1).strip() if model and model.group(1).strip() not in ("K", "Mobile") else "")
    elif "iPhone" in ua: os_name = "iPhone"
    elif "iPad" in ua: os_name = "iPad"
    elif "Windows" in ua: os_name = "Windows"
    elif "Macintosh" in ua: os_name = "Mac"
    elif "Linux" in ua: os_name = "Linux"
    else: os_name = "Unknown device"
    browser = "Edge" if "Edg/" in ua or "EdgA/" in ua else "Firefox" if "Firefox/" in ua or "FxiOS/" in ua else "Chrome" if "Chrome/" in ua or "CriOS/" in ua else "Safari" if "Safari/" in ua else "Browser"
    return os_name + " · " + browser

def observe_device(conn, ident, request, t):
    name = describe_device(request.headers.get("user-agent", ""))
    old = conn.execute("SELECT last_seen,device_name FROM vynaa_device_info WHERE key_id=?", (ident,)).fetchone()
    if not old or old["last_seen"] < t-60 or old["device_name"] != name:
        conn.execute("""INSERT INTO vynaa_device_info(key_id,device_name,last_seen) VALUES(?,?,?)
            ON CONFLICT(key_id) DO UPDATE SET device_name=excluded.device_name,last_seen=excluded.last_seen""", (ident,name,t))

def grant(row, t: int):
    expires = row["expires_at"]
    return {"id": row["id"], "label": row["label"], "expires_at": expires,
            "server_time": t, "offline_until": min(t + OFFLINE_SECONDS, expires or t + OFFLINE_SECONDS)}

def expires_from(t: int, duration: int, unit: str):
    if unit == "lifetime": return None
    if unit in ("hours", "days", "weeks"):
        return t + duration * {"hours": 3600, "days": 86400, "weeks": 604800}[unit]
    d = datetime.fromtimestamp(t, timezone.utc)
    offset = duration * (12 if unit == "years" else 1)
    y, m = divmod(d.year * 12 + d.month - 1 + offset, 12)
    return int(d.replace(year=y, month=m+1, day=min(d.day,calendar.monthrange(y,m+1)[1])).timestamp())

class OwnerLogin(BaseModel):
    password: str = Field(min_length=1,max_length=512)

class CreateKey(BaseModel):
    label: str = Field(default="",max_length=80)
    duration: int = Field(default=1,ge=1,le=365)
    unit: Unit = "days"

class Activate(BaseModel):
    key: str = Field(min_length=8,max_length=150)
    device: str = Field(min_length=32,max_length=100)

@router.get("/admin", include_in_schema=False)
def admin_html():
    return FileResponse(DIR/"admin.html",headers=NO_CACHE)

@router.get("/health")
def health():
    with db() as conn:
        conn.execute("SELECT 1")
    return {"status":"ok","membership":True}

@router.post("/owner/login")
def owner_login(data: OwnerLogin, request: Request):
    throttle(request,"owner_login",5,30)
    _, password = settings()
    if not hmac.compare_digest(digest(data.password),digest(password)):
        raise HTTPException(401,"Invalid Owner password.")
    token=secrets.token_urlsafe(32)
    with db() as conn:
        conn.execute("DELETE FROM vynaa_owner_sessions WHERE expires_at<=?",(now(),))
        conn.execute("INSERT INTO vynaa_owner_sessions (token_hash,owner_hash,expires_at) VALUES (?,?,?)",
                     (digest(token),digest(password),now()+OWNER_SESSION_SECONDS))
    return {"token":token}

@router.post("/owner/logout")
def owner_logout(token: str=Depends(owner)):
    with db() as conn:
        conn.execute("DELETE FROM vynaa_owner_sessions WHERE token_hash=?",(digest(token),))
    return {"ok":True}

@router.post("/owner/keys")
def create_key(data: CreateKey, _=Depends(owner)):
    # Years are intentionally bounded to avoid overflowing a calendar date.
    if data.unit == "years" and data.duration>100: raise HTTPException(422,"Maximum 100 years; use Lifetime.")
    raw="VYNAA-"+secrets.token_urlsafe(24)
    ident=secrets.token_hex(12)
    label=data.label.strip() or "Member"
    with db() as conn:
        conn.execute("""INSERT INTO vynaa_licenses(id,key_hash,label,duration,unit,created_at)
            VALUES (?,?,?,?,?,?)""",(ident,digest(raw),label,data.duration,data.unit,now()))
    return {"key":raw,"id":ident,"label":label}

@router.get("/owner/keys")
def list_keys(_=Depends(owner)):
    with db() as conn:
        rows=conn.execute("""SELECT k.id,k.label,k.duration,k.unit,k.created_at,k.activated_at,k.expires_at,k.revoked,
            CASE WHEN k.device_hash IS NULL THEN 0 ELSE 1 END AS bound, d.device_name,d.last_seen
            FROM vynaa_licenses k LEFT JOIN vynaa_device_info d ON d.key_id=k.id ORDER BY k.created_at DESC,k.id DESC LIMIT 1000""").fetchall()
    t=now()
    return {"keys":[{**dict(r),"status":"revoked" if r["revoked"] else
        "expired" if r["expires_at"] is not None and r["expires_at"]<=t else
        "active" if r["activated_at"] is not None else "unused"} for r in rows]}

def update_key(conn, ident, action):
    row=conn.execute("SELECT * FROM vynaa_licenses WHERE id=?"+conn.lock_clause(),(ident,)).fetchone()
    if not row: raise HTTPException(404,"Key not found.")
    if action=="revoke": conn.execute("UPDATE vynaa_licenses SET revoked=1 WHERE id=?",(ident,))
    elif action=="restore": conn.execute("UPDATE vynaa_licenses SET revoked=0 WHERE id=?",(ident,))
    elif action=="reset-device":
        conn.execute("UPDATE vynaa_licenses SET device_hash=NULL WHERE id=?",(ident,))
        conn.execute("DELETE FROM vynaa_device_info WHERE key_id=?",(ident,))
    conn.execute("DELETE FROM vynaa_member_sessions WHERE key_id=?",(ident,))

@router.post("/owner/keys/{ident}/renew")
def renew_key(ident: str, data: CreateKey, _=Depends(owner)):
    if data.unit=="years" and data.duration>100: raise HTTPException(422,"Maximum 100 years; use Lifetime.")
    with db() as conn:
        row=conn.execute("SELECT * FROM vynaa_licenses WHERE id=?"+conn.lock_clause(),(ident,)).fetchone()
        if not row: raise HTTPException(404,"Key not found.")
        # Renewal starts from renewal time for activated keys; unused keys retain activation-on-first-use.
        end=expires_from(now(),data.duration,data.unit) if row["activated_at"] is not None else None
        conn.execute("UPDATE vynaa_licenses SET duration=?,unit=?,expires_at=?,revoked=0 WHERE id=?",
                     (data.duration,data.unit,end,ident))
        conn.execute("DELETE FROM vynaa_member_sessions WHERE key_id=?",(ident,))
    return {"ok":True}

@router.post("/owner/keys/{ident}/{action}")
def change_key(ident: str, action: Literal["revoke","restore","reset-device"], _=Depends(owner)):
    with db() as conn: update_key(conn,ident,action)
    return {"ok":True}

@router.post("/activate")
def activate(data: Activate, request: Request):
    throttle(request,"activate",12,120)
    t=now(); device=digest(data.device); raw=data.key.strip()
    with db() as conn:
        row=conn.execute("SELECT * FROM vynaa_licenses WHERE key_hash=?"+conn.lock_clause(),(digest(raw),)).fetchone()
        if not row or row["revoked"]: raise HTTPException(401,"Invalid or revoked Key.")
        if row["expires_at"] is not None and row["expires_at"]<=t: raise HTTPException(401,"Key expired.")
        if row["device_hash"] and not hmac.compare_digest(row["device_hash"],device):
            raise HTTPException(409,"Key is already bound to another browser. Ask Owner to reset its device.")
        row=dict(row)
        if row["activated_at"] is None:
            row["activated_at"]=t
            row["expires_at"]=expires_from(t,row["duration"],row["unit"])
        conn.execute("UPDATE vynaa_licenses SET activated_at=?,expires_at=?,device_hash=? WHERE id=?",
                     (row["activated_at"],row["expires_at"],device,row["id"]))
        observe_device(conn,row["id"],request,t)
        token=secrets.token_urlsafe(32)
        conn.execute("DELETE FROM vynaa_member_sessions WHERE key_id=?",(row["id"],))
        conn.execute("INSERT INTO vynaa_member_sessions(token_hash,key_id,expires_at) VALUES (?,?,?)",
                     (digest(token),row["id"],min(t+SESSION_SECONDS,row["expires_at"] or t+SESSION_SECONDS)))
    return {"token":token,**grant(row,t)}

@router.get("/session")
def check_session(info=Depends(member)):
    return info

@router.post("/logout")
def logout(token: str=Depends(bearer)):
    with db() as conn:
        conn.execute("DELETE FROM vynaa_member_sessions WHERE token_hash=?",(digest(token),))
    return {"ok":True}

@router.get("/app", include_in_schema=False)
def private_app(_=Depends(member)):
    return FileResponse(DIR/"member-app.html",media_type="text/html",headers=NO_CACHE)
