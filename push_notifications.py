"""Opt-in web push for followed channels. Existing member sessions authorize registration.
Only public, embeddable YouTube metadata is read. No media is downloaded.
"""
from __future__ import annotations
import asyncio
import base64
import json
import logging
import os
import re
import threading
from datetime import datetime
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen
from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from main import app, PUBLIC_BASE_URL
from membership import db, member, bearer, digest, now, throttle
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

log = logging.getLogger("vynaa.push")
CID = re.compile(r"UC[A-Za-z0-9_-]{22}\Z")
VID = re.compile(r"[A-Za-z0-9_-]{11}\Z")
INTERVAL = 300
MAX_CHANNELS = 10
MAX_AGE = 48 * 3600
LOCK = threading.Lock()
TASK = None
DDL = (
    """CREATE TABLE IF NOT EXISTS vynaa_push_key (
        id INTEGER PRIMARY KEY, private_key TEXT NOT NULL, public_key TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS vynaa_push_devices (
        endpoint_hash TEXT PRIMARY KEY, member_hash TEXT NOT NULL
        REFERENCES vynaa_member_sessions(token_hash) ON DELETE CASCADE,
        endpoint TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL,
        channels TEXT NOT NULL, updated_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS vynaa_push_checks (
        channel_id TEXT PRIMARY KEY, checked_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS vynaa_push_sent (
        endpoint_hash TEXT NOT NULL REFERENCES vynaa_push_devices(endpoint_hash) ON DELETE CASCADE,
        video_id TEXT NOT NULL, sent_at BIGINT NOT NULL, PRIMARY KEY(endpoint_hash,video_id))""",
)

def schema(c):
    for sql in DDL:
        c.execute(sql)

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

def unb64(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid key")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def keys(c):
    result = c.execute("SELECT * FROM vynaa_push_key WHERE id=1").fetchone()
    if not result:
        k = ec.generate_private_key(ec.SECP256R1())
        secret = b64(k.private_bytes(Encoding.DER,PrivateFormat.PKCS8,NoEncryption()))
        public = b64(k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
        c.execute("INSERT INTO vynaa_push_key VALUES(1,?,?) ON CONFLICT(id) DO NOTHING", (secret,public))
        result = c.execute("SELECT * FROM vynaa_push_key WHERE id=1").fetchone()
    return dict(result)

def configured():
    return bool(os.getenv("YOUTUBE_API_KEY", "").strip())

def endpoint_ok(value):
    try:
        u = urlsplit(value)
        host = u.hostname or ""
        # Restrict requests to known browser push providers (prevents arbitrary URL fetches).
        allowed = host in ("fcm.googleapis.com", "updates.push.services.mozilla.com", "web.push.apple.com", "push.services.mozilla.com") or host.endswith(".push.apple.com") or host.endswith(".notify.windows.com")
        return allowed and u.scheme == "https" and u.port in (None,443) and not u.username and not u.password and not u.fragment and bool(u.path.strip("/"))
    except ValueError:
        return False

class Subscription(BaseModel):
    endpoint: str = Field(min_length=10,max_length=2048)
    keys: dict[str,str]
    channels: list[dict] = Field(default_factory=list,max_length=500)

class Endpoint(BaseModel):
    endpoint: str = Field(min_length=10,max_length=2048)

def clean_channels(items, old, t):
    result = {}
    for item in items:
        cid = item.get("id")
        mode = item.get("notificationMode")
        if not isinstance(cid,str) or not CID.fullmatch(cid) or mode not in ("all","personalized"):
            continue
        # Never replay old uploads when enabling a new channel.
        result[cid] = {"mode":mode, "since":int(old.get(cid,{}).get("since",t))}
    return result

@app.get("/push/config")
def config(response:Response,_=Depends(member)):
    response.headers["Cache-Control"]="no-store, private"
    if not configured():
        return {"enabled":False,"reason":"Owner must configure YOUTUBE_API_KEY on Render."}
    with db() as c:
        schema(c)
        return {"enabled":True,"publicKey":keys(c)["public_key"],"intervalSeconds":INTERVAL}

@app.post("/push/subscribe")
def subscribe(data:Subscription,request:Request,token:str=Depends(bearer),_=Depends(member)):
    throttle(request,"push_subscribe",30,500)
    if not configured():
        raise HTTPException(503,"Owner must configure YOUTUBE_API_KEY on Render.")
    if not endpoint_ok(data.endpoint):
        raise HTTPException(400,"Unsupported push endpoint.")
    try:
        p256dh = data.keys["p256dh"]; auth = data.keys["auth"]
        if len(p256dh)>100 or len(auth)>30: raise ValueError("key size")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),unb64(p256dh))
        if len(unb64(auth)) != 16: raise ValueError("auth")
    except (KeyError,ValueError,TypeError):
        raise HTTPException(400,"Invalid push subscription keys.")
    eh = digest(data.endpoint); mh = digest(token); t = now()
    with db() as c:
        schema(c)
        prior = c.execute("SELECT * FROM vynaa_push_devices WHERE endpoint_hash=?", (eh,)).fetchone()
        if prior and prior["member_hash"] != mh:
            raise HTTPException(409,"Subscription belongs to another active session. Disable and enable it again.")
        if not prior:
            count = c.execute("SELECT COUNT(*) AS n FROM vynaa_push_devices WHERE member_hash=?", (mh,)).fetchone()["n"]
            if count >= 5: raise HTTPException(409,"Maximum 5 subscriptions per member session.")
        channels = clean_channels(data.channels,json.loads(prior["channels"]) if prior else {},t)
        c.execute("""INSERT INTO vynaa_push_devices VALUES(?,?,?,?,?,?,?)
          ON CONFLICT(endpoint_hash) DO UPDATE SET p256dh=excluded.p256dh,auth=excluded.auth,channels=excluded.channels,updated_at=excluded.updated_at""",
          (eh,mh,data.endpoint,p256dh,auth,json.dumps(channels,separators=(",",":")),t))
    return {"ok":True,"channels":len(channels)}

@app.post("/push/unsubscribe")
def unsubscribe(data:Endpoint,token:str=Depends(bearer),_=Depends(member)):
    with db() as c:
        schema(c)
        c.execute("DELETE FROM vynaa_push_devices WHERE endpoint_hash=? AND member_hash=?",(digest(data.endpoint),digest(token)))
    return {"ok":True}

@app.post("/push/test")
def test_push(data:Endpoint,request:Request,token:str=Depends(bearer),_=Depends(member)):
    throttle(request,"push_test",3,50)
    with db() as c:
        schema(c)
        row=c.execute("SELECT * FROM vynaa_push_devices WHERE endpoint_hash=? AND member_hash=?",(digest(data.endpoint),digest(token))).fetchone()
        if not row: raise HTTPException(404,"Enable notifications first.")
        secret=keys(c)["private_key"]
        dev=dict(row)
    status=send(dev,{"videoId":"","channel":"VynaaKH","title":"ការសាកល្បងការជូនដំណឹង · Test notification","image":""},secret)
    if status in (404,410):
        with db() as c:
            c.execute("DELETE FROM vynaa_push_devices WHERE endpoint_hash=?",(digest(data.endpoint),))
        raise HTTPException(409,"Push subscription expired. Enable it again.")
    if not 200<=status<300: raise HTTPException(503,"Push provider did not accept the notification.")
    return {"ok":True}

def yt(resource, **params):
    key = os.getenv("YOUTUBE_API_KEY","").strip()
    url = "https://www.googleapis.com/youtube/v3/" + resource + "?" + urlencode({**params,"key":key})
    with urlopen(url,timeout=12) as response:
        data = json.loads(response.read(4_000_000))
    return data.get("items",[])

def timestamp(value):
    try: return int(datetime.fromisoformat(value.replace("Z","+00:00")).timestamp())
    except (ValueError,AttributeError): return 0

def find_uploads(ids):
    """Returns checked channel IDs and only metadata of public playable uploads."""
    channel_data = yt("channels",part="contentDetails",id=",".join(ids))
    seen_channels = set(); video_ids = set()
    for row in channel_data:
        cid = row.get("id")
        pl = row.get("contentDetails",{}).get("relatedPlaylists",{}).get("uploads")
        if cid not in ids or not pl: continue
        try:
            for item in yt("playlistItems",part="contentDetails",playlistId=pl,maxResults=50):
                ident=item.get("contentDetails",{}).get("videoId","")
                if VID.fullmatch(ident): video_ids.add(ident)
            seen_channels.add(cid)
        except Exception:
            log.warning("One push channel could not be checked")
    # Nonexistent/deleted channels are not hot-looped.
    seen_channels.update(set(ids)-{r.get("id") for r in channel_data})
    videos=[]; batch=sorted(video_ids)
    for i in range(0,len(batch),50):
        for row in yt("videos",part="snippet,status",id=",".join(batch[i:i+50])):
            s=row.get("snippet",{}); st=row.get("status",{}); ident=row.get("id",""); cid=s.get("channelId","")
            if not VID.fullmatch(ident) or cid not in seen_channels or st.get("privacyStatus")!="public" or st.get("embeddable") is not True or s.get("liveBroadcastContent")=="upcoming": continue
            published=timestamp(s.get("publishedAt"))
            if published < now()-MAX_AGE or published > now()+60: continue
            videos.append({"id":ident,"channelId":cid,"channel":str(s.get("channelTitle","Channel"))[:150],"title":str(s.get("title","វីដេអូថ្មី"))[:250],"published":published,"image":"https://i.ytimg.com/vi/"+ident+"/hqdefault.jpg"})
    return seen_channels,videos

def send(dev, payload, private_key):
    from pywebpush import webpush, WebPushException
    if not endpoint_ok(dev["endpoint"]): return 410
    try:
        webpush(subscription_info={"endpoint":dev["endpoint"],"keys":{"p256dh":dev["p256dh"],"auth":dev["auth"]}},
            data=json.dumps(payload,ensure_ascii=False,separators=(",",":")),
            vapid_private_key=private_key,
            vapid_claims={"sub":PUBLIC_BASE_URL},
            ttl=3600,timeout=12)
        return 201
    except WebPushException as exc:
        return exc.response.status_code if exc.response is not None else 503
    except Exception:
        log.warning("Web Push delivery failed")
        return 503

def dispatch_once():
    if not configured() or not LOCK.acquire(blocking=False): return
    try:
        t=now()
        with db() as c:
            schema(c)
            secret=keys(c)["private_key"]
            c.execute("DELETE FROM vynaa_push_sent WHERE sent_at<?",(t-3*86400,))
            c.execute("DELETE FROM vynaa_push_devices WHERE member_hash IN (SELECT token_hash FROM vynaa_member_sessions WHERE expires_at<=?)",(t,))
            rows=c.execute("""SELECT p.* FROM vynaa_push_devices p
                JOIN vynaa_member_sessions s ON p.member_hash=s.token_hash
                JOIN vynaa_licenses k ON s.key_id=k.id
                WHERE s.expires_at>? AND k.revoked=0 AND (k.expires_at IS NULL OR k.expires_at>?)""",(t,t)).fetchall()
            devices=[{**dict(r),"channels":json.loads(r["channels"])} for r in rows]
            checks={r["channel_id"]:r["checked_at"] for r in c.execute("SELECT * FROM vynaa_push_checks").fetchall()}
            sent={(r["endpoint_hash"],r["video_id"]) for r in c.execute("SELECT endpoint_hash,video_id FROM vynaa_push_sent").fetchall()}
        ids=sorted({cid for dev in devices for cid in dev["channels"] if t-checks.get(cid,0)>=INTERVAL},key=lambda cid:(checks.get(cid,0),cid))[:MAX_CHANNELS]
        if not ids:return
        checked,videos=find_uploads(ids)
        for dev in devices:
            eh=dev["endpoint_hash"]
            for cid,pref in dev["channels"].items():
                if cid not in checked:continue
                # Same Channel is an explicit positive signal; personalized mode groups
                # a burst to its newest video, while All sends each unseen upload.
                candidates=sorted((v for v in videos if v["channelId"]==cid and v["published"]>pref["since"] and (eh,v["id"]) not in sent),key=lambda v:(v["published"],v["id"]),reverse=True)
                if not candidates:continue
                if pref["mode"]=="personalized":
                    visible=candidates[:1]; grouped=candidates[1:]
                else:
                    visible=candidates;grouped=[]
                for v in visible:
                    # Verify session and current preferences immediately before delivery.
                    with db() as c:
                        active=c.execute("""SELECT p.channels FROM vynaa_push_devices p JOIN vynaa_member_sessions s ON p.member_hash=s.token_hash JOIN vynaa_licenses k ON k.id=s.key_id
                          WHERE p.endpoint_hash=? AND s.expires_at>? AND k.revoked=0 AND (k.expires_at IS NULL OR k.expires_at>?)""",(eh,now(),now())).fetchone()
                        if not active or cid not in json.loads(active["channels"]):break
                    code=send(dev,{"videoId":v["id"],"channel":v["channel"],"title":v["title"],"image":v["image"]},secret)
                    with db() as c:
                        if code in (404,410):
                            c.execute("DELETE FROM vynaa_push_devices WHERE endpoint_hash=?",(eh,));break
                        if 200<=code<300:
                            # Persist delivery and grouped burst IDs only after acceptance.
                            if c.execute("SELECT endpoint_hash FROM vynaa_push_devices WHERE endpoint_hash=?",(eh,)).fetchone():
                                for item in [v]+grouped:
                                    c.execute("INSERT INTO vynaa_push_sent VALUES(?,?,?) ON CONFLICT(endpoint_hash,video_id) DO NOTHING",(eh,item["id"],now()))
        with db() as c:
            for cid in checked:
                c.execute("INSERT INTO vynaa_push_checks VALUES(?,?) ON CONFLICT(channel_id) DO UPDATE SET checked_at=excluded.checked_at",(cid,t))
    except Exception:
        # Never expose endpoint subscriptions, push secrets or API keys in logs.
        log.warning("Push check failed; will retry")
    finally:
        LOCK.release()

async def loop():
    while True:
        await asyncio.to_thread(dispatch_once)
        await asyncio.sleep(INTERVAL)

@app.on_event("startup")
async def start():
    global TASK
    if configured():
        TASK=asyncio.create_task(loop())

@app.on_event("shutdown")
async def stop():
    global TASK
    if TASK:
        TASK.cancel()
        try: await TASK
        except asyncio.CancelledError: pass
        TASK=None
