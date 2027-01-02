"""VynaaKH account sync. Existing membership remains mandatory."""
import os, re, json, secrets, math
from urllib.parse import urlparse
from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from shared import app
from membership import db, member, bearer, digest, now, throttle, NO_CACHE

DDL = (
    """CREATE TABLE IF NOT EXISTS vynaa_google_accounts (
    sub TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL,
    payload TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS vynaa_google_sessions (
    token_hash TEXT PRIMARY KEY, sub TEXT NOT NULL REFERENCES vynaa_google_accounts(sub),
    member_hash TEXT NOT NULL, expires_at BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS vynaa_google_nonces (
    nonce_hash TEXT PRIMARY KEY, member_hash TEXT NOT NULL, expires_at BIGINT NOT NULL)""",
)
LISTS = {'saved':500,'likes':2000,'watchLaterV1':300,'playlistsV1':30,'playlistItemsV1':600,'dislikesV1':1000,'likedVideosV1':500,'followedChannels':500,'recommendationFeedbackV1':1000,
         'smartFeedEventsV1':600,'watchHistoryV1':500,'searchHistoryV1':60}
BOOLS = ('watchHistoryEnabled','searchHistoryEnabled','smartFeedEnabled')
KEYS = (*LISTS,*BOOLS)
V15_KEYS = {'watchLaterV1','playlistsV1','playlistItemsV1','dislikesV1','likedVideosV1'}
VID = re.compile(r'^[A-Za-z0-9_-]{11}$')
CID = re.compile(r'^UC[A-Za-z0-9_-]{22}$')

def schema(c):
    # Idempotent; PostgreSQL and local SQLite share the existing membership DB.
    for sql in DDL: c.execute(sql)

def reply(data): return JSONResponse(data,headers=NO_CACHE)
def client_id():
    v=os.getenv('GOOGLE_CLIENT_ID','').strip()
    return v if re.fullmatch(r'[A-Za-z0-9_-]+\.apps\.googleusercontent\.com',v) else ''
def strval(v,n=300): return v[:n] if isinstance(v,str) else ''
def number(v): return max(0,min(float(v),1e15)) if isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v) else 0
def image(v):
    v=strval(v,1024)
    try:
        u=urlparse(v)
        if u.scheme=='https' and u.hostname and (u.hostname in ('i.ytimg.com','img.youtube.com','yt3.ggpht.com','yt3.googleusercontent.com') or u.hostname.endswith('.ytimg.com') or u.hostname.endswith('.googleusercontent.com')) and not u.username and not u.password:
            return v
    except ValueError: pass
    return ''

def video(v):
    if not isinstance(v,dict) or v.get('local') or not VID.fullmatch(strval(v.get('id'))): return None
    out={k:strval(v.get(k),n) for k,n in [('id',11),('title',400),('channel',200),('published',40),('category',10),('duration',40)]}
    out['channelId']=strval(v.get('channelId'),24) if CID.fullmatch(strval(v.get('channelId'))) else ''
    out.update(thumb=image(v.get('thumb')),avatar=image(v.get('avatar')))
    for k in ('views','comments','likeCount'):
        x=v.get(k)
        if isinstance(x,str) and x.isdigit() and len(x)<=20: out[k]=x
        elif isinstance(x,(int,float)) and math.isfinite(x): out[k]=number(x)
    if isinstance(v.get('tags'),list): out['tags']=[strval(x,100) for x in v['tags'][:16] if isinstance(x,str)]
    return out

def item(k,v):
    if k in ('saved','watchLaterV1','likedVideosV1'): return video(v)
    if k in ('likes','dislikesV1'): return v if isinstance(v,str) and VID.fullmatch(v) else None
    if k=='searchHistoryV1': return strval(v,200).strip() or None
    if not isinstance(v,dict): return None
    ident=strval(v.get('id'),128)
    if k=='playlistsV1' and re.fullmatch(r'p_[a-f0-9]{24}',ident):
        title=strval(v.get('title'),80).strip()
        if title: return dict(id=ident,title=title)
    if k=='playlistItemsV1':
        pid=strval(v.get('playlistId'),26)
        x=video(v.get('video'))
        if re.fullmatch(r'p_[a-f0-9]{24}',pid) and x: return dict(id=pid+':'+x['id'],playlistId=pid,video=x,addedAt=number(v.get('addedAt')))
    if k=='followedChannels' and CID.fullmatch(ident):
        mode=v.get('notificationMode')
        return dict(id=ident,title=strval(v.get('title'),200),avatar=image(v.get('avatar')),videoId=strval(v.get('videoId'),11),notificationMode=mode if mode in ('all','personalized','none') else 'personalized')
    if k=='recommendationFeedbackV1':
        kind=v.get('kind')
        if (kind=='video' and VID.fullmatch(ident)) or (kind=='channel' and CID.fullmatch(ident)) or (kind=='category' and re.fullmatch(r'[0-9]{1,3}',ident)):
            return dict(kind=kind,id=ident,title=strval(v.get('title')))
    if k=='smartFeedEventsV1' and VID.fullmatch(ident) and v.get('kind') in ('watch','like','save','open','play','complete'):
        return dict(id=ident,cat=strval(v.get('cat'),10),channel=strval(v.get('channel'),24),kind=v['kind'],w=min(number(v.get('w')),60),t=number(v.get('t')),title=strval(v.get('title'),400),**({'seconds':min(number(v.get('seconds')),864000)} if 'seconds' in v else {}))
    if k=='watchHistoryV1':
        x=video(v.get('video'))
        if x: return dict(video=x,watchedAt=number(v.get('watchedAt')),position=number(v.get('position')),total=number(v.get('total')))
    return None

def identity(k,v):
    if k=='searchHistoryV1': return v.casefold()
    if k in ('likes','dislikesV1'): return v
    if k=='watchHistoryV1': return v['video']['id']
    if k in ('smartFeedEventsV1','recommendationFeedbackV1'): return v['kind']+':'+v['id']
    return v['id']

def clean(k,value):
    if k in BOOLS: return value is not False
    if not isinstance(value,list): return []
    seen=set(); out=[]
    for v in value[:LISTS[k]*2]:
        x=item(k,v)
        if x is None: continue
        ident=identity(k,x)
        if ident not in seen:
            seen.add(ident);out.append(x)
        if len(out)>=LISTS[k]: break
    return out

def defaults(): return {k:True if k in BOOLS else [] for k in KEYS}
def client_data(payload,version):
    source={**defaults(),**payload}
    return {k:source[k] for k in KEYS if version>=15 or k not in V15_KEYS}
def merge(k,current,base,desired):
    if k in BOOLS: return desired if desired!=base else current
    before={identity(k,v):v for v in base}
    after={identity(k,v):v for v in desired}
    current_map={identity(k,v):v for v in current}
    for ident in before.keys()-after.keys(): current_map.pop(ident,None)
    for ident,v in after.items():
        if ident not in before or before[ident]!=v:
            old=current_map.get(ident)
            if k=='watchHistoryV1' and old and old['watchedAt']>v['watchedAt']: continue
            if k=='smartFeedEventsV1' and old and old['t']>v['t']: continue
            current_map[ident]=v
    changed=[i for i,v in after.items() if i not in before or before[i]!=v]
    out=[current_map.pop(i) for i in changed if i in current_map]+list(current_map.values())
    if k=='watchHistoryV1': out.sort(key=lambda x:x['watchedAt'],reverse=True)
    if k=='smartFeedEventsV1': out.sort(key=lambda x:x['t'],reverse=True)
    return out[:LISTS[k]]

def verify_google(credential, audience):
    from google.oauth2 import id_token
    from google.auth.transport import requests
    return id_token.verify_oauth2_token(credential,requests.Request(),audience)

class Login(BaseModel):
    version:int=1
    credential:str=Field(min_length=10,max_length=12000)
class Session(BaseModel):
    session:str=Field(min_length=30,max_length=150)
class Sync(Session):
    version:int=1
    changes:dict=Field(default_factory=dict)

@app.get('/account/config')
def config(_=Depends(member)):
    return reply({'client_id':client_id(),'enabled':bool(client_id())})

@app.post('/account/challenge')
def challenge(request:Request,token:str=Depends(bearer),_=Depends(member)):
    throttle(request,'google_challenge',15,500)
    if not client_id(): raise HTTPException(503,'Google Client ID is not configured.')
    nonce=secrets.token_urlsafe(32)
    with db() as c:
        schema(c)
        c.execute('DELETE FROM vynaa_google_nonces WHERE expires_at<=?',(now(),))
        c.execute('INSERT INTO vynaa_google_nonces VALUES(?,?,?)',(digest(nonce),digest(token),now()+600))
    return reply({'nonce':nonce,'client_id':client_id()})

@app.post('/account/login')
def login(data:Login,request:Request,token:str=Depends(bearer),_=Depends(member)):
    throttle(request,'google_login',15,500)
    audience=client_id()
    if not audience: raise HTTPException(503,'Google Client ID is not configured.')
    try: claims=verify_google(data.credential,audience)
    except ValueError: raise HTTPException(401,'Google credential invalid or expired.')
    except Exception: raise HTTPException(503,'Google verification temporarily unavailable.')
    sub=strval(claims.get('sub'),255); nonce=strval(claims.get('nonce'),150)
    email=strval(claims.get('email'),320); name=strval(claims.get('name'),200)
    if not sub or not nonce or not email or claims.get('email_verified') is not True:
        raise HTTPException(401,'Google identity not verified.')
    session=secrets.token_urlsafe(48)
    with db() as c:
        schema(c)
        row=c.execute('SELECT * FROM vynaa_google_nonces WHERE nonce_hash=?'+c.lock_clause(),(digest(nonce),)).fetchone()
        if not row or row['expires_at']<=now() or row['member_hash']!=digest(token): raise HTTPException(401,'Sign-in challenge expired; retry.')
        c.execute('DELETE FROM vynaa_google_nonces WHERE nonce_hash=?',(digest(nonce),))
        c.execute('INSERT INTO vynaa_google_accounts(sub,email,name,payload,revision) VALUES(?,?,?,?,0) ON CONFLICT(sub) DO UPDATE SET email=excluded.email,name=excluded.name',(sub,email,name,json.dumps(defaults())))
        r=c.execute('SELECT * FROM vynaa_google_accounts WHERE sub=?',(sub,)).fetchone()
        c.execute('DELETE FROM vynaa_google_sessions WHERE expires_at<=?',(now(),))
        c.execute('INSERT INTO vynaa_google_sessions VALUES(?,?,?,?)',(digest(session),sub,digest(token),now()+30*86400))
    return reply({'session':session,'profile':{'id':sub,'email':email,'name':name},'data':client_data(json.loads(r['payload']),data.version),'revision':r['revision']})

def account(c,session,token):
    row=c.execute('SELECT * FROM vynaa_google_sessions WHERE token_hash=?',(digest(session),)).fetchone()
    if not row or row['expires_at']<=now() or row['member_hash']!=digest(token): raise HTTPException(401,'Account session expired; sign in again.')
    return row['sub']

@app.post('/account/sync')
def sync(data:Sync,request:Request,token:str=Depends(bearer),_=Depends(member)):
    throttle(request,'google_sync',120,1500)
    if len(json.dumps(data.changes,ensure_ascii=False).encode())>3_500_000: raise HTTPException(413,'Sync data too large.')
    with db() as c:
        schema(c)
        sub=account(c,data.session,token)
        r=c.execute('SELECT * FROM vynaa_google_accounts WHERE sub=?'+c.lock_clause(),(sub,)).fetchone()
        current=json.loads(r['payload']); result=defaults();result.update(current)
        for k,change in data.changes.items():
            if k not in KEYS or (k in V15_KEYS and data.version<15) or not isinstance(change,dict) or 'base' not in change or 'value' not in change: continue
            result[k]=merge(k,clean(k,result[k]),clean(k,change['base']),clean(k,change['value']))
        pids={p['id'] for p in clean('playlistsV1',result['playlistsV1'])}
        result['playlistItemsV1']=[i for i in clean('playlistItemsV1',result['playlistItemsV1']) if i['playlistId'] in pids]
        revision=r['revision']
        if current!=result:
            revision+=1
            c.execute('UPDATE vynaa_google_accounts SET payload=?,revision=? WHERE sub=?',(json.dumps(result,ensure_ascii=False,separators=(',',':')),revision,sub))
    return reply({'data':client_data(result,data.version),'revision':revision})

@app.post('/account/logout')
def logout(data:Session,token:str=Depends(bearer),_=Depends(member)):
    with db() as c:
        schema(c)
        c.execute('DELETE FROM vynaa_google_sessions WHERE token_hash=? AND member_hash=?',(digest(data.session),digest(token)))
    return reply({'ok':True})

# V15.9: member-authorized background Web Push.
import push_notifications  # noqa: E402,F401
