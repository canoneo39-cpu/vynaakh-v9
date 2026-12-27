"""VynaaKH shared library. Private R2 bucket, existing member/owner sessions."""
import base64
import os
import re
import secrets
import time
from functools import lru_cache
from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from main import app
from membership import member, owner

PREFIX = 'vynaa13/'
TYPES = {'mp4':'video/mp4','m4v':'video/mp4','mov':'video/quicktime','webm':'video/webm','mp3':'audio/mpeg','m4a':'audio/mp4','aac':'audio/aac','wav':'audio/wav','ogg':'audio/ogg','flac':'audio/flac'}
LIMIT = 2 * 1024**3

@lru_cache
def storage():
    import boto3
    from botocore.config import Config
    account, bucket, access, secret = [os.getenv('R2_'+x,'').strip() for x in ('ACCOUNT_ID','BUCKET','ACCESS_KEY_ID','SECRET_ACCESS_KEY')]
    if not (re.fullmatch('[a-f0-9]{32}',account) and bucket and access and secret):
        raise HTTPException(503,'Owner · Configure R2 in Render first.')
    cfg=Config(signature_version='s3v4',s3={'addressing_style':'path'},request_checksum_calculation='when_required',response_checksum_validation='when_required')
    return boto3.client('s3',region_name='auto',endpoint_url=f'https://{account}.r2.cloudflarestorage.com',
                        aws_access_key_id=access,aws_secret_access_key=secret,config=cfg),bucket

def mime(name):
    return TYPES.get(name.rsplit('.',1)[-1].lower()) if '.' in name else None

def parse(ident):
    match=re.fullmatch(r'([0-9]{10,12})-([a-f0-9]{24})-([0-9]{1,10})-([A-Za-z0-9_-]{1,880})',ident)
    if match:
        try:
            name=base64.urlsafe_b64decode(match[4]+'===').decode()
            size=int(match[3])
            if mime(name) and 0<size<=LIMIT and not re.search(r'[/\\\x00-\x1f]',name):
                return dict(id=ident,name=name,size=size,type=mime(name),added=int(match[1]))
        except ValueError:
            pass
    raise HTTPException(400,'Invalid media name or size.')

class Publish(BaseModel):
    name:str=Field(min_length=1,max_length=255)
    size:int=Field(gt=0,le=LIMIT)

class Item(BaseModel):
    id:str=Field(max_length=970)

@app.get('/license/shared')
def catalog(_=Depends(member)):
    s,b=storage()
    items=[]
    for page in s.get_paginator('list_objects_v2').paginate(Bucket=b,Prefix=PREFIX):
        for obj in page.get('Contents',[]):
            try:
                item=parse(obj['Key'][len(PREFIX):])
            except HTTPException:
                continue
            if item['size']==obj['Size']:
                items.append(item)
    return sorted(items,key=lambda x:x['added'],reverse=True)

@app.post('/license/shared/publish')
def publish(data:Publish,_=Depends(owner)):
    name=base64.urlsafe_b64encode(data.name.encode()).decode().rstrip('=')
    item=parse(f'{int(time.time())}-{secrets.token_hex(12)}-{data.size}-{name}')
    s,b=storage()
    params=dict(Bucket=b,Key=PREFIX+item['id'],ContentType=item['type'],ContentLength=data.size)
    return dict(**item,url=s.generate_presigned_url('put_object',Params=params,ExpiresIn=900))

@app.post('/license/shared/get')
def download(data:Item,_=Depends(member)):
    item=parse(data.id)
    s,b=storage()
    return {'url':s.generate_presigned_url('get_object',Params=dict(Bucket=b,Key=PREFIX+item['id']),ExpiresIn=600)}

@app.post('/license/shared/remove')
def remove(data:Item,_=Depends(owner)):
    item=parse(data.id)
    s,b=storage()
    s.delete_object(Bucket=b,Key=PREFIX+item['id'])
    return {'ok':True}
