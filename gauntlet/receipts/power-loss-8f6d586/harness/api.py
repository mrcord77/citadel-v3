from vm import *
import json,urllib.request,urllib.error
TOKEN=(D/'token').read_text()
def call(g,path,payload=None,token=TOKEN,method='POST'):
 req=urllib.request.Request(f'http://127.0.0.1:{g.port}'+path,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},data=json.dumps(payload).encode() if payload is not None else None,method=method)
 try: response=urllib.request.urlopen(req,timeout=8)
 except urllib.error.HTTPError as e: response=e
 with response:
    body=response.read()
    try: body=json.loads(body)
    except ValueError: body={}
    return response.status,body
def ok(g,path,payload=None,token=TOKEN,method='POST',status=200):
 code,result=call(g,path,payload,token,method)
 if code!=status: raise RuntimeError(f'{path}: expected {status}, got {code}: {str(result)[:120]}')
 return result
def boot(images,label):
 g=Guest(images,label)
 try:
    g.wait(b'CITADEL_GUEST_READY')
    for _ in range(30):
        try:
            if call(g,'/health',method='GET')[0]==200:return g
        except OSError:pass
        time.sleep(.3)
    g.command('status');time.sleep(.5);raise RuntimeError(g.log.read_text(errors="replace")[-1500:])
 except BaseException:
    g.cut();raise
def setup(g):
 parent=None
 for kind in ('Root','Domain','KeyEncrypting','DataEncrypting'):
    spec={'name':kind,'key_type':kind}
    if parent: spec['parent_id']=parent
    parent=ok(g,'/api/keys',spec,status=201)['key_id']
    ok(g,f'/api/keys/{parent}/activate',{})
    if kind=='Domain':domain=parent
    if kind=='KeyEncrypting':kek=parent
 def cred(name):
    return ok(g,'/api/auth/keys',{'name':name,'scopes':['record-read'],'allowed_domains':[domain]},status=201)
 return dict(key=parent,kek=kek,reader=cred('reader'),revoked=cred('revoked'))
def write(g,key,i):
 import secrets
 text='invoice '+str(i)+' '+secrets.token_hex(12)+'\n\u03bb'
 blob=ok(g,f'/api/v1/keys/{key}/records/{i}/encrypt',{'plaintext':text,'aad':'a','context':'r'})
 return dict(i=i,text=text,blob=blob)
def read(g,r,token=TOKEN):
 return call(g,f'/api/v1/records/{r["i"]}/decrypt',{'blob':r['blob'],'aad':'a','context':'r'},token)
