"""Real OpenBao software service + isolated Citadel service UID in a lab guest."""
import argparse,base64,contextlib,hashlib,http.server,json,os,secrets,shutil,socket,ssl,subprocess,threading,time
from pathlib import Path
from urllib.request import Request,build_opener,HTTPSHandler,HTTPRedirectHandler,ProxyHandler
from urllib.error import HTTPError
from replica_revocation import server_process
from urllib.request import urlopen

APP=Path(os.environ.get('CITADEL_EXTERNAL_APP','/app'))
PROVIDER=Path(os.environ.get('CITADEL_EXTERNAL_PROVIDER','/provider'))
HELPER=Path(os.environ.get('CITADEL_EXTERNAL_HELPER','/external_kms_provider.py'))
BAO=os.environ.get('CITADEL_EXTERNAL_BAO','/bin/bao')
API=os.environ.get('CITADEL_EXTERNAL_API','/bin/citadel-api')
CLI=os.environ.get('CITADEL_EXTERNAL_CLI','/bin/citadel')
HASH=os.environ.get('CITADEL_EXTERNAL_HASH','/bin/hash-apikey')
APP_UID=49061
PROVIDER_UID=49062
ENDPOINT='https://localhost:8200'
OBSERVATIONS=[]
CAPTURED_IDENTITY=None


def request(port,method,path,token,body=None):
    req=Request(f'http://127.0.0.1:{port}{path}',method=method,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},data=None if body is None else json.dumps(body).encode())
    try:response=urlopen(req,timeout=35)
    except HTTPError as error:response=error
    with response:
        status=response.status;payload=response.read(2*1024*1024+1)
    assert len(payload)<=2*1024*1024
    try:value=json.loads(payload or b'null')
    except json.JSONDecodeError:value={'non_json_response_bytes':len(payload)}
    return status,value


def drop(uid):
    def act():os.setgroups([]);os.setgid(uid);os.setuid(uid)
    return act


def save(path,value,uid=0,mode=0o600):
    path.write_bytes(value if isinstance(value,bytes) else json.dumps(value).encode())
    path.chmod(mode);os.chown(path,uid,uid)


def command(args,success=True,uid=None,environment=None,input=None):
    result=subprocess.run(list(map(str,args)),input=input,capture_output=True,env=environment,preexec_fn=None if uid is None else drop(uid),timeout=60)
    assert (result.returncode==0)==success,(list(map(str,args[:2])),result.returncode,result.stderr[-500:])
    return result


def transport(token=None):
    class NoRedirect(HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    client=build_opener(ProxyHandler({}),NoRedirect,HTTPSHandler(context=ssl.create_default_context(cafile=str(PROVIDER/'ca.pem'))))
    def call(method,path,body=None,expected=(200,),authorization=token):
        headers={'Content-Type':'application/json'}
        if authorization is not None:headers['X-Vault-Token']=authorization
        req=Request(ENDPOINT+'/v1/'+path,method=method,headers=headers,data=None if body is None else json.dumps(body).encode())
        try:response=client.open(req,timeout=30)
        except HTTPError as error:response=error
        with response:
            status=response.status;value=json.loads(response.read() or b'null')
        OBSERVATIONS.append(dict(method=method,path=path,status=status))
        assert status in expected,(method,path,status,expected)
        return value
    return call


def start_provider():
    stream=(PROVIDER/'server.log').open('ab')
    process=subprocess.Popen([BAO,'server','-config='+str(PROVIDER/'server.hcl')],stdout=stream,stderr=stream,preexec_fn=drop(PROVIDER_UID),env={'PATH':'/bin:/usr/bin','HOME':str(PROVIDER/'state')})
    call=transport()
    for _ in range(150):
        assert process.poll() is None,'external service exited during startup'
        try:call('GET','sys/health',expected=(200,501,503));break
        except OSError:time.sleep(.05)
    else:raise AssertionError('external service readiness timeout')
    return process,stream


def stop_provider(value):
    process,stream=value;process.terminate();process.wait(timeout=30);stream.close()


def active():
    for _ in range(600):
        value=transport()("GET","sys/health",expected=(200,429,503))
        if value.get("sealed") is False and value.get("standby") is False:return
        time.sleep(.05)
    raise AssertionError("external provider did not become active")


def initialize():
    call=transport();op=call('POST','sys/init',{'secret_shares':1,'secret_threshold':1})
    save(PROVIDER/'operator/operator.json',op)
    call('POST','sys/unseal',{'key':op['keys_base64'][0]});active()
    return op


def unseal():
    op=json.loads((PROVIDER/'operator/operator.json').read_bytes())
    transport()('POST','sys/unseal',{'key':op['keys_base64'][0]});active();return op


def configure(op):
    admin=transport(op['root_token'])
    admin('POST','sys/mounts/transit',{'type':'transit'},(204,))
    for name,kind in [('citadel-wrap','aes256-gcm96'),('citadel-mac','hmac')]:
        admin('POST','transit/keys/'+name,dict(type=kind,exportable=False,allow_plaintext_backup=False,**({'key_size':32} if kind=='hmac' else {})),(200,204))
    policy='\n'.join('path "'+path+'" { capabilities = ["'+capability+'"] }' for path,capability in [('transit/keys/citadel-wrap','read'),('transit/keys/citadel-mac','read'),('transit/encrypt/citadel-wrap','update'),('transit/decrypt/citadel-wrap','update'),('transit/hmac/citadel-mac/sha2-256','update')])
    admin('PUT','sys/policies/acl/citadel-client',{'policy':policy},(204,))
    token=admin('POST','auth/token/create',{'policies':['citadel-client'],'no_default_policy':True,'ttl':'24h','renewable':False})['auth']['client_token']
    return admin,token


def enrollment(admin,token):
    canary=secrets.token_bytes(32);message=secrets.token_bytes(32)
    wrap=admin('POST','transit/encrypt/citadel-wrap',{'plaintext':base64.b64encode(canary).decode(),'associated_data':base64.b64encode(b'Citadel OpenBao wrapping identity v1').decode(),'key_version':1})['data']['ciphertext']
    mac=admin('POST','transit/hmac/citadel-mac/sha2-256',{'input':base64.b64encode(message).decode(),'key_version':1})['data']['hmac']
    assert mac.startswith('vault:v1:')
    config=dict(format='citadel-openbao-transit-v1',endpoint=ENDPOINT,ca_file=str(APP/'ca.pem'),ca_sha256=hashlib.sha256((PROVIDER/'ca.pem').read_bytes()).hexdigest(),token_file=str(APP/'provider-token'),mount='transit',wrapping_key=dict(name='citadel-wrap',version=1,canary_ciphertext=wrap,canary_plaintext_hex=canary.hex()),mac_key=dict(name='citadel-mac',version=1,canary_input_hex=message.hex(),canary_mac_hex=base64.b64decode(mac.split(':',2)[2]).hex()))
    save(APP/'ca.pem',(PROVIDER/'ca.pem').read_bytes(),APP_UID)
    save(APP/'provider-token',token.encode(),APP_UID);save(APP/'config.json',config,APP_UID)
    return config


def helper(operation,success=True,**fields):
    global CAPTURED_IDENTITY
    if operation!='probe':fields.setdefault('expected_identity',CAPTURED_IDENTITY)
    result=command(['/usr/bin/python3','-I',HELPER,APP/'config.json'],success,APP_UID,input=json.dumps(dict(operation=operation,**fields)).encode())
    value=json.loads(result.stdout) if success else None
    if operation=='probe' and success:CAPTURED_IDENTITY=value['identity']
    return value


def environment():
    clean={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    clean.update(CITADEL_PROFILE='external-root',CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_DEVICE_HELPER=str(HELPER),CITADEL_DEVICE_CONFIG=str(APP/'config.json'),CITADEL_RATE_LIMIT_BURST='10000',CITADEL_API_KEY_HASH=json.loads((APP/'fixture.json').read_bytes())['hash'])
    return clean


@contextlib.contextmanager
def api_server():
    # The API, including every helper process, runs as a UID unable to read the
    # provider's state, TLS private key, unseal key or administrative credential.
    import replica_revocation as rr
    original=rr.subprocess.Popen
    def start(*args,**kwargs):
        if args and args[0] and str(args[0][0])==API:kwargs['preexec_fn']=drop(APP_UID)
        return original(*args,**kwargs)
    rr.subprocess.Popen=start
    try:
        with server_process(API,APP/'data',environment()) as result:yield result
    finally:rr.subprocess.Popen=original


def call(port,token,method,path,body=None,expected=(200,)):
    status,value=request(port,method,path,token,body);assert status in expected,(method,path,status,expected,value);return value


def key(port,token,kind,parent=None):
    body=dict(name='external software lab',key_type=kind)
    if parent:body['parent_id']=parent
    kid=call(port,token,'POST','/api/keys',body,(201,))['key_id'];call(port,token,'POST','/api/keys/'+kid+'/activate',{});return kid


def exact(port,token,fixture):
    value=call(port,token,'POST','/api/v1/records/external-canary/decrypt',dict(blob=fixture['blob'],aad='tenant-one',context='external-custody'))
    assert value['plaintext']==fixture['plaintext']


def setup():
    APP.chmod(0o700);os.chown(APP,APP_UID,APP_UID)
    PROVIDER.chmod(0o755)
    (PROVIDER/'state').mkdir(mode=0o700);os.chown(PROVIDER/'state',PROVIDER_UID,PROVIDER_UID)
    (PROVIDER/'operator').mkdir(mode=0o700)
    command(['openssl','req','-x509','-newkey','rsa:3072','-nodes','-days','2','-subj','/CN=Citadel external lab CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',PROVIDER/'operator/ca.key','-out',PROVIDER/'ca.pem'])
    command(['openssl','req','-new','-newkey','rsa:3072','-nodes','-subj','/CN=localhost','-keyout',PROVIDER/'server.key','-out',PROVIDER/'server.csr'])
    (PROVIDER/'extensions').write_text('subjectAltName=DNS:localhost\nbasicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    command(['openssl','x509','-req','-in',PROVIDER/'server.csr','-CA',PROVIDER/'ca.pem','-CAkey',PROVIDER/'operator/ca.key','-CAcreateserial','-days','2','-extfile',PROVIDER/'extensions','-out',PROVIDER/'server.pem'])
    (PROVIDER/'server.hcl').write_text('storage "raft" {\n node_id = "citadel-software-lab"\n path = "'+str(PROVIDER/'state')+'"\n}\nlistener "tcp" {\n address = "127.0.0.1:8200"\n tls_cert_file = "'+str(PROVIDER/'server.pem')+'"\n tls_key_file = "'+str(PROVIDER/'server.key')+'"\n}\napi_addr = "'+ENDPOINT+'"\ncluster_addr = "https://127.0.0.1:8201"\n')
    for name in ('server.hcl','server.pem','server.key'):(PROVIDER/name).chmod(0o600);os.chown(PROVIDER/name,PROVIDER_UID,PROVIDER_UID)
    (PROVIDER/'ca.pem').chmod(0o644)
    command(['/usr/bin/python3','-c','open('+repr(str(PROVIDER/'server.key'))+')'],False,APP_UID)
    command(['/usr/bin/python3','-c','import os; os.listdir('+repr(str(PROVIDER/'state'))+')'],False,APP_UID)
    print('EXTERNAL_UID_BOUNDARY_PASS app_uid='+str(APP_UID)+' provider_uid='+str(PROVIDER_UID),flush=True)


def run(phase):
    provider=None
    try:
        if phase=='prepare':setup()
        provider=start_provider()
        if phase=='prepare':
            op=initialize();admin,token=configure(op);config=enrollment(admin,token)
            probe=helper('probe');assert probe['provider']=='openbao-transit-v1' and probe['hardware_backed'] is False
            helper('mac',False,message_hex='00',expected_identity='0'*64)
            plain=secrets.token_bytes(32);wrapped=helper('wrap',key_id='a'*32,version=1,plaintext_hex=plain.hex())['ciphertext_hex']
            assert helper('unwrap',key_id='a'*32,version=1,ciphertext_hex=wrapped)['plaintext_hex']==plain.hex()
            helper('unwrap',False,key_id='b'*32,version=1,ciphertext_hex=wrapped);helper('unwrap',False,key_id='a'*32,version=2,ciphertext_hex=wrapped)
            for endpoint in ('transit/export/encryption-key/citadel-wrap','transit/backup/citadel-wrap'):
                denied=admin('GET',endpoint,expected=(400,404,500));assert 'data' not in denied and isinstance(denied.get('errors'),list)
            transport(token)('GET','transit/export/encryption-key/citadel-wrap',expected=(403,))
            save(APP/'provider-token',b'not-authorized',APP_UID);helper('probe',False);save(APP/'provider-token',token.encode(),APP_UID)
            bad=dict(config,endpoint='https://127.0.0.1:8200');save(APP/'config.json',bad,APP_UID);helper('probe',False);save(APP/'config.json',config,APP_UID)
            app_token=secrets.token_hex(32);hash_value=helper('mac',message_hex=app_token.encode().hex())['mac_hex']
            save(APP/'fixture.json',dict(token=app_token,hash=hash_value,identity=probe['identity']),APP_UID)
            result=command([HASH,'--stdin'],uid=APP_UID,environment=environment(),input=app_token.encode());assert result.stdout.decode().strip().removeprefix('HASH:')==hash_value
            (APP/'data').mkdir(mode=0o700);os.chown(APP/'data',APP_UID,APP_UID)
            command([API],False,APP_UID,dict(environment(),CITADEL_PROFILE='device-root',CITADEL_DATA_DIR=str(APP/'data'),CITADEL_PORT='0'))
            with api_server() as (port,process):
                top=key(port,app_token,'Root');domain=key(port,app_token,'Domain',top);parent=key(port,app_token,'KeyEncrypting',domain);kid=key(port,app_token,'DataEncrypting',parent)
                fixture=json.loads((APP/'fixture.json').read_bytes());fixture.update(key=kid,plaintext='Public external custody canary\x00 λ 🧪')
                fixture['blob']=call(port,app_token,'POST',f'/api/v1/keys/{kid}/records/external-canary/encrypt',dict(plaintext=fixture['plaintext'],aad='tenant-one',context='external-custody'))
                exact(port,app_token,fixture)
                call(port,app_token,'POST','/api/v2/kms/external-connection/verify',{'endpoint':'https://unapproved.invalid'},(422,))
                verified=call(port,app_token,'POST','/api/v2/kms/external-connection/verify',{});assert verified['identity']==probe['identity'] and verified['protection']=='external-software' and not verified['hardware_backed']
                save(APP/'verified-connection.json',verified,APP_UID)
                save(APP/'health.json',request(port,'GET','/health','')[1],APP_UID)
                reader=call(port,app_token,'POST','/api/auth/keys',dict(name='read-only',scopes=['read'],allowed_domains=[domain]),(201,))
                call(port,reader['api_key'],'POST','/api/v2/kms/external-connection/verify',{},(403,))
                scoped=call(port,app_token,'POST','/api/auth/keys',dict(name='scoped admin',scopes=['admin'],allowed_domains=[domain]),(201,))
                call(port,scoped['api_key'],'POST','/api/v2/kms/external-connection/verify',{},(403,))
                fixture['reader']=reader['api_key'];save(APP/'fixture.json',fixture,APP_UID)
            roots=[json.loads(p.read_bytes()) for p in (APP/'data/keys').glob('*.json')]
            protected=[version for item in roots for version in item['versions'] if version['secret_key_hex'].startswith('dkw:')]
            assert len(protected)==2 and all(v['wrapping_mode']['provider']=='openbao-transit-v1' for v in protected)
            print('EXTERNAL_PREPARED exact_message=true private_key_external=true unauthorized_denied=true key_context_bound=true export_denied=true identity='+probe['identity'],flush=True)
        else:
            op=unseal();fixture=json.loads((APP/'fixture.json').read_bytes());app_token=fixture['token']
            assert helper('probe')['identity']==fixture['identity']
            with api_server() as (port,process):
                exact(port,app_token,fixture)
                call(port,app_token,'POST','/api/v2/kms/external-connection/verify',{})
                stop_provider(provider);provider=None
                status,value=request(port,'POST','/api/v1/records/external-canary/decrypt',app_token,dict(blob=fixture['blob'],aad='tenant-one',context='external-custody'))
                assert status in (400,401,503) and 'plaintext' not in (value or {}) and process.poll() is None
                assert request(port,'GET','/health','')[0]==503
                print('EXTERNAL_OUTAGE_DENIED status='+str(status)+' no_plaintext=true',flush=True)
                provider=start_provider();unseal();exact(port,app_token,fixture)
                admin=transport(op['root_token']);admin('POST','auth/token/revoke',{'token':(APP/'provider-token').read_text()},expected=(204,))
                helper('probe',False)
                status,value=request(port,'POST','/api/v1/records/external-canary/decrypt',app_token,dict(blob=fixture['blob'],aad='tenant-one',context='external-custody'))
                assert status in (400,401,503) and 'plaintext' not in (value or {})
                token=admin('POST','auth/token/create',{'policies':['citadel-client'],'no_default_policy':True,'ttl':'24h','renewable':False})['auth']['client_token'];save(APP/'provider-token',token.encode(),APP_UID)
                assert helper('probe')['identity']==fixture['identity'];exact(port,app_token,fixture)
                print('EXTERNAL_TOKEN_RECOVERED same_ciphertext=true same_identity=true',flush=True)
            # Same endpoint/certificate/key names and versions, but fresh key material.
            stop_provider(provider);provider=None
            (PROVIDER/'state').rename(PROVIDER/'original-state');(PROVIDER/'operator/operator.json').rename(PROVIDER/'operator/original-operator.json')
            (PROVIDER/'state').mkdir(mode=0o700);os.chown(PROVIDER/'state',PROVIDER_UID,PROVIDER_UID)
            provider=start_provider();alternate=initialize();_,alternate_token=configure(alternate)
            save(APP/'provider-token',alternate_token.encode(),APP_UID);helper('probe',False)
            before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (APP/'data/keys').glob('*.json')}
            assert len(before)>=4,'native substitution control requires the retained complete hierarchy'
            refusal=command([API],False,APP_UID,dict(environment(),CITADEL_DATA_DIR=str(APP/'data'),CITADEL_PORT='0'))
            diagnostic=refusal.stderr.decode('utf-8',errors='replace')
            assert 'invalid device custody configuration' in diagnostic and 'device custody operation unavailable' in diagnostic,'startup failed for an unrelated diagnostic'
            after={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (APP/'data/keys').glob('*.json')}
            assert before==after,'refused startup changed retained key metadata'
            save(APP/'native-substitution-refusal.json',dict(result='DENIED',diagnostic_category='invalid device custody configuration / device custody operation unavailable',exit_code=refusal.returncode,stderr_sha256=hashlib.sha256(refusal.stderr).hexdigest(),key_metadata_before=before,key_metadata_after=after,original_ciphertext_sha256=hashlib.sha256(json.dumps(fixture['blob'],sort_keys=True,separators=(',',':')).encode()).hexdigest()),APP_UID)
            print('EXTERNAL_NATIVE_SUBSTITUTION_STARTUP_DENIED same_names_versions=true key_metadata_unchanged=true exit='+str(refusal.returncode),flush=True)

            # Restore exactly the original retained service and a fresh authorized token.
            stop_provider(provider);provider=None
            (PROVIDER/'state').rename(PROVIDER/'substitute-state');(PROVIDER/'original-state').rename(PROVIDER/'state')
            (PROVIDER/'operator/operator.json').rename(PROVIDER/'operator/substitute-operator.json');(PROVIDER/'operator/original-operator.json').rename(PROVIDER/'operator/operator.json')
            provider=start_provider();op=unseal();admin=transport(op['root_token'])
            token=admin('POST','auth/token/create',{'policies':['citadel-client'],'no_default_policy':True,'ttl':'24h','renewable':False})['auth']['client_token'];save(APP/'provider-token',token.encode(),APP_UID)
            assert helper('probe')['identity']==fixture['identity']
            with api_server() as (port,process):exact(port,app_token,fixture)
            refusal_receipt=json.loads((APP/'native-substitution-refusal.json').read_bytes());refusal_receipt.update(original_provider_startup_succeeded=True,original_ciphertext_exact=True)
            save(APP/'native-substitution-refusal.json',refusal_receipt,APP_UID)
            print('EXTERNAL_RESTORED original_ciphertext_exact=true substitution_denied=true same_identity=true',flush=True)
        save(APP/('qualification-'+phase+'.json'),dict(phase=phase,provider_operations=OBSERVATIONS),APP_UID)
        os.sync()
    finally:
        if provider is not None:stop_provider(provider)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('phase',choices=('prepare','restore'));run(parser.parse_args().phase)
