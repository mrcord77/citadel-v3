"""Live operator-configured signing limits; emits public request/status evidence only."""
import hashlib,hmac,json,os,secrets,subprocess,sys,tempfile,time
from pathlib import Path
from replica_revocation import server
from ed25519_signing import request,evp_verifier

def exercise(api,cli,root):
    master,admin=secrets.token_bytes(32),secrets.token_hex(32)
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='1000')
    data=root/'data';policy=root/'signing.json';checks=[];controls=[]
    for label,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
        p=root/label;p.mkdir();env[var]=str(p)
    def offline(directory,*args,ok=True):
        p=subprocess.run([cli,*args],env=dict(env,CITADEL_DATA_DIR=str(directory)),capture_output=True,text=True,timeout=30)
        assert (p.returncode==0)==ok,(args,p.returncode,p.stderr)
        return p
    offline(data,'init-signing-policy',str(policy),'--id','signing-two','--key-type','Ed25519','--max-signatures','2')
    before=policy.read_bytes();offline(data,'init-signing-policy',str(policy),'--id','signing-two','--key-type','Signing','--max-signatures','99',ok=False)
    assert policy.read_bytes()==before;controls.append('initializer-no-clobber')
    cfg=json.loads(before);p=cfg['policies'][0]
    cfg['policies'] += [dict(p,id='signing-mldsa',applies_to=['Signing']),dict(p,id='signing-ecdsa',applies_to=['EcdsaP256']),dict(p,id='signing-expiry',max_signatures=50,max_age_seconds=2)]
    policy.write_text(json.dumps(cfg));policy.chmod(0o600);env['CITADEL_SIGNING_POLICY_FILE']=str(policy)
    offline(data,'backup','init-revocations')
    def call(method,path,body=None,token=None,codes=(200,)):
        code,value=request(port,method,path,admin if token is None else token,body)
        checks.append(dict(method=method,path=path,status=code))
        assert code in codes,(checks[-1],value,codes)
        if code>=400:assert not isinstance(value,dict) or 'signature_hex' not in value
        return value
    def key(kind,parent=None,pid=None):
        b=dict(name='operator policy functional',key_type=kind)
        if parent:b['parent_id']=parent
        if pid:b['policy_id']=pid
        kid=call('POST','/api/keys',b,codes=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{})
        return kid
    def sign(kid,kind,token=None,codes=(200,)):
        if kind=='Signing':path=f'/api/keys/{kid}/sign';body={'payload_hex':'68656c6c6f'}
        elif kind=='EcdsaP256':path=f'/api/v2/kms/keys/{kid}/sign-digest';body={'digest_hex':'ab'*32}
        else:path=f'/api/v2/kms/keys/{kid}/sign-message';body={'message_hex':'68656c6c6f'}
        return call('POST',path,body,token,codes)
    def count(kid):return call('GET',f'/api/keys/{kid}')['usage_count']
    verify,_=evp_verifier()
    with server(api,data,env) as port:
        domain=key('Domain',key('Root'));parent=key('KeyEncrypting',domain)
        reader=call('POST','/api/auth/keys',dict(name='reader',scopes=['read'],allowed_domains=[domain]),codes=(201,))['api_key']
        foreign=key('Domain',key('Root'))
        outsider=call('POST','/api/auth/keys',dict(name='outsider',scopes=['sign'],allowed_domains=[foreign]),codes=(201,))['api_key']
        keys=[]
        for kind,pid in [('Ed25519','signing-two'),('Signing','signing-mldsa'),('EcdsaP256','signing-ecdsa')]:
            kid=key(kind,parent,pid);keys.append((kid,kind));assert count(kid)==0
            sign(kid,kind,reader,(403,));sign(kid,kind,outsider,(403,404));assert count(kid)==0
            signed=sign(kid,kind);assert count(kid)==1
            if kind=='Ed25519':
                pub=call('GET',f'/api/v2/kms/keys/{kid}/versions/1/public-key?format=raw')['public_key_hex']
                assert verify(bytes.fromhex(pub),bytes.fromhex(signed['signature_hex']),b'hello')
                assert not verify(bytes.fromhex(pub),bytes.fromhex(signed['signature_hex']),b'changed')
            sign(kid,kind);assert count(kid)==2
            sign(kid,kind,codes=(400,403));assert count(kid)==2
        disposable=key('Ed25519',parent,'signing-two')
        credential=call('POST','/api/auth/keys',dict(name='revocable',scopes=['sign'],allowed_domains=[domain]),codes=(201,))
        call('DELETE','/api/auth/keys/'+credential['key_id'])
        sign(disposable,'Ed25519',credential['api_key'],(401,));assert count(disposable)==0
        call('POST',f'/api/keys/{disposable}/revoke',{'reason':'functional control'})
        sign(disposable,'Ed25519',codes=(400,403));assert count(disposable)==0
        limited=key('Ed25519',parent,'signing-two')
        mismatch=key('Ed25519',parent,'signing-mldsa');sign(mismatch,'Ed25519',codes=(400,403));assert count(mismatch)==0
        expiry=key('Ed25519',parent,'signing-expiry');sign(expiry,'Ed25519');time.sleep(2.1);sign(expiry,'Ed25519',codes=(400,403));assert count(expiry)==1
    with server(api,data,env) as port:
        for kid,kind in keys:sign(kid,kind,codes=(400,403));assert count(kid)==2
        sign(limited,'Ed25519');assert count(limited)==1
    # Missing policy is a hard startup failure; removed opt-in config still denies keys with unknown policies.
    saved=policy.read_bytes();policy.unlink()
    bad=subprocess.run([api],env=dict(env,CITADEL_DATA_DIR=str(data),CITADEL_PORT='0'),capture_output=True,timeout=30)
    assert bad.returncode!=0;controls.append('configured-missing-file-startup-denied')
    removed=dict(env);removed.pop('CITADEL_SIGNING_POLICY_FILE')
    with server(api,data,removed) as port:
        sign(limited,'Ed25519',codes=(400,403));assert count(limited)==1
    policy.write_bytes(saved);policy.chmod(0o600)
    # Current encrypted snapshot restores counts and selected policy identity; definition retained separately.
    archive=root/'backup.ctdlbak';offline(data,'backup','create',str(archive));offline(data,'backup','verify',str(archive))
    restored=root/'restored';offline(restored,'backup','restore',str(archive))
    with server(api,restored,env) as port:
        for kid,kind in keys:sign(kid,kind,codes=(400,403));assert count(kid)==2
        sign(limited,'Ed25519');assert count(limited)==2
    # File-type and malformed controls must terminate promptly rather than accepting empty configuration.
    for label,change in [('malformed',lambda:policy.write_text('{')),('fifo',lambda:os.mkfifo(policy)),('symlink',lambda:policy.symlink_to(root/'target'))]:
        if policy.exists() or policy.is_symlink():policy.unlink()
        change()
        p=subprocess.run([api],env=dict(env,CITADEL_DATA_DIR=str(data),CITADEL_PORT='0'),capture_output=True,timeout=10)
        assert p.returncode!=0;controls.append(label+'-startup-denied')
    policy.unlink();policy.write_bytes(saved);policy.chmod(0o600)
    with server(api,restored,env) as port:sign(limited,'Ed25519',codes=(400,403));assert count(limited)==2
    return dict(result='PASS',http=checks,controls=controls,signing_profiles=[k for _,k in keys],limits='Current snapshot and restart only; stale snapshot rollback requires separately integrated retained signing floor.')

if __name__=='__main__':
    with tempfile.TemporaryDirectory(prefix='citadel-policy-operator-') as d:
        result=exercise(sys.argv[1],sys.argv[2],Path(d))
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2)+'\n')
