"""Actual stale-native-archive signing budget inventory, authorization and nonmutating reads."""
import hashlib,hmac,json,os,secrets,subprocess,sys,tempfile
from pathlib import Path
from ed25519_signing import request
from replica_revocation import server
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'examples'))
from ring_usage_report import report


def run(api,cli,root,receipt_path=None):
    data=root/'data';admin=secrets.token_hex(32);master=secrets.token_bytes(32);http=[];observations=[]
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000',CITADEL_API_KEYS_PATH=str(root/'credentials.json'))
    for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
        p=root/name;p.mkdir();env[var]=str(p)
    policy=root/'signing.json';policy.write_text(json.dumps(dict(version=1,policies=[dict(id='signing-two',name='Two',applies_to=['Ed25519','Signing'],max_signatures=2,max_age_seconds=None)])));policy.chmod(0o600);env['CITADEL_SIGNING_POLICY_FILE']=str(policy)
    def offline(directory,*args):
        p=subprocess.run([cli,'backup',*args],env=dict(env,CITADEL_DATA_DIR=str(directory)),capture_output=True,timeout=90);assert p.returncode==0,(args,p.stderr)
    offline(data,'init-revocations')
    bootstrap_env=dict(env);bootstrap_env.pop('CITADEL_API_KEYS_PATH')
    with server(api,data,bootstrap_env):pass
    (data/'api-keys.json').rename(root/'credentials.json')
    def call(method,path,body=None,token=None,codes=(200,)):
        status,value=request(port,method,path,admin if token is None else token,body)
        http.append(dict(method=method,path=path,status=status))
        if receipt_path:receipt_path.write_text(json.dumps(dict(result='INCOMPLETE',http=http,observations=observations),indent=2)+'\n')
        assert status in codes,(http[-1],value,codes)
        return value
    def key(kind,parent=None,pid=None):
        b=dict(name='budget inventory',key_type=kind)
        if parent:b['parent_id']=parent
        if pid:b['policy_id']=pid
        kid=call('POST','/api/keys',b,codes=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
    def signing(kid,kind,codes=(200,)):
        path,body=(f'/api/keys/{kid}/sign',{'payload_hex':'616263'}) if kind=='Signing' else (f'/api/v2/kms/keys/{kid}/sign-message',{'message_hex':'616263'})
        return call('POST',path,body,codes=codes)
    def snapshot(directory):
        files=[p for p in (directory/'keys').rglob('*') if p.is_file()]
        for name in ('journal','checkpoint'):files += [p for p in (root/name).rglob('*') if p.is_file()]
        return {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    def budget(kid,token=None,codes=(200,)):
        return call('GET',f'/api/v2/kms/keys/{kid}/signing-budget',token=token,codes=codes)
    with server(api,data,env) as port:
        top=key('Root');domains=[key('Domain',top) for _ in range(2)];parent=key('KeyEncrypting',domains[0]);keys=[(key(kind,parent,'signing-two'),kind) for kind in ('Ed25519','Signing')]
        nonsigning=key('DataEncrypting',parent)
        reader=call('POST','/api/auth/keys',dict(name='reader',scopes=['read'],allowed_domains=[domains[0]]),codes=(201,))['api_key']
        outsider=call('POST','/api/auth/keys',dict(name='other reader',scopes=['read'],allowed_domains=[domains[1]]),codes=(201,))['api_key']
        signer=call('POST','/api/auth/keys',dict(name='sign only',scopes=['sign'],allowed_domains=[domains[0]]),codes=(201,))['api_key']
        for kid,kind in keys:
            first=budget(kid,reader);assert first['observed_count']==0 and first['authority']=={'mode':'retained_authority','charged':None,'ceiling':None} and first['remaining_reservations']==2
            budget(kid,outsider,(404,));budget(kid,signer,(403,));budget(kid,'invalid',(401,))
        budget(nonsigning,reader,(400,))
        base='/api/v2/kms/tenants'
        for path,identifier in [(base,domains[0]),(base+'/'+domains[0]+'/projects','billing'),(base+'/'+domains[0]+'/projects/billing/locations','lab'),(base+'/'+domains[0]+'/projects/billing/locations/lab/key-rings','invoices')]:call('POST',path,{'id':identifier},codes=(201,))
        ring=base+'/'+domains[0]+'/projects/billing/locations/lab/key-rings/invoices/keys'
        for kid,kind in keys:call('POST',ring,{'id':kid},codes=(201,))
    archive=root/'before-use.ctdlbak';offline(data,'create-native',str(archive));offline(data,'verify',str(archive))
    with server(api,data,env) as port:
        for kid,kind in keys:
            signing(kid,kind);signing(kid,kind);signing(kid,kind,(400,403))
            before=snapshot(data)
            for _ in range(5):
                actual=budget(kid,reader);assert actual['observed_count']==2 and actual['authority']['charged']==2 and actual['authority']['ceiling']==2 and actual['budget_exhausted'] is True and actual['remaining_reservations']==0
            assert snapshot(data)==before
            observations.append(dict(profile=kind,stage='before-restore',observed=2,retained_charge=2,retained_ceiling=2,repeat_reads=5,protected_state_unchanged=True))
    config=json.loads(policy.read_text());config['policies'][0]['max_signatures']=99;policy.write_text(json.dumps(config));policy.chmod(0o600)
    restored=root/'restored';offline(restored,'restore-native',str(archive))
    with server(api,restored,env) as port:
        before=snapshot(restored)
        for kid,kind in keys:
            for _ in range(5):
                actual=budget(kid,reader)
                assert actual['observed_count']==0 and actual['authority']=={'mode':'retained_authority','charged':2,'ceiling':2}
                assert actual['policy_limit']==99 and actual['effective_ceiling']==2 and actual['remaining_reservations']==0 and actual['budget_exhausted'] is True
                assert actual['stock_application_cap'] is None and actual['stock_cap_scope']=='no-automatic-application-quota'
            observations.append(dict(profile=kind,stage='stale-native-restore-relaxed-policy',observed=0,retained_charge=2,retained_ceiling=2,policy_limit=99,effective_ceiling=2,repeat_reads=5))
        def get(path):return call('GET',path,token=reader)
        ordinary=report(get,ring,99999);assert all(row['usage_count']==0 and 'signing_budget' not in row for row in ordinary['keys'])
        expanded=report(get,ring,99999,include_signing_budgets=True)
        for row in expanded['keys']:
            assert row['observed_usage_count']==0 and row['signing_budget']['authority']['charged']==2
            assert 'signing-budget-exhausted' in row['alerts'] and 'observed-count-differs-from-retained-charge' in row['alerts']
        assert snapshot(restored)==before
        for kid,kind in keys:signing(kid,kind,(400,403))
        # Missing current authority must never be silently relabeled metadata-only or recreated.
        lock=root/'checkpoint/authority.lock';saved=root/'checkpoint/authority.lock.saved';lock.rename(saved)
        try:
            before_missing=snapshot(restored)
            for kid,_ in keys:
                denied=budget(kid,codes=(401,403,404,503));assert denied is None or (isinstance(denied,dict) and 'observed_count' not in denied and 'authority' not in denied)
            assert snapshot(restored)==before_missing and not lock.exists()
        finally:saved.rename(lock)
        for kid,_ in keys:assert budget(kid,reader)['authority']['charged']==2
    disabled=dict(env);disabled.pop('CITADEL_REVOCATION_DIR');disabled.pop('CITADEL_CHECKPOINT_DIR')
    p=subprocess.run([api],env=dict(disabled,CITADEL_DATA_DIR=str(restored),CITADEL_PORT='0'),capture_output=True,timeout=30)
    assert p.returncode!=0
    # Existing unenrolled installations remain explicit metadata-only, without claiming retained protection.
    plainenv=dict(disabled);plainenv.pop('CITADEL_API_KEYS_PATH');fresh=root/'unenrolled'
    with server(api,fresh,plainenv) as port:
        pkey=key('KeyEncrypting',key('Domain',key('Root')));unbounded=key('Ed25519',pkey)
        actual=budget(unbounded);assert actual['authority']=={'mode':'metadata_only'} and actual['stock_application_cap'] is None and actual['effective_ceiling'] is None
    return dict(result='PASS',http=http,observations=observations,report_opt_in=True,default_report_preserved=True,tenant_and_scope_denied=True,missing_authority_no_recreation=True,disabled_enrolled_startup_denied=True,unenrolled_explicit_metadata_only=True,raw_archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),limits='Two native signing profiles; no external provider or physical independent-host claim.')

if __name__=='__main__':
    if not __debug__:raise RuntimeError('assertions required')
    with tempfile.TemporaryDirectory(prefix='citadel-signing-budget-') as directory:result=run(sys.argv[1],sys.argv[2],Path(directory),Path(sys.argv[3]))
    Path(sys.argv[3]).write_text(json.dumps(result,indent=2)+'\n')
