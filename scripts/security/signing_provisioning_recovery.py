"""Prepare and restore a synthetic resumable-signing catalog using only a retained native package.
The package contains disposable secrets; publish the public receipts, not the package contents.
"""
import argparse,hashlib,hmac,json,os,secrets,shutil,subprocess,tempfile,time
from pathlib import Path
from signing_creation_transport import request,send_without_read,expiration_runs,wait_for_startup_expiration
from signing_provisioning import PROFILES,SLH,signing_input,verify_signature
from replica_revocation import server_process


def fingerprint(data,kid):
    versions=json.loads((data/'keys'/f'{kid}.json').read_text())['versions']
    return hashlib.sha256(json.dumps(versions,sort_keys=True).encode()).hexdigest()


def environment(root,fixture):
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    master=bytes.fromhex(fixture['master'])
    env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,fixture['admin'].encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='file',CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000',CITADEL_API_KEYS_PATH=str(root/'credentials.json'),CITADEL_REVOCATION_DIR=str(root/'journal'),CITADEL_CHECKPOINT_DIR=str(root/'checkpoint'))
    return env


def offline(cli,data,env,*args):
    proc=subprocess.run([cli,'backup',*args],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,timeout=120)
    assert proc.returncode==0,(args,proc.returncode,proc.stderr)


def prepare(api,cli,source,package,openssl='openssl',include_slh=False):
    source.mkdir(mode=0o700);data=source/'data'
    fixture=dict(master=secrets.token_hex(32),admin=secrets.token_hex(32),include_slh=include_slh,entries=[])
    env=environment(source,fixture)
    for name in ('journal','checkpoint'):(source/name).mkdir()
    offline(cli,data,env,'init-revocations')
    # Explicit shared credential paths must already exist: the service refuses
    # missing authority files instead of silently creating replacement credentials.
    # Bootstrap its ordinary native table first, then enroll that exact table.
    bootstrap_env=dict(env);bootstrap_env.pop('CITADEL_API_KEYS_PATH')
    with server_process(api,data,bootstrap_env):pass
    assert not (source/'credentials.json').exists()
    (data/'api-keys.json').rename(source/'credentials.json')
    assert (source/'credentials.json').is_file()
    # Subsequent processes use the explicitly retained credential authority.
    http=[]
    def call(method,path,body=None,token=None,operation=None,codes=(200,)):
        code,value=request(port,method,path,fixture['admin'] if token is None else token,body,operation,timeout=120)
        http.append(dict(method=method,path=path,status=code));assert code in codes,(http[-1],value,codes)
        return value
    def create(kind,parent=None,operation=None,token=None):
        body=dict(name='recovery-'+kind,key_type=kind)
        if parent:body['parent_id']=parent
        kid=call('POST','/api/keys',body,token,operation,(201,))['key_id']
        return kid,body
    profiles=PROFILES+((SLH,) if include_slh else ())
    message=b'original native signing recovery\x00\xff'
    with server_process(api,data,env) as (port,_):
        parent=None
        for kind in ('Root','Domain','KeyEncrypting'):
            parent,_=create(kind,parent);call('POST',f'/api/keys/{parent}/activate',{})
            if kind=='Domain':domain=parent
        if include_slh:
            fixture['reader']=call('POST','/api/auth/keys',dict(name='unauthorized-reader',scopes=['read'],allowed_domains=[domain]),codes=(201,))['api_key']
        for label in ('survivor','revoked_creator'):
            credential=call('POST','/api/auth/keys',dict(name=label,scopes=['manage','read','sign'],allowed_domains=[domain]),codes=(201,))
            fixture[label]=credential['api_key'];fixture[label+'_id']=credential['key_id']
        for kind,tag,digest in profiles:
            operation='complete-'+tag;kid,body=create(kind,parent,operation,fixture['survivor'])
            call('POST',f'/api/keys/{kid}/activate',{})
            path,input_body=signing_input(kid,kind,message,digest);signed=call('POST',path,input_body,fixture['survivor'])
            verification=verify_signature(call,source,openssl,kid,kind,digest,message,signed,fixture['survivor'])
            fixture['entries'].append(dict(kind=kind,operation=operation,key_id=kid,request=body,material_sha256=fingerprint(data,kid),ready=True,original_signature=signed,digest=digest,verification=verification))
        withdrawn_kind=SLH[0] if include_slh else 'Ed25519'
        withdrawn,withdrawn_body=create(withdrawn_kind,parent,'withdrawn-key',fixture['survivor'])
        call('POST',f'/api/keys/{withdrawn}/activate',{})
        fixture['withdrawn']=dict(key_id=withdrawn,request=withdrawn_body,operation='withdrawn-key',kind=withdrawn_kind)
        revoked,revoked_body=create('Ed25519',parent,'revoked-creator',fixture['revoked_creator'])
        fixture['revoked_request']=revoked_body
    # Leave one REAL post-material/pre-publication reservation per signing profile.
    principal=fixture['survivor_id']
    for kind,tag,digest in profiles:
        operation='pending-'+tag;body=dict(name='pending-'+tag,key_type=kind,parent_id=parent);cut=None
        index=hashlib.sha256(b'citadel-native-dek-create-v1'+len(principal).to_bytes(8,'big')+principal.encode()+len(operation).to_bytes(8,'big')+operation.encode()).hexdigest()
        expiration_before=expiration_runs(data)
        with server_process(api,data,env) as (port,process):
            startup_expiration=wait_for_startup_expiration(data,expiration_before,process)
            call('GET','/api/keys/'+parent,token=fixture['survivor'])
            audit=data/'citadel-audit.jsonl';saved=source/'pre-cut-audit';audit.rename(saved);os.mkfifo(audit,0o600);connection=None
            try:
                connection=send_without_read(port,fixture['survivor'],body,operation);end=time.monotonic()+120
                while time.monotonic()<end and process.poll() is None:
                    catalog=data/'resource-collections.json'
                    row=json.loads(catalog.read_text()).get('creations',{}).get(index) if catalog.exists() else None
                    if row and (data/'keys'/f"{row['key_id']}.json").exists():
                        waits=[]
                        for task in (Path('/proc')/str(process.pid)/'task').iterdir():
                            try:
                                if (task/'wchan').read_text().strip()=='wait_for_partner':waits.append(task.name)
                            except FileNotFoundError:pass
                        if waits:
                            cut=dict(kind=kind,operation=operation,key_id=row['key_id'],request=body,material_sha256=fingerprint(data,row['key_id']),ready=row['ready'],digest=digest,blocked_threads=waits);break
                    time.sleep(.01)
                if cut:cut['startup_expiration']=startup_expiration
                assert cut and not cut['ready'],'missed the post-material/pre-publication cut'
                blocked_code,blocked_value=request(port,'GET','/api/v2/kms/key-creation-operations/'+operation,fixture['survivor'],timeout=1)
                assert blocked_code==503 and blocked_value.get('error')=='audit persistence busy; retry status polling',(blocked_code,blocked_value)
                cut['blocked_status']={'status':blocked_code,'response':blocked_value}
            finally:
                if connection:connection.close()
                process.kill();process.wait(timeout=10)
                if audit.is_fifo():audit.unlink()
                saved.rename(audit)
        fixture['entries'].append(cut)
    archive=source/'native.ctdlbak';offline(cli,data,env,'create-native',str(archive));offline(cli,data,env,'verify',str(archive))
    # Keep the newer credential and revocation authorities outside the older native archive.
    with server_process(api,data,env) as (port,_):
        call('POST',f'/api/keys/{withdrawn}/revoke',{'reason':'retained withdrawal'})
        call('DELETE','/api/auth/keys/'+fixture['revoked_creator_id'])
    fixture['message_hex']=message.hex();fixture['api_sha256']=hashlib.sha256(Path(api).read_bytes()).hexdigest();fixture['cli_sha256']=hashlib.sha256(Path(cli).read_bytes()).hexdigest()
    package.mkdir(mode=0o700)
    (package/'fixture.json').write_text(json.dumps(fixture))
    for name in ('native.ctdlbak','credentials.json','journal','checkpoint'):
        path=source/name
        if path.is_dir():shutil.copytree(path,package/name)
        else:shutil.copy2(path,package/name)
    inventory={p.relative_to(package).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in package.rglob('*') if p.is_file()}
    (package/'inventory.json').write_text(json.dumps(inventory,sort_keys=True));os.sync()
    return dict(result='PASS',phase='prepare',profiles=[p[0] for p in profiles],completed=len(profiles),material_committed_reserved=len(profiles),real_post_material_process_cuts=len(profiles),archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),package_inventory_files=len(inventory),http=http,api_sha256=fixture['api_sha256'],public_slh_vectors=[entry['verification'] for entry in fixture['entries'] if entry['kind']==SLH[0] and entry['ready']])


def restore(api,cli,package,root,openssl='openssl',require_source_detached=False):
    if require_source_detached:assert not Path('/source').exists(),'source disk must be detached'
    inventory=json.loads((package/'inventory.json').read_text())
    assert {p.relative_to(package).as_posix() for p in package.rglob('*') if p.is_file()}==set(inventory)|{'inventory.json'}
    for name,digest in inventory.items():assert hashlib.sha256((package/name).read_bytes()).hexdigest()==digest
    shutil.copytree(package,root);fixture=json.loads((root/'fixture.json').read_text());env=environment(root,fixture);data=root/'data'
    assert hashlib.sha256(Path(api).read_bytes()).hexdigest()==fixture['api_sha256']
    assert hashlib.sha256(Path(cli).read_bytes()).hexdigest()==fixture['cli_sha256']
    offline(cli,data,env,'restore-native',str(root/'native.ctdlbak'))
    http=[];checks=[];status_polls=[];availability_controls=[];message=bytes.fromhex(fixture['message_hex']);unauthorized_signer_denials=0;withdrawn_signing_denials=0
    def call(method,path,body=None,token=None,operation=None,codes=(200,)):
        code,value=request(port,method,path,fixture['admin'] if token is None else token,body,operation,timeout=120)
        http.append(dict(method=method,path=path,status=code));assert code in codes,(http[-1],value,codes);return value
    def status(operation):
        attempts=[];deadline=time.monotonic()+5
        catalog_before=(data/'resource-collections.json').read_bytes()
        while True:
            value=call('GET','/api/v2/kms/key-creation-operations/'+operation,token=fixture['survivor'],codes=(200,503))
            code=http[-1]['status'];attempts.append(code)
            assert (data/'resource-collections.json').read_bytes()==catalog_before,'status polling changed retained reservation'
            if code==200:
                status_polls.append(dict(operation=operation,attempts=attempts));return value
            print(json.dumps(dict(control='restored-creation-status-availability',operation=operation,attempt=len(attempts),status=code,response=value)),flush=True)
            assert value.get('error')=='audit persistence busy; retry status polling',(operation,attempts,value)
            if time.monotonic()>=deadline:raise AssertionError(('audit did not recover without restart',operation,attempts,value))
            time.sleep(.05)
    for restart in (False,True):
        with server_process(api,data,env) as (port,_):
            count=len(list((data/'keys').glob('*.json')))
            for entry in fixture['entries']:
                before=fingerprint(data,entry['key_id']);assert before==entry['material_sha256']
                op=status(entry['operation']);assert fingerprint(data,entry['key_id'])==before
                expected='completed' if entry['ready'] or restart else 'reserved'
                assert op['status']==expected and op['cancellation_supported'] is False
                assert op['result']==({'key_id':entry['key_id']} if expected=='completed' else None)
                for _ in range(2):assert call('POST','/api/keys',entry['request'],fixture['survivor'],entry['operation'],(201,))=={'key_id':entry['key_id']}
                assert fingerprint(data,entry['key_id'])==before
                if not entry['ready'] and not restart:call('POST',f"/api/keys/{entry['key_id']}/activate",{})
                if entry['ready']:
                    verify_signature(call,root,openssl,entry['key_id'],entry['kind'],entry['digest'],message,entry['original_signature'],fixture['survivor'])
                path,body=signing_input(entry['key_id'],entry['kind'],message,entry['digest'])
                if fixture.get('include_slh'):
                    denied=call('POST',path,body,fixture['reader'],codes=(403,))
                    assert 'signature_hex' not in denied
                    unauthorized_signer_denials+=1
                signature=call('POST',path,body,fixture['survivor'])
                verified=verify_signature(call,root,openssl,entry['key_id'],entry['kind'],entry['digest'],message,signature,fixture['survivor'])
                checks.append(dict(profile=entry['kind'],operation=entry['operation'],initial_status=expected,restart=restart,material_sha256=before,verification=verified))
            assert len(list((data/'keys').glob('*.json')))==count,'restore retry minted an extra key'
            # Unknown missing material is storage unavailability, not a retained
            # permanent denial. Withhold it temporarily and prove no replacement
            # or catalog mutation occurs, then repair and recover the same key.
            healthy=next(x for x in fixture['entries'] if x['ready'])
            key_path=data/'keys'/f"{healthy['key_id']}.json";held=root/'withheld-key.json'
            catalog_before=(data/'resource-collections.json').read_bytes()
            key_path.rename(held)
            try:
                unavailable=call('POST','/api/keys',healthy['request'],fixture['survivor'],healthy['operation'],(503,))
                assert unavailable.get('error')=='created key unavailable' and 'key_id' not in unavailable
                assert not key_path.exists(),'unavailable ready identity was recreated'
                assert (data/'resource-collections.json').read_bytes()==catalog_before
            finally:held.rename(key_path)
            assert call('POST','/api/keys',healthy['request'],fixture['survivor'],healthy['operation'],(201,))=={'key_id':healthy['key_id']}
            assert fingerprint(data,healthy['key_id'])==healthy['material_sha256']
            availability_controls.append(dict(restart=restart,unknown_missing_material_status=503,repaired_same_identity=True,catalog_unchanged=True))
            denied=call('POST','/api/keys',fixture['withdrawn']['request'],fixture['survivor'],fixture['withdrawn']['operation'],(409,))
            assert 'key_id' not in denied
            if fixture.get('include_slh'):
                withdrawn_path,withdrawn_body=signing_input(fixture['withdrawn']['key_id'],fixture['withdrawn']['kind'],message,None)
                denied=call('POST',withdrawn_path,withdrawn_body,fixture['survivor'],codes=(400,403))
                assert 'signature_hex' not in denied
                withdrawn_signing_denials+=1
            for method,path,body,operation in [('GET','/api/v2/kms/key-creation-operations/revoked-creator',None,None),('POST','/api/keys',fixture['revoked_request'],'revoked-creator')]:
                denied=call(method,path,body,fixture['revoked_creator'],operation,(401,));assert 'key_id' not in denied
    return dict(result='PASS',phase='restore',source_disk_absent=require_source_detached,native_archive_restored=True,profiles=sorted({x['kind'] for x in fixture['entries']}),checks=checks,http=http,status_polls=status_polls,availability_controls=availability_controls,service_restarts=1,exact_material_preserved=True,no_extra_keys=True,withdrawn_key_denied=True,revoked_creator_denied=True,unauthorized_signer_denials=unauthorized_signer_denials,withdrawn_signing_denials=withdrawn_signing_denials,api_sha256=fixture['api_sha256'])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('mode',choices=['prepare','restore','same-runner']);p.add_argument('api');p.add_argument('cli');p.add_argument('receipt',type=Path);p.add_argument('--source',type=Path);p.add_argument('--package',type=Path);p.add_argument('--root',type=Path);p.add_argument('--openssl',default='openssl');p.add_argument('--include-slh',action='store_true');p.add_argument('--require-source-detached',action='store_true');a=p.parse_args()
    if not __debug__:raise RuntimeError('assertions required')
    os.umask(0o077)
    if a.mode=='prepare':
        if not a.source or not a.package:p.error('prepare requires --source and --package')
        result=prepare(a.api,a.cli,a.source,a.package,a.openssl,a.include_slh)
    elif a.mode=='restore':
        if not a.root or not a.package:p.error('restore requires --root and --package')
        result=restore(a.api,a.cli,a.package,a.root,a.openssl,a.require_source_detached)
    else:
        with tempfile.TemporaryDirectory(prefix='citadel-signing-native-recovery-') as folder:
            base=Path(folder);source=base/'source';package=base/'package'
            prepared=prepare(a.api,a.cli,source,package,a.openssl,a.include_slh)
            source.rename(base/'quarantined-source');assert not source.exists()
            recovered=restore(a.api,a.cli,package,base/'fresh-directory',a.openssl)
            result=dict(result='PASS',scope='same runner, fresh directory; not an independent machine or detached disk',source_original_path_absent=True,prepare=prepared,restore=recovered)
    a.receipt.write_text(json.dumps(result,indent=2)+'\n')
