"""Logical named-handle location admission and fenced cold-fallback rehearsal."""
import argparse
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile

from replica_revocation import request, server


def environment(root, master, admin):
    env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master,
        CITADEL_API_KEY_HASH=hmac.new(bytes.fromhex(master),admin.encode(),hashlib.sha256).hexdigest(),
        CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000')
    for variable,name in [('CITADEL_REVOCATION_DIR','journal'),('CITADEL_CHECKPOINT_DIR','checkpoint')]:
        path=root/name;path.mkdir(exist_ok=True);env[variable]=str(path)
    return env


class Trial:
    def __init__(self,api,cli,root,env,admin):
        self.api,self.cli,self.root,self.env,self.admin=api,cli,root,env,admin
        self.data=root/'data';self.checks=[]
    def offline(self,*args):
        result=subprocess.run([self.cli,*args],env=dict(self.env,CITADEL_DATA_DIR=str(self.data)),capture_output=True)
        assert result.returncode==0,(args,result.stderr.decode(errors='replace'))
        return result
    def call(self,method,path,body=None,token=None,expected=(200,)):
        code,result=request(self.port,method,path,self.admin if token is None else token,body)
        assert code in expected,(method,path,code,expected,result)
        self.checks.append(dict(method=method,path=path,status=code))
        print('LOCATION_HTTP '+json.dumps(self.checks[-1]),flush=True)
        return result
    def snapshot(self):
        files=list((self.data/'keys').glob('*.json'))+[self.data/'resource-collections.json']
        for directory in ('journal','checkpoint'):
            files += [p for p in (self.root/directory).rglob('*') if p.is_file() and not p.name.endswith('.lock')]
        return {p.relative_to(self.root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files if p.exists()}
    def denied(self,label,path,body,token,expected=(403,)):
        before=self.snapshot();response=self.call('POST',path,body,token,expected);after=self.snapshot()
        assert not isinstance(response,dict) or not {'plaintext','plaintext_hex'}.intersection(response),label
        assert before==after,(label,'denied request changed protected state')
        return dict(label=label,result='DENIED_UNCHANGED',status=self.checks[-1]['status'],before_sha256=hashlib.sha256(json.dumps(before,sort_keys=True).encode()).hexdigest(),after_sha256=hashlib.sha256(json.dumps(after,sort_keys=True).encode()).hexdigest())
    def refused_start(self,config,policy):
        policy.write_text(json.dumps(config))
        result=subprocess.run([self.api],env=dict(self.env,CITADEL_DATA_DIR=str(self.data),CITADEL_PORT='0'),capture_output=True,timeout=20)
        assert result.returncode!=0 and b'key handle' in result.stderr,result.stderr
        return dict(result='STARTUP_REFUSED',exit=result.returncode)


def profile(location,role,ring,worker,parent):
    return dict(deployment_location=location,grants=[dict(principal=worker,ring=ring,parent_key=parent)],
        execution_admission=dict(provider='native-software-aes256gcm',role=role,routes=[dict(ring=ring,fallback_locations=['lab-b'])]))


def prepare(api,cli,root,package):
    admin,master=secrets.token_hex(32),secrets.token_hex(32);env=environment(root,master,admin)
    t=Trial(api,cli,root,env,admin);t.offline('backup','init-revocations')
    def key(kind,parent=None):
        body=dict(name='logical location fixture',key_type=kind)
        if parent:body['parent_id']=parent
        kid=t.call('POST','/api/keys',body,expected=(201,))['key_id'];t.call('POST',f'/api/keys/{kid}/activate',{})
        return kid
    with server(api,t.data,env) as t.port:
        top=key('Root');tenant=key('Domain',top);parent=key('KeyEncrypting',tenant)
        worker=t.call('POST','/api/auth/keys',dict(name='location workload',scopes=['key-handle'],allowed_domains=[tenant]),expected=(201,))
        base='/api/v2/kms/tenants';path=base
        for tail,name in [('',tenant),('/projects','billing'),('/locations','lab-a'),('/key-rings','invoices')]:
            t.call('POST',path+tail,dict(id=name),expected=(201,));path=path+tail+'/'+name
    credentials=root/'credentials.json';(t.data/'api-keys.json').rename(credentials);env['CITADEL_API_KEYS_PATH']=str(credentials)
    ring=path.removeprefix('/api/v2/kms/');handle=path+'/key-handles/invoice'
    policy=root/'policy.json';config=profile('lab-a','primary',ring,worker['key_id'],parent);policy.write_text(json.dumps(config));env['CITADEL_KEY_HANDLE_POLICY']=str(policy)
    plaintext=b'Logical location invoice\0USD\xff';body=dict(plaintext_hex=plaintext.hex(),aad_hex='10');denials=[]
    with server(api,t.data,env) as t.port:
        provisioned=t.call('POST',handle,{},worker['api_key']);kid=provisioned['key_id']
        blob=t.call('POST',handle+'/encrypt',body,worker['api_key'])
        read=dict(blob=blob,aad_hex='10');assert t.call('POST',handle+'/decrypt',read,worker['api_key'])['plaintext_hex']==plaintext.hex()
        original=policy.read_bytes()
        original_file=root/'original-policy.json';original_file.write_bytes(original)
        for label,action in [('changed',lambda:policy.write_bytes(b'{}')),('missing',lambda:policy.unlink()),('directory',lambda:(policy.unlink(),policy.mkdir())),('symlink',lambda:(policy.unlink(),policy.symlink_to(original_file))),('fifo-without-writer',lambda:(policy.unlink(),os.mkfifo(policy)))]:
            action();denials.append(t.denied('policy-'+label,handle+'/encrypt',body,worker['api_key'],(503,)))
            if policy.is_dir():policy.rmdir()
            elif policy.is_symlink() or (policy.exists() and not policy.is_file()):policy.unlink()
            policy.write_bytes(original)
            assert t.call('POST',handle+'/decrypt',read,worker['api_key'])['plaintext_hex']==plaintext.hex()
        denials.append(t.denied('workload-cannot-bypass-named-route',f'/api/v2/kms/keys/{kid}/symmetric-decrypt',read,worker['api_key']))
    startup=[]
    for provider in ('hardware-hsm','external-kms'):
        invalid=copy.deepcopy(config);invalid['execution_admission']['provider']=provider;startup.append(t.refused_start(invalid,policy))
    invalid=copy.deepcopy(config);invalid['execution_admission']['role']='automatic';startup.append(t.refused_start(invalid,policy))
    policy.write_text(json.dumps(config))
    with server(api,t.data,env) as t.port:
        assert t.call('POST',handle+'/decrypt',read,worker['api_key'])['plaintext_hex']==plaintext.hex()
    package.mkdir(parents=True)
    if os.environ.get('CITADEL_VM_INVENTORY') == '1':
        from location_manifest import REQUIRED, validate
        inventory = dict(version=1, allowed_locations=['lab-a','lab-b'],
                         resources={role:[dict(id=role,location='lab-a')] for role in REQUIRED})
        validate(inventory,config,'lab-a')
        (package/'inventory.json').write_text(json.dumps(inventory))
    t.offline('backup','create-native',str(package/'native.ctdlbak'));t.offline('backup','verify',str(package/'native.ctdlbak'))
    shutil.copy2(credentials,package/'credentials.json')
    for name in ('journal','checkpoint'):shutil.copytree(root/name,package/name)
    cases=dict(config=config,handle=handle,kid=kid,parent=parent,worker=worker['api_key'],blob=blob,plaintext_hex=plaintext.hex(),aad_hex='10',
        source_boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),catalog_sha256=hashlib.sha256((t.data/'resource-collections.json').read_bytes()).hexdigest())
    (package/'cases.json').write_text(json.dumps(cases));(package/'custody.json').write_text(json.dumps(dict(master=master,admin=admin)))
    return dict(result='PASS',phase='primary',http=t.checks,denials=denials,startup_controls=startup,source_boot_id=cases['source_boot_id'],api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),native_backup_sha256=hashlib.sha256((package/'native.ctdlbak').read_bytes()).hexdigest())


def restore(api,cli,root,package,require_distinct_boot=False):
    assert not Path('/source/state').exists(),'cold fallback must not see source state'
    retained=root/'retained';shutil.copytree(package,retained);custody=json.loads((retained/'custody.json').read_text());cases=json.loads((retained/'cases.json').read_text())
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if require_distinct_boot:assert boot!=cases['source_boot_id']
    env=environment(root,custody['master'],custody['admin'])
    for name in ('journal','checkpoint'):shutil.copytree(retained/name,root/name,dirs_exist_ok=True)
    env['CITADEL_API_KEYS_PATH']=str(retained/'credentials.json');policy=root/'policy.json';env['CITADEL_KEY_HANDLE_POLICY']=str(policy)
    config=copy.deepcopy(cases['config']);config['deployment_location']='lab-b';config['execution_admission']['role']='fallback';policy.write_text(json.dumps(config))
    inventory_checked = os.environ.get('CITADEL_VM_INVENTORY') == '1'
    if inventory_checked:
        from location_manifest import validate
        inventory = json.loads((retained/'inventory.json').read_text())
        validate(inventory,config,'lab-b')
        for role in inventory['resources']:
            invalid = copy.deepcopy(inventory)
            invalid['resources'][role][0]['location'] = 'lab-c'
            try:
                validate(invalid,config,'lab-b')
            except ValueError:
                continue
            raise AssertionError('unapproved inventory accepted: '+role)
    t=Trial(api,cli,root,env,custody['admin']);t.offline('backup','restore-native',str(retained/'native.ctdlbak'))
    assert hashlib.sha256((t.data/'resource-collections.json').read_bytes()).hexdigest()==cases['catalog_sha256']
    handle,worker=cases['handle'],cases['worker'];read=dict(blob=cases['blob'],aad_hex=cases['aad_hex']);body=dict(plaintext_hex=cases['plaintext_hex'],aad_hex=cases['aad_hex']);denials=[]
    for label,location,role in [('unapproved-location','lab-c','fallback'),('implicit-fallback','lab-b','primary')]:
        invalid=copy.deepcopy(config);invalid['deployment_location']=location;invalid['execution_admission']['role']=role;policy.write_text(json.dumps(invalid))
        with server(api,t.data,env) as t.port:
            for suffix,payload in [('',{}),('/encrypt',body),('/decrypt',read)]:denials.append(t.denied(label+suffix,handle+suffix,payload,worker))
            if label=='unapproved-location':
                # Explicit boundary control: broader native administration is outside this profile.
                assert t.call('POST',f'/api/v2/kms/keys/{cases["kid"]}/symmetric-decrypt',read)['plaintext_hex']==cases['plaintext_hex']
    invalid=copy.deepcopy(config);invalid['execution_admission']['routes'][0]['ring']=invalid['execution_admission']['routes'][0]['ring'].replace('/billing/','/other/')
    policy.write_text(json.dumps(invalid))
    with server(api,t.data,env) as t.port:denials.append(t.denied('other-ring-policy-does-not-apply',handle+'/decrypt',read,worker))
    policy.write_text(json.dumps(config))
    with server(api,t.data,env) as t.port:
        assert t.call('POST',handle,{},worker)['key_id']==cases['kid']
        assert t.call('POST',handle+'/decrypt',read,worker)['plaintext_hex']==cases['plaintext_hex']
        fresh=t.call('POST',handle+'/encrypt',body,worker)
        assert t.call('POST',handle+'/decrypt',dict(blob=fresh,aad_hex=cases['aad_hex']),worker)['plaintext_hex']==cases['plaintext_hex']
        parent=t.data/'keys'/(cases['parent']+'.json');parked=root/'unavailable-parent';parent.rename(parked)
        try:
            for suffix,payload in [('',{}),('/encrypt',body),('/decrypt',read)]:denials.append(t.denied('provider-parent-unavailable'+suffix,handle+suffix,payload,worker,(503,)))
        finally:parked.rename(parent)
        assert t.call('POST',handle+'/decrypt',read,worker)['plaintext_hex']==cases['plaintext_hex']
    # Both execution-location admission and resource inheritance apply on the fallback.
    inherited=root/'resource-policy.json'
    ring=cases['config']['grants'][0]['ring']
    principal=cases['config']['grants'][0]['principal']
    def publish_denial(revision, rules):
        pending=inherited.with_suffix('.new')
        pending.write_text(json.dumps(dict(revision=revision,rules=rules)))
        pending.chmod(0o600)
        pending.replace(inherited)
    publish_denial(1,[])
    env['CITADEL_RESOURCE_POLICY_PATH']=str(inherited)
    with server(api,t.data,env) as t.port:
        assert t.call('POST',handle+'/decrypt',read,worker)['plaintext_hex']==cases['plaintext_hex']
        publish_denial(2,[dict(resource=ring,principal=principal,effect='deny')])
        for suffix,payload in [('',{}),('/encrypt',body),('/decrypt',read)]:
            denials.append(t.denied('inherited-denial-on-authorized-fallback'+suffix,handle+suffix,payload,worker))
    with server(api,t.data,env) as t.port:
        denials.append(t.denied('inherited-denial-after-fallback-restart',handle+'/decrypt',read,worker))
        publish_denial(3,[])
        assert t.call('POST',handle+'/decrypt',read,worker)['plaintext_hex']==cases['plaintext_hex']
    return dict(result='PASS',phase='cold-fallback',http=t.checks,denials=denials,source_boot_id=cases['source_boot_id'],fallback_boot_id=boot,distinct_boots=boot!=cases['source_boot_id'],source_disk_absent=True,
        inventory_checked=inventory_checked,same_key_identity=True,exact_original_message=True,new_software_operation=True,native_admin_boundary_control=True,
        api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest())


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('api','cli','receipt'):parser.add_argument(name,type=Path)
    mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument('--prepare-package',type=Path);mode.add_argument('--restore-package',type=Path)
    parser.add_argument('--require-distinct-boot',action='store_true');args=parser.parse_args()
    if not __debug__:raise RuntimeError('assertions required')
    with tempfile.TemporaryDirectory(prefix='citadel-location-') as temporary:
        root=Path(temporary);result=prepare(args.api.resolve(),args.cli.resolve(),root,args.prepare_package) if args.prepare_package else restore(args.api.resolve(),args.cli.resolve(),root,args.restore_package,args.require_distinct_boot)
    args.receipt.write_text(json.dumps(result,indent=2)+'\n')
