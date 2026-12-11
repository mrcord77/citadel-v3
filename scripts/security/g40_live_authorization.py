"""Bounded live G40 authorization: successful mutations and unchanged denied targets."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from replica_revocation import request, server


def exercise(api, cli, root, *, contract_reads=False):
    admin, master = secrets.token_hex(32), secrets.token_bytes(32)
    data = root / "data"
    env = {k:v for k,v in os.environ.items() if not k.startswith("CITADEL_")}
    env.update(CITADEL_ENV="production", CITADEL_REPLAY_STORE="file", CITADEL_MASTER_KEY=master.hex(),
        CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),
        CITADEL_RATE_LIMIT_RPS="1000", CITADEL_RATE_LIMIT_BURST="10000",
        CITADEL_ENABLE_SCHEDULED_ROTATION="1", CITADEL_ENABLE_VERSION_DESTRUCTION="1",
        CITADEL_ENABLE_METADATA_RETIREMENT="1")
    for variable, name in (("CITADEL_REVOCATION_DIR","journal"),("CITADEL_CHECKPOINT_DIR","checkpoint")):
        path=root/name;path.mkdir();env[variable]=str(path)
    subprocess.run([cli,"backup","init-revocations"],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
    checks=[]
    def call(method,path,body=None,token=None,expected=(200,)):
        code,value=request(port,method,path,admin if token is None else token,body)
        assert code in expected,(method,path,code,expected,value)
        checks.append(dict(method=method,path=path,status=code))
        print('G40_HTTP '+json.dumps(checks[-1]),flush=True)
        return value
    def key(kind,parent=None,token=None,activate=True):
        body=dict(name="G40 synthetic",key_type=kind)
        if parent:body['parent_id']=parent
        kid=call('POST','/api/keys',body,token,(201,))['key_id']
        if activate:call('POST',f'/api/keys/{kid}/activate',{},token)
        return kid
    def identity(scope,domain):
        return call('POST','/api/auth/keys',dict(name='G40 '+scope,scopes=[scope],allowed_domains=[domain]),expected=(201,))
    def persisted():
        paths=list((data/'keys').rglob('*.json'))
        for name in ('resource-collections.json','api-keys.json'):
            p=data/name
            if p.exists():paths.append(p)
        for directory in ('journal','checkpoint'):
            paths += [p for p in (root/directory).rglob('*') if p.is_file() and not p.name.endswith('.lock')]
        result={}
        for p in paths:
            content=p.read_bytes()
            if p.name=='api-keys.json':
                value=json.loads(content)
                for entry in value['keys']:entry.pop('last_used',None)
                content=json.dumps(value,sort_keys=True,separators=(',',':')).encode()
            result[p.relative_to(root).as_posix()]=hashlib.sha256(content).hexdigest()
        return result
    evidence=[]
    def guarded(label,method,path,body,own,denials,expected=(200,)):
        for actor,token,codes in denials:
            before=persisted()
            value=call(method,path,body,token,codes)
            after=persisted()
            assert after==before,(label,actor,'denied mutation changed retained state', [name for name in set(before)|set(after) if before.get(name)!=after.get(name)])
            assert not isinstance(value,dict) or not set(value).intersection({'plaintext_hex','ciphertext_hex','signature_hex','mac_hex'})
            evidence.append(dict(operation=label,actor=actor,result='DENIED_UNCHANGED',status=checks[-1]['status'],before_sha256=hashlib.sha256(json.dumps(before,sort_keys=True).encode()).hexdigest(),after_sha256=hashlib.sha256(json.dumps(after,sort_keys=True).encode()).hexdigest(),retained_files=len(before)))
        value=call(method,path,body,own,expected)
        evidence.append(dict(operation=label,actor='own',result='ACCEPTED',status=checks[-1]['status'],response=value))
        return value
    base='/api/v2/kms/tenants'
    with server(api,data,env) as port:
        top=key('Root'); domains=[key('Domain',top) for _ in range(2)]
        parents=[key('KeyEncrypting',d) for d in domains]
        managers=[identity('manage',d) for d in domains]
        reader=identity('read',domains[0])['api_key']; writer=identity('data-encrypt',domains[0])['api_key']
        revoked=identity('manage',domains[0]);call('DELETE','/api/auth/keys/'+revoked['key_id'])
        own=managers[0]['api_key']
        denials=[('other-tenant-manage',managers[1]['api_key'],(403,404)),('read-only',reader,(403,)),('data-only',writer,(403,)),('revoked-manage',revoked['api_key'],(401,))]
        for kind in ('KeyEncrypting','DataEncrypting','HybridIdentity','Signing','EcdsaP256','EcdsaP384','EcdsaSecp256k1','Ed25519','RsaOaep3072Sha256','RsaPss3072Sha256','RsaPkcs13072Sha256','Mac','Symmetric','RawAes128Gcm','RawAes256Gcm'):
            parent=domains[0] if kind=='KeyEncrypting' else parents[0]
            body=dict(name='scoped create',key_type=kind,parent_id=parent)
            created=guarded('create-'+kind,'POST','/api/keys',body,own,denials,(201,))
            view=call('GET','/api/keys/'+created['key_id']);assert view['parent_id']==parent
        pending=key('DataEncrypting',parents[0],activate=False)
        guarded('activate','POST',f'/api/keys/{pending}/activate',{},own,denials)
        assert call('GET','/api/keys/'+pending)['state']=='ACTIVE'
        native=f'/api/v2/kms/keys/{pending}'
        rev=call('GET',native+'/primary')['primary_revision']
        rotated=guarded('rotate-version','POST',native+'/rotate',dict(expected_revision=rev),own,denials)
        assert rotated['version']==2 and call('GET',native+'/primary')['version']==2
        rev=call('GET',native+'/primary')['primary_revision']
        guarded('select-primary','POST',native+'/primary',dict(version=1,expected_revision=rev),own,denials)
        assert call('GET',native+'/primary')['version']==1
        for disabled in (True,False):
            rev=call('GET',native+'/primary')['primary_revision']
            guarded('disable-version' if disabled else 'enable-version','POST',native+'/versions/2/state',dict(disabled=disabled,expected_revision=rev),own,denials)
            assert call('GET',native+'/versions/2')['disabled']==disabled
        rev=call('GET',native+'/primary')['primary_revision']
        scheduled=guarded('schedule-rotation','POST',native+'/rotation-schedule',dict(operation_id='g40-rotation',expected_revision=rev,rotate_at=(datetime.now(timezone.utc)+timedelta(hours=2)).isoformat()),own,denials)
        assert scheduled['schedule']['status']=='pending'
        guarded('cancel-rotation','POST',native+'/rotation-schedule/cancel',dict(operation_id='g40-rotation',scheduled_revision=scheduled['schedule']['scheduled_revision']),own,denials)
        assert call('GET',native+'/rotation-schedule')['schedule']['status']=='cancelled'
        destruction=native+'/versions/2/destruction'
        scheduled=guarded('schedule-destruction','POST',destruction,dict(action='schedule',operation_id='g40-destroy',expected_revision=call('GET',native+'/primary')['primary_revision'],destroy_at=(datetime.now(timezone.utc)+timedelta(days=1,minutes=10)).isoformat(),retention_clearance_id='g40-clearance'),own,denials)
        if contract_reads: assert call('GET',destruction)['destruction']==scheduled['destruction']
        revision=scheduled['destruction']['scheduled_revision']
        approval=dict(action='approve',operation_id='g40-destroy',scheduled_revision=revision,retention_clearance_id='g40-clearance',retained_dependencies_cleared=True)
        approver=identity('manage',domains[0])['api_key']
        approved=guarded('approve-destruction','POST',destruction,approval,approver,denials)
        assert approved['destruction']['status']=='approved'
        before=persisted();call('POST',destruction,dict(approval,action='execute'),approver,(409,));assert persisted()==before
        restored=guarded('restore-scheduled-destruction','POST',destruction,dict(action='restore',operation_id='g40-destroy',scheduled_revision=revision),own,denials)
        assert restored['destruction']['status']=='restored'
        due_key=key('DataEncrypting',parents[0]);due_base=f'/api/v2/kms/keys/{due_key}';due_endpoint=due_base+'/versions/1/destruction'
        due_blob=call('POST',f'/api/v1/keys/{due_key}/records/g40/encrypt',dict(plaintext='G40 exact due invoice',aad='usd',context='billing'))
        due_read=dict(blob=due_blob,aad='usd',context='billing')
        assert call('POST','/api/v1/records/g40/decrypt',due_read)['plaintext']=='G40 exact due invoice'
        due_schedule=call('POST',due_endpoint,dict(action='schedule',operation_id='g40-due',expected_revision=0,destroy_at=(datetime.now(timezone.utc)+timedelta(days=1,minutes=10)).isoformat(),retention_clearance_id='g40-due-clearance'),own)
        due_action=dict(action='approve',operation_id='g40-due',scheduled_revision=due_schedule['destruction']['scheduled_revision'],retention_clearance_id='g40-due-clearance',retained_dependencies_cleared=True)
        call('POST',due_endpoint,due_action,approver)
        retirement_key=key('DataEncrypting',parents[0]); live=f'/api/keys/{retirement_key}'; managed=f'/api/v2/kms/keys/{retirement_key}'
        inventory=managed+'/retention'
        enrolled=guarded('enroll-retention','POST',inventory,dict(action='enroll',inventory_id='g40-inventory',declared_complete=True),own,denials)
        assert enrolled['inventory']['inventory_id']=='g40-inventory'
        if contract_reads: assert call('GET',inventory)['inventory']['inventory_id']=='g40-inventory'
        hold=guarded('retain-reference','POST',inventory,dict(action='retain',reference_id='g40-backup',kind='backup',content_sha256=hashlib.sha256(b'public fixture').hexdigest(),key_versions=[1],expected_revision=1),own,denials)
        assert hold['inventory']['references']['g40-backup']['active']
        released=guarded('release-reference','POST',inventory,dict(action='release',reference_id='g40-backup',evidence_sha256=hashlib.sha256(b'disposal fixture').hexdigest(),expected_revision=2),own,denials)
        assert not released['inventory']['references']['g40-backup']['active']
        guarded('revoke-key','POST',live+'/revoke',dict(reason='G40 lifecycle'),own,denials)
        assert call('GET',live)['state']=='REVOKED'
        guarded('destroy-key','POST',live+'/destroy',{},own,denials)
        assert call('GET',live)['state']=='DESTROYED'
        current=call('GET',managed+'/retirement')
        retired=guarded('retire-metadata','POST',managed+'/retirement',dict(operation_id='g40-retire',expected_revision=current['primary_revision'],inventory_revision=3),own,denials)
        assert retired['retirement']['operation_id']=='g40-retire'
        rings=[]
        for index,domain in enumerate(domains):
            token=managers[index]['api_key']; path=base
            for level,name in (('',domain),('/projects','billing'),('/locations','lab-a'),('/key-rings','invoices')):
                collection=path+level
                if index==0:
                    resource=guarded('create-collection-'+(level or 'tenant'),'POST',collection,dict(id=name),token,denials,(201,))
                else:resource=call('POST',collection,dict(id=name),token,(201,))
                path=collection+'/'+name
                if contract_reads:
                    assert call('GET',path)['id']==name
                    assert any(item['id']==name for item in call('GET',collection)['resources'])
                if index==0:
                    patched=guarded('patch-collection-'+(level or 'tenant'),'PATCH',path,dict(expected_revision=1,labels={'g40':'qualified'}),token,denials)
                    assert patched['labels']=={'g40':'qualified'} and patched['revision']==2
            rings.append(path)
        bound=key('DataEncrypting',parents[0])
        binding=guarded('bind-native-key','POST',rings[0]+'/keys',dict(id=bound),own,denials,(201,));assert binding['id']==bound
        patched=guarded('patch-native-binding','PATCH',rings[0]+'/keys/'+bound,dict(expected_revision=1,labels={'g40':'binding'}),own,denials);assert patched['labels']=={'g40':'binding'}
        if contract_reads:
            assert call('GET',rings[0]+'/keys/'+bound)['id']==bound
            assert any(item['id']==bound for item in call('GET',rings[0]+'/keys')['resources'])
        foreign_writer=identity('data-encrypt',domains[1])['api_key']
        for kind in ('RawAes128Gcm','RawAes256Gcm'):
            kid=key(kind,parents[0]);path=f'/api/v2/kms/keys/{kid}/raw-encrypt'
            blob=guarded('raw-encrypt-'+kind,'POST',path,dict(key_version=1,plaintext_hex='0001ff',aad_hex='10'),writer,[('other-tenant-data-encrypt',foreign_writer,(400,403,404)),('read-only',reader,(403,))])
            assert call('POST',f'/api/v2/kms/keys/{kid}/raw-decrypt',dict(blob=blob,aad_hex='10'))['plaintext_hex']=='0001ff'
        admin_only=identity('admin',domains[0])['api_key']
        before=persisted();call('POST','/api/auth/keys',dict(name='cannot delegate implicit read',scopes=['read'],allowed_domains=[domains[0]]),admin_only,(403,));assert persisted()==before
        scoped_admin=call('POST','/api/auth/keys',dict(name='scoped delegator',scopes=['admin','read'],allowed_domains=[domains[0]]),expected=(201,))['api_key']
        for allowed in ([domains[1]],domains,None):
            before=persisted();call('POST','/api/auth/keys',dict(name='forbidden delegate',scopes=['read'],allowed_domains=allowed),scoped_admin,(400,403));assert persisted()==before
        delegated=call('POST','/api/auth/keys',dict(name='own delegated reader',scopes=['read'],allowed_domains=[domains[0]]),scoped_admin,(201,))
        assert call('GET',f'/api/keys/{parents[0]}',token=delegated['api_key'])['id']==parents[0]
        call('GET',f'/api/keys/{parents[1]}',token=delegated['api_key'],expected=(403,404))
        before=persisted();call('DELETE','/api/auth/keys/'+managers[1]['key_id'],token=scoped_admin,expected=(403,));assert persisted()==before
        call('DELETE','/api/auth/keys/'+delegated['key_id'],token=scoped_admin)
        call('GET',f'/api/keys/{parents[0]}',token=delegated['api_key'],expected=(401,))
        workers=[identity('key-handle',d) for d in domains]
    # Explicit stopped-clock fixture: only the approved job's times are rebased.
    due_metadata=data/'keys'/(due_key+'.json')
    value=json.loads(due_metadata.read_text());job=value['destruction_schedules']['1']
    assert job['status']=='approved'
    job['requested_at']=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
    job['destroy_at']=(datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat()
    due_metadata.write_text(json.dumps(value))
    policy=root/'handles.json'
    policy.write_text(json.dumps(dict(deployment_location='lab-a',grants=[dict(principal=w['key_id'],ring=ring.removeprefix('/api/v2/kms/'),parent_key=parent) for w,ring,parent in zip(workers,rings,parents)])))
    env['CITADEL_KEY_HANDLE_POLICY']=str(policy)
    with server(api,data,env) as port:
        executed=guarded('execute-due-version-destruction','POST',due_endpoint,dict(due_action,action='execute'),own,denials)
        assert executed['destruction']['status']=='destroyed'
        assert json.loads(due_metadata.read_text())['versions'][0]['secret_key_hex']=='DESTROYED'
        call('POST','/api/v1/records/g40/decrypt',due_read,expected=(400,))
        for index in (0,1):
            path=rings[index]+'/key-handles/g40-workload';worker=workers[index]['api_key'];foreign=workers[1-index]['api_key']
            provisioned=guarded('provision-handle-'+str(index),'POST',path,{},worker,[('other-tenant-handle',foreign,(403,))])
            assert provisioned['key_id']
            if contract_reads: assert call('GET',path,token=worker)['key_id']==provisioned['key_id']
            blob=guarded('handle-encrypt-'+str(index),'POST',path+'/encrypt',dict(plaintext_hex='00696e766f696365ff',aad_hex='10'),worker,[('other-tenant-handle',foreign,(403,))])
            result=guarded('handle-decrypt-'+str(index),'POST',path+'/decrypt',dict(blob=blob,aad_hex='10'),worker,[('other-tenant-handle',foreign,(403,))]);assert result['plaintext_hex']=='00696e766f696365ff'
    return dict(result='PASS',api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),http=checks,authorization=evidence,
        credential_delegation=dict(explicit_scope_required=True,own_read_grant_worked=True,foreign_and_global_grants_denied=True,foreign_revocation_denied=True,own_revocation_enforced=True),
        denied_state_contract='Exact native metadata, catalog and retained journal/checkpoint bytes; credential authority fields canonicalized with only last_used telemetry omitted',
        due_execution='Stopped fixture time rebased after real approval; actual HTTP execution clears material and denies the original record',
        limits=['No complete resource IAM or inherited policy claim.','Due execution uses an explicitly rebased stopped clock fixture; no real 24-hour wall-clock wait or physical power-loss claim.','Global policy/threat/recovery permission rows are outside this bounded campaign.'])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('api','cli','receipt'):parser.add_argument(name,type=Path)
    args=parser.parse_args()
    if not __debug__:raise RuntimeError('assertions required')
    with tempfile.TemporaryDirectory(prefix='citadel-g40-') as temporary:
        result=exercise(args.api.resolve(),args.cli.resolve(),Path(temporary))
    args.receipt.write_text(json.dumps(result,indent=2)+'\n')
