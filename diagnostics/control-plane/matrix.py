"""Finite 14-role native control-plane matrix on two synthetic tenants."""
import argparse, hashlib, hmac, json, os, secrets, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'scripts/security'))
from replica_revocation import server
from resource_collections import request
from tenant_operation_roles import ROLES

def run(api,cli,out):
    evidence=[];out.mkdir(parents=True,exist_ok=True)
    def save(result,error=None):
        (out/'receipt.json').write_text(json.dumps(dict(result=result,error=error,observations=evidence,
            matrix='14 roles x 5 collection resources x own/foreign GET and PATCH; version GET own/foreign',
            source='d09b74878fb31dbbdeb7c635581d066ca9d8916b',
            api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
            cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(),
            limitation='Version metadata is read-only here; lifecycle mutations covered separately. No universal policy or external identity parity.'),indent=2)+'\n')
    try:
      with tempfile.TemporaryDirectory() as temp:
        root=Path(temp);data=root/'data';master=secrets.token_bytes(32);admin=secrets.token_hex(32)
        env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
        env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),
          CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),
          CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000')
        for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
          p=root/name;p.mkdir();env[var]=str(p)
        subprocess.run([str(cli),'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
        with server(api,data,env) as port:
          def call(method,path,token=admin,payload=None,status=200,label='setup'):
            code,body=request(port,method,path,token,payload)
            evidence.append(dict(label=label,method=method,path=path,status=code,expected=status))
            save('RUNNING')
            assert code==status,(label,method,path,code,status,body)
            return body
          def key(kind,parent=None):
            spec=dict(name='synthetic',key_type=kind)
            if parent:spec['parent_id']=parent
            kid=call('POST','/api/keys',payload=spec,status=201)['key_id']
            call('POST',f'/api/keys/{kid}/activate',payload={});return kid
          top=key('Root');domains=[key('Domain',top) for _ in range(2)]
          kids=[key('DataEncrypting',key('KeyEncrypting',d)) for d in domains]
          paths=[]
          base='/api/v2/kms/tenants'
          for domain,kid in zip(domains,kids):
            items=[];parent=base
            for kind,ident in [('tenants',domain),('projects','billing'),('locations','local'),('key-rings','invoices'),('keys',kid)]:
              collection=base if kind=='tenants' else parent+'/'+kind
              call('POST',collection,payload=dict(id=ident),status=201)
              parent=collection+'/'+ident;items.append((kind,parent))
            paths.append(items)
          context=dict(aad='usd',context='control-plane-matrix');message='Exact synthetic invoice '+secrets.token_hex(16)
          blob=call('POST',f'/api/v1/keys/{kids[0]}/records/invoice/encrypt',payload=dict(context,plaintext=message))
          for role in ROLES:
            token=call('POST','/api/auth/keys',payload=dict(name='matrix-'+role,scopes=[role],allowed_domains=[domains[0]]),status=201)['api_key']
            for side,items in enumerate(paths):
              for kind,path in items:
                before=call('GET',path)
                label=f'{role}:{"own" if side==0 else "foreign"}:{kind}'
                read_ok=side==0 and role in ('read','admin')
                view=call('GET',path,token,status=200 if read_ok else 403,label=label+':read')
                if read_ok:assert view==before,(label,'incorrect read')
                allowed=side==0 and role in ('manage','admin')
                labels={'matrix':role};revision=before['revision']
                updated=call('PATCH',path,token,dict(expected_revision=revision,labels=labels),200 if allowed else 403,label+':patch')
                after=call('GET',path)
                if allowed:
                  assert after==updated and after['labels']==labels and after['revision']==revision+1
                  call('PATCH',path,token,dict(expected_revision=revision,labels={'stale':'must-not-stick'}),409,label+':stale')
                  assert call('GET',path)==after
                else:assert after==before,(label,'denied write altered metadata')
              version=f'/api/v2/kms/keys/{kids[side]}/versions/1'
              status=200 if side==0 and role in ('read','admin') else 404 if role in ('read','admin') else 403
              before=call('GET',version)
              value=call('GET',version,token,status=status,label=f'{role}:{side}:version')
              if status==200:assert value==before and value['version']==1
            plain=call('POST','/api/v1/records/invoice/decrypt',payload=dict(context,blob=blob))
            assert plain['plaintext']==message,(role,'record changed')
          save('PASS')
    except Exception as error:
      save('FAIL',repr(error));raise
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('api',type=Path);p.add_argument('cli',type=Path);p.add_argument('out',type=Path);a=p.parse_args();run(a.api.resolve(),a.cli.resolve(),a.out)
