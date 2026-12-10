"""Resume one general-create operation from only its retained native package."""
import hashlib,hmac,json,os,shutil,subprocess
from pathlib import Path
from replica_revocation import server_process
from general_key_creation import request

def run():
 assert not Path('/source').exists(),'source disk must be detached'
 package=Path('/package/general-create-recovery');inventory=json.loads((package/'inventory.json').read_text())
 assert {str(p.relative_to(package)) for p in package.rglob('*') if p.is_file()}==set(inventory)|{'inventory.json'}
 for name,value in inventory.items():assert hashlib.sha256((package/name).read_bytes()).hexdigest()==value
 root=Path('/tmp/general-create-recovered');shutil.copytree(package,root);f=json.loads((root/'fixture.json').read_text())
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')};master=bytes.fromhex(f['master'])
 env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,f['admin'].encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='file',CITADEL_API_KEYS_PATH=str(root/'credentials.json'),CITADEL_REVOCATION_DIR=str(root/'journal'),CITADEL_CHECKPOINT_DIR=str(root/'checkpoint'))
 data=root/'data';subprocess.run(['/bin/citadel','backup','restore-native',str(root/'native.ctdlbak')],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,check=True)
 for restart in [False,True]:
  with server_process('/bin/citadel-api',data,env) as (port,_):
   before=len(list((data/'keys').glob('*.json')))
   code,operation=request(port,'GET','/api/v2/kms/key-creation-operations/'+f['operation'],f['survivor']);assert code==200 and operation['status']=='completed' and operation['result']=={'key_id':f['key_id']} and operation['cancellation_supported'] is False
   code,denied=request(port,'GET','/api/v2/kms/key-creation-operations/'+f['operation'],f['revoked_manager']);assert code==401 and 'result' not in denied
   for _ in range(3):
    code,value=request(port,'POST','/api/keys',f['survivor'],f['request'],f['operation']);assert code==201 and value=={'key_id':f['key_id']}
   assert len(list((data/'keys').glob('*.json')))==before
   versions=json.loads((data/'keys'/f"{f['key_id']}.json").read_text())['versions'];assert hashlib.sha256(json.dumps(versions,sort_keys=True).encode()).hexdigest()==f['material_sha256']
   code,value=request(port,'POST','/api/v1/records/recovery/decrypt',f['survivor'],{'blob':f['blob'],'aad':'recovery','context':'g13'});assert code==200 and value['plaintext']==f['plaintext']
   code,value=request(port,'POST','/api/keys',f['revoked_manager'],f['request'],f['operation']);assert code==401 and 'key_id' not in value
 result={'result':'PASS','source_disk_absent':True,'native_archive_restored':True,'identity_exact':True,'private_material_fingerprint_exact':True,'original_canary_exact':True,'revoked_creator_denied':True,'operation_status_checks':4,'retries':6,'service_restarts':1,'key_count_unchanged':True,'api_sha256':hashlib.sha256(Path('/bin/citadel-api').read_bytes()).hexdigest()}
 print('GENERAL_CREATION_RECOVERY_RESULT '+json.dumps(result,separators=(',',':')),flush=True)
if __name__=='__main__':
 if not __debug__:raise RuntimeError('requires assertions')
 os.umask(0o077);run()
