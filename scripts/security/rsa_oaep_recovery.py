"""Two-boot RSA recovery fixture. Only generated disposable credentials are packaged."""
import hashlib,hmac,json,os,secrets,shutil,subprocess,sys
from pathlib import Path
from replica_revocation import server,request

def env_for(root,fixture):
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 master=bytes.fromhex(fixture['master'])
 env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,fixture['admin'].encode(),hashlib.sha256).hexdigest(),CITADEL_API_KEYS_PATH=str(root/'credentials.json'),CITADEL_REVOCATION_DIR=str(root/'journal'),CITADEL_CHECKPOINT_DIR=str(root/'checkpoint'),CITADEL_RATE_LIMIT_RPS='500',CITADEL_RATE_LIMIT_BURST='500')
 return env

def offline(data,env,*args): subprocess.run(['/bin/citadel',*args],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,check=True)
def encrypt(root,pem,message):
 (root/'public.pem').write_text(pem);(root/'message').write_bytes(message)
 return subprocess.check_output(['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(root/'public.pem'),'-in',str(root/'message'),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256','-pkeyopt','rsa_mgf1_md:sha256'])

def prepare():
 root=Path('/source/rsa-state');root.mkdir();(root/'journal').mkdir();(root/'checkpoint').mkdir()
 fixture={'master':secrets.token_hex(32),'admin':secrets.token_hex(32)};env=env_for(root,fixture);data=root/'data'
 # Bootstrap the separate retained credential store.
 bootstrap=dict(env);bootstrap.pop('CITADEL_API_KEYS_PATH')
 offline(data,bootstrap,'backup','init-revocations')
 with server('/bin/citadel-api',data,bootstrap): pass
 (data/'api-keys.json').rename(root/'credentials.json')
 with server('/bin/citadel-api',data,env) as port:
  def call(method,path,body=None,token=None,expected=(200,)):
   code,value=request(port,method,path,fixture['admin'] if token is None else token,body);assert code in expected,(path,code,value);return value
  def key(kind,parent=None):
   body={'name':'two-boot-rsa','key_type':kind}
   if parent: body['parent_id']=parent
   kid=call('POST','/api/keys',body,expected=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
  domain=key('Domain',key('Root'));kek=key('KeyEncrypting',domain)
  def credential(): return call('POST','/api/auth/keys',{'name':'recovery-sender','scopes':['asymmetric-decrypt'],'allowed_domains':[domain]},expected=(201,))
  survivor=credential();revoked=credential();fixture.update(survivor=survivor['api_key'],revoked=revoked['api_key'],revoked_credential_id=revoked['key_id'])
  good=key('rsa-decrypt-oaep-3072-sha256',kek);bad=key('rsa-decrypt-oaep-3072-sha256',kek);fixture.update(key=good,revoked_key=bad,records=[])
  message=b'public test health record\0\xff'
  for version in [1,2]:
   if version==2: call('POST',f'/api/keys/{good}/rotate',{})
   pub=call('GET',f'/api/v2/kms/keys/{good}/versions/{version}/public-key?format=spki-pem')
   ct=encrypt(root,pub['public_key_pem'],message)
   value=call('POST',f'/api/v2/kms/keys/{good}/asymmetric-decrypt',{'key_version':version,'ciphertext_hex':ct.hex()},fixture['survivor']);assert bytes.fromhex(value['plaintext_hex'])==message
   fixture['records'].append({'version':version,'ciphertext_hex':ct.hex(),'message_hex':message.hex(),'public_key_pem':pub['public_key_pem'],'public_key_sha256':pub['sha256']})
  pub=call('GET',f'/api/v2/kms/keys/{bad}/versions/1/public-key?format=spki-pem');fixture['revoked_ciphertext_hex']=encrypt(root,pub['public_key_pem'],message).hex()
 offline(data,env,'backup','create',str(root/'retained.ctdlbak'))
 with server('/bin/citadel-api',data,env) as port:
  code,_=request(port,'DELETE','/api/auth/keys/'+revoked['key_id'],fixture['admin']);assert code==200
  code,_=request(port,'POST',f'/api/keys/{bad}/revoke',fixture['admin'],{'reason':'two-boot denial fixture'});assert code==200
 (root/'fixture.json').write_text(json.dumps(fixture))
 package=Path('/package/rsa-recovery');package.mkdir()
 for name in ['credentials.json','journal','checkpoint','retained.ctdlbak','fixture.json']:
  path=root/name
  if path.is_dir(): shutil.copytree(path,package/name)
  else: shutil.copy2(path,package/name)
 hashes={str(p.relative_to(package)):hashlib.sha256(p.read_bytes()).hexdigest() for p in package.rglob('*') if p.is_file()}
 (package/'inventory.json').write_text(json.dumps(hashes));os.sync()
 print('RSA_TWO_BOOT_PREPARED records=2 historical_version=true revoked_key=true revoked_credential=true',flush=True)

def restore():
 assert not Path('/source').exists(),'source disk must be absent'
 package=Path('/package/rsa-recovery');hashes=json.loads((package/'inventory.json').read_text())
 actual={str(p.relative_to(package)) for p in package.rglob('*') if p.is_file()};assert actual==set(hashes)|{'inventory.json'}
 for name,digest in hashes.items(): assert hashlib.sha256((package/name).read_bytes()).hexdigest()==digest
 root=Path('/tmp/rsa-recovered');shutil.copytree(package,root);fixture=json.loads((root/'fixture.json').read_text());env=env_for(root,fixture);data=root/'data'
 offline(data,env,'backup','restore',str(root/'retained.ctdlbak'))
 checks=0
 for restart in [False,True]:
  with server('/bin/citadel-api',data,env) as port:
   for saved in fixture['records']:
    endpoint=f"/api/v2/kms/keys/{fixture['key']}/asymmetric-decrypt"
    body={'key_version':saved['version'],'ciphertext_hex':saved['ciphertext_hex']}
    code,value=request(port,'POST',endpoint,fixture['survivor'],body);assert code==200 and value['plaintext_hex']==saved['message_hex'];checks+=1
    code,pub=request(port,'GET',f"/api/v2/kms/keys/{fixture['key']}/versions/{saved['version']}/public-key?format=spki-pem",fixture['admin']);assert code==200 and pub['sha256']==saved['public_key_sha256'] and pub['public_key_pem']==saved['public_key_pem'];checks+=1
    assert hashlib.sha256(saved['public_key_pem'].encode()).hexdigest()==saved['public_key_sha256']
    fresh=b'outside sender after detached-source recovery'
    ct=encrypt(root,saved['public_key_pem'],fresh)
    code,value=request(port,'POST',endpoint,fixture['survivor'],{'key_version':saved['version'],'ciphertext_hex':ct.hex()});assert code==200 and bytes.fromhex(value['plaintext_hex'])==fresh;checks+=1
    code,value=request(port,'POST',endpoint,fixture['revoked'],body);assert code==401 and 'plaintext_hex' not in value;checks+=1
   code,value=request(port,'POST',f"/api/v2/kms/keys/{fixture['revoked_key']}/asymmetric-decrypt",fixture['admin'],{'key_version':1,'ciphertext_hex':fixture['revoked_ciphertext_hex']});assert code in (400,403) and 'plaintext_hex' not in value;checks+=1
 print('RSA_TWO_BOOT_PASS '+json.dumps({'result':'PASS','checks':checks,'source_disk_absent':True,'historical_versions':[1,2],'original_records_exact':True,'fresh_external_sender_exact':True,'public_fingerprints_exact':True,'revoked_credential_denied':True,'revoked_key_denied':True,'restart_denial':True}),flush=True)
if __name__=='__main__':
 if not __debug__: raise RuntimeError('requires assertions')
 prepare() if sys.argv[1]=='prepare' else restore()
