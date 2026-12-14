"""Real Linux interruption/duplicate tests for resumable native signing provisioning.
No fault or dynamic result is simulated. Requires a built candidate; current fast checks only parse this file.
"""
import argparse, concurrent.futures, hashlib, hmac, json, os, secrets, subprocess, tempfile, time
from pathlib import Path
from signing_creation_transport import request, send_without_read, expiration_runs, wait_for_startup_expiration
from replica_revocation import server_process

PROFILES = (('Signing','mldsa65',None),('MlDsa87','mldsa87',None),
 ('EcdsaP256','p256','sha256'),('EcdsaP384','p384','sha384'),('EcdsaSecp256k1','secp256k1','sha256'),
 ('RsaPss3072Sha256','pss','sha256'),('RsaPkcs13072Sha256','pkcs1','sha256'),('Ed25519','ed25519',None))
SLH=('SlhDsaSha2128s','slh128s',None)

def signing_input(kid,kind,message,digest):
 if kind in ('Signing','MlDsa87'):return f'/api/keys/{kid}/sign',{'payload_hex':message.hex()}
 if digest:return f'/api/v2/kms/keys/{kid}/sign-digest',{'digest_hex':hashlib.new(digest,message).hexdigest()}
 return f'/api/v2/kms/keys/{kid}/sign-message',{'message_hex':message.hex()}

def verify_signature(call,root,openssl,kid,kind,digest,message,signed,credential):
 if kind==SLH[0]:
  from slh_reference import evp_verifier
  verify,implementation=evp_verifier()
  public=call('GET',f'/api/v2/kms/keys/{kid}/versions/1/public-key?format=raw',token=credential)
  pk=bytes.fromhex(public['public_key_hex']);signature=bytes.fromhex(signed['signature_hex'])
  assert len(pk)==32 and len(signature)==7856
  assert verify(pk,signature,message) is True
  assert verify(pk,signature,message+b'changed') is False
  altered=signature[:-1]+bytes([signature[-1]^1])
  assert verify(pk,altered,message) is False
  assert verify(pk,signature,message,b'changed-context') is False
  return dict(method=implementation,valid=True,changed_message_rejected=True,
              altered_signature_rejected=True,nonempty_context_rejected=True,
              public_key_hex=pk.hex(),signature_hex=signature.hex(),message_hex=message.hex(),context_hex='')
 if kind in ('Signing','MlDsa87'):
  verify=dict(key_id=kid,key_version=1,signature_hex=signed['signature_hex'],payload_hex=message.hex())
  assert call('POST','/api/verify',verify,credential)['valid'] is True
  assert call('POST','/api/verify',dict(verify,payload_hex=b'changed'.hex()),credential)['valid'] is False
  return 'native-verification-valid-and-changed-message-rejected'
 pub=call('GET',f'/api/v2/kms/keys/{kid}/versions/1/public-key?format=spki-pem',token=credential)['public_key_pem']
 (root/'public.pem').write_text(pub);(root/'sig').write_bytes(bytes.fromhex(signed['signature_hex']));(root/'message').write_bytes(message)
 if digest:
  command=[openssl,'dgst','-'+digest,'-verify',str(root/'public.pem'),'-signature',str(root/'sig')]
  if kind=='RsaPss3072Sha256':command += ['-sigopt','rsa_padding_mode:pss','-sigopt','rsa_pss_saltlen:32','-sigopt','rsa_mgf1_md:sha256']
  command += [str(root/'message')]
 else:command=[openssl,'pkeyutl','-verify','-rawin','-pubin','-inkey',str(root/'public.pem'),'-sigfile',str(root/'sig'),'-in',str(root/'message')]
 subprocess.run(command,check=True,capture_output=True,timeout=120)
 (root/'message').write_bytes(b'changed');assert subprocess.run(command,capture_output=True,timeout=120).returncode!=0
 return 'independent-openssl-valid-and-changed-message-rejected'

def run(api,cli,root,openssl='openssl',include_slh=False):
 root.mkdir(mode=0o700);data=root/'data';master=secrets.token_bytes(32);admin=secrets.token_hex(32)
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='file',CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='10000')
 for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
  (root/name).mkdir();env[var]=str(root/name)
 subprocess.run([cli,'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
 http=[];results=[];status_polls=[];profiles=PROFILES+((SLH,) if include_slh else ())
 def call(method,path,body=None,token=None,operation=None,codes=(200,)):
  code,value=request(port,method,path,admin if token is None else token,body,operation,timeout=120)
  http.append(dict(method=method,path=path,status=code));assert code in codes,(http[-1],value,codes)
  return value
 def create(kind,parent=None):
  b=dict(name='parent',key_type=kind)
  if parent:b['parent_id']=parent
  kid=call('POST','/api/keys',b,codes=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
 def ledger():
  p=data/'resource-collections.json';return json.loads(p.read_text()).get('creations',{}) if p.exists() else {}
 def index(op):return hashlib.sha256(b'citadel-native-dek-create-v1'+len(principal).to_bytes(8,'big')+principal.encode()+len(op).to_bytes(8,'big')+op.encode()).hexdigest()
 def entry(op):return ledger().get(index(op))
 def fingerprint(kid):return hashlib.sha256(json.dumps(json.loads((data/'keys'/f'{kid}.json').read_text())['versions'],sort_keys=True).encode()).hexdigest()
 def status(op,token=None,codes=(200,)):
  # Creation status intentionally fails closed while a healthy audit append owns
  # the chain lock. /health readiness does not promise that lock is idle.
  # Retry only the documented audit-unavailable response; never restart or repair
  # between attempts, so a latched append failure still fails this control.
  attempts=[];deadline=time.monotonic()+5
  while True:
   value=call('GET','/api/v2/kms/key-creation-operations/'+op,token=manager if token is None else token,codes=codes+((503,) if codes==(200,) else ()))
   code=http[-1]['status'];attempts.append(code)
   if code==503:print(json.dumps(dict(control='creation-status-availability',operation=op,attempt=len(attempts),status=code,response=value)),flush=True)
   if code!=503:
    status_polls.append(dict(operation=op,attempts=attempts));return value
   assert value.get('error')=='audit persistence busy; retry status polling',(op,attempts,value)
   if time.monotonic()>=deadline:raise AssertionError(('audit did not recover without restart',op,attempts,value))
   time.sleep(.05)
 def functional(kid,kind,digest):
  call('POST',f'/api/keys/{kid}/activate',{})
  message=b'G13 recovered native signing\x00\xff';path,body=signing_input(kid,kind,message,digest)
  signed=call('POST',path,body,manager);assert signed['key_id']==kid and signed['key_version']==1
  return verify_signature(call,root,openssl,kid,kind,digest,message,signed,manager)
 with server_process(api,data,env) as (port,_):
  domain=create('Domain',create('Root'));parent=create('KeyEncrypting',domain)
  identity=call('POST','/api/auth/keys',dict(name='creator',scopes=['manage','read','sign'],allowed_domains=[domain]),codes=(201,));manager=identity['api_key'];principal=identity['key_id']
  reader=call('POST','/api/auth/keys',dict(name='reader',scopes=['read'],allowed_domains=[domain]),codes=(201,))['api_key']
  other_domain=create('Domain',create('Root'));outsider=call('POST','/api/auth/keys',dict(name='outsider',scopes=['manage'],allowed_domains=[other_domain]),codes=(201,))['api_key']
  if not include_slh:
   before=len(ledger());call('POST','/api/keys',dict(name='disabled SLH',key_type='SlhDsaSha2128s',parent_id=parent),manager,'disabled-slh',codes=(400,));assert len(ledger())==before
  for kind,tag,digest in profiles:
   body=dict(name='resume-'+tag,key_type=kind,parent_id=parent);op='parallel-'+tag;before=len(ledger())
   for invalid in [dict(body,record_suite='x25519-mlkem768'),dict(body,algorithm='hmac-sha256'),dict(body,policy_id='unregistered-signing-policy')]:call('POST','/api/keys',invalid,manager,'invalid-'+tag,codes=(400,))
   call('POST','/api/keys',body,reader,'denied-'+tag,codes=(403,));call('POST','/api/keys',body,outsider,'denied-'+tag,codes=(403,));assert len(ledger())==before
   count=len(list((data/'keys').glob('*.json')))
   with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:responses=list(pool.map(lambda _:request(port,'POST','/api/keys',manager,body,op,timeout=120),range(4)))
   assert all(c==201 for c,_ in responses);ids={v['key_id'] for _,v in responses};assert len(ids)==1
   kid=ids.pop();material=fingerprint(kid);assert len(list((data/'keys').glob('*.json')))==count+1
   assert status(op)['result']=={'key_id':kid}
   status(op,outsider,(404,));status(op,reader,(403,))
   alternative='Ed25519' if kind!='Ed25519' else 'EcdsaP256'
   call('POST','/api/keys',dict(body,key_type=alternative),manager,op,codes=(409,))
   assert call('POST','/api/keys',body,manager,op,codes=(201,))['key_id']==kid and fingerprint(kid)==material
   verified=functional(kid,kind,digest)
   # Caller discards a completed response; durable status and POST recover its identity.
   lostop='lost-'+tag;connection=send_without_read(port,manager,body,lostop)
   try:
    end=time.monotonic()+120
    while time.monotonic()<end:
     lost=entry(lostop)
     if lost and lost['ready']:break
     time.sleep(.02)
    else:raise AssertionError('lost-response operation did not finish')
   finally:connection.close()
   losthash=fingerprint(lost['key_id']);assert status(lostop)['result']=={'key_id':lost['key_id']}
   results.append(dict(profile=kind,parallel_single_identity=kid,material_sha256=material,verification=verified,lost_operation=lostop,lost_key_id=lost['key_id'],lost_material_sha256=losthash))
 # Hard cuts for each profile: block the required post-material audit append, observe exact bytes, kill, repair.
 for kind,tag,digest in profiles:
  body=dict(name='cut-'+tag,key_type=kind,parent_id=parent);op='cut-'+tag;cut=None
  expiration_before=expiration_runs(data)
  with server_process(api,data,env) as (port,process):
   startup_expiration=wait_for_startup_expiration(data,expiration_before,process)
   call('GET','/api/keys/'+parent,token=manager)
   audit=data/'citadel-audit.jsonl';saved=root/'pre-cut-audit';audit.rename(saved);os.mkfifo(audit,0o600);connection=None
   try:
    connection=send_without_read(port,manager,body,op);end=time.monotonic()+120
    while time.monotonic()<end and process.poll() is None:
     pending=entry(op)
     if pending and (data/'keys'/f"{pending['key_id']}.json").exists():
      blocked=[]
      for task in (Path('/proc')/str(process.pid)/'task').iterdir():
       try:
        if (task/'wchan').read_text().strip()=='wait_for_partner':blocked.append(task.name)
       except FileNotFoundError:pass
      if blocked:cut=dict(key_id=pending['key_id'],ready=pending['ready'],material_sha256=fingerprint(pending['key_id']),blocked_threads=blocked);break
     time.sleep(.01)
    if cut:cut['startup_expiration']=startup_expiration
    assert cut and not cut['ready'],'control missed post-material/pre-publication boundary'
    blocked_code,blocked_value=request(port,'GET','/api/v2/kms/key-creation-operations/'+op,manager,timeout=1)
    assert blocked_code==503 and blocked_value.get('error')=='audit persistence busy; retry status polling',(blocked_code,blocked_value)
    cut['blocked_status']={'status':blocked_code,'response':blocked_value}
   finally:
    if connection:connection.close()
    process.kill();process.wait(timeout=10)
    if audit.is_fifo():audit.unlink()
    saved.rename(audit)
  with server_process(api,data,env) as (port,_):
   catalog_before_status=(data/'resource-collections.json').read_bytes()
   reserved=status(op);assert reserved['status']=='reserved' and reserved['result'] is None
   assert (data/'resource-collections.json').read_bytes()==catalog_before_status,'status polling changed durable reservation'
   assert fingerprint(cut['key_id'])==cut['material_sha256'],'status polling changed retained key material'
   assert call('POST','/api/keys',body,manager,op,codes=(201,))['key_id']==cut['key_id']
   assert fingerprint(cut['key_id'])==cut['material_sha256']
   assert status(op)['result']=={'key_id':cut['key_id']}
   verified=functional(cut['key_id'],kind,digest)
   call('POST',f"/api/keys/{cut['key_id']}/revoke",{'reason':'withdrawal control'})
   call('POST','/api/keys',body,manager,op,codes=(409,))
   results.append(dict(profile=kind,hard_cut=cut,resumed_same_material=True,verification=verified,withdrawn_retry_denied=True))
 with server_process(api,data,env) as (port,_):
  for result in [x for x in results if 'lost_operation' in x]:
   assert status(result['lost_operation'])['result']=={'key_id':result['lost_key_id']}
   assert fingerprint(result['lost_key_id'])==result['lost_material_sha256']
  call('DELETE','/api/auth/keys/'+principal)
  for _,tag,_ in profiles:status('parallel-'+tag,manager,(401,))
 return dict(result='PASS',profiles=[p[0] for p in profiles],observations=results,http=http,status_polls=status_polls,
             limits='Single native software writer; real process cuts and restart, no fresh-VM backup restore or independent-host claim. SLH requires the opted-in binary and pinned independent CIRCL verifier.')

if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('api');parser.add_argument('cli');parser.add_argument('receipt');parser.add_argument('--openssl',default='openssl');parser.add_argument('--include-slh',action='store_true');args=parser.parse_args()
 if not __debug__:raise RuntimeError('assertions required')
 os.umask(0o077)
 with tempfile.TemporaryDirectory(prefix='citadel-signing-provision-') as folder:result=run(args.api,args.cli,Path(folder)/'state',args.openssl,args.include_slh)
 Path(args.receipt).write_text(json.dumps(result,indent=2)+'\n')
