"""External OpenSSL sender -> native RSA OAEP API, including retained-state restore."""
import hashlib,hmac,json,os,secrets,subprocess,sys,tempfile,time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request,urlopen
from replica_revocation import server

def request(port,method,path,token,body):
 req=Request(f'http://127.0.0.1:{port}{path}',method=method,headers={'Authorization':f'Bearer {token}','Content-Type':'application/json'},data=None if body is None else json.dumps(body).encode())
 try: response=urlopen(req,timeout=120)
 except HTTPError as e: response=e
 with response: return response.status,json.loads(response.read() or b'null')

def exercise(api,cli,root):
 master,admin=secrets.token_bytes(32),secrets.token_hex(32)
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='file',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_RATE_LIMIT_RPS='500',CITADEL_RATE_LIMIT_BURST='500')
 for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
  (root/name).mkdir();env[var]=str(root/name)
 data=root/'data'
 def offline(directory,*args): subprocess.run([cli,*args],env=dict(env,CITADEL_DATA_DIR=str(directory)),capture_output=True,check=True)
 offline(data,'backup','init-revocations')
 with server(api,data,env): pass
 credentials=root/'retained-credentials.json';(data/'api-keys.json').rename(credentials);env['CITADEL_API_KEYS_PATH']=str(credentials)
 checks=[];public_samples=[];plaintext_samples=[];sender_samples=[];timings=[]
 def call(method,path,body=None,token=admin,expected=(200,)):
  start=time.monotonic();code,result=request(port,method,path,token,body);timings.append({'path':path,'seconds':time.monotonic()-start,'status':code})
  assert code in expected,(method,path,expected,code,result)
  if code>=400 and isinstance(result,dict): assert 'plaintext_hex' not in result
  checks.append([method,path,code]);return result
 def key(kind,parent=None):
  body={'name':'external-rsa','key_type':kind}
  if parent: body['parent_id']=parent
  kid=call('POST','/api/keys',body,expected=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
 def credential(scope,domain): return call('POST','/api/auth/keys',{'name':scope,'scopes':[scope],'allowed_domains':[domain]},expected=(201,))
 def public(kid,version):
  endpoint=f'/api/v2/kms/keys/{kid}/versions/{version}/public-key'
  der=call('GET',endpoint,token=reader);pem=call('GET',endpoint+'?format=spki-pem',token=reader)
  assert der==call('GET',endpoint+'?format=spki-der',token=reader)
  call('GET',endpoint+'?format=raw',token=reader,expected=(400,))
  for sample,payload in [(der,bytes.fromhex(der['public_key_hex'])),(pem,pem['public_key_pem'].encode())]:
   assert sample['algorithm']=='rsa-decrypt-oaep-3072-sha256' and sample['purpose']=='asymmetric-decrypt'
   assert sample['public_key_bytes']==len(payload)
   assert sample['sha256']==hashlib.sha256(payload).hexdigest();public_samples.append(sample)
  path=root/f'public-{version}.pem';path.write_text(pem['public_key_pem'])
  parsed=subprocess.check_output(['openssl','pkey','-pubin','-in',str(path),'-outform','DER']);assert parsed==bytes.fromhex(der['public_key_hex'])
  text=subprocess.check_output(['openssl','pkey','-pubin','-in',str(path),'-text','-noout'],text=True)
  assert '3072 bit' in text and '65537' in text
  sender_samples.append({'version':version,'inspection':text})
  return path,der,pem
 def encrypt(path,message,md='sha256',mgf='sha256',label=None):
  (root/'message').write_bytes(message)
  cmd=['openssl','pkeyutl','-encrypt','-pubin','-inkey',str(path),'-in',str(root/'message'),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:'+md,'-pkeyopt','rsa_mgf1_md:'+mgf]
  if label: cmd+=['-pkeyopt','rsa_oaep_label:'+label]
  result=subprocess.run(cmd,capture_output=True)
  sender_samples.append({'version_path':path.name,'message_hex':message.hex(),'digest':md,'mgf_digest':mgf,'label_hex':label or '', 'status':result.returncode,'ciphertext_hex':result.stdout.hex(),'stderr':result.stderr.decode(errors='replace')})
  return result
 def decrypt(kid,version,ciphertext,token=None,expected=(200,)):
  return call('POST',f'/api/v2/kms/keys/{kid}/asymmetric-decrypt',{'key_version':version,'ciphertext_hex':ciphertext.hex()},decryptor if token is None else token,expected)
 message=b'health-record\x00\xff external sender'
 with server(api,data,env) as port:
  domain=key('Domain',key('Root'));kek=key('KeyEncrypting',domain)
  decrypt_info=credential('asymmetric-decrypt',domain);decryptor=decrypt_info['api_key']
  reader=credential('read',domain)['api_key'];legacy=credential('encrypt',domain)['api_key'];signer=credential('sign',domain)['api_key']
  outsider=credential('asymmetric-decrypt',key('Domain',key('Root')))['api_key']
  kid=key('rsa-decrypt-oaep-3072-sha256',kek)
  catalog=call('GET','/api/v2/kms/algorithms',token=reader);algorithm=next(x for x in catalog['algorithms'] if x['id']=='rsa-decrypt-oaep-3072-sha256')
  assert algorithm['max_plaintext_bytes']==318 and algorithm['ciphertext_bytes']==384
  versions=[]
  for version in (1,2):
   if version==2: call('POST',f'/api/keys/{kid}/rotate',{})
   path,der,pem=public(kid,version);stored=[]
   for value in [b'',message,bytes(range(256))+bytes(range(62))]:
    enc=encrypt(path,value);assert enc.returncode==0,enc.stderr;assert len(enc.stdout)==384
    result=decrypt(kid,version,enc.stdout);assert bytes.fromhex(result['plaintext_hex'])==value
    plaintext_samples.append(result);stored.append((value,enc.stdout))
   assert encrypt(path,b'x'*319).returncode!=0
   versions.append((der,pem,stored))
  assert versions[0][0]['public_key_hex']!=versions[1][0]['public_key_hex']
  # OAEP reuse is permitted, fresh execution authorizations are minted per request.
  cipher=versions[0][2][1][1];assert bytes.fromhex(decrypt(kid,1,cipher)['plaintext_hex'])==message
  failure={'error':'operation failed'}
  for version,bad in [(2,cipher),(1,cipher[:-1]+bytes([cipher[-1]^1])),(1,b'\0'*384),(1,b'\0'*383),(0,cipher),(99,cipher)]: assert decrypt(kid,version,bad,expected=(400,))==failure
  for md,mgf,label in [('sha1','sha1',None),('sha256','sha1',None),('sha256','sha256','01')]:
   enc=encrypt(root/'public-2.pem',message,md,mgf,label);assert enc.returncode==0;assert decrypt(kid,2,enc.stdout,expected=(400,))==failure
  for token in [reader,legacy,signer]: decrypt(kid,1,cipher,token,(403,))
  decrypt(kid,1,cipher,outsider,(400,403,404));decrypt(kid,1,cipher,'invalid',(401,))
  call('GET',f'/api/v2/kms/keys/{kid}/versions/1/public-key',token=decryptor,expected=(403,))
  for malformed in ['ABCDEF0123456789abcdef0123456789ab','short','..']:
   call('POST',f'/api/v2/kms/keys/{malformed}/asymmetric-decrypt',{'key_version':1,'ciphertext_hex':cipher.hex()},decryptor,(400,404))
  for bad in [{'key_version':1,'ciphertext_hex':'zz'*384},{'key_version':1,'ciphertext_hex':cipher.hex(),'label':'x'}]:
   assert call('POST',f'/api/v2/kms/keys/{kid}/asymmetric-decrypt',bad,decryptor,(400,))==failure
  other=key('DataEncrypting',kek);decrypt(other,1,cipher,expected=(400,))
  state=f'/api/v2/kms/keys/{kid}/versions/1/state'
  call('POST',state,{'disabled':True,'expected_revision':1});decrypt(kid,1,cipher,expected=(400,))
  call('POST',state,{'disabled':False,'expected_revision':2});assert bytes.fromhex(decrypt(kid,1,cipher)['plaintext_hex'])==message
 with server(api,data,env) as port: assert bytes.fromhex(decrypt(kid,1,cipher)['plaintext_hex'])==message
 archive=root/'backup.ctdlbak';offline(data,'backup','create',str(archive));offline(data,'backup','verify',str(archive))
 restored=root/'restored';offline(restored,'backup','restore',str(archive))
 with server(api,restored,env) as port:
  for version,(der,pem,stored) in enumerate(versions,1):
   _,new_der,new_pem=public(kid,version);assert new_der==der and new_pem==pem
   for value,ct in stored: assert bytes.fromhex(decrypt(kid,version,ct)['plaintext_hex'])==value
  # A new outside sender encrypts to the restored historical public key.
  enc=encrypt(root/'public-1.pem',b'new message after restore');assert enc.returncode==0
  assert bytes.fromhex(decrypt(kid,1,enc.stdout)['plaintext_hex'])==b'new message after restore'
  call('DELETE','/api/auth/keys/'+decrypt_info['key_id']);decrypt(kid,1,cipher,decryptor,(401,))
  call('POST',f'/api/keys/{kid}/revoke',{'reason':'qualification'});decrypt(kid,1,cipher,admin,(400,403))
 stale=root/'stale';offline(stale,'backup','restore',str(archive))
 with server(api,stale,env) as port:
  decrypt(kid,1,cipher,decryptor,(401,));decrypt(kid,1,cipher,admin,(400,403))
 return dict(result='PASS',checks=len(checks),http=checks,public_samples=public_samples,plaintext_samples=plaintext_samples,external_sender=sender_samples,timings=timings,api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(),cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),openssl=subprocess.check_output(['openssl','version'],text=True).strip(),scope='RSA3072 OAEP SHA256/MGF1SHA256 empty label software only. Conditional credentials fail closed as unsupported on this endpoint. No other RSA sizes/digests, FIPS or hardware profile qualified.')
if __name__=='__main__':
 if not __debug__: raise RuntimeError('requires assertions')
 with tempfile.TemporaryDirectory() as directory: result=exercise(str(Path(sys.argv[1]).resolve()),str(Path(sys.argv[2]).resolve()),Path(directory))
 Path(sys.argv[3]).write_text(json.dumps(result,indent=2)+'\n')
