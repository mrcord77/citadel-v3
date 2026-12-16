"""OpenSSL 3 provider client against disposable Citadel keys."""
import argparse, hashlib, json, os, secrets, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'scripts/security'))
from location_admission import environment
from replica_revocation import server, request

p=argparse.ArgumentParser()
for name in ('api','cli','module','provider','output'):p.add_argument(name,type=Path)
a=p.parse_args()
if not __debug__:raise RuntimeError("Assertions must be enabled")
a.output.mkdir(parents=True,exist_ok=False)
results=[]
with tempfile.TemporaryDirectory() as temp:
 root=Path(temp); admin=secrets.token_hex(32); env=environment(root,secrets.token_hex(32),admin); data=root/'data'
 subprocess.run([a.cli,'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(data)),check=True,capture_output=True)
 with server(a.api,data,env) as port:
  def post(route,body,code=200):
   status,value=request(port,'POST',route,admin,body)
   assert status==code,(route,status)
   return value
  def key(kind,parent=None):
   body=dict(name='openssl interoperability',key_type=kind)
   if parent:body['parent_id']=parent
   value=post('/api/keys',body,201)['key_id'];post('/api/keys/'+value+'/activate',{});return value
  domain=key('Domain',key('Root')); parent=key('KeyEncrypting',domain); ed=key('ec-sign-ed25519',parent); rsa=key('rsa-decrypt-oaep-3072-sha256',parent); pq=key('Signing',parent)
  token=post('/api/auth/keys',dict(name='openssl',allowed_domains=[domain],scopes=['read','sign','asymmetric-decrypt']),201)['api_key']
  pin=root/'pin';pin.write_text(token+'\n');pin.chmod(0o600)
  conf=root/'openssl.cnf'
  conf.write_text('openssl_conf = init\n[init]\nproviders = providers\n[providers]\ndefault = default_sect\npkcs11 = pkcs11_sect\n[default_sect]\nactivate = 1\n[pkcs11_sect]\nmodule = '+str(a.provider.resolve())+'\nactivate = 1\npkcs11-module-path = '+str(a.module.resolve())+'\npkcs11-module-token-pin = '+token+'\npkcs11-module-login-behavior = always\npkcs11-module-cache-keys = false\npkcs11-module-quirks = no-operation-state\n')
  (a.output/'config.txt').write_text(conf.read_text().replace(token,'REDACTED_DISPOSABLE_PIN'))
  e=dict(os.environ,OPENSSL_CONF=str(conf),CITADEL_TOKEN_PORT=str(port),CITADEL_TOKEN_ED25519=ed,CITADEL_TOKEN_RSA=rsa,CITADEL_TOKEN_MLDSA65=pq,PKCS11_PROVIDER_DEBUG="file:"+str(a.output.resolve()/"trace.log")+",level:2")
  def run(name,args,allowed=(0,)):
   try:
    result=subprocess.run(['openssl']+args,env=e,capture_output=True,timeout=12)
   except subprocess.TimeoutExpired as failure:
    result=subprocess.CompletedProcess(['openssl']+args,124,failure.stdout or b'',failure.stderr or b'')
   (a.output/(name+'.stdout')).write_bytes(result.stdout);(a.output/(name+'.stderr')).write_bytes(result.stderr)
   results.append(dict(name=name,returncode=result.returncode,expected=list(allowed)))
   return result
  run('providers',['list','-providers'])
  msg=root/'message';msg.write_bytes(b'Citadel invoice 791\0USD\xff')
  sig=root/'signature'
  signed=run('sign',['pkeyutl','-sign','-rawin','-inkey','pkcs11:token=Citadel;id=%01;type=private','-in',str(msg),'-out',str(sig)])
  if signed.returncode==0:
   from cryptography.hazmat.primitives import serialization
   status,pub=request(port,'GET',f'/api/v2/kms/keys/{ed}/versions/1/public-key?format=spki-pem',admin)
   serialization.load_pem_public_key(pub['public_key_pem'].encode()).verify(sig.read_bytes(),msg.read_bytes())
   results.append(dict(name='independent Python verification',returncode=0,expected=[0]))
   edpub=root/'ed.pem';edpub.write_text(pub['public_key_pem'])
   run('verify',['pkeyutl','-verify','-rawin','-pubin','-inkey',str(edpub),'-in',str(msg),'-sigfile',str(sig)])
   bad=root/'altered';bad.write_bytes(msg.read_bytes()+b' changed')
   run('altered-message',['pkeyutl','-verify','-rawin','-pubin','-inkey',str(edpub),'-in',str(bad),'-sigfile',str(sig)],(1,))
   status,rpub=request(port,'GET',f'/api/v2/kms/keys/{rsa}/versions/1/public-key?format=spki-pem',admin)
   assert status==200
   rpem=root/'rsa.pem';rpem.write_text(rpub['public_key_pem'])
   sealed=root/'sealed';opened=root/'opened'
   options=['-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256','-pkeyopt','rsa_mgf1_md:sha256']
   run('rsa-encrypt',['pkeyutl','-encrypt','-pubin','-inkey',str(rpem),'-in',str(msg),'-out',str(sealed)]+options)
   decrypted=run('rsa-decrypt',['pkeyutl','-decrypt','-inkey','pkcs11:token=Citadel;id=%02;type=private','-in',str(sealed),'-out',str(opened)]+options)
   if decrypted.returncode==0:
    assert opened.read_bytes()==msg.read_bytes()
    results.append(dict(name='exact binary invoice recovery',returncode=0,expected=[0]))
   def simultaneous(index):
    target=root/f'concurrent-{index}'
    outcome=run(f'concurrent-{index}',['pkeyutl','-sign','-rawin','-inkey','pkcs11:token=Citadel;id=%01;type=private','-in',str(msg),'-out',str(target)])
    if outcome.returncode==0:serialization.load_pem_public_key(pub['public_key_pem'].encode()).verify(target.read_bytes(),msg.read_bytes())
   with ThreadPoolExecutor(4) as pool:list(pool.map(simultaneous,range(8)))
   pqsig=root/'pq-signature'
   pqsign=run('mldsa65-sign',['pkeyutl','-sign','-rawin','-inkey','pkcs11:token=Citadel;id=%03;type=private','-in',str(msg),'-out',str(pqsig)])
   if pqsign.returncode==0:
    status,pqpub=request(port,'GET',f'/api/v2/kms/keys/{pq}/versions/1/public-key?format=spki-der',admin)
    assert status==200
    pqder=root/'pq.der';pqder.write_bytes(bytes.fromhex(pqpub['public_key_hex']))
    run('mldsa65-verify',['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(pqder),'-in',str(msg),'-sigfile',str(pqsig)])
    run('mldsa65-altered',['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(pqder),'-in',str(bad),'-sigfile',str(pqsig)],(1,))
   post(f'/api/keys/{ed}/revoke',dict(reason='interoperability control'))
   revoked=root/'revoked'
   denied=run('revoked-sign',['pkeyutl','-sign','-rawin','-inkey','pkcs11:token=Citadel;id=%01;type=private','-in',str(msg),'-out',str(revoked)],(1,))
   assert not revoked.exists() or not revoked.read_bytes()
  for evidence in a.output.glob('*'):
   if evidence.is_file():
    content=evidence.read_bytes()
    if token.encode() in content:evidence.write_bytes(content.replace(token.encode(),b'REDACTED_DISPOSABLE_PIN'))
 receipt=dict(result='PASS' if all(x['returncode'] in x['expected'] for x in results) else 'FAIL',checks=results,sha256={str(x.name):hashlib.sha256(x.read_bytes()).hexdigest() for x in (a.api,a.cli,a.module,a.provider)},openssl=subprocess.check_output(['openssl','version'],text=True).strip())
 (a.output/'receipt.json').write_text(json.dumps(receipt,indent=2))
 print(json.dumps(receipt,indent=2))
 sys.exit(receipt['result']!='PASS')
