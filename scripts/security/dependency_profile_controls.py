import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
parser=argparse.ArgumentParser(description='Qualify prepared dependency profiles and the actual software service. Uses nonsecret disposable test data; requires OpenSSL.')
parser.add_argument('--evidence',type=Path,required=True)
parser.add_argument('--git-dir',type=Path,required=True)
parser.add_argument('--target',type=Path,required=True)
args=parser.parse_args()
E=args.evidence.resolve()
P=Path(__file__).resolve().parents[1]/'dependency_profiles.py'
A=E/'software-a';B=E/'software-b';H=E/'historical'
sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
checks=[]
def run(name,args,expected=0):
 r=subprocess.run(args,capture_output=True,text=True)
 (E/(name+'.stdout')).write_text(r.stdout);(E/(name+'.stderr')).write_text(r.stderr)
 assert (r.returncode==0)==(expected==0),(name,r.returncode,r.stderr)
 checks.append({'check':name,'exit':r.returncode,'expected_success':expected==0})
 return r
D=sha(A/'profile-receipt.json')
assert (A/'profile-receipt.json').read_bytes()==(B/'profile-receipt.json').read_bytes()
checks.append({'check':'independent-export-identical-receipts','result':'PASS'})
for name in ['Cargo.lock','citadel-envelope/Cargo.toml','citadel-keystore/Cargo.toml']:
 original=subprocess.check_output(['git','--git-dir',str(args.git_dir),'show','6a37c29:'+name])
 assert (H/name).read_bytes()==original
checks.append({'check':'historical-source-and-lock-exact','result':'PASS'})
run('valid-profile',[sys.executable,str(P),'verify','--source',str(A),'--receipt-sha256',D])
run('wrong-receipt',[sys.executable,str(P),'verify','--source',str(A),'--receipt-sha256','0'*64],1)
for name,relative in [('lock-tamper','Cargo.lock'),('source-tamper','citadel-api/src/main.rs'),('mlkem-pin-tamper','citadel-envelope/Cargo.toml')]:
 path=A/relative;old=path.read_bytes()
 try:
  path.write_bytes(old.replace(b'=0.3.3',b'=0.3.4',1) if name=='mlkem-pin-tamper' else old+b'\n# deliberate local verification control\n')
  run(name,[sys.executable,str(P),'verify','--source',str(A),'--receipt-sha256',D],1)
 finally:path.write_bytes(old)
extra=A/'unregistered-source.txt'
try:
 extra.write_text('extra file control')
 run('extra-file',[sys.executable,str(P),'verify','--source',str(A),'--receipt-sha256',D],1)
finally:extra.unlink()
for name,path,flags in [('software-graph',A,[]),('historical-fips-graph',H,['--features','fips'])]:
 r=run(name,['cargo','tree','--locked','--offline','--manifest-path',str(path/'Cargo.toml'),'-p','citadel-api','-i','aws-lc-rs']+flags)
 expected='1.17.4' if path==A else '1.17.1';assert 'aws-lc-rs v'+expected in r.stdout
 r=run(name+'-backend',['cargo','tree','--locked','--offline','--manifest-path',str(path/'Cargo.toml'),'-p','citadel-api']+flags)
 assert ('aws-lc-sys v0.45.0' in r.stdout) if path==A else ('aws-lc-fips-sys v0.13.11' in r.stdout)
 assert ('aws-lc-fips-sys' not in r.stdout) if path==A else True
run('unknown-features-refused',[sys.executable,str(P),'build','--source',str(A),'--receipt-sha256',D,'--target',str(args.target),'--output',str(E/'should-not-build'),'--features','fips'],1)
run('rsa-tests',['cargo','test','--locked','--offline','--manifest-path',str(A/'Cargo.toml'),'--target-dir',str(args.target),'-j','2','-p','citadel-keystore','rsa_','--','--nocapture'])
sys.path.insert(0,str(A/'scripts/security'))
import rsa_oaep
root=E/'rsa-api-data';root.mkdir()
result=rsa_oaep.exercise(str(E/'build/citadel-api'),str(E/'build/citadel'),root)
(E/'rsa-api.json').write_text(json.dumps(result,indent=2)+'\n');assert result['result']=='PASS'
checks.append({'check':'independent-openssl-api-restore-rotation-denial','checks':result['checks'],'result':'PASS'})
receipt={'result':'PASS','source_revision':json.loads((A/'profile-receipt.json').read_text())['source_revision'],'prepared_receipt_sha256':D,'historical_receipt_sha256':sha(H/'profile-receipt.json'),'checks':checks,'certification_claim':False,'fresh_historical_fips_execution':False}
(E/'qualification.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt))