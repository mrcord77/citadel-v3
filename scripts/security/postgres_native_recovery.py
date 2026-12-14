"""Actual shared native record admission and lifecycle against disposable PostgreSQL.

Uses synthetic keys and the probe's public test master. No HTTP/native migration,
HSM, FIPS, distributed database failover or physical power-loss claim is made.
"""
import argparse,hashlib,json,os,secrets,socket,subprocess,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from postgres_credential_services import DockerPostgres


def run(probe,output):
 output.mkdir(parents=True);checks=[];password=secrets.token_hex(24);name='citadel-native-'+secrets.token_hex(5)
 service=DockerPostgres(name,password)
 report={'result':'FAIL','probe_sha256':hashlib.sha256(probe.read_bytes()).hexdigest(),'checks':checks,'scope':'Library-only native admission, independent OS processes, one local PostgreSQL primary; no HTTP selection or native migration'}
 def check(label,value):
  checks.append({'check':label,'passed':bool(value)})
  assert value,label
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 def invoke(action,*args):
  result=subprocess.run([str(probe),action,str(output),*map(str,args)],env=env,capture_output=True,timeout=30)
  item={'action':action,'arguments':list(args),'exit':result.returncode,'stdout':result.stdout.decode(errors='replace'),'stderr':result.stderr.decode(errors='replace').replace(password,'[password]')}
  report.setdefault('probes',[]).append(item)
  check('probe '+action+' completes',result.returncode==0)
  return json.loads(result.stdout)
 def dump(label):
  raw=service.dump();(output/(label+'.sql')).write_bytes(raw);return raw
 try:
  report['database_image']=service.provenance()
  with socket.socket() as listener:listener.bind(('127.0.0.1',0));port=listener.getsockname()[1]
  service.start(port);deadline=time.monotonic()+30
  while not service.ready():assert time.monotonic()<deadline;time.sleep(.1)
  env.update(CITADEL_ENV='production',CITADEL_REPLAY_STORE='postgres',CITADEL_POSTGRES_URL=f'host=127.0.0.1 port={port} user=postgres password={password} dbname=postgres',CITADEL_POSTGRES_REPLAY_NAMESPACE=name)
  for sub,var in [('journal','CITADEL_REVOCATION_DIR'),('retained-denial','CITADEL_CHECKPOINT_DIR')]:
   path=output/sub;path.mkdir(mode=0o700);env[var]=str(path.resolve())
  floor=output/'retained-native';floor.mkdir(mode=0o700);env['CITADEL_POSTGRES_NATIVE_CHECKPOINT']=str((floor/'floor.json').resolve())
  check('real hierarchy, shared reads and exact stored records',invoke('init')['result']=='PASS')
  service.sql("CREATE ROLE native_runtime LOGIN PASSWORD '"+password+"'; GRANT USAGE ON SCHEMA citadel_state TO native_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA citadel_state TO native_runtime; GRANT UPDATE(revision,payload) ON citadel_state.native_key_authorities TO native_runtime")
  env['CITADEL_POSTGRES_URL']=env['CITADEL_POSTGRES_URL'].replace('user=postgres','user=native_runtime')
  check('runtime cannot change native enrollment',service.sql("SELECT has_column_privilege('native_runtime','citadel_state.native_key_authorities','canary','UPDATE')")=='f')
  check('actual wrong master refused',invoke('wrong-master')['result']=='DENIED')
  check('unconditional existing-record put refused',invoke('unconditional-refused')['result']=='DENIED')
  check('plaintext record refused',invoke('plaintext-refused')['result']=='DENIED')
  # Each worker is a separate OS process with its own Keystore and enforcer.
  with ThreadPoolExecutor(max_workers=2) as workers:rotations=list(workers.map(lambda _:invoke('rotate','0'),range(2)))
  check('exactly one revision-bound rotation wins',sorted(x['result'] for x in rotations)==['COMMITTED','CONFLICT'])
  check('only successful rotation emits its audit event',sum(x['audit_rotations'] for x in rotations)==1)
  read=invoke('read');check('historical original decrypts across processes after rotation',read['exact'] and read['versions']==2)
  invoke('prepare-cas')
  with ThreadPoolExecutor(max_workers=2) as workers:cas=list(workers.map(lambda label:invoke('commit-cas',label),['first','second']))
  check('exactly one observed-record CAS wins',sorted(x['result'] for x in cas)==['COMMITTED','CONFLICT'])
  for _ in range(3):check('fresh process preserves complete canonical tagged record',invoke('control')['exact'])
  stale=dump('before-withdrawal')
  check('native withdrawal committed',invoke('revoke')['result']=='COMMITTED')
  check('new independent process denies withdrawn key',invoke('denied')['result']=='DENIED')
  check('unrelated original record remains exact',invoke('control')['exact'])
  current=dump('after-withdrawal')
  service.sql('DROP SCHEMA citadel_state CASCADE;');service.restore(stale)
  check('complete stale DB cannot roll back native withdrawal',invoke('unavailable')['result']=='DENIED')
  service.sql('DROP SCHEMA citadel_state CASCADE;');service.restore(current)
  check('correct retained DB recovers original control ciphertext',invoke('control')['exact'])
  check('correct retained DB preserves withdrawn-key denial',invoke('denied')['result']=='DENIED')
  original=service.sql("SELECT encode(payload,'hex') FROM citadel_state.native_key_authorities")
  altered=json.loads(bytes.fromhex(original));next(iter(altered.values()))['name']='same-generation-substitution'
  service.sql("UPDATE citadel_state.native_key_authorities SET payload=decode('"+json.dumps(altered).encode().hex()+"','hex')")
  check('same-generation native replacement refused',invoke('unavailable')['result']=='DENIED')
  service.sql("UPDATE citadel_state.native_key_authorities SET payload=decode('"+original+"','hex')")
  check('exact restored native payload recovers original',invoke('control')['exact'])
  checkpoint=Path(env['CITADEL_POSTGRES_NATIVE_CHECKPOINT']);held=checkpoint.with_suffix('.held');checkpoint.rename(held)
  try:check('missing native floor refuses',invoke('unavailable')['result']=='DENIED')
  finally:held.rename(checkpoint)
  check('retained native floor returns to service',invoke('control')['exact'])
  service.pause()
  try:check('database outage refuses native authority',invoke('unavailable')['result']=='DENIED')
  finally:service.resume()
  check('same ciphertext succeeds after outage recovery',invoke('control')['exact'])
  report['result']='PASS'
 except Exception as error:report['error']=str(error).replace(password,'[password]');raise
 finally:
  report['database_removed']=service.close()
  (output/'report.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--probe',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
 args=parser.parse_args();run(args.probe.resolve(),args.output.resolve())