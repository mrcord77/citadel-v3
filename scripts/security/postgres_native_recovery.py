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
  lease=Path(str(checkpoint)+'.lock');held_lease=lease.with_suffix('.held')
  lease.rename(held_lease)
  try:
   check('missing native lease refuses',invoke('unavailable')['result']=='DENIED')
   check('normal native open does not recreate missing lease',not lease.exists())
  finally:held_lease.rename(lease)
  check('original native lease returns to service',invoke('control')['exact'])
  for target in [checkpoint,lease]:
   retained=Path(str(target)+'.symlink-held');target.rename(retained)
   try:
    target.symlink_to(retained)
    check('symlink native '+target.name+' refuses',invoke('unavailable')['result']=='DENIED')
   finally:
    target.unlink();retained.rename(target)
   check('regular native '+target.name+' returns to service',invoke('control')['exact'])

  # The trigger exposes a deterministic point inside an actual UPDATE, after
  # the worker acquired its external floor lease and before the SQL commits.
  service.sql("CREATE FUNCTION citadel_state.delay_native_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.5); RETURN NEW; END $$; CREATE TRIGGER delay_native_update BEFORE UPDATE ON citadel_state.native_key_authorities FOR EACH ROW EXECUTE FUNCTION citadel_state.delay_native_update()")
  control_id=json.loads((output/'fixture.json').read_text())['control']['id']
  try:
   for target,label in [(checkpoint,'withdrawn-floor'),(lease,'withdrawn-lease')]:
    invoke('prepare-cas')
    retained=Path(str(target)+'.inflight-held')
    with ThreadPoolExecutor(max_workers=1) as workers:
     pending=workers.submit(invoke,'commit-cas',label)
     deadline=time.monotonic()+5
     while service.sql("SELECT count(*) FROM pg_stat_activity WHERE wait_event='PgSleep' AND query LIKE 'UPDATE citadel_state.native_key_authorities%'")!='1':
      check('native delayed UPDATE remains in flight',not pending.done() and time.monotonic()<deadline)
      time.sleep(.02)
     check('actual delayed native UPDATE witnessed for '+label,True)
     target.rename(retained)
     try:
      outcome=pending.result(timeout=10)
      report.setdefault('withdrawal_controls',[]).append({'factor':label,'result':outcome['result'],'recreated':target.exists()})
      check('in-flight '+label+' refuses successful acknowledgement',outcome['result']=='CONFLICT')
      check('in-flight '+label+' does not recreate retained file',not target.exists())
     finally:
      if target.exists():target.rename(Path(str(target)+'.unexpected-recreation'))
      retained.rename(target)
    tag=service.sql("SELECT convert_from(payload,'UTF8')::jsonb -> '"+control_id+"' -> 'tags' ->> 'concurrent-publisher' FROM citadel_state.native_key_authorities")
    check('withdrawn authority result preserves committed-but-unacknowledged state',tag==label)
    check('exact original ciphertext recovers after restoring '+label,invoke('control')['exact'])
    check('native checkpoint temporary files are cleaned',set(path.name for path in checkpoint.parent.iterdir())=={checkpoint.name,lease.name})
  finally:
   service.sql('DROP TRIGGER delay_native_update ON citadel_state.native_key_authorities; DROP FUNCTION citadel_state.delay_native_update()')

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