"""Two local API replicas: shared credentials, retained rollback floor and exact records."""
import argparse,contextlib,hashlib,hmac,json,os,secrets,shutil,socket,subprocess,time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from replica_revocation import server_process,request
from postgres_credential_services import DockerPostgres,NativeGuestPostgres


def run(api,cli,root,native_pg_root=None,retained_root=None):
 root.mkdir(parents=True);shutil.copyfile(__file__,root/'harness.py');checks=[];report={'result':'FAIL','scope':'One Linux host; two API processes with copied native fixtures; PostgreSQL credentials and retained checkpoint, not transactional native keys','checks':checks,'api_sha256':hashlib.sha256(api.read_bytes()).hexdigest(),'cli_sha256':hashlib.sha256(cli.read_bytes()).hexdigest()}
 name='citadel-credentials-'+secrets.token_hex(5);password=secrets.token_hex(24);created=False
 service=NativeGuestPostgres(native_pg_root,password,root) if native_pg_root else DockerPostgres(name,password)
 authority=Path(retained_root) if retained_root else root
 if retained_root:authority.mkdir(parents=True)
 report['database_topology']='native PostgreSQL in chroot inside isolated guest' if native_pg_root else 'host Docker PostgreSQL'
 def check(label,value):
  checks.append({'check':label,'passed':bool(value)})
  assert value,label
 def sql(statement):return service.sql(statement)
 def command(args,env,expected=0):
  r=subprocess.run([str(api),*args],env=env,capture_output=True,timeout=20)
  report.setdefault('initialization',[]).append({'command':args[0],'exit':r.returncode,'stderr':r.stderr.decode(errors='replace').replace(password,'[password]')})
  check('initialization '+str(args[0])+' expected '+str(expected),r.returncode==expected)
  return r
 try:
  report['database_image']=service.provenance()
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));dbport=sock.getsockname()[1]
  service.start(dbport);created=True
  deadline=time.monotonic()+30
  while not service.ready():
   assert time.monotonic()<deadline;time.sleep(.1)
  master,admin=secrets.token_bytes(32),secrets.token_hex(24)
  env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
  env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='postgres',CITADEL_POSTGRES_URL=f'host=127.0.0.1 port={dbport} user=postgres password={password} dbname=postgres',CITADEL_POSTGRES_REPLAY_NAMESPACE=name,CITADEL_RATE_LIMIT_RPS='1000',CITADEL_RATE_LIMIT_BURST='1000')
  for directory,var in [('journal','CITADEL_REVOCATION_DIR'),('retained','CITADEL_CHECKPOINT_DIR')]:
   (authority/directory).mkdir(mode=0o700);env[var]=str((authority/directory).resolve())
  first,second=root/'first',root/'second'
  subprocess.run([str(cli),'backup','init-revocations'],env=dict(env,CITADEL_DATA_DIR=str(first)),capture_output=True,check=True)
  command(['--init-postgres-replay'],env)
  def call(port,method,path,token=admin,payload=None,expected=200):
   code,body=request(port,method,path,token,payload)
   report.setdefault('responses',[]).append({'method':method,'path':path,'status':code,'expected':expected,'error':body.get('error') if isinstance(body,dict) and code>=400 else None})
   check(method+' '+path+' -> '+str(expected),code==expected)
   if code>=400 and isinstance(body,dict):check('denied response has no plaintext','plaintext' not in body)
   return body
  with server_process(str(api),first,env) as (port,_):
   parent=None
   for kind in ['Root','Domain','KeyEncrypting','DataEncrypting']:
    spec={'name':'credential-rehearsal','key_type':kind}
    if parent:spec['parent_id']=parent
    parent=call(port,'POST','/api/keys',payload=spec,expected=201)['key_id'];call(port,'POST',f'/api/keys/{parent}/activate',payload={})
    if kind=='Domain':domain=parent
   kid=parent
   reader=call(port,'POST','/api/auth/keys',payload={'name':'initial-reader','scopes':['record-read'],'allowed_domains':[domain]},expected=201)
   writer=call(port,'POST','/api/auth/keys',payload={'name':'writer','scopes':['record-write'],'allowed_domains':[domain]},expected=201)
   scoped=call(port,'POST','/api/auth/keys',payload={'name':'scoped-admin','scopes':['admin','record-read'],'allowed_domains':[domain]},expected=201)
   original='Synthetic invoice\x00 shared credential authority'
   blob=call(port,'POST',f'/api/v1/keys/{kid}/records/invoice-credential/encrypt',writer['api_key'],{'plaintext':original,'aad':'invoice','context':'credential-rehearsal'})
  seed=root/'seed.json';shutil.copyfile(first/'api-keys.json',seed);shutil.copytree(first,second)
  (authority/'floor').mkdir(mode=0o700)
  env.update(CITADEL_CREDENTIAL_STORE='postgres',CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT=str((authority/'floor/credentials.json').resolve()))
  bindings=[root/'binding-first.json',root/'binding-second.json']
  envs=[dict(env,CITADEL_API_KEYS_PATH=str(binding.resolve()),CITADEL_DATA_DIR=str(data.resolve())) for binding,data in zip(bindings,[first,second])]
  for configuration in envs:command(['--init-postgres-credentials',str(seed.resolve())],configuration)
  check('each replica enrollment identity exact',bindings[0].read_bytes()==bindings[1].read_bytes())
  command(['--init-postgres-credentials',str(seed.resolve())],envs[0])
  for variant in ['remove-backend','remove-both','remove-checkpoint']:
   downgraded=dict(envs[0],CITADEL_PORT='0')
   if variant in ['remove-backend','remove-both']:downgraded.pop('CITADEL_CREDENTIAL_STORE')
   if variant=='remove-both':downgraded.pop('CITADEL_API_KEYS_PATH')
   if variant=='remove-checkpoint':downgraded.pop('CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT')
   r=subprocess.run([str(api)],env=downgraded,capture_output=True,timeout=15)
   check('enrolled replica refuses '+variant,r.returncode!=0)
   (root/(variant+'.log')).write_bytes(r.stderr)
  conflicting=json.loads(seed.read_text());next(k for k in conflicting['keys'] if k['id']==reader['key_id'])['name']='conflicting seed'
  conflict=root/'conflicting-seed.json';conflict.write_text(json.dumps(conflicting))
  command(['--init-postgres-credentials',str(conflict.resolve())],envs[0],1)
  # Runtime role cannot initialize, replace schema or delete authority rows.
  sql("CREATE ROLE credential_runtime LOGIN PASSWORD '"+password+"'; GRANT USAGE ON SCHEMA citadel_state TO credential_runtime; GRANT SELECT ON ALL TABLES IN SCHEMA citadel_state TO credential_runtime; GRANT INSERT,UPDATE,DELETE ON citadel_state.replay_claims TO credential_runtime; GRANT UPDATE(revision,payload) ON citadel_state.credential_authorities TO credential_runtime;")
  for configuration in envs:configuration['CITADEL_POSTGRES_URL']=configuration['CITADEL_POSTGRES_URL'].replace('user=postgres','user=credential_runtime')
  check('runtime cannot create schema',sql("SELECT has_database_privilege('credential_runtime','postgres','CREATE')")=='f')
  check('runtime cannot rewrite enrollment identity',sql("SELECT has_column_privilege('credential_runtime','citadel_state.credential_authorities','checkpoint_id','UPDATE')")=='f')
  def dump(label):
   raw=service.dump();(root/(label+'.sql')).write_bytes(raw);return raw
  stale=dump('before-mutations')
  record_payload={'blob':blob,'aad':'invoice','context':'credential-rehearsal'}
  endpoint='/api/v1/records/invoice-credential/decrypt'
  def exact(port,token):check('exact original invoice',call(port,'POST',endpoint,token,record_payload)['plaintext']==original)
  with contextlib.ExitStack() as stack:
   replicas=[stack.enter_context(server_process(str(api),data,configuration)) for data,configuration in zip([first,second],envs)]
   ports=[value[0] for value in replicas]
   for port in ports:exact(port,reader['api_key'])
   created_reader=call(ports[0],'POST','/api/auth/keys',scoped['api_key'],{'name':'shared-new-reader','scopes':['record-read'],'allowed_domains':[domain]},201)
   exact(ports[1],created_reader['api_key'])
   # The namespace transaction serializes independent publishers; neither update is lost.
   def create(index):return call(ports[index%2],'POST','/api/auth/keys',scoped['api_key'],{'name':'concurrent-'+str(index),'scopes':['record-read'],'allowed_domains':[domain]},201)
   with ThreadPoolExecutor(max_workers=2) as pool:concurrent=list(pool.map(create,range(2)))
   for credential in concurrent:
    for port in ports:exact(port,credential['api_key'])
   call(ports[1],'POST','/api/auth/keys',scoped['api_key'],{'name':'forbidden-global','scopes':['admin']},403)
   call(ports[0],'DELETE','/api/auth/keys/'+reader['key_id'],scoped['api_key'])
   for port in ports:call(port,'POST',endpoint,reader['api_key'],record_payload,401)
   exact(ports[0],created_reader['api_key'])
   # Database execution failure withholds creation and rolls back the full snapshot.
   before_count=sql("SELECT jsonb_array_length(convert_from(payload,'UTF8')::jsonb->'keys') FROM citadel_state.credential_authorities")
   sql("CREATE FUNCTION citadel_state.refuse_credential_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'credential test refusal'; END $$; CREATE TRIGGER refuse_credential_update BEFORE UPDATE ON citadel_state.credential_authorities FOR EACH ROW EXECUTE FUNCTION citadel_state.refuse_credential_update()")
   call(ports[0],'POST','/api/auth/keys',scoped['api_key'],{'name':'failed-commit','scopes':['record-read'],'allowed_domains':[domain]},503)
   sql('DROP TRIGGER refuse_credential_update ON citadel_state.credential_authorities; DROP FUNCTION citadel_state.refuse_credential_update()')
   check('failed credential mutation leaves no new credential',before_count==sql("SELECT jsonb_array_length(convert_from(payload,'UTF8')::jsonb->'keys') FROM citadel_state.credential_authorities"))
   exact(ports[1],created_reader['api_key'])
   current=dump('acknowledged-current')
   # Hold a different principal's admin revocation in retained authority and DB state.
   call(ports[0],'DELETE','/api/auth/keys/'+scoped['key_id'])
   for port in ports:call(port,'POST','/api/auth/keys',scoped['api_key'],{'name':'denied','scopes':['record-read'],'allowed_domains':[domain]},401)
  latest=dump('after-scoped-revoke')
  with server_process(str(api),second,envs[1]) as (port,_):
   exact(port,created_reader['api_key']);call(port,'POST',endpoint,reader['api_key'],record_payload,401)
  latest=dump('after-restart-stopped')
  # Complete stale DB restore cannot erase a newly acknowledged credential or reenable a revoked one.
  sql('DROP SCHEMA citadel_state CASCADE;');service.restore(stale)
  for data,configuration in zip([first,second],envs):
   r=subprocess.run([str(api)],env=dict(configuration,CITADEL_DATA_DIR=str(data),CITADEL_PORT='0'),capture_output=True,timeout=15)
   check('stale DB refuses service startup',r.returncode!=0)
   (root/('stale-start-'+data.name+'.log')).write_bytes(r.stderr)
  sql('DROP SCHEMA citadel_state CASCADE;');service.restore(current)
  # Snapshot preceding scoped-admin revoke is also refused, even though all creation rows exist.
  r=subprocess.run([str(api)],env=dict(envs[0],CITADEL_DATA_DIR=str(first),CITADEL_PORT='0'),capture_output=True,timeout=15)
  check('later acknowledged scoped revoke cannot be undone',r.returncode!=0)
  sql('DROP SCHEMA citadel_state CASCADE;');service.restore(latest)
  with server_process(str(api),first,envs[0]) as (port,_):
   exact(port,created_reader['api_key']);call(port,'POST',endpoint,reader['api_key'],record_payload,401)
   call(port,'POST','/api/auth/keys',created_reader['api_key'],{'name':'cannot-admin','scopes':['record-read'],'allowed_domains':[domain]},403)
   original_payload=sql("SELECT encode(payload,'hex') FROM citadel_state.credential_authorities")
   altered=json.loads(bytes.fromhex(original_payload))
   next(key for key in altered['keys'] if key['id']==created_reader['key_id'])['scopes']=['admin']
   new_payload=json.dumps(altered,separators=(',',':')).encode().hex()
   sql("UPDATE citadel_state.credential_authorities SET payload=decode('"+new_payload+"','hex')")
   call(port,'POST','/api/auth/keys',created_reader['api_key'],{'name':'substitution-refused','scopes':['record-read'],'allowed_domains':[domain]},503)
   sql("UPDATE citadel_state.credential_authorities SET payload=decode('"+original_payload+"','hex')")
   exact(port,created_reader['api_key'])
   floor=Path(env['CITADEL_POSTGRES_CREDENTIAL_CHECKPOINT']);saved=floor.with_suffix('.held');floor.rename(saved)
   try:
    call(port,'POST',endpoint,created_reader['api_key'],record_payload,503)
    check('missing credential checkpoint stayed absent during request',not floor.exists())
   finally:saved.rename(floor)
   exact(port,created_reader['api_key'])
   import fcntl
   lease=Path(str(floor)+'.lock');held=lease.with_suffix('.held-lock');lease.rename(held)
   try:
    call(port,'POST',endpoint,created_reader['api_key'],record_payload,503)
    check('runtime did not recreate removed credential lease',not lease.exists())
   finally:held.rename(lease)
   exact(port,created_reader['api_key'])
   lock=lease.open('r+b')
   fcntl.flock(lock,fcntl.LOCK_EX)
   try:call(port,'POST',endpoint,created_reader['api_key'],record_payload,503)
   finally:fcntl.flock(lock,fcntl.LOCK_UN);lock.close()
   exact(port,created_reader['api_key'])
   # Only new test credential creation is delayed. Background usage updates
   # cannot satisfy this witness because their credential-array size is unchanged.
   sql("CREATE FUNCTION citadel_state.delay_checkpoint_creation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF jsonb_array_length(convert_from(NEW.payload,'UTF8')::jsonb->'keys') > jsonb_array_length(convert_from(OLD.payload,'UTF8')::jsonb->'keys') AND EXISTS(SELECT 1 FROM jsonb_array_elements(convert_from(NEW.payload,'UTF8')::jsonb->'keys') AS entries(entry) WHERE entry->>'name' LIKE 'checkpoint-inflight-%') THEN PERFORM pg_sleep(1.5); END IF; RETURN NEW; END $$; CREATE TRIGGER delay_checkpoint_creation BEFORE UPDATE ON citadel_state.credential_authorities FOR EACH ROW EXECUTE FUNCTION citadel_state.delay_checkpoint_creation()")
   try:
    for factor,target,replaced in [('floor',floor,False),('lease',lease,False),('replaced-lease',lease,True)]:
     label='checkpoint-inflight-'+factor
     payload={'name':label,'scopes':['record-read'],'allowed_domains':[domain]}
     retained=Path(str(target)+'.inflight-held')
     with ThreadPoolExecutor(max_workers=1) as workers:
      pending=workers.submit(request,port,'POST','/api/auth/keys',admin,payload)
      deadline=time.monotonic()+5
      while sql("SELECT count(*) FROM pg_stat_activity WHERE wait_event='PgSleep' AND query LIKE 'UPDATE citadel_state.credential_authorities%'")!='1':
       assert not pending.done() and time.monotonic()<deadline,'delayed credential creation was not witnessed'
       time.sleep(.02)
      check('actual credential creation UPDATE witnessed before '+factor+' withdrawal',True)
      target.rename(retained)
      replacement_inode=None
      if replaced:
       target.write_bytes(b'');replacement_inode=target.stat().st_ino
      try:
       status,body=pending.result(timeout=15)
       exists=target.exists()
       report.setdefault('inflight_checkpoint_controls',[]).append({'factor':factor,'status':status,'api_key_delivered':isinstance(body,dict) and 'api_key' in body,'target_exists':exists,'replacement_preserved':replaced and exists and target.stat().st_ino==replacement_inode})
       check('in-flight '+factor+' withdrawal refuses credential acknowledgement',status==503)
       check('in-flight '+factor+' withdrawal withholds the generated API key',not isinstance(body,dict) or 'api_key' not in body)
       if replaced:check('in-flight writer preserves replacement lease inode',exists and target.stat().st_ino==replacement_inode)
       else:check('in-flight '+factor+' withdrawal does not recreate retained file',not exists)
      finally:
       if target.exists():
        if replaced:target.unlink()
        else:target.rename(root/(label+'-unexpected-recreation'))
       retained.rename(target)
     identifier=sql("SELECT entry->>'id' FROM citadel_state.credential_authorities CROSS JOIN LATERAL jsonb_array_elements(convert_from(payload,'UTF8')::jsonb->'keys') AS entries(entry) WHERE entry->>'name'='"+label+"'")
     check('credential row committed while successful delivery was withheld',identifier.startswith('ck_') and len(identifier)<100)
     exact(port,created_reader['api_key'])
     call(port,'POST',endpoint,reader['api_key'],record_payload,401)
     call(port,'DELETE','/api/auth/keys/'+identifier)
     check('credential checkpoint publication cleaned its temporary files',set(path.name for path in floor.parent.iterdir())=={floor.name,lease.name})
   finally:
    sql('DROP TRIGGER delay_checkpoint_creation ON citadel_state.credential_authorities; DROP FUNCTION citadel_state.delay_checkpoint_creation()')
   sql('UPDATE citadel_state.credential_schema SET version=99')
   try:call(port,'POST',endpoint,created_reader['api_key'],record_payload,503)
   finally:sql('UPDATE citadel_state.credential_schema SET version=1')
   exact(port,created_reader['api_key'])
   service.pause()
   try:call(port,'POST',endpoint,created_reader['api_key'],record_payload,503)
   finally:service.resume()
   exact(port,created_reader['api_key'])
  report['result']='PASS' 
 except Exception as error:
  report['error']=str(error).replace(password,'[password]');raise RuntimeError(report['error']) from None
 finally:
  if created:report['database_removed']=service.close()
  (root/'report.json').write_text(json.dumps(report,indent=2)+'\n')

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--api',type=Path,required=True);parser.add_argument('--cli',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
 parser.add_argument('--native-postgres-root',type=Path);parser.add_argument('--retained-root',type=Path)
 args=parser.parse_args();run(args.api.resolve(),args.cli.resolve(),args.output.resolve(),args.native_postgres_root,args.retained_root)
