"""Delayed destruction with untouched schedules, guest-clock secondary evidence and real-run gates."""
import argparse,hashlib,hmac,json,os,secrets,shutil,subprocess,time
from datetime import datetime,timedelta,timezone
from pathlib import Path
from replica_revocation import request
import contextlib,socket
@contextlib.contextmanager
def server_process(binary,directory,env):
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 log=directory.parent/('server-'+str(time.monotonic_ns())+'.log')
 with log.open('w') as output,subprocess.Popen([binary],env=dict(env,CITADEL_DATA_DIR=str(directory),CITADEL_PORT=str(port)),stdout=output,stderr=subprocess.STDOUT) as process:
  try:
   end=time.monotonic()+30
   while time.monotonic()<end and process.poll() is None:
    try:
     if request(port,'GET','/health','')[0]==200:break
    except OSError:pass
    time.sleep(.05)
   else:raise RuntimeError('server failed readiness; retained '+str(log))
   yield port,process
  finally:
   process.terminate();process.wait(timeout=10);output.flush()
   for line in log.read_text().splitlines():
    if 'decrypt:' in line:print('OPERATOR_LOG '+line,flush=True)

def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()
def boot(): return Path('/proc/sys/kernel/random/boot_id').read_text().strip()
def save(path,value): path.write_text(json.dumps(value,indent=2)+'\n')
def env_for(root,f):
 master=bytes.fromhex(f['master']);env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,f['admin'].encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='file',CITADEL_RATE_LIMIT_BURST='10000',CITADEL_ENABLE_VERSION_DESTRUCTION='1',CITADEL_ENABLE_METADATA_RETIREMENT='1',CITADEL_REVOCATION_DIR=str(root/'journal'),CITADEL_CHECKPOINT_DIR=str(root/'checkpoint'),CITADEL_API_KEYS_PATH=str(root/'credentials.json'))
 return env

def offline(cli,data,env,*args): subprocess.run([cli,'backup',*args],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True,check=True)
def prepare(api,cli,root):
 root.mkdir(mode=0o700);(root/'journal').mkdir();(root/'checkpoint').mkdir()
 f={'master':secrets.token_hex(32),'admin':secrets.token_hex(24),'checks':[],'api_sha256':digest(Path(api)),'cli_sha256':digest(Path(cli)),'boot_id':boot()};env=env_for(root,f);data=root/'data';bootstrap=dict(env);bootstrap.pop('CITADEL_API_KEYS_PATH')
 offline(cli,data,bootstrap,'init-revocations')
 with server_process(api,data,bootstrap):pass
 (data/'api-keys.json').rename(root/'credentials.json')
 with server_process(api,data,env) as (port,_):
  def call(method,path,body=None,token=None,expected=200):
   code,value=request(port,method,path,f['admin'] if token is None else token,body);assert code==expected,(path,code,expected,value);f['checks'].append([method,path,code]);return value
  parent=None
  for kind in ['Root','Domain','KeyEncrypting','DataEncrypting']:
   spec={'name':'deadline-test','key_type':kind}
   if parent:spec['parent_id']=parent
   parent=call('POST','/api/keys',spec,expected=201)['key_id'];call('POST',f'/api/keys/{parent}/activate',{})
   if kind=='Domain':domain=parent
   if kind=='KeyEncrypting':kek=parent
  call('POST','/api/v2/kms/tenants',{'id':domain},expected=201)
  f['terminal_records']=[]
  for label in ['revoked','retired']:
   control=call('POST','/api/keys',{'name':label+'-control','key_type':'DataEncrypting','parent_id':kek},expected=201)['key_id'];call('POST',f'/api/keys/{control}/activate',{})
   f[label+'_key']=control
   for version in [1,2]:
    if version==2:call('POST',f'/api/keys/{control}/rotate',{})
    record=label+'-control'
    blob=call('POST',f'/api/v1/keys/{control}/records/{record}/encrypt',{'plaintext':'public withdrawn control','aad':'public-test','context':'real-deadline'})
    f['terminal_records'].append({'key_id':control,'version':version,'record':record,'blob':blob,'purpose':label})
   if label=='retired':call('POST',f'/api/v2/kms/keys/{control}/retention',{'action':'enroll','inventory_id':'destruction-fault-injection','declared_complete':True})
  f['dependency']=call('POST','/api/keys',{'name':'synthetic-dependency-control','key_type':'DataEncrypting','parent_id':kek},expected=201)['key_id'];call('POST',f"/api/keys/{f['dependency']}/activate",{})
  f['key']=parent;f['kek']=kek;base=f'/api/v2/kms/keys/{parent}';endpoint=base+'/versions/1/destruction';f['endpoint']=endpoint
  f['binding']={'aad':'public-test','context':'real-deadline'};f['read']='/api/v1/records/deadline/decrypt';seal=f'/api/v1/keys/{parent}/records/deadline/encrypt'
  f['old_plain']='public old record '+secrets.token_hex(8);f['old_blob']=call('POST',seal,dict(f['binding'],plaintext=f['old_plain']))
  call('POST',base+'/rotate',{'expected_revision':0});f['new_plain']='public sibling record';f['new_blob']=call('POST',seal,dict(f['binding'],plaintext=f['new_plain']))
  def credential(scopes):return call('POST','/api/auth/keys',{'name':'deadline-role','scopes':scopes,'allowed_domains':[domain]},expected=201)
  f['approver']=credential(['manage','read'])['api_key'];f['reader']=credential(['read'])['api_key']
  deadline=datetime.now(timezone.utc)+timedelta(seconds=86490);f['deadline']=deadline.isoformat();f['deadline_epoch']=deadline.timestamp()
  schedule={'action':'schedule','operation_id':'cancel-control','expected_revision':1,'destroy_at':f['deadline'],'retention_clearance_id':'deadline-clearance'}
  call('POST',endpoint,dict(schedule,destroy_at=datetime.now(timezone.utc).isoformat()),expected=409)
  accepted=call('POST',endpoint,schedule);revision=accepted['destruction']['scheduled_revision']
  cancel={'action':'restore','operation_id':'cancel-control','scheduled_revision':revision}
  call('POST',endpoint,cancel,f['reader'],403);call('POST',endpoint,cancel,f['approver']);assert call('GET',base+'/versions/1')['disabled']
  primary=call('GET',base+'/primary')['primary_revision'];call('POST',base+'/versions/1/state',{'disabled':False,'expected_revision':primary})
  assert call('POST',f['read'],dict(f['binding'],blob=f['old_blob']))['plaintext']==f['old_plain']
  primary=call('GET',base+'/primary')['primary_revision'];schedule.update(operation_id='elapsed-deadline',expected_revision=primary)
  accepted=call('POST',endpoint,schedule);f['revision']=accepted['destruction']['scheduled_revision'];f['schedule']=accepted['destruction'];f['accepted_wall_ns']=time.time_ns();f['accepted_monotonic_ns']=time.monotonic_ns()
  f['approval']={'action':'approve','operation_id':'elapsed-deadline','scheduled_revision':f['revision'],'retention_clearance_id':'deadline-clearance','retained_dependencies_cleared':True}
  call('POST',endpoint,f['approval'],expected=409)
  call('POST',endpoint,dict(f['approval'],retained_dependencies_cleared=False),f['approver'],409)
  call('POST',endpoint,f['approval'],f['approver'])
  f['execute']=dict(f['approval'],action='execute');call('POST',endpoint,f['execute'],expected=409)
  call('POST',f['read'],dict(f['binding'],blob=f['old_blob']),expected=400)
  assert call('POST',f['read'],dict(f['binding'],blob=f['new_blob']))['plaintext']==f['new_plain']
 # A real process restart occurs while the objective deadline is still future.
 with server_process(api,data,env) as (port,_):
  status,state=request(port,'GET',endpoint,f['admin']);assert status==200 and state['destruction']['status']=='approved'
  assert state['destruction']['destroy_at']==f['deadline'] or datetime.fromisoformat(state['destruction']['destroy_at'].replace('Z','+00:00')).timestamp()==f['deadline_epoch']
  status,_=request(port,'POST',endpoint,f['admin'],f['execute']);assert status==409
  f['checks'].append(['restart-before-deadline','approved retained and early execution denied',status])
 offline(cli,data,env,'create',str(root/'stale.ctdlbak'));offline(cli,data,env,'verify',str(root/'stale.ctdlbak'))
 offline(cli,data,env,'create-native',str(root/'stale-native.ctdlbak'));offline(cli,data,env,'verify',str(root/'stale-native.ctdlbak'))
 f['metadata_sha256_before_elapsed']=digest(data/'keys'/f"{parent}.json");save(root/'fixture.json',f)
 print('DESTRUCTION_DEADLINE_PREPARED '+json.dumps({'deadline':f['deadline'],'minimum_seconds':86400,'state':'approved and disabled','real_duration_result':'PENDING','boot_id':f['boot_id'],'wall_ns':f['accepted_wall_ns'],'monotonic_ns':f['accepted_monotonic_ns']}),flush=True)
 return f

def execute(api,cli,root,advance=False):
 f=json.loads((root/'fixture.json').read_text());assert digest(Path(api))==f['api_sha256'] and digest(Path(cli))==f['cli_sha256'],'exact prepared binaries required';data=root/'data';env=env_for(root,f);now=time.time();mono=time.monotonic_ns();same_boot=boot()==f['boot_id'];metadata=data/'keys'/f"{f['key']}.json"
 if advance:
  assert Path('/destruction-clock-guest-enabled').exists() and Path('/phase').read_text().strip()=='prepare' and Path('/source').exists(),'guest-only clock guard'
  before={'wall_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),'metadata_sha256':digest(metadata)}
  time.clock_settime(time.CLOCK_REALTIME,f['deadline_epoch']+5)
  after={'wall_ns':time.time_ns(),'monotonic_ns':time.monotonic_ns(),'metadata_sha256':digest(metadata)}
  assert before['metadata_sha256']==after['metadata_sha256']==f['metadata_sha256_before_elapsed'];assert time.time()>f['deadline_epoch']
  f['clock_evidence']={'kind':'GUEST_SYSTEM_TIME_ADVANCE_SECONDARY_ONLY','before':before,'after':after,'actual_elapsed_seconds':(after['monotonic_ns']-before['monotonic_ns'])/1e9,'clock_advanced_seconds':(after['wall_ns']-before['wall_ns'])/1e9,'persisted_timestamps_modified':False}
 else:
  elapsed=(mono-f['accepted_monotonic_ns'])/1e9;required=(f['deadline_epoch']-f['accepted_wall_ns']/1e9)
  if not same_boot or now<f['deadline_epoch'] or elapsed<max(86400,required):
   status={'result':'PENDING_REAL_MINIMUM_DURATION' if same_boot else 'INCONCLUSIVE_CLOCK_CONTINUITY','deadline':f['deadline'],'wall_elapsed_seconds':now-f['accepted_wall_ns']/1e9,'monotonic_elapsed_seconds':elapsed if same_boot else None,'required_elapsed_seconds':max(86400,required),'service_not_started':True,'destruction_not_executed':True};save(root/'pending.json',status);print(json.dumps(status),flush=True);return False
  f['clock_evidence']={'kind':'REAL_ELAPSED_MINIMUM_DURATION','boot_id':boot(),'wall_elapsed_seconds':now-f['accepted_wall_ns']/1e9,'monotonic_elapsed_seconds':elapsed,'deadline_epoch':f['deadline_epoch'],'observed_wall_epoch':now,'persisted_timestamps_modified':False}
 # A synthetic stored wrapping reference exercises the dependency scan, not cryptographic wrapping.
 dependency=data/'keys'/f"{f['dependency']}.json";original=dependency.read_bytes();meta=json.loads(original);meta['versions'][0]['wrapping_key_id']=f['key'];meta['versions'][0]['wrapping_key_version']=1
 with server_process(api,data,env) as (port,_):
  dependency.write_text(json.dumps(meta))
  try:
   status,_=request(port,'POST',f['endpoint'],f['admin'],f['execute']);assert status==409
  finally: dependency.write_bytes(original)
  status,state=request(port,'GET',f['endpoint'],f['admin']);assert status==200 and state['destruction']['status']=='approved'
  f['checks'].append(['due-execute-synthetic-wrapping-reference','blocked without destruction',409])
 dependency.write_bytes(original)
 with server_process(api,data,env) as (port,_):
  cancel={'action':'restore','operation_id':'elapsed-deadline','scheduled_revision':f['revision']}
  status,_=request(port,'POST',f['endpoint'],f['approver'],cancel);assert status==409
  # Passing the deadline alone did not erase material or mark execution complete.
  status,state=request(port,'GET',f['endpoint'],f['admin']);assert status==200 and state['destruction']['status']=='approved'
  status,value=request(port,'POST',f['endpoint'],f['admin'],f['execute']);assert status==200 and value['destruction']['status']=='destroyed';f['destroyed_receipt']=value
  status,retry=request(port,'POST',f['endpoint'],f['admin'],f['execute']);assert status==200 and retry==value
  status,_=request(port,'POST',f['read'],f['admin'],dict(f['binding'],blob=f['old_blob']));assert status==400
  status,value=request(port,'POST',f['read'],f['admin'],dict(f['binding'],blob=f['new_blob']));assert status==200 and value.get('plaintext')==f['new_plain'],('sibling response',status,value)
 # Whole-key withdrawal controls are independent of the per-version target.
 with server_process(api,data,env) as (port,_):
  for label in ['revoked','retired']:
   key=f[label+'_key'];status,_=request(port,'POST',f'/api/keys/{key}/revoke',f['admin'],{'reason':'stale archive fault-injection control'});assert status==200
   if label=='retired':
    status,_=request(port,'POST',f'/api/keys/{key}/destroy',f['admin'],{});assert status==200
    endpoint=f'/api/v2/kms/keys/{key}/retirement';status,value=request(port,'GET',endpoint,f['admin']);assert status==200
    status,value=request(port,'POST',endpoint,f['admin'],{'operation_id':'retire-control','expected_revision':value['primary_revision'],'inventory_revision':1});assert status==200 and value['retirement'] is not None
 stored=json.loads(metadata.read_text());assert stored['versions'][0]['secret_key_hex']=='DESTROYED'
 f['checks']+=['deadline-alone-not-autoexecution','authorized-late-cancellation-denied','explicit-due-execution','exact-retry','old-message-denied','sibling-exact','native-material-marker-destroyed'];save(root/'fixture.json',f)
 return True

def export(root,package):
 package.mkdir(mode=0o700)
 for name in ['fixture.json','stale.ctdlbak','stale-native.ctdlbak','credentials.json','journal','checkpoint']:
  source=root/name
  if source.is_dir():shutil.copytree(source,package/name)
  else:shutil.copy2(source,package/name)
 save(package/'inventory.json',{str(p.relative_to(package)):digest(p) for p in package.rglob('*') if p.is_file()});os.sync()

def recover_one(api,cli,package,root,profile,detached_source=False):
 hashes=json.loads((package/'inventory.json').read_text());assert {str(p.relative_to(package)) for p in package.rglob('*') if p.is_file()}==set(hashes)|{'inventory.json'}
 for name,value in hashes.items():assert digest(package/name)==value
 shutil.copytree(package,root);f=json.loads((root/'fixture.json').read_text());env=env_for(root,f);data=root/'data';offline(cli,data,env,'restore-native' if profile=='native-schema3' else 'restore',str(root/('stale-native.ctdlbak' if profile=='native-schema3' else 'stale.ctdlbak')))
 if profile=='standalone-schema2':
  assert not (data/'keys'/f"{f['revoked_key']}.json").exists() and not (data/'keys'/f"{f['retired_key']}.json").exists(),'whole-key exclusion changed'
 results=[]
 for restart in [False,True]:
  with server_process(api,data,env) as (port,_):
   status,_=request(port,'POST',f['read'],f['admin'],dict(f['binding'],blob=f['old_blob']));assert status==400
   status,value=request(port,'POST',f['read'],f['admin'],dict(f['binding'],blob=f['new_blob']));assert status==200 and value.get('plaintext')==f['new_plain'],('sibling response',status,value)
   status,primary=request(port,'GET',f"/api/v2/kms/keys/{f['key']}/primary",f['admin']);assert status==200
   status,_=request(port,'POST',f"/api/v2/kms/keys/{f['key']}/versions/1/state",f['admin'],{'disabled':False,'expected_revision':primary['primary_revision']});assert status==409
   cancel={'action':'restore','operation_id':'elapsed-deadline','scheduled_revision':f['revision']};status,_=request(port,'POST',f['endpoint'],f['approver'],cancel);assert status==409
   status,value=request(port,'POST',f['endpoint'],f['admin'],f['execute']);assert status==200 and value['destruction']['status']=='destroyed'
   for record in f['terminal_records']:
    status,value=request(port,'POST',f"/api/v1/records/{record['record']}/decrypt",f['admin'],{'blob':record['blob'],'aad':'public-test','context':'real-deadline'});assert status in (400,403,404) and 'plaintext' not in value,(profile,record['purpose'],record['version'],status)
   results.append({'whole_key_revoked_versions_denied':[1,2],'whole_key_retired_versions_denied':[1,2],'restart':restart,'old_denied':True,'sibling_exact':True,'reenable_denied':True,'restore_denied':True,'retained_execute_result':True})
 assert json.loads((data/'keys'/f"{f['key']}.json").read_text())['versions'][0]['secret_key_hex']=='DESTROYED'
 receipt={'archive_profile':profile,'result':'PASS_SECONDARY_CLOCK_ONLY' if f['clock_evidence']['kind'].startswith('GUEST_') else 'PASS_REAL_MINIMUM_DURATION','checks_before_recovery':f['checks'],'clock':f['clock_evidence'],'recovery':results,'source_disk_absent':detached_source,'persisted_timestamps_modified':False,'production_minimum_seconds':86400,'api_sha256':f['api_sha256'],'cli_sha256':f['cli_sha256'],'dependency_fixture':'Synthetic stored native wrapping reference; not a claim of valid leaf-as-parent cryptography','deadline':f['deadline']};save(root/'receipt.json',receipt);print('DESTRUCTION_CLOCK_ARCHIVE_RESULT '+json.dumps(receipt,separators=(',',':')),flush=True)
 return receipt

def recover(api,cli,package,root,detached_source=False):
 records=[recover_one(api,cli,package,root/profile,profile,detached_source) for profile in ['standalone-schema2','native-schema3']]
 result={'result':records[0]['result'],'archive_profiles':records,'production_minimum_seconds':86400,'persisted_timestamps_modified':False,'source_disk_absent':detached_source}
 save(root/'receipt.json',result);print('DESTRUCTION_CLOCK_RESULT '+json.dumps(result,separators=(',',':')),flush=True);return result

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('api');parser.add_argument('cli');parser.add_argument('phase',choices=['prepare','execute','guest-prepare','guest-recover']);parser.add_argument('root',type=Path);args=parser.parse_args()
 if not __debug__:raise RuntimeError('requires assertions')
 os.umask(0o077)
 if args.phase in ['prepare','guest-prepare']:
  prepare(args.api,args.cli,args.root)
  if args.phase=='guest-prepare':execute(args.api,args.cli,args.root,True);export(args.root,Path('/package/destruction-recovery'))
 elif args.phase=='guest-recover':
  assert not Path('/source').exists();recover(args.api,args.cli,Path('/package/destruction-recovery'),args.root,True)
 elif execute(args.api,args.cli,args.root):
  package=args.root.parent/(args.root.name+'-recovery');export(args.root,package);recover(args.api,args.cli,package,args.root.parent/(args.root.name+'-restored'))
