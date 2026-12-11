"""Real scoped general-create retries, caller loss, crash cuts and native recovery."""
import argparse,concurrent.futures,hashlib,hmac,http.client,json,os,secrets,shutil,socket,subprocess,time
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from replica_revocation import server_process

def request(port,method,path,token,body=None,operation=None,timeout=30):
 headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
 if operation is not None:headers['Idempotency-Key']=operation
 req=Request(f'http://127.0.0.1:{port}{path}',method=method,headers=headers,data=None if body is None else json.dumps(body).encode())
 try:response=urlopen(req,timeout=timeout)
 except HTTPError as e:response=e
 with response:return response.status,json.loads(response.read() or b'null')
def send_without_read(port,token,body,operation):
 data=json.dumps(body).encode();connection=socket.create_connection(('127.0.0.1',port),timeout=10)
 connection.sendall((f'POST /api/keys HTTP/1.1\r\nHost:127.0.0.1:{port}\r\nAuthorization:Bearer {token}\r\nContent-Type:application/json\r\nIdempotency-Key:{operation}\r\nContent-Length:{len(data)}\r\nConnection:close\r\n\r\n').encode()+data)
 return connection

def run(api,cli,root,package=None,record_suite=None):
 root.mkdir(mode=0o700);data=root/'data';master=secrets.token_bytes(32);admin=secrets.token_hex(32)
 env={k:v for k,v in os.environ.items() if not k.startswith('CITADEL_')}
 env.update(CITADEL_ENV='production',CITADEL_MASTER_KEY=master.hex(),CITADEL_API_KEY_HASH=hmac.new(master,admin.encode(),hashlib.sha256).hexdigest(),CITADEL_REPLAY_STORE='file',CITADEL_RATE_LIMIT_RPS='5000',CITADEL_RATE_LIMIT_BURST='5000')
 for name,var in [('journal','CITADEL_REVOCATION_DIR'),('checkpoint','CITADEL_CHECKPOINT_DIR')]:
  (root/name).mkdir();env[var]=str(root/name)
 def offline(directory,*args):subprocess.run([cli,*args],env=dict(env,CITADEL_DATA_DIR=str(directory)),capture_output=True,check=True)
 offline(data,'backup','init-revocations')
 with server_process(api,data,env):pass
 credentials=root/'credentials.json';(data/'api-keys.json').rename(credentials);env['CITADEL_API_KEYS_PATH']=str(credentials)
 checks=[];observations=[];response_samples=[];operation_samples=[];public_test='patient record 306\u0000public test'
 def call(method,path,body=None,token=None,operation=None,expected=(200,)):
  code,result=request(port,method,path,admin if token is None else token,body,operation);assert code in expected,(method,path,code,expected,result);checks.append([method,path,code]);
  if method=='POST' and path=='/api/keys':response_samples.append({'status':code,'body':result})
  return result
 def status(operation,token=None,expected=(200,)):
  value=call('GET','/api/v2/kms/key-creation-operations/'+operation,token=manager if token is None else token,expected=expected)
  if 200 in expected:
   assert value['operation_id']==operation and value['operation_type']=='native-key-creation' and value['cancellation_supported'] is False
   operation_samples.append(value)
  return value
 def key(kind,parent=None):
  body={'name':'retry-parent','key_type':kind}
  if parent:body['parent_id']=parent
  kid=call('POST','/api/keys',body,expected=(201,))['key_id'];call('POST',f'/api/keys/{kid}/activate',{});return kid
 def ledger():return json.loads((data/'resource-collections.json').read_text()).get('creations',{}) if (data/'resource-collections.json').exists() else {}
 def reserved(operation):
  digest=hashlib.sha256(b'citadel-native-dek-create-v1'+len(manager_id).to_bytes(8,'big')+manager_id.encode()+len(operation).to_bytes(8,'big')+operation.encode()).hexdigest()
  return ledger().get(digest)
 def material(kid):return json.loads((data/'keys'/f'{kid}.json').read_text())['versions']
 def material_hash(kid):return hashlib.sha256(json.dumps(material(kid),sort_keys=True).encode()).hexdigest()
 def functional(kid):
  state=call('GET',f'/api/keys/{kid}')['state']
  if state.lower()=='pending':call('POST',f'/api/keys/{kid}/activate',{})
  blob=call('POST',f'/api/v1/keys/{kid}/records/retry/encrypt',{'plaintext':public_test,'aad':'retry','context':'g13'},manager)
  value=call('POST','/api/v1/records/retry/decrypt',{'blob':blob,'aad':'retry','context':'g13'},manager);assert value['plaintext']==public_test
  return blob
 with server_process(api,data,env) as (port,_):
  domain=key('Domain',key('Root'));kek=key('KeyEncrypting',domain)
  surviving_kek=key('KeyEncrypting',domain)
  surviving_info=call('POST','/api/auth/keys',{'name':'surviving-creator','scopes':['manage','read','record-read','record-write'],'allowed_domains':[domain]},expected=(201,));survivor=surviving_info['api_key']
  info=call('POST','/api/auth/keys',{'name':'creator','scopes':['manage','read','record-read','record-write'],'allowed_domains':[domain]},expected=(201,));manager,manager_id=info['api_key'],info['key_id']
  reader=call('POST','/api/auth/keys',{'name':'reader','scopes':['read'],'allowed_domains':[domain]},expected=(201,))['api_key']
  from datetime import datetime,timedelta,timezone
  conditional=call('POST','/api/auth/keys',{'name':'conditional-record-reader','scopes':['record-read'],'allowed_domains':[domain],'validity':{'expires_at':(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat()}},expected=(201,))['api_key']
  restricted=call('GET','/api/v2/kms/key-creation-operations/unknown-operation',token=conditional,expected=(403,))
  assert 'conditional credential' in restricted['error']
  other_domain=key('Domain',key('Root'));outsider=call('POST','/api/auth/keys',{'name':'other-domain','scopes':['manage'],'allowed_domains':[other_domain]},expected=(201,))['api_key']
  worker_info=call('POST','/api/auth/keys',{'name':'existing-handle-profile','scopes':['key-handle'],'allowed_domains':[domain]},expected=(201,));worker=worker_info['api_key']
  prefix='/api/v2/kms/tenants'
  for endpoint,identifier in [(prefix,domain),(prefix+f'/{domain}/projects','billing'),(prefix+f'/{domain}/projects/billing/locations','lab-a'),(prefix+f'/{domain}/projects/billing/locations/lab-a/key-rings','invoices')]:call('POST',endpoint,{'id':identifier},expected=(201,))
  ring=f'tenants/{domain}/projects/billing/locations/lab-a/key-rings/invoices';handle_path='/api/v2/kms/'+ring+'/key-handles/coexistence'
  policy=root/'handle-policy.json';policy.write_text(json.dumps({'deployment_location':'lab-a','grants':[{'principal':worker_info['key_id'],'ring':ring,'parent_key':kek}]}));env['CITADEL_KEY_HANDLE_POLICY']=str(policy)
  body={'name':'patient-records','key_type':'DataEncrypting','parent_id':kek}
  if record_suite is not None:body['record_suite']=record_suite
  old_a=call('POST','/api/keys',body,manager,expected=(201,))['key_id'];old_b=call('POST','/api/keys',body,manager,expected=(201,))['key_id'];assert old_a!=old_b
  initial=len(ledger());base_key_count=len(list((data/'keys').glob('*.json')))
  status('unknown-operation',manager,(404,));status('unknown-operation',reader,(403,))
  call('GET','/api/v2/kms/key-creation-operations/invalid%20operation',token=manager,expected=(400,))
  call('POST','/api/keys',body,reader,'forbidden',(403,));call('POST','/api/keys',body,outsider,'forbidden',(403,));call('POST','/api/keys',body,'invalid','forbidden',(401,));assert len(ledger())==initial
  call('POST','/api/keys',dict(body,key_type='Symmetric'),manager,'unsupported',(400,));call('POST','/api/keys',body,manager,'',(400,));assert len(ledger())==initial
  connection=http.client.HTTPConnection('127.0.0.1',port,timeout=10);encoded=json.dumps(body).encode();connection.putrequest('POST','/api/keys');connection.putheader('Authorization','Bearer '+manager);connection.putheader('Content-Type','application/json');connection.putheader('Content-Length',str(len(encoded)));connection.putheader('Idempotency-Key','one');connection.putheader('Idempotency-Key','two');connection.endheaders(encoded);response=connection.getresponse();assert response.status==400;response.read();connection.close();assert len(ledger())==initial

  assert len(list((data/'keys').glob('*.json')))==base_key_count,'denied request created material'
  with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
   responses=list(pool.map(lambda _:request(port,'POST','/api/keys',manager,body,'parallel-create'),range(8)))
  assert all(code==201 for code,_ in responses),responses;identities={value['key_id'] for _,value in responses};assert len(identities)==1;assert len(list((data/'keys').glob('*.json')))==base_key_count+1;kid=identities.pop();before=material_hash(kid);assert reserved('parallel-create')['ready']
  assert call('POST','/api/keys',body,manager,'parallel-create',(201,))['key_id']==kid;assert material_hash(kid)==before
  actual_suite=material(kid)[0].get('record_suite') or 'x25519-mlkem768'
  assert actual_suite==(record_suite or 'x25519-mlkem768')
  other_suite='p384-mlkem1024' if actual_suite=='x25519-mlkem768' else 'x25519-mlkem768'
  call('POST','/api/keys',dict(body,record_suite=other_suite),manager,'parallel-create',(409,))
  if record_suite is None:
   assert call('POST','/api/keys',dict(body,record_suite=actual_suite),manager,'parallel-create',(201,))['key_id']==kid
  call('POST','/api/keys',dict(body,record_suite='xwing-hqc1-v51-experimental'),manager,'unsupported-suite',(400,))
  assert material_hash(kid)==before and reserved('unsupported-suite') is None
  before_status=(data/'resource-collections.json').read_bytes();published=status('parallel-create');assert published['status']=='completed' and published['result']=={'key_id':kid}
  status('parallel-create',survivor,(404,));status('parallel-create',outsider,(404,));status('parallel-create',admin,(404,));status('parallel-create',reader,(403,))
  call('DELETE','/api/v2/kms/key-creation-operations/parallel-create',token=manager,expected=(405,));assert (data/'resource-collections.json').read_bytes()==before_status and material_hash(kid)==before
  blob=functional(kid);assert call('POST','/api/keys',body,manager,'parallel-create',(201,))['key_id']==kid;assert material_hash(kid)==before
  conflicting_parent=key('KeyEncrypting',domain);before_conflicts=len(list((data/'keys').glob('*.json')))
  for changed in [dict(body,name='different-name'),dict(body,policy_id='different-policy'),dict(body,parent_id=conflicting_parent)]:call('POST','/api/keys',changed,manager,'parallel-create',(409,))
  assert len(list((data/'keys').glob('*.json')))==before_conflicts,'conflicting retry generated extra keys'
  assert material_hash(kid)==before and len(ledger())==initial+1
  # A completed response is deliberately never read by the caller.
  connection=send_without_read(port,manager,dict(body,name='discarded-response'),'lost-response')
  end=time.monotonic()+15
  while time.monotonic()<end:
   entry=reserved('lost-response')
   if entry and entry['ready']:break
   time.sleep(.01)
  else:raise AssertionError('lost-response operation did not durably finish')
  lost=entry['key_id'];lost_hash=material_hash(lost);connection.close();lost_status=status('lost-response');assert lost_status['status']=='completed' and lost_status['result']=={'key_id':lost};observations.append({'case':'caller-discarded-response','key_id':lost,'material_sha256':lost_hash,'response_read':False,'ready_on_disk':True})
 with server_process(api,data,env) as (port,_):
  assert status('lost-response')['result']=={'key_id':lost}
  assert call('POST','/api/keys',dict(body,name='discarded-response'),manager,'lost-response',(201,))['key_id']==lost;assert material_hash(lost)==lost_hash;functional(lost)
  handle=call('POST',handle_path,{},worker);assert json.loads((data/'resource-collections.json').read_text())['schema_version']==4
  handle_blob=call('POST',handle_path+'/encrypt',{'plaintext_hex':'0001ff','aad_hex':''},worker);assert call('POST',handle_path+'/decrypt',{'blob':handle_blob,'aad_hex':''},worker)=={'plaintext_hex':'0001ff'}
  call('POST','/api/keys',body,worker,'handle-cannot-create',(403,))

  assert call('POST','/api/keys',body,manager,'parallel-create',(201,))['key_id']==kid
  value=call('POST','/api/v1/records/retry/decrypt',{'blob':blob,'aad':'retry','context':'g13'},manager);assert value['plaintext']==public_test
 # A hard cut after actual material persistence but before the generation audit completes.
 with server_process(api,data,env) as (port,process):
  # Prove this restarted instance can authenticate the creator before interrupting audit I/O.
  value=call('POST','/api/v1/records/retry/decrypt',{'blob':blob,'aad':'retry','context':'g13'},manager)
  assert value['plaintext']==public_test
  audit=data/'citadel-audit.jsonl';saved=root/'pre-cut-audit.jsonl';audit.rename(saved);os.mkfifo(audit,0o600)
  connection=None;cut=None
  try:
   connection=send_without_read(port,manager,dict(body,name='cut-before-ready'),'crash-before-ready')
   end=time.monotonic()+20
   while time.monotonic()<end and process.poll() is None:
    entry=reserved('crash-before-ready')
    if entry and (data/'keys'/f"{entry['key_id']}.json").exists():
     waits=[]
     for task in (Path('/proc')/str(process.pid)/'task').iterdir():
      try:
       if (task/'wchan').read_text().strip()=='wait_for_partner':waits.append(task.name)
      except FileNotFoundError:pass
     if waits:cut={'key_id':entry['key_id'],'ready':entry['ready'],'material_sha256':material_hash(entry['key_id']),'blocked_threads':waits,'response_read':False};break
    time.sleep(.01)
   if not cut or cut['ready']:
    import select
    entry=reserved('crash-before-ready')
    response_status=None
    if select.select([connection],[],[],0)[0]:
     response_status=connection.recv(128,socket.MSG_PEEK).split(b'\r\n',1)[0].decode('ascii',errors='replace')
    waits=[]
    for task in (Path('/proc')/str(process.pid)/'task').glob('*'):
     try:waits.append((task/'wchan').read_text().strip())
     except FileNotFoundError:pass
    raise AssertionError(dict(case='missed material-before-audit cut',reserved=bool(entry),ready=entry and entry['ready'],process_exit=process.poll(),wait_channels=sorted(set(waits)),http_status=response_status))
   began=time.monotonic()
   code,_=request(port,'GET','/api/v2/kms/key-creation-operations/crash-before-ready',manager,timeout=1)
   cut['status_poll_ms']=(time.monotonic()-began)*1000
   assert code==503, ('status released during blocked audit append',code)
   cut['status_poll']='service-unavailable-during-audit-fault'
   assert material_hash(cut['key_id'])==cut['material_sha256']
   connection.close();connection=None;process.kill();process.wait(timeout=10)
  finally:
   if connection:connection.close()
   if process.poll() is None:process.kill();process.wait(timeout=10)
   if audit.is_fifo():audit.unlink()
   saved.rename(audit)
  observations.append(dict(case='hard-cut-before-audit-ready',**cut))
 with server_process(api,data,env) as (port,_):
  pending_catalog=(data/'resource-collections.json').read_bytes()
  before_resume=status('crash-before-ready')
  assert before_resume['status']=='reserved' and before_resume['result'] is None
  assert (data/'resource-collections.json').read_bytes()==pending_catalog
  assert material_hash(cut['key_id'])==cut['material_sha256']
  resumed=call('POST','/api/keys',dict(body,name='cut-before-ready'),manager,'crash-before-ready',(201,))['key_id'];assert resumed==cut['key_id'] and material_hash(resumed)==cut['material_sha256'];functional(resumed);assert status('crash-before-ready')['result']=={'key_id':resumed}
  # Failed required append must withhold the response and preserve the reservation.
  audit=data/'citadel-audit.jsonl';saved=root/'pre-failed-append.jsonl';audit.rename(saved);audit.mkdir()
  try:
   call('POST','/api/keys',dict(body,name='failed-required-audit'),manager,'failed-audit',(503,))
   entry=reserved('failed-audit');assert entry and not entry['ready'] and (data/'keys'/f"{entry['key_id']}.json").exists(),'audit fault missed post-material boundary'
   fault={'key_id':entry['key_id'],'material_sha256':material_hash(entry['key_id']),'ready':entry['ready']}
  finally:audit.rmdir();saved.rename(audit)
  observations.append(dict(case='failed-required-audit-no-result',**fault))
 with server_process(api,data,env) as (port,_):
  recovered=call('POST','/api/keys',dict(body,name='failed-required-audit'),manager,'failed-audit',(201,))['key_id'];assert recovered==fault['key_id'] and material_hash(recovered)==fault['material_sha256'];functional(recovered)
 # A separate surviving owner/parent supplies the detached-source positive control.
 with server_process(api,data,env) as (port,_):
  recovery_body=dict(body,name='detached-recovery',parent_id=surviving_kek)
  recovery_key=call('POST','/api/keys',recovery_body,survivor,'detached-recovery',(201,))['key_id'];call('POST',f'/api/keys/{recovery_key}/activate',{})
  recovery_blob=call('POST',f'/api/v1/keys/{recovery_key}/records/recovery/encrypt',{'plaintext':public_test,'aad':'recovery','context':'g13'},survivor)
  recovery_hash=material_hash(recovery_key)
 # Native package must carry the same reservation identity and original material.
 catalog_path=data/'resource-collections.json';original_catalog=catalog_path.read_bytes();bad_catalog=json.loads(original_catalog);bad_request=next(iter(bad_catalog['creations'].values()))['request'];bad_request.get('p384_mlkem1024',bad_request)['parent_key']=domain;catalog_path.write_text(json.dumps(bad_catalog));bad_archive=root/'bad-native.ctdlbak'
 refused=subprocess.run([cli,'backup','create-native',str(bad_archive)],env=dict(env,CITADEL_DATA_DIR=str(data)),capture_output=True);assert refused.returncode!=0 and not bad_archive.exists();catalog_path.write_bytes(original_catalog);observations.append({'case':'mismatched-reservation-native-archive','refused':True})
 archive=root/'native.ctdlbak';offline(data,'backup','create-native',str(archive));offline(data,'backup','verify',str(archive));restored=root/'restored';offline(restored,'backup','restore-native',str(archive))
 with server_process(api,restored,env) as (port,_):
  assert status('parallel-create')['result']=={'key_id':kid}
  assert call('POST','/api/keys',body,manager,'parallel-create',(201,))['key_id']==kid
  value=call('POST','/api/v1/records/retry/decrypt',{'blob':blob,'aad':'retry','context':'g13'},manager);assert value['plaintext']==public_test
  assert call('POST',handle_path+'/decrypt',{'blob':handle_blob,'aad_hex':''},worker)=={'plaintext_hex':'0001ff'}
 # A completed reservation whose material is missing must never silently remint.
 missing_data=root/'missing-ready-data';shutil.copytree(data,missing_data);path=missing_data/'resource-collections.json';catalog=json.loads(path.read_text());index=hashlib.sha256(b'citadel-native-dek-create-v1'+len(manager_id).to_bytes(8,'big')+manager_id.encode()+len('parallel-create').to_bytes(8,'big')+b'parallel-create').hexdigest();missing_id=secrets.token_hex(16);catalog['creations'][index]['key_id']=missing_id;path.write_text(json.dumps(catalog));missing_count=len(list((missing_data/'keys').glob('*.json')))
 with server_process(api,missing_data,env) as (port,_):
  code,value=request(port,'POST','/api/keys',manager,body,'parallel-create');assert code==503 and 'key_id' not in value;assert not (missing_data/'keys'/f'{missing_id}.json').exists() and len(list((missing_data/'keys').glob('*.json')))==missing_count
 observations.append({'case':'ready-reservation-missing-material','denied_without_remint':True})
 with server_process(api,data,env) as (port,_):
  call('POST',f'/api/keys/{kid}/revoke',{'reason':'creation replay withdrawal'})
  denied=call('POST','/api/keys',body,manager,'parallel-create',(409,503));assert 'key_id' not in denied
  withdrawn=status('parallel-create');assert withdrawn['status']=='completed' and withdrawn['result']=={'key_id':kid}
  call('POST',f'/api/keys/{kek}/revoke',{'reason':'parent withdrawn'})
  call('POST','/api/keys',dict(body,name='discarded-response'),manager,'lost-response',(403,))
  status('lost-response',manager,(403,))
  call('DELETE','/api/auth/keys/'+manager_id)
  call('POST','/api/keys',dict(body,name='discarded-response'),manager,'lost-response',(401,))
  status('lost-response',manager,(401,))
  assert reserved('lost-response')['key_id']==lost and material_hash(lost)==lost_hash
 assert len(list((data/'keys').glob('*.json')))==base_key_count+len(ledger())+2,'unexpected orphan key outside reservations/known controls'
 result={'operation_samples':operation_samples,'response_samples':response_samples,'native_key_count':len(list((data/'keys').glob('*.json'))),'base_key_count':base_key_count,'reservation_count':len(ledger()),'known_additional_control_keys':2,'result':'PASS','checks':len(checks),'http':checks,'observations':observations,'parallel_requests':len(responses),'parallel_identity_count':1,'initial_material_sha256':before,'api_sha256':hashlib.sha256(Path(api).read_bytes()).hexdigest(),'cli_sha256':hashlib.sha256(Path(cli).read_bytes()).hexdigest(),'record_suite':actual_suite,'scope':'Native DataEncrypting key creation with single-writer file metadata','native_archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest()}
 (root/'disposable-secrets.json').write_text(json.dumps({'master':master.hex(),'admin':admin,'manager':manager,'manager_id':manager_id}))
 if package is not None:
  package.mkdir(mode=0o700)
  fixture={'master':master.hex(),'admin':admin,'survivor':survivor,'revoked_manager':manager,'request':recovery_body,'operation':'detached-recovery','key_id':recovery_key,'material_sha256':recovery_hash,'blob':recovery_blob,'plaintext':public_test,'api_sha256':result['api_sha256'],'cli_sha256':result['cli_sha256']}
  (package/'fixture.json').write_text(json.dumps(fixture))
  for name,path in [('native.ctdlbak',archive),('credentials.json',credentials),('journal',root/'journal'),('checkpoint',root/'checkpoint')]:
   if path.is_dir():shutil.copytree(path,package/name)
   else:shutil.copy2(path,package/name)
  (package/'inventory.json').write_text(json.dumps({str(p.relative_to(package)):hashlib.sha256(p.read_bytes()).hexdigest() for p in package.rglob('*') if p.is_file()}))
  os.sync()

 return result
if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('api');parser.add_argument('cli');parser.add_argument('output',type=Path);parser.add_argument('--package',type=Path);parser.add_argument('--record-suite',choices=['x25519-mlkem768','p384-mlkem1024']);args=parser.parse_args()
 if not __debug__:raise RuntimeError('requires assertions')
 os.umask(0o077);result=run(str(Path(args.api).resolve()),str(Path(args.cli).resolve()),args.output.with_suffix('.work'),args.package,args.record_suite);args.output.write_text(json.dumps(result,indent=2)+'\n')
