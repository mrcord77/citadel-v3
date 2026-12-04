import sys
from api import *
from concurrent.futures import ThreadPoolExecutor,as_completed
from threading import Barrier
import argparse, hashlib, shutil, secrets
parser=argparse.ArgumentParser()
parser.add_argument('label')
args=parser.parse_args()
label=args.label; fault=label.split('-')[-1]
images=D/label
images.mkdir()
for role in roles:
 subprocess.run(['cp','--sparse=always',str(D/(role+'.raw')),str(images/(role+'.raw'))],check=True)
state=json.loads((D/'fixture.json').read_text())
key=state['key']
reader=state['reader']['api_key']
dead=state['revoked']
orig=state['record']
summary={'trial':label,'cache':'none','aio':'threads','flushes_ignored':False,'filesystem':'ext4','api_sha256':(D/'api.sha').read_text().split()[0]}
ledger=(D/(label+'.ledger')).open('x')
def ack(kind,value):
 ledger.write(json.dumps({'op':kind,'value':value})+'\n');ledger.flush();os.fsync(ledger.fileno())
def exact(g,record):
 status,body=read(g,record,reader)
 assert status==200 and body.get('plaintext')==record['text'], (record['i'],status)
def revoke_cred(g):
 ok(g,'/api/auth/keys/'+dead['key_id'],method='DELETE');ack('credential-revoked',dead['key_id'])
def fresh_message(g):
 text=secrets.token_hex(20)
 blob=ok(g,f'/api/keys/{key}/encrypt',{'context':'message','plaintext':text,'aad':'a'})
 return text,{'context':'message','blob':blob,'aad':'a'}
def deny(status,body):
 assert status in (400,401,403,404,503) and 'plaintext' not in body,(status,body.keys())
def rotate(g):
 ok(g,f'/api/keys/{key}/rotate',{})
def crash(g):
 g.cut()
 assert g.p.returncode==-9
if os.getenv('VOLATILE_DISK'):
    import atexit
    svc=subprocess.Popen([sys.executable,str(D/'volatile_disk.py'),str(images),str(images/'cache.json')])
    atexit.register(lambda: (svc.terminate(),svc.wait()))
    for _ in range(100):
        if (images/'nbd.sock').is_socket():break
        time.sleep(.05)
    assert (images/'nbd.sock').is_socket()
    summary.update(cache='volatile RAM overlay; FLUSH or FUA commits pending writes',aio='NBD')
g=boot(images,label+'-before')
try:
 if label.startswith('cut'):
    records=[orig];rotations=0;unknown=0
    revoke_cred(g)
    message,legacy=fresh_message(g)
    assert ok(g,'/api/decrypt',legacy)['plaintext']==message
    ack('message-read',legacy)
    terminal_key=ok(g,'/api/keys',{'name':'retired','key_type':'DataEncrypting','parent_id':state['kek']},status=201)['key_id']
    ok(g,f'/api/keys/{terminal_key}/activate',{})
    retired=write(g,terminal_key,1000)
    ok(g,f'/api/keys/{terminal_key}/revoke',{'reason':'fixture'});ack('key-revoked',terminal_key)
    rotate(g);rotations+=1;ack('rotation',True)
    for i in range(1,5):
        rec=write(g,key,i);ack('record',rec);records.append(rec)
    workers=8
    gate=Barrier(workers)
    def operations(worker):
        nonlocal_dummy=None
        gate.wait(timeout=10)
        out=[]
        for step in range(8):
            kind='rotate' if worker==0 else 'write'
            try:
                if worker==0:
                    rotate(g); value=True
                else:
                    value=write(g,key,10+worker*10+step)
            except (OSError,TimeoutError) as e:
                return out,1
            with lock:
                ack(kind,value)
                successes.append(1)
                if len(successes)==threshold:
                    crash(g)
            out.append((kind,value))
        return out,0
    import threading
    threshold=int(label[3:])
    lock=threading.Lock();successes=[]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for f in as_completed([pool.submit(operations,i) for i in range(workers)]):
            events,n=f.result();unknown+=n
            for op,val in events:
                if op=='rotate':rotations+=1
                else:records.append(val)
    assert len(successes)>=threshold and unknown>0
    g=boot(images,label+'-recovered')
    for rec in records:exact(g,rec)
    probe=write(g,key,5000)
    assert probe['blob']['key_version']>=1+rotations
    code,b=read(g,orig,dead['api_key']);assert code==401 and 'plaintext' not in b
    code,b=read(g,retired);deny(code,b);assert code!=503
    code,b=call(g,'/api/decrypt',legacy);deny(code,b);assert code==400
    summary.update(verified_records=len(records),acknowledged_rotations=rotations,observed_key_version=probe['blob']['key_version'],
                   active_workload_acks_before_cut=threshold,no_response_requests=unknown,
                   revoked_reader_http=401,revoked_key_http=read(g,retired)[0],duplicate_http=code)
 else:
    message,legacy=fresh_message(g)
    prior=write(g,key,100)
    if label.startswith(('flush-','write-')):
        (images/(('fail-' if label.startswith('flush-') else 'writefail-')+fault)).touch()
    else:
        g.command('fault-'+fault);g.wait(('FAULT_ACTIVE_'+fault).encode())
    if fault=='keys':
        status,body=call(g,f'/api/keys/{key}/rotate',{})
    elif fault=='journal':
        status,body=call(g,f'/api/keys/{key}/revoke',{'reason':'fault trial'})
    else:
        status,body=call(g,'/api/decrypt',legacy)
    summary['fault_response']=status
    ack('fault_response',status)
    summary['disclosed_plaintext_during_fault']='plaintext' in body
    crash(g);(images/('fail-'+fault)).unlink(missing_ok=True);(images/('writefail-'+fault)).unlink(missing_ok=True);g=boot(images,label+'-recovered')
    if fault=='journal':
        code,b=read(g,prior,reader)
        summary['after_recovery_read_http']=code
        if status==200:deny(code,b)
        elif code==200:assert b['plaintext']==prior['text']
        else:deny(code,b)
    else:
        exact(g,prior)
    if fault=='keys':
        version=write(g,key,101)['blob']['key_version']
        summary['after_recovery_version']=version
        if status==200:assert version==prior['blob']['key_version']+1
    if fault=='redis':
        code,b=call(g,'/api/decrypt',legacy)
        summary['after_recovery_message_http']=code
        if status==200:assert body.get('plaintext')==message;deny(code,b)
        elif code==200:assert b['plaintext']==message
        else:deny(code,b)
    assert status>=400 and 'plaintext' not in body,summary
 summary['result']='pass'
finally:
 if g.p.poll() is None:g.cut()
 if os.getenv('VOLATILE_DISK'):
    stats=images/'cache.json'
    for _ in range(100):
        if stats.exists() and len(json.loads(stats.read_text()))>=8:break
        time.sleep(.05)
    entries=json.loads(stats.read_text());assert len(entries)>=8
    (OUT/(label+'-cache.json')).write_text(json.dumps(entries,indent=2)+'\n')
    summary['first_cut_discarded_pages']={e['device']:e['dropped_4k_pages'] for e in entries[:4]}
    if label.startswith(('flush-','write-')):
        summary['observed_durability_errors']=sum(e['durability_errors'] for e in entries)
        assert summary['observed_durability_errors']>0
 ledger.close()
 (OUT/(label+'.json')).write_text(json.dumps(summary,indent=2)+'\n')
 print(summary,flush=True)
