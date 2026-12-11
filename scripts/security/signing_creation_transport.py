"""Loopback-only disposable provisioning test transport (no production client)."""
import json,socket
from urllib.request import Request,urlopen
from urllib.error import HTTPError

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



def expiration_runs(directory):
 """Count completed startup/periodic expiry records, never a partial final write."""
 path=directory/'citadel-audit.jsonl'
 if not path.exists():return 0
 raw=path.read_bytes();lines=raw.split(b'\n')[:-1]
 return sum(isinstance((row:=json.loads(line)).get('action'),dict) and 'ExpirationCheckRun' in row['action'] for line in lines if line)


def wait_for_startup_expiration(directory,before,process):
 """Do not redirect the background startup append into a fault meant for create."""
 import time
 deadline=time.monotonic()+30
 while time.monotonic()<deadline and process.poll() is None:
  current=expiration_runs(directory)
  if current>before:return dict(before=before,after=current)
  time.sleep(.01)
 raise AssertionError(('startup expiration audit record not observed',before,process.poll()))
