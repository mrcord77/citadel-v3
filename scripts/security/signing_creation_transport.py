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

