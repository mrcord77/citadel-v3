from vm import D,OUT
from pathlib import Path
import socket,struct,subprocess,time,json,sys,tempfile
with tempfile.TemporaryDirectory(dir=D) as tmp:
 p=Path(tmp);file=p/'control.raw';file.write_bytes(bytes(8192))
 svc=subprocess.Popen([sys.executable,str(D/'volatile_disk.py'),tmp,str(p/'counts.json')])
 try:
    def exact(s,n):
        b=b''
        while len(b)<n:
            chunk=s.recv(n-len(b));assert chunk;b+=chunk
        return b
    def connect():
        s=socket.socket(socket.AF_UNIX);s.connect(str(p/'nbd.sock'))
        magic,opt,flags=struct.unpack('>QQH',exact(s,18))
        s.sendall(struct.pack('>IQII',3,opt,1,7)+b'control')
        assert struct.unpack('>QH',exact(s,10))[0]==8192
        return s
    def write(s,char,flag=0):
        s.sendall(struct.pack('>IHHQQI',0x25609513,flag,1,1,0,4096)+char*4096)
        assert struct.unpack('>IIQ',exact(s,16))[1]==0
    def flush(s):
        s.sendall(struct.pack('>IHHQQI',0x25609513,0,3,2,0,0))
        assert struct.unpack('>IIQ',exact(s,16))[1]==0
    for i in range(100):
        if (p/'nbd.sock').is_socket():break
        time.sleep(.05)
    with connect() as s:write(s,b'A')
    assert file.read_bytes()[:4096]==bytes(4096)
    with connect() as s:write(s,b'B');flush(s)
    assert file.read_bytes()[:4096]==b'B'*4096
    with connect() as s:write(s,b'C',1)
    assert file.read_bytes()[:4096]==b'C'*4096
    (OUT/'disk-control.json').write_text(json.dumps({'unflushed_write_lost':True,'flushed_write_retained':True,'force_unit_access_write_retained':True},indent=2)+'\n')
 finally:svc.terminate();svc.wait()
