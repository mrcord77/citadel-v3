"""Disposable NBD disks. Guest writes live in RAM until FLUSH or FUA; disconnect drops RAM."""
import json, os, socket, struct, sys, threading
from pathlib import Path
D=Path(sys.argv[1]); stats=Path(sys.argv[2]); svc=socket.socket(socket.AF_UNIX);svc.bind(str(D/'nbd.sock'));svc.listen()
def exact(sock,n):
    out=bytearray()
    while len(out)<n:
        part=sock.recv(n-len(out))
        if not part:raise EOFError
        out.extend(part)
    return bytes(out)
lock=threading.Lock();receipts=[]
def serve(c):
    def send(fmt,*args):c.sendall(struct.pack('>'+fmt,*args))
    def get(fmt):return struct.unpack('>'+fmt,exact(c,struct.calcsize('>'+fmt)))
    def opt_reply(op,kind,data=b''):
        send('QIII',0x3e889045565a9,op,kind,len(data));c.sendall(data)
    with c:
        send('QQH',0x4e42444d41474943,0x49484156454f5054,3)
        flags,=get('I')
        while True:
            magic,op,length=get('QII');p=exact(c,length)
            if op in (6,7): name=p[4:4+int.from_bytes(p[:4],'big')].decode()
            elif op==1:name=p.decode()
            else:opt_reply(op,0x80000001);continue
            assert name in ('state','keys','redis','journal','control')
            path=D/(name+'.raw');size=path.stat().st_size
            if op==1:
                send('QH',size,13)
                if not flags&2:c.sendall(bytes(124))
                break
            opt_reply(op,3,struct.pack('>HQH',0,size,13))
            opt_reply(op,1)
            if op==7:break
        with path.open('r+b',buffering=0) as disk:
            pages={};counts=dict(device=name,writes=0,flushes=0,fua=0,durability_errors=0,dropped_4k_pages=0)
            def flush():
                for idx,page in pages.items():os.pwrite(disk.fileno(),page,idx*4096)
                os.fsync(disk.fileno());pages.clear()
            try:
                while True:
                    magic,flags,op,handle,offset,n=get('IHHQQI')
                    assert magic==0x25609513
                    if op==2:break
                    if ((op==3 or op==1 and flags&1) and (D/('fail-'+name)).exists()) or (op==1 and (D/('writefail-'+name)).exists()):
                        if op==1:exact(c,n)
                        counts['durability_errors']+=1
                        send('IIQ',0x67446698,5,handle);continue
                    if op==3: flush();counts['flushes']+=1
                    elif op in (0,1):
                        assert offset+n<=size
                        if op==1:input_data=exact(c,n);counts['writes']+=1
                        else:output=bytearray()
                        cursor=0
                        while cursor<n:
                            idx,at=divmod(offset+cursor,4096);take=min(4096-at,n-cursor)
                            page=pages.get(idx)
                            if page is None:page=bytearray(os.pread(disk.fileno(),4096,idx*4096))
                            if op==1:
                                page[at:at+take]=input_data[cursor:cursor+take];pages[idx]=page
                            else:output.extend(page[at:at+take])
                            cursor+=take
                        if op==1 and flags&1:flush();counts['fua']+=1
                    else:
                        send('IIQ',0x67446698,22,handle);continue
                    send('IIQ',0x67446698,0,handle)
                    if op==0:c.sendall(output)
            except (EOFError,ConnectionError):pass
            finally:
                counts['dropped_4k_pages']=len(pages)
                with lock:
                    receipts.append(counts);tmp=stats.with_suffix('.tmp');tmp.write_text(json.dumps(receipts,indent=2));os.replace(tmp,stats)
while True:
    c,_=svc.accept();threading.Thread(target=serve,args=(c,),daemon=True).start()
