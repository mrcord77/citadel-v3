from pathlib import Path
import os, socket, subprocess, time
D=Path(__file__).resolve().parent
OUT=Path((D/'evidence-dir').read_text().strip())
roles=['state','keys','journal','redis']
class Guest:
    def __init__(self,images,label):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            self.port=sock.getsockname()[1]
        self.log=OUT/(label+'.boot.log')
        self.stream=self.log.open('wb')
        cmd=[str(D/'tools/usr/bin/qemu-system-x86_64'),'-machine','pc,accel=tcg','-cpu','max','-smp','2','-m','640M',
             '-L',str(D/'bios'),'-bios',str(D/'bios/bios-256k.bin'),'-nodefaults','-display','none','-serial','stdio',
             '-no-reboot','-kernel','/mnt/c/Program Files/WSL/tools/kernel','-initrd',str(D/'guest.gz'),
             '-append','console=ttyS0 rdinit=/init panic=-1 quiet net.ifnames=0',
             '-netdev',f'user,id=n,hostfwd=tcp:127.0.0.1:{self.port}-:8443','-device','virtio-net-pci,netdev=n,romfile=']
        for i,role in enumerate(roles):
            if (images/'nbd.sock').is_socket():
                drive=f'file=nbd+unix:///{role}?socket={images}/nbd.sock,format=raw,if=none,id=d{i},cache=writeback'
            else:drive=f'file={images}/{role}.raw,format=raw,if=none,id=d{i},cache=none,aio=threads'
            cmd+=['-drive',drive,
                  '-device',f'virtio-blk-pci,drive=d{i}']
        self.p=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=self.stream,stderr=subprocess.STDOUT,
                          env=dict(os.environ,LD_LIBRARY_PATH=str(D/'tools/usr/lib/x86_64-linux-gnu')))
    def wait(self,marker):
        for _ in range(360):
            if marker in self.log.read_bytes(): return
            if self.p.poll() is not None: break
            time.sleep(.25)
        raise RuntimeError(self.log.read_text(errors='replace')[-1700:])
    def command(self,cmd):
        self.p.stdin.write((cmd+'\n').encode()); self.p.stdin.flush()
    def cut(self):
        self.p.kill(); self.p.wait(); self.stream.close()
    def halt(self):
        self.command('halt'); self.p.wait(timeout=40); self.stream.close()
