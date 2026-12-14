"""Disposable, bounded PostgreSQL fixtures for host Docker and an isolated KVM guest.

The native chroot mode is test-only, must run as root in the disposable guest,
and executes the PostgreSQL binaries from a separately recorded image export.
"""
import os,signal,subprocess,time
from pathlib import Path

class DockerPostgres:
 def __init__(self,name,password):self.name,self.password=name,password;self.created=False
 def command(self,*args,input=None):return subprocess.run(['docker',*args],input=input,capture_output=True,check=True).stdout
 def provenance(self):return self.command('image','inspect','postgres:16-alpine','--format','{{.Id}}').decode().strip()
 def start(self,port):
  self.command('run','--detach','--name',self.name,'--memory','256m','--cpus','1','--tmpfs','/var/lib/postgresql/data:rw,size=128m','-e','POSTGRES_PASSWORD='+self.password,'-p',f'127.0.0.1:{port}:5432','postgres:16-alpine');self.created=True
 def ready(self):
  # The image's temporary bootstrap server accepts local sockets before its TCP server starts.
  query = ['docker', 'exec', '-e', 'PGPASSWORD', self.name, 'psql', '-w', '-h', '127.0.0.1',
           '-U', 'postgres', '-Atc', 'SELECT 1']
  ready = subprocess.run(query, env=dict(os.environ, PGPASSWORD=self.password), capture_output=True)
  return ready.returncode == 0 and ready.stdout.strip() == b'1'
 def sql(self,statement):return self.command('exec','-i',self.name,'psql','-U','postgres','-v','ON_ERROR_STOP=1','-At',input=statement.encode()).decode().strip()
 def dump(self):return self.command('exec',self.name,'pg_dump','-U','postgres','--schema=citadel_state')
 def restore(self,raw):self.command('exec','-i',self.name,'psql','-U','postgres','-v','ON_ERROR_STOP=1',input=raw)
 def pause(self):self.command('pause',self.name)
 def resume(self):self.command('unpause',self.name)
 def close(self):return not self.created or subprocess.run(['docker','rm','--force',self.name],capture_output=True).returncode==0

class NativeGuestPostgres:
 def __init__(self,root,password,evidence):
  if os.geteuid()!=0:raise RuntimeError('native PostgreSQL fixture requires the disposable root guest')
  self.root,self.password,self.evidence=Path(root),password,evidence;self.process=None;self.log=None;self.port=None
 def provenance(self):return (self.root/'citadel-image-provenance.txt').read_text().strip()
 def command(self,*args,input=None):
  env=dict(os.environ,PGPASSWORD=self.password,PATH='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
  return subprocess.run(['chroot',str(self.root),*args],env=env,input=input,capture_output=True,check=True).stdout
 def start(self,port):
  self.port=port
  password=self.root/'tmp/credential-init-password';password.write_text(self.password+'\n');os.chmod(password,0o600);os.chown(password,70,70)
  self.command('/usr/local/bin/gosu','postgres','initdb','-D','/var/lib/postgresql/data','--auth-local=trust','--auth-host=scram-sha-256','--pwfile=/tmp/credential-init-password','--no-locale','--encoding=UTF8')
  password.unlink()
  self.log=(self.evidence/'postgres-native.log').open('wb')
  self.process=subprocess.Popen(['chroot',str(self.root),'/usr/local/bin/gosu','postgres','/usr/local/bin/postgres','-D','/var/lib/postgresql/data','-h','127.0.0.1','-p',str(port)],stdout=self.log,stderr=subprocess.STDOUT)
 def ready(self):
  return subprocess.run(['chroot',str(self.root),'/usr/local/bin/pg_isready','-U','postgres','-h','127.0.0.1','-p',str(self.port)],capture_output=True).returncode==0
 def sql(self,statement):return self.command('psql','-U','postgres','-h','127.0.0.1','-p',str(self.port),'-v','ON_ERROR_STOP=1','-At',input=statement.encode()).decode().strip()
 def dump(self):return self.command('pg_dump','-U','postgres','-h','127.0.0.1','-p',str(self.port),'--schema=citadel_state')
 def restore(self,raw):self.command('psql','-U','postgres','-h','127.0.0.1','-p',str(self.port),'-v','ON_ERROR_STOP=1',input=raw)
 def pause(self):os.kill(self.process.pid,signal.SIGSTOP)
 def resume(self):os.kill(self.process.pid,signal.SIGCONT)
 def close(self):
  if self.process is not None:
   self.process.terminate()
   try:self.process.wait(timeout=15)
   except subprocess.TimeoutExpired:self.process.kill();self.process.wait()
  if self.log:self.log.close()
  return self.process is None or self.process.returncode==0