#!/usr/bin/env python3
"""Assemble clean_restore_vm.sh inputs from installed Ubuntu distribution packages.
No downloads, host credentials, /home files, application data or private keys are read.
Install prerequisites separately; this program records their exact package versions.
"""
import argparse,gzip,hashlib,json,os,platform,re,shutil,subprocess,sys,sysconfig,tempfile
from pathlib import Path


def run(*args,**kw):
    return subprocess.check_output(args,text=True,**kw).strip()


def module_plan(kernel,names):
    result=[];seen=set()
    for name in names:
        for line in run('modprobe','--set-version',kernel,'--show-depends',name).splitlines():
            if line.startswith('builtin '):continue
            fields=line.split()
            if len(fields)!=2 or fields[0]!='insmod':raise ValueError('unexpected module dependency command')
            path=Path(fields[1])
            if not str(path).startswith('/lib/modules/'+kernel+'/') and not str(path).startswith('/usr/lib/modules/'+kernel+'/'):raise ValueError('module is outside selected kernel tree')
            if path not in seen:seen.add(path);result.append(path)
    return result


def stage_module(source,target):
    target.parent.mkdir(parents=True,exist_ok=True)
    if source.suffix=='.zst':
        with target.open('wb') as out:subprocess.run(['zstd','-q','-d','-c',str(source)],stdout=out,check=True)
    elif source.suffix=='.xz':
        with target.open('wb') as out:subprocess.run(['xz','-d','-c',str(source)],stdout=out,check=True)
    elif source.suffix=='.gz':target.write_bytes(gzip.decompress(source.read_bytes()))
    elif source.suffix=='.ko':shutil.copyfile(source,target)
    else:raise ValueError('unsupported kernel module compression')
    target.chmod(0o644)


def dependencies(binaries):
    result=set()
    for binary in binaries:
        proc=subprocess.run(['ldd',str(binary)],text=True,capture_output=True)
        if proc.returncode and 'not a dynamic executable' not in proc.stderr+proc.stdout and 'statically linked' not in proc.stderr+proc.stdout:raise RuntimeError('ldd failed for '+str(binary))
        for line in proc.stdout.splitlines():
            if 'not found' in line:raise RuntimeError('unresolved dependency for '+str(binary))
            match=re.search(r'(?:=>\s*)?(/[^\s]+)',line)
            if match:result.add(Path(match[1]))
    return result


def copy_absolute(source,root):
    target=root/str(source).lstrip('/');target.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(source,target);target.chmod(0o755)


def build(output,kernel=None):
    if sys.platform!='linux' or platform.machine()!='x86_64':raise RuntimeError('requires x86_64 Linux')
    if output.exists():raise FileExistsError('use a new output directory')
    if kernel is None:
        versions=[p.name[len('vmlinuz-'):] for p in Path('/boot').glob('vmlinuz-*-generic')]
        if not versions:raise RuntimeError('install the Ubuntu linux-image-generic package')
        kernel=run('sort','-V',input='\n'.join(versions)).splitlines()[-1]
    if not re.fullmatch(r'[A-Za-z0-9._+-]+',kernel):raise ValueError('invalid kernel release')
    vmlinuz=Path('/boot')/('vmlinuz-'+kernel)
    for tool in ('modprobe','ldd','cpio','busybox','qemu-system-x86_64','zstd','xz','dpkg-query'):
        if not shutil.which(tool):raise RuntimeError('missing prerequisite: '+tool)
    output.mkdir(mode=0o755);inputs=output/'inputs';tools=output/'tools';inputs.mkdir();tools.mkdir();(tools/'lib').mkdir()
    shutil.copyfile(vmlinuz,inputs/'kernel');(inputs/'kernel').chmod(0o644)
    plan=module_plan(kernel,['virtio_pci','virtio_blk','ext4'])
    with tempfile.TemporaryDirectory(prefix='.guest-',dir=output) as temporary:
        root=Path(temporary)
        for name in ('bin','usr/bin','dev','proc','sys','tmp','modules'):(root/name).mkdir(parents=True,exist_ok=True)
        busybox=Path(shutil.which('busybox'));shutil.copyfile(busybox,tools/'busybox');(tools/'busybox').chmod(0o755)
        shutil.copyfile(busybox,root/'bin/busybox');(root/'bin/busybox').chmod(0o755);(root/'bin/sh').symlink_to('busybox')
        python=Path(sys.executable).resolve();shutil.copyfile(python,root/'usr/bin/python3');(root/'usr/bin/python3').chmod(0o755)
        stdlib=Path(sysconfig.get_path('stdlib')).resolve()
        if not str(stdlib).startswith('/usr/lib/python3.'):raise RuntimeError('use distribution /usr/bin/python3, not a private Python environment')
        shutil.copytree(stdlib,root/str(stdlib).lstrip('/'),ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        binaries=[python,busybox]+list(stdlib.rglob('*.so'))
        for dep in dependencies(binaries):copy_absolute(dep,root)
        # Python also embeds versioned config paths; preserve the distribution layout.
        load=[];module_names=[]
        for index,path in enumerate(plan):
            basename=re.sub(r'\.(zst|xz|gz)$','',path.name)
            target=root/'modules'/f'{index:03d}-{basename}'
            stage_module(path,target);load.append('/bin/insmod /modules/'+target.name+' || exit 1');module_names.append(str(path))
            if basename=='virtio_blk.ko':shutil.copyfile(target,inputs/'virtio_blk.ko')
        if not (inputs/'virtio_blk.ko').exists():
            # The old input contract still requires the file even if this kernel builds it in.
            raise RuntimeError('selected distro kernel must supply virtio_blk as a module')
        loader=root/'guest-load-modules.sh';loader.write_text('#!/bin/sh\nset -eu\n'+'\n'.join(load)+'\n');loader.chmod(0o755)
        files=sorted(str(p.relative_to(root)) for p in root.rglob('*'))
        proc=subprocess.run(['cpio','--null','-o','--format=newc','--quiet'],cwd=root,input=('\0'.join(files)+'\0').encode(),capture_output=True,check=True)
        with (inputs/'provider-initrd.gz').open('wb') as stream:
            with gzip.GzipFile(fileobj=stream,mode='wb',mtime=0,compresslevel=1) as compressed:compressed.write(proc.stdout)
    qemu=Path(shutil.which('qemu-system-x86_64'));shutil.copyfile(qemu,tools/'qemu-system-x86_64');(tools/'qemu-system-x86_64').chmod(0o755)
    shutil.copytree('/usr/share/qemu',tools/'bios',symlinks=False)
    # -L points here; Ubuntu distributes SeaBIOS separately from qemu's data directory.
    seabios=Path('/usr/share/seabios')
    if seabios.exists():
        for path in seabios.iterdir():
            if path.is_file():shutil.copyfile(path,tools/'bios'/path.name)
    for dep in dependencies([qemu]):shutil.copyfile(dep,tools/'lib'/dep.name)
    versions=run('dpkg-query','-W','-f=${binary:Package}\t${Version}\n','linux-image-'+kernel,'linux-modules-'+kernel,'qemu-system-x86','busybox-static','python3-minimal','cpio','kmod','e2fsprogs','zstd')
    hashes={str(p.relative_to(output)):hashlib.sha256(p.read_bytes()).hexdigest() for p in output.rglob('*') if p.is_file()}
    receipt=dict(schema_version=1,source='installed Ubuntu distribution packages',kernel_release=kernel,host=platform.platform(),python=platform.python_version(),module_load_order=module_names,package_versions=versions.splitlines(),files=hashes,private_inputs_read=False,contract='inputs/kernel, provider-initrd.gz, virtio_blk.ko; tools/busybox, qemu-system-x86_64, bios, lib')
    (output/'manifest.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    return receipt

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('output',type=Path);parser.add_argument('--kernel');args=parser.parse_args()
    result=build(args.output.resolve(),args.kernel)
    print(json.dumps({k:result[k] for k in ('source','kernel_release','python','module_load_order','private_inputs_read')},indent=2))
