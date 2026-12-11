#!/usr/bin/env python3
"""Export and build explicit Cargo profiles without mutating the source checkout.

Python3.11+; normal Git checkout or an explicit read-only --git-dir. Output and
Cargo target folders are operator supplied, separate from the source tree.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib

FORMAT='citadel-prepared-cargo-profile-v1'
FENCE='CITADEL_SOFTWARE_PROFILE_FIPS_DISABLED'
MARKER='#[cfg(all(feature = "mlkem-native", feature = "fips"))]'


def require(value,message):
    if not value:raise ValueError(message)


def digest(data):return hashlib.sha256(data).hexdigest()

def file_sha(path):return digest(path.read_bytes())

def toml(path):return tomllib.loads(path.read_text())

def packages(lock):
    result={}
    for item in toml(lock)['package']:result.setdefault(item['name'],[]).append(item['version'])
    return result


def pins(source):
    envelope=toml(source/'citadel-envelope/Cargo.toml')['dependencies']
    store=toml(source/'citadel-keystore/Cargo.toml')['dependencies']
    return dict(ml_kem=envelope['ml-kem']['version'],fips_sys=envelope['aws-lc-fips-sys']['version'],aws_lc_rs=store['aws-lc-rs']['version'])


def replace_once(path,old,new):
    data=path.read_text();require(data.count(old)==1,'source patch anchor changed: '+str(path.name));path.write_text(data.replace(old,new,1))


def inventory(source):
    result={}
    for path in sorted(source.rglob('*')):
        require(not path.is_symlink(),'prepared source contains a link')
        if path.is_file() and path!=source/'profile-receipt.json':result[path.relative_to(source).as_posix()]=file_sha(path)
    return result


def definition():
    directory=Path(__file__).resolve().parents[1]/'profiles/software-patched'
    spec=json.loads((directory/'profile.json').read_text())
    require(spec['format']=='citadel-cargo-profile-v1' and spec['profile']=='software-patched','unsupported profile definition')
    require(file_sha(directory/'Cargo.lock')==spec['lock_sha256'],'reviewed software lock changed')
    return directory,spec


def prepare(args):
    output=args.output.absolute()
    require(not output.exists(),'use a new output folder; existing output is never overwritten')
    directory,spec=definition()
    git=['git','--git-dir',str(args.git_dir)] if args.git_dir else ['git','-C',str(args.repo)]
    revision=subprocess.check_output(git+['rev-parse','--verify',args.revision+'^{commit}'],text=True).strip()
    require(re.fullmatch('[0-9a-f]{40}',revision) is not None,'invalid source revision')
    archive=subprocess.check_output(git+['archive','--format=tar',revision])
    with tarfile.open(fileobj=io.BytesIO(archive)) as source:
        members=source.getmembers()
        require(all(item.isfile() or item.isdir() for item in members),'source archive contains unsupported link/special file')
        output.mkdir(parents=True)
        source.extractall(output,filter='data')
    require(pins(output)==spec['source_pins'],'source crypto pins differ; review a new profile instead of guessing')
    original_lock=file_sha(output/'Cargo.lock')
    original_pins=pins(output)
    changed=[]
    if args.profile=='software-patched':
        replace_once(output/'citadel-keystore/Cargo.toml','version = "=1.17.1"','version = "=1.17.4"')
        replace_once(output/'citadel-envelope/Cargo.toml','version = "=0.13.11"','version = "=0.13.17"')
        replace_once(output/'citadel-envelope/src/lib.rs',MARKER,
                     '#[cfg(feature = "fips")]\ncompile_error!("'+FENCE+': this software profile is not the historical FIPS profile and makes no certification claim");\n\n'+MARKER)
        shutil.copyfile(directory/'Cargo.lock',output/'Cargo.lock')
        changed=['Cargo.lock','citadel-keystore/Cargo.toml','citadel-envelope/Cargo.toml','citadel-envelope/src/lib.rs']
        graph=packages(output/'Cargo.lock')
        for name,version in [('aws-lc-rs',spec['aws_lc_rs']),('aws-lc-sys',spec['aws_lc_sys']),('aws-lc-fips-sys',spec['resolution_only_fips_sys']),('ml-kem',spec['ml_kem'])]:
            require(graph[name]==[version],'software resolution differs: '+name)
        require(pins(output)['ml_kem']==original_pins['ml_kem'],'ML-KEM decision changed')
    else:
        require(file_sha(output/'Cargo.lock')==original_lock,'historical lock changed')
        graph=packages(output/'Cargo.lock')
        require(graph['aws-lc-rs']==['1.17.1'] and graph['aws-lc-sys']==['0.42.0'] and graph['aws-lc-fips-sys']==['0.13.11'] and graph['ml-kem']==['0.3.3'],'historical dependency graph differs')
    files=inventory(output)
    receipt=dict(format=FORMAT,profile=args.profile,source_revision=revision,source_archive_sha256=digest(archive),profile_definition_sha256=file_sha(directory/'profile.json'),profile_tool_sha256=file_sha(Path(__file__)),original_lock_sha256=original_lock,original_pins=original_pins,lock_sha256=file_sha(output/'Cargo.lock'),changed_files=changed,files=files,ml_kem='0.3.3',certification_claim=False,scope='Explicit Cargo profile/source resolution; not a deployment validation or a reproducible-binary claim')
    data=(json.dumps(receipt,sort_keys=True,indent=2)+'\n').encode();(output/'profile-receipt.json').write_bytes(data)
    print(json.dumps(dict(profile=args.profile,source_revision=revision,receipt_sha256=digest(data),source_files=len(files),lock_sha256=receipt['lock_sha256'])))


def verified(source,expected):
    path=source/'profile-receipt.json'
    require(re.fullmatch('[0-9a-f]{64}',expected) is not None and file_sha(path)==expected,'prepared receipt differs from the independently retained digest')
    receipt=json.loads(path.read_text())
    require(receipt['format']==FORMAT and receipt['profile'] in ('software-patched','historical-fips'),'unsupported prepared profile')
    require(inventory(source)==receipt['files'],'prepared source inventory changed')
    require(file_sha(source/'Cargo.lock')==receipt['lock_sha256'],'prepared lock drifted')
    require(pins(source)['ml_kem']=='=0.3.3' and packages(source/'Cargo.lock')['ml-kem']==['0.3.3'],'ML-KEM decision differs')
    if receipt['profile']=='software-patched':require(FENCE in (source/'citadel-envelope/src/lib.rs').read_text(),'software FIPS fence missing')
    return receipt


def verify(args):
    receipt=verified(args.source.absolute(),args.receipt_sha256)
    print(json.dumps(dict(result='PASS',profile=receipt['profile'],files=len(receipt['files']),lock_sha256=receipt['lock_sha256'])))


def build(args):
    source=args.source.absolute();receipt=verified(source,args.receipt_sha256)
    target=args.target.absolute();output=args.output.absolute()
    require(not target.is_relative_to(source) and not output.is_relative_to(source),'target and result folders must be outside prepared source')
    require(not output.exists(),'use a new build evidence folder')
    require(os.environ.get('CARGO_BUILD_TARGET') is None,'ambient cross target is unsupported by this native profile build')
    require(shutil.disk_usage(output.parent).free>=args.minimum_free_gib*(1024**3),'insufficient free space for the requested profile build')
    output.mkdir(parents=True)
    command=['cargo','build','--locked','--target-dir',str(target),'-j',str(args.jobs),'-p','citadel-api','-p','citadel-cli','--bin','citadel-api','--bin','citadel']
    if args.offline:command.append('--offline')
    if receipt['profile']=='historical-fips':command.extend(['--features','fips'])
    with (output/'build.log').open('wb') as log:result=subprocess.run(command,cwd=source,stdout=log,stderr=subprocess.STDOUT,timeout=args.timeout)
    require(file_sha(source/'Cargo.lock')==receipt['lock_sha256'],'Cargo lock changed during build')
    require(result.returncode==0,'build failed; retain build.log')
    suffix='.exe' if os.name=='nt' else ''
    artifacts={}
    for name in ('citadel-api','citadel'):
        name+=suffix;shutil.copyfile(target/'debug'/name,output/name);artifacts[name]=file_sha(output/name)
    result=dict(result='PASS',profile=receipt['profile'],source_revision=receipt['source_revision'],receipt_sha256=args.receipt_sha256,lock_sha256=receipt['lock_sha256'],command=command,artifacts=artifacts,certification_claim=False)
    (output/'build-receipt.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare');p.add_argument('--profile',choices=('software-patched','historical-fips'),required=True);p.add_argument('--repo',type=Path,default=Path.cwd());p.add_argument('--git-dir',type=Path);p.add_argument('--revision',required=True);p.add_argument('--output',type=Path,required=True);p.set_defaults(run=prepare)
    for operation in ('verify','build'):
        p=sub.add_parser(operation);p.add_argument('--source',type=Path,required=True);p.add_argument('--receipt-sha256',required=True);p.set_defaults(run=verify if operation=='verify' else build)
        if operation=='build':
            p.add_argument('--target',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--jobs',type=int,choices=range(1,9),default=2);p.add_argument('--timeout',type=int,default=600);p.add_argument('--minimum-free-gib',type=int,default=3);p.add_argument('--offline',action='store_true')
    args=parser.parse_args();args.run(args)


if __name__=='__main__':
    try:main()
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        sys.stderr.write('Dependency profile failed: '+str(error)+'\n');sys.exit(1)