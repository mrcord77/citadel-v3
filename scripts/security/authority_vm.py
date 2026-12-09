"""Three concurrent Linux kernels sharing a synchronous NFSv4 authority volume."""
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time


class Guest:
    def __init__(self, role, process, log):
        self.role, self.process, self.log = role, process, log
        self.lock = asyncio.Lock()

    async def line(self, timeout=180):
        raw = await asyncio.wait_for(self.process.stdout.readline(), timeout)
        if not raw:
            raise RuntimeError(f"{self.role} console closed")
        self.log.write(raw)
        self.log.flush()
        return raw.decode(errors="replace").strip()

    async def ready(self):
        while True:
            line = await self.line()
            if line.startswith("A5_READY "):
                return json.loads(line[9:])

    async def command(self, argv, timeout=180):
        async with self.lock:
            return await self._command(argv, timeout)

    async def _command(self, argv, timeout=180):
        print("A5_HOST_COMMAND " + self.role + " " + repr(argv[:2]), flush=True)
        encoded = base64.b64encode(json.dumps(argv).encode()).decode()
        self.process.stdin.write((encoded + "\n").encode())
        await self.process.stdin.drain()
        while True:
            line = await self.line(timeout)
            if line.startswith("A5_COMMAND_RESULT "):
                result = json.loads(line[18:])
                if result["returncode"]:
                    raise RuntimeError((self.role, argv[:3], result))
                return result

    async def python(self, code, timeout=180):
        return await self.command(["python3", "-c", code], timeout)

    async def scenario(self, action, **fields):
        payload = base64.b64encode(json.dumps(dict(action=action, **fields)).encode()).decode()
        result = await self.command(["python3", "/scenario.py", payload])
        lines = [line for line in result["stdout"].splitlines() if line.startswith("A5_RESULT ")]
        if len(lines) != 1:
            raise RuntimeError(result)
        decoded = json.loads(lines[0][10:])
        assert decoded["ok"], decoded
        return decoded["result"]


def available_port():
    with socket.socket() as stream:
        stream.bind(("127.0.0.1", 0))
        return stream.getsockname()[1]


def copy_file(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o755)


def build_overlay(inputs, tools, api, cli, scenario, results):
    guest = results / "overlay"
    guest.mkdir()
    copy_file(api, guest / "bin/citadel-api")
    copy_file(cli, guest / "bin/citadel")
    copy_file(scenario, guest / "scenario.py")
    copy_file(scenario.parent / "replica_revocation.py", guest / "replica_revocation.py")
    for name in ("services", "protocols", "netconfig"):
        path = Path("/etc") / name
        if path.exists():
            copy_file(path, guest / "etc" / name)
    module_lists = {}
    for name in ("nfsd", "nfsv4", "virtio_blk"):
        paths = [line.split()[1] for line in subprocess.check_output(["modprobe", "--show-depends", name], text=True).splitlines() if line.startswith("insmod ")]
        module_lists[name] = paths
        for path in paths:
            copy_file(path, guest / Path(path).relative_to("/"))
    binaries = [tools / "usr/sbin" / name for name in ("rpc.nfsd", "rpc.mountd", "rpc.idmapd", "exportfs", "mount.nfs")]
    for binary in binaries:
        copy_file(binary, guest / "bin" / binary.name)
    for plugin in (tools / "usr/lib/x86_64-linux-gnu/libnfsidmap").glob("*.so"):
        copy_file(plugin, guest / "usr/lib/x86_64-linux-gnu/libnfsidmap" / plugin.name)
    lib_env = dict(os.environ, LD_LIBRARY_PATH=str(tools / "usr/lib/x86_64-linux-gnu"))
    for binary in [api, cli, *binaries]:
        output = subprocess.check_output(["ldd", str(binary)], text=True, env=lib_env)
        for path in set(re.findall(r"(/[^\s()]+)", output)):
            source = Path(path)
            if source.is_file():
                destination = Path("usr/lib/x86_64-linux-gnu") / source.name if "x86_64-linux-gnu" in path else source.relative_to("/")
                copy_file(source, guest / destination)
    (guest / "module-lists.json").write_text(json.dumps(module_lists))
    (guest / "control.py").write_text('''import base64,json,os,subprocess,sys
print("A5_READY "+json.dumps({"boot_id":open("/proc/sys/kernel/random/boot_id").read().strip(),"mounts":open("/proc/mounts").read(),"kernel":os.uname().release}),flush=True)
for line in sys.stdin:
    try:
        args=json.loads(base64.b64decode(line))
        result=subprocess.run(args,capture_output=True,text=True)
        print("A5_COMMAND_RESULT "+json.dumps(dict(returncode=result.returncode,stdout=result.stdout,stderr=result.stderr)),flush=True)
    except Exception as error:
        print("A5_COMMAND_RESULT "+json.dumps(dict(returncode=125,stdout="",stderr=str(error))),flush=True)
''')
    (guest / "setup.py").write_text('''import json,subprocess
from pathlib import Path
role=Path("/role").read_text().strip()
subprocess.run(["hostname","a5-"+role],check=True)
mods=json.loads(Path("/module-lists.json").read_text())
loaded=set()
for name in (["virtio_blk","nfsd"] if role=="authority" else ["virtio_blk","nfsv4"]):
    for module in mods[name]:
        if module not in loaded:
            subprocess.run(["insmod",module],check=True)
            loaded.add(module)
address={"authority":"10.42.0.1","first":"10.42.0.2","second":"10.42.0.3"}[role]
subprocess.run(["ip","addr","add",address+"/24","dev","eth0"],check=True)
subprocess.run(["ip","link","set","eth0","up"],check=True)
Path("/local").mkdir()
subprocess.run(["mount","-t","ext4","/dev/vda","/local"],check=True)
if role=="authority":
    Path("/authority").mkdir()
    subprocess.run(["mount","-t","ext4","/dev/vdb","/authority"],check=True)
    Path("/authority/checkpoint").mkdir()
    subprocess.run(["mount","-t","ext4","/dev/vdc","/authority/checkpoint"],check=True)
    for d in ("/proc/fs/nfsd","/var/lib/nfs","/run","/etc"):
        Path(d).mkdir(parents=True,exist_ok=True)
    Path("/etc/mtab").symlink_to("/proc/mounts")
    Path("/etc/exports").write_text("/authority *(rw,sync,crossmnt,no_subtree_check,no_root_squash,fsid=0)\\n/authority/checkpoint *(rw,sync,no_subtree_check,no_root_squash,fsid=1)\\n")
    Path("/etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\\nnobody:x:65534:65534:nobody:/:/bin/false\\n")
    Path("/etc/group").write_text("root:x:0:\\nnogroup:x:65534:\\n")
    Path("/etc/idmapd.conf").write_text("[General]\\nDomain = citadel.test\\n[Mapping]\\nNobody-User = nobody\\nNobody-Group = nogroup\\n")
    subprocess.run(["mount","-t","nfsd","nfsd","/proc/fs/nfsd"],check=True)
    Path("/proc/fs/nfsd/nfsv4gracetime").write_text("10\\n")
    Path("/proc/fs/nfsd/nfsv4leasetime").write_text("10\\n")
    log=open("/local/nfs.log","a")
    subprocess.Popen(["rpc.idmapd","-f","-v"],stdout=log,stderr=log)
    subprocess.Popen(["rpc.mountd","--foreground","--no-udp","--no-nfs-version","2","--no-nfs-version","3"],stdout=log,stderr=log)
    subprocess.run(["exportfs","-ra"],check=True)
    subprocess.run(["rpc.nfsd","-N","3","-V","4","8"],check=True)
else:
    Path("/shared").mkdir()
    subprocess.run(["mount.nfs","-v","-o","vers=4.1,proto=tcp,port=2049,hard,timeo=10,retrans=2,noac,lookupcache=none,local_lock=none,retry=0","10.42.0.1:/","/shared"],check=True)
''')
    (guest / "init").write_text('''#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
chmod 0755 / /bin /usr /usr/bin /usr/lib
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
ip link set lo up
stty -echo
exec </dev/ttyS0
export PYTHONDONTWRITEBYTECODE=1
python3 /setup.py || { echo A5_SETUP_FAILED; poweroff -f; }
python3 /control.py
sync
poweroff -f
''')
    (guest / "init").chmod(0o755)
    return guest


async def launch(inputs, results, guest, role, ports, children):
    (guest / "role").write_text(role)
    overlay = results / f"{role}.overlay.gz"
    with overlay.open("wb") as stream:
        subprocess.run(["bash", "-c", 'find . -print | sort | "$1" cpio -o -H newc 2>/dev/null | gzip -1', "bash", str(inputs / "tools/busybox")], cwd=guest, stdout=stream, check=True)
    initrd = results / f"{role}.initrd.gz"
    with initrd.open("wb") as stream:
        for source in (inputs / "inputs/provider-initrd.gz", overlay):
            with source.open("rb") as data:
                shutil.copyfileobj(data, stream)
    disk_root = Path(os.environ.get("CITADEL_VM_DISK_ROOT", str(results))).resolve()
    disk_root.mkdir(parents=True, exist_ok=True)
    local = disk_root / f"{role}.raw"
    with local.open("xb") as stream:
        stream.truncate(128 * 1024 * 1024)
    subprocess.run(["mkfs.ext4", "-q", "-F", local], check=True)
    acceleration = os.environ.get("CITADEL_VM_ACCEL", "tcg")
    if acceleration not in ("tcg", "kvm"):
        raise ValueError("unsupported VM acceleration")
    args = [str(inputs / "tools/qemu-system-x86_64"), "-machine", "pc,accel=" + acceleration, "-cpu", "host" if acceleration == "kvm" else "max", "-m", "512M", "-smp", "1", "-L", str(inputs / "tools/bios"), "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot", "-serial", "stdio", "-kernel", str(inputs / "inputs/kernel"), "-initrd", str(initrd), "-append", "console=ttyS0 rdinit=/init panic=1 quiet", "-drive", f"file={local},format=raw,if=virtio,cache=none"]
    if role == "authority":
        authority = disk_root / "authority-state.raw"
        with authority.open("xb") as stream:
            stream.truncate(128 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", "-F", authority], check=True)
        args += ["-drive", f"file={authority},format=raw,if=virtio,cache=none"]
        checkpoint = disk_root / "checkpoint-state.raw"
        with checkpoint.open("xb") as stream:
            stream.truncate(64 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", "-F", checkpoint], check=True)
        args += ["-drive", f"file={checkpoint},format=raw,if=virtio,cache=none"]
    network = os.environ.get("CITADEL_VM_NETWORK", "socket")
    if network == "tap":
        index = {"authority": 0, "first": 1, "second": 2}[role]
        args += ["-netdev", f"tap,id=net,ifname=a6tap{index},script=no,downscript=no",
                 "-device", f"virtio-net-pci,romfile=,netdev=net,mac=52:54:00:00:00:0{index+1}"]
    elif role == "authority":
        for i, port in enumerate(ports):
            args += ["-netdev", f"socket,id=s{i},listen=127.0.0.1:{port}", "-netdev", f"hubport,id=h{i},hubid=0,netdev=s{i}"]
        args += ["-netdev", "hubport,id=net,hubid=0", "-device", "virtio-net-pci,romfile=,netdev=net,mac=52:54:00:00:00:01"]
    else:
        i = 0 if role == "first" else 1
        args += ["-netdev", f"socket,id=net,connect=127.0.0.1:{ports[i]}", "-device", f"virtio-net-pci,romfile=,netdev=net,mac=52:54:00:00:00:0{i+2}"]
    env = dict(os.environ, LD_LIBRARY_PATH=str(inputs / "tools/lib"))
    process = await asyncio.create_subprocess_exec(*args, env=env, stdin=-1, stdout=-1, stderr=-2)
    children.append(process)
    g = Guest(role, process, (results / f"{role}.serial.log").open("wb"))
    return g


async def main(trial=None, overlay_files=()):
    inputs, tools, api, cli, scenario, output = map(lambda s: Path(s).resolve(), sys.argv[1:])
    output.mkdir(exist_ok=False)
    template = os.environ.get("CITADEL_A5_OVERLAY_TEMPLATE")
    if template:
        overlay = output / "overlay"
        shutil.copytree(Path(template).resolve(), overlay)
        required = [(api, "bin/citadel-api"), (cli, "bin/citadel"),
                    (scenario, "scenario.py"),
                    (scenario.parent / "replica_revocation.py", "replica_revocation.py"),
                    *overlay_files]
        for source, destination in required:
            if hashlib.sha256(source.read_bytes()).digest() != hashlib.sha256((overlay / destination).read_bytes()).digest():
                raise RuntimeError("staged overlay differs from selected input " + str(destination))
    else:
        overlay = build_overlay(inputs, tools, api, cli, scenario, output)
        for source, destination in overlay_files:
            copy_file(source, overlay / destination)
    provenance = {"files": {str(path.relative_to(overlay)): hashlib.sha256(path.read_bytes()).hexdigest()
                            for path in sorted(overlay.rglob("*")) if path.is_file()},
                  "kernel_sha256": hashlib.sha256((inputs / "inputs/kernel").read_bytes()).hexdigest(),
                  "base_initrd_sha256": hashlib.sha256((inputs / "inputs/provider-initrd.gz").read_bytes()).hexdigest(),
                  "host_runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  "virtualization": {"acceleration": os.environ.get("CITADEL_VM_ACCEL", "tcg"),
                                     "disk_root": str(Path(os.environ.get("CITADEL_VM_DISK_ROOT", str(output))).resolve())},
                  "nfs_packages": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in tools.parent.glob("*.deb")}}
    (output / "input-manifest.json").write_text(json.dumps(provenance, indent=2))
    network = os.environ.get("CITADEL_VM_NETWORK", "socket")
    if network not in ("socket", "tap"):
        raise ValueError("unsupported virtual network")
    if network == "tap":
        current_ns = os.readlink("/proc/self/ns/net")
        if current_ns == os.readlink("/proc/1/ns/net"):
            raise RuntimeError("TAP requires a dedicated unshared network namespace")
        routes = subprocess.check_output(["ip", "route", "show"], text=True)
        links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], text=True))
        if routes.strip() or {link["ifname"] for link in links} != {"lo"}:
            raise RuntimeError("network namespace must initially contain only loopback and no routes")
        for name in ("all", "default"):
            setting = Path("/proc/sys/net/ipv6/conf") / name / "disable_ipv6"
            if setting.exists():
                setting.write_text("1")
        subprocess.run(["ip", "link", "add", "a6bridge", "type", "bridge"], check=True)
        subprocess.run(["ip", "link", "set", "a6bridge", "up"], check=True)
        for index in range(3):
            name = f"a6tap{index}"
            subprocess.run(["ip", "tuntap", "add", "dev", name, "mode", "tap"], check=True)
            subprocess.run(["ip", "link", "set", name, "master", "a6bridge"], check=True)
            subprocess.run(["ip", "link", "set", name, "up"], check=True)
        isolation = dict(namespace=current_ns, routes=subprocess.check_output(["ip", "route", "show"], text=True),
                         addresses=json.loads(subprocess.check_output(["ip", "-j", "address", "show"], text=True)))
        assert not isolation["routes"].strip()
        assert all(not link["addr_info"] for link in isolation["addresses"] if link["ifname"] != "lo")
        (output / "network-isolation.json").write_text(json.dumps(isolation, indent=2))
    provenance["virtualization"]["network"] = network
    (output / "input-manifest.json").write_text(json.dumps(provenance, indent=2))
    ports = [available_port(), available_port()]
    children = []
    try:
        authority = await launch(inputs, output, overlay, "authority", ports, children)
        facts = {"authority": await authority.ready()}
        await authority.command(["echo", "authority-control-ready"])
        first = await launch(inputs, output, overlay, "first", ports, children)
        second = await launch(inputs, output, overlay, "second", ports, children)
        diagnostic = await authority.command(["sh", "-c", "exportfs -v; cat /proc/fs/nfsd/versions /proc/fs/nfsd/portlist /proc/fs/nfsd/nfsv4gracetime /proc/fs/nfsd/nfsv4leasetime /proc/net/rpc/nfsd /local/nfs.log; cat /proc/net/dev"])
        (output / "authority-diagnostics.json").write_text(json.dumps(diagnostic, indent=2))
        async def later_diagnostic():
            await asyncio.sleep(30)
            result = await authority.command(["sh", "-c", "cat /proc/net/dev /proc/net/rpc/nfsd /local/nfs.log; cat /proc/net/tcp; cat /proc/net/rpc/auth.unix.ip/content; cat /proc/net/rpc/nfsd.export/content"])
            (output / "authority-live-diagnostics.json").write_text(json.dumps(result, indent=2))
        diagnostic_task = asyncio.create_task(later_diagnostic())
        facts["first"], facts["second"] = await asyncio.gather(first.ready(), second.ready())
        await diagnostic_task
        assert len({row["boot_id"] for row in facts.values()}) == 3
        authority_devices = await authority.python("import json,os; d={p:os.stat(p).st_dev for p in ('/authority','/authority/checkpoint')}; assert len(set(d.values()))==2; print(json.dumps(d))")
        facts["authority"]["storage_devices"] = json.loads(authority_devices["stdout"])
        expected = {"/bin/citadel-api": hashlib.sha256(api.read_bytes()).hexdigest(), "/bin/citadel": hashlib.sha256(cli.read_bytes()).hexdigest()}
        for vm in (first, second):
            hashes = await vm.python("import hashlib,json; print(json.dumps({p:hashlib.sha256(open(p,'rb').read()).hexdigest() for p in ('/bin/citadel-api','/bin/citadel')}))")
            facts[vm.role]["executables"] = json.loads(hashes["stdout"])
            assert facts[vm.role]["executables"] == expected
        (output / "environment.json").write_text(json.dumps(facts, indent=2))
        print("READY all three kernels", flush=True)
        await first.python("import os; os.mkdir('/shared/qualification'); open('/shared/qualification/lock','w').close()")
        holder = "import fcntl,time,os\nf=open('/shared/qualification/lock','r+')\nfcntl.flock(f,fcntl.LOCK_EX)\nopen('/local/held','w').close()\nwhile not os.path.exists('/local/release'): time.sleep(.1)\n"
        await first.python(f"import subprocess; log=open('/local/lock-holder.log','w'); subprocess.Popen(['python3','-c',{holder!r}],stdout=log,stderr=log)")
        for _ in range(100):
            held = await first.python("import os; print(os.path.exists('/local/held'))")
            if held["stdout"].strip() == "True":
                break
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError("lock holder failed")
        blocked = await second.python("import fcntl; f=open('/shared/qualification/lock','r+');\ntry: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); print('UNEXPECTED')\nexcept BlockingIOError: print('BLOCKED')")
        assert blocked["stdout"].strip() == "BLOCKED", blocked
        await first.python("open('/local/release','w').close()")
        acquired = await second.python("import fcntl,time; f=open('/shared/qualification/lock','r+');\nfor i in range(100):\n try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); print('ACQUIRED'); break\n except BlockingIOError: time.sleep(.1)\nelse: raise RuntimeError('released lock remained unavailable')")
        assert acquired["stdout"].strip() == "ACQUIRED", acquired
        await first.python("import os; p='/shared/qualification'; f=open(p+'/next','w'); f.write('coherent-rename'); f.flush(); os.fsync(f.fileno()); f.close(); os.rename(p+'/next',p+'/current'); d=os.open(p,os.O_DIRECTORY); os.fsync(d); os.close(d)")
        visible = await second.python("print(open('/shared/qualification/current').read())")
        assert visible["stdout"].strip() == "coherent-rename", visible
        (output / "storage-controls.json").write_text(json.dumps(dict(cross_kernel_exclusive_lock=blocked, after_release=acquired, atomic_rename_visibility=visible, directory_fsync=True), indent=2))
        (output / "infrastructure-pass.json").write_text(json.dumps({"passed": True, "facts": facts}, indent=2))
        if os.environ.get("CITADEL_A5_INFRA_ONLY") != "1":
            guests = dict(first=first, second=second)
            async def rpc(role, command):
                return await guests[role].scenario(**command)
            async def partition(role):
                await guests[role].command(["ip", "link", "set", "eth0", "down"])
            async def reconnect(role):
                await guests[role].command(["ip", "link", "set", "eth0", "up"])
                await guests[role].command(["stat", "/shared"], timeout=180)
            if trial is None:
                from distributed_credential_trial import run
                decisions = await run(rpc, partition, reconnect)
            else:
                server_before = await authority.command(["cat", "/proc/net/rpc/nfsd"])
                (output / "authority.nfs-before.json").write_text(json.dumps(server_before, indent=2))
                decisions = await trial(guests, output, facts)
                server_after = await authority.command(["cat", "/proc/net/rpc/nfsd"])
                (output / "authority.nfs-after.json").write_text(json.dumps(server_after, indent=2))
            await asyncio.gather(first.scenario("stop"), second.scenario("stop"))
            for vm in (first, second, authority):
                await vm.command(["sync"])
            (output / "decisions.json").write_text(json.dumps(decisions, indent=2))
            (output / "PASS.json").write_text(json.dumps(dict(passed=True, cases=len(decisions), api_sha256=hashlib.sha256(api.read_bytes()).hexdigest()), indent=2))
    finally:
        for process in children:
            if process.returncode is None:
                process.terminate()
        for process in children:
            try:
                await asyncio.wait_for(process.wait(), 5)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without Python optimization so acceptance assertions execute")
    asyncio.run(main())
