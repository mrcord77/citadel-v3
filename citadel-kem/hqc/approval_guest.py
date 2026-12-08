"""Serial-only disposable QEMU signer for the external approval rehearsal."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess


class GuestSigner:
    def __init__(self, image):
        self.image = image

    def __enter__(self):
        bios = Path(os.environ["QEMU_BIOS_DIR"])
        self.process = subprocess.Popen(
            [os.environ["QEMU"], "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "1",
             "-m", "256M", "-L", str(bios), "-bios", str(bios / "bios-256k.bin"),
             "-nodefaults", "-nic", "none", "-display", "none", "-serial", "stdio",
             "-monitor", "none", "-no-reboot", "-kernel", os.environ["KERNEL"],
             "-initrd", self.image, "-append", "console=ttyS0 rdinit=/init panic=-1 quiet"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            while self.line() != "READY":
                pass
            self.boot_id = self.checked("busybox cat /proc/sys/kernel/random/boot_id")
            self.public = self.checked("citadel-custodian keygen /custodian.seed")
            print(json.dumps(dict(guest=self.boot_id, signer_sha256=self.checked(
                "busybox sha256sum /bin/citadel-custodian").split()[0],
                public_key_sha256=hashlib.sha256(bytes.fromhex(self.public)).hexdigest())), flush=True)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def line(self):
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError("guest console closed")
        return line.strip()

    def command(self, command):
        self.process.stdin.write(command + "\n")
        self.process.stdin.flush()
        output = []
        while True:
            line = self.line()
            if line.startswith("END:"):
                return int(line[4:]), output
            output.append(line)

    def checked(self, command):
        code, output = self.command(command)
        assert code == 0 and output, (command, code, output)
        return output[-1]

    def sign(self, challenge, deployment, approved):
        cmd = shlex.join(["citadel-custodian", "sign", "/custodian.seed", deployment, approved])
        code, output = self.command("printf %s " + shlex.quote(json.dumps(challenge)) + " | " + cmd)
        if code:
            assert any("differs from independently approved" in line for line in output), output
            return None
        return output[-1]

    def __exit__(self, *_):
        self.process.terminate()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()
