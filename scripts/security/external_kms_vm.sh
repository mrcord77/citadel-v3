#!/usr/bin/env bash
# Two real guest boots retain application and software-provider disks separately.
set -euo pipefail
if (( $# != 4 )); then echo 'Usage: external_kms_vm.sh BASE_INPUTS BINARIES OPENBAO NEW_RESULTS' >&2; exit 2; fi
inputs=$(realpath "$1")
bins=$(realpath "$2")
bao=$(realpath "$3")
results=$(realpath -m "$4")
[[ ! -e "$results" ]] || { echo 'Use a new results folder' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
source_root=$(realpath "$here/../..")
accel=${CITADEL_VM_ACCEL:-kvm}
case "$accel" in kvm) cpu=host;; tcg) cpu=max;; *) exit 2;; esac
mkdir -p "$results/overlay/bin"
g="$results/overlay"
cp "$bins/citadel-api" "$bins/citadel" "$bins/hash-apikey" "$g/bin/"
cp "$bao" "$g/bin/bao"
cp /usr/bin/openssl "$g/bin/"
cp -L /usr/lib/ssl/openssl.cnf "$g/openssl.cnf"
cp "$here/external_kms_guest.py" "$here/replica_revocation.py" "$g/"
cp "$source_root/scripts/external_kms_provider.py" "$g/"
if [[ -r "$inputs/inputs/virtio_blk.ko" ]]; then cp "$inputs/inputs/virtio_blk.ko" "$g/"; fi
if [[ -r "$inputs/inputs/guest-load-modules.sh" ]]; then cp "$inputs/inputs/guest-load-modules.sh" "$g/"; fi
ldd "$bins/citadel-api" "$bins/citadel" "$bins/hash-apikey" /usr/bin/openssl | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
 mkdir -p "$g$(dirname "$lib")"
 cp -L "$lib" "$g$lib"
done
cat >"$g/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
ip link set lo up
mkdir -p /etc
printf '127.0.0.1 localhost\n' >/etc/hosts
chown 0:0 / /bin /usr /usr/bin /usr/lib /external_kms_provider.py /external_kms_guest.py /replica_revocation.py
chmod 0755 / /bin /usr /usr/bin /usr/lib
chmod 0644 /external_kms_provider.py /external_kms_guest.py /replica_revocation.py
find /usr/lib/x86_64-linux-gnu -type d -exec chmod 0755 {} \;
find /usr/lib/x86_64-linux-gnu -type f -exec chmod 0644 {} \;
chown -R 0:0 /usr/lib/x86_64-linux-gnu
chmod 0755 /bin/citadel-api /bin/citadel /bin/hash-apikey /bin/bao /bin/openssl
export OPENSSL_CONF=/openssl.cnf
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH=/
echo GUEST_BOOT=$(cat /proc/sys/kernel/random/boot_id)
sha256sum /bin/citadel-api /bin/bao /external_kms_provider.py /external_kms_guest.py
if [ -x /guest-load-modules.sh ]; then /guest-load-modules.sh || poweroff -f; else insmod /virtio_blk.ko || poweroff -f; fi
for n in $(seq 1 100); do [ -b /dev/vdb ] && break; sleep .1; done
mkdir -p /app /provider
mount -t ext4 /dev/vda /app && mount -t ext4 /dev/vdb /provider || poweroff -f
python3 /external_kms_guest.py "$(cat /phase)"
result=$?
# Only processes inside this disposable guest are considered.
for process in /proc/[0-9]*; do
 pid=${process##*/}
 [ "$pid" = 1 ] && continue
 if tr '\0' ' ' 2>/dev/null <"$process/cmdline" | grep -Eq '^(/bin/citadel-api|/bin/bao)'; then kill "$pid" 2>/dev/null || true; fi
done
sleep 1
sync
umount /app || result=1
umount /provider || result=1
echo EXTERNAL_GUEST_EXIT=$result
poweroff -f
INIT
chmod 0755 "$g/init"
for disk in app provider; do truncate -s 256M "$results/$disk.raw"; mkfs.ext4 -q -F "$results/$disk.raw"; done
{
 echo "source=${CITADEL_SOURCE_REVISION:-caller-records-exact-source-manifest}"
 echo "accel=$accel provider=OpenBao-software separate_service_uids=true guest_memory_mib=1536"
 uname -a
 sha256sum "$bins/citadel-api" "$bins/citadel" "$bins/hash-apikey" "$bao"
} >"$results/environment.txt"
export LD_LIBRARY_PATH="$inputs/tools/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
for phase in prepare restore; do
 echo "$phase" >"$g/phase"
 (cd "$g"; find . -type f -print | sort | "$inputs/tools/busybox" cpio -o -H newc 2>/dev/null | gzip -1) >"$results/$phase.overlay.gz"
 cat "$inputs/inputs/provider-initrd.gz" "$results/$phase.overlay.gz" >"$results/$phase.initrd.gz"
 set +e
 timeout --kill-after=15 900 "$inputs/tools/qemu-system-x86_64" -L "$inputs/tools/bios" \
  -machine "pc,accel=$accel" -cpu "$cpu" -smp 2 -m 1536M -nodefaults -nic none \
  -display none -serial stdio -monitor none -no-reboot \
  -drive "file=$results/app.raw,format=raw,if=none,id=app,cache=none" -device virtio-blk-pci,drive=app \
  -drive "file=$results/provider.raw,format=raw,if=none,id=provider,cache=none" -device virtio-blk-pci,drive=provider \
  -kernel "$inputs/inputs/kernel" -initrd "$results/$phase.initrd.gz" -append 'console=ttyS0 rdinit=/init panic=1 quiet' >"$results/$phase.serial.log" 2>&1
 status=$?
 set -e
 echo "$status" >"$results/$phase.host-exit"
 grep -E '^GUEST_BOOT|^EXTERNAL_' "$results/$phase.serial.log" || true
 [[ "$status" == 0 ]]
 grep -q '^EXTERNAL_GUEST_EXIT=0' "$results/$phase.serial.log"
done
grep -q '^EXTERNAL_PREPARED ' "$results/prepare.serial.log"
grep -q '^EXTERNAL_NATIVE_SUBSTITUTION_STARTUP_DENIED ' "$results/restore.serial.log"
grep -q '^EXTERNAL_RESTORED ' "$results/restore.serial.log"
boots=$(sed -n 's/^GUEST_BOOT=//p' "$results/"*.serial.log | tr -d '\r' | sort -u | wc -l)
[[ "$boots" == 2 ]]
(cd "$results"; find overlay -type f -print0 | sort -z | xargs -0 sha256sum; sha256sum *.serial.log *.host-exit *.raw *.initrd.gz *.overlay.gz environment.txt) >"$results/SHA256SUMS"
echo "EXTERNAL_VM_PASS distinct_boots=$boots"