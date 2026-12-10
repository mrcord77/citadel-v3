#!/usr/bin/env bash
# Two fresh kernels share separate application and SoftHSM token disks.
set -euo pipefail
if (( $# != 3 )); then echo 'Usage: device_root_vm.sh BASE_INPUTS API NEW_RESULTS' >&2; exit 2; fi
inputs=$(realpath "$1")
api=$(realpath "$2")
results=$(realpath -m "$3")
[[ ! -e "$results" ]] || { echo 'Use a new results directory' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
source_root=$(realpath "$here/../..")
accel=${CITADEL_VM_ACCEL:-kvm}
case "$accel" in kvm) cpu=host;; tcg) cpu=max;; *) exit 2;; esac
module=/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
extension=$(find /usr/lib/python3/dist-packages/PyKCS11 -name '_LowLevel*.so')
mkdir -p "$results/overlay/bin" "$results/overlay/usr/lib/python3/dist-packages"
g="$results/overlay"
cp "$api" "$g/bin/citadel-api"
cli=${DEVICE_CLI:-$(dirname "$api")/citadel}
hash_cli=${DEVICE_HASH_APIKEY:-$(dirname "$api")/hash-apikey}
cp "$cli" "$g/bin/citadel"
cp "$hash_cli" "$g/bin/hash-apikey"
cp "$here/device_root_guest.py" "$here/replica_revocation.py" "$g/"
cp "$source_root/scripts/device_root_provider.py" "$g/"
cp "$inputs/inputs/virtio_blk.ko" "$g/"
cp /usr/bin/softhsm2-util "$g/bin/"
cp -a /usr/lib/python3/dist-packages/PyKCS11 "$g/usr/lib/python3/dist-packages/"
mkdir -p "$g$(dirname "$module")"
cp "$module" "$g$module"
ldd "$api" "$cli" "$hash_cli" "$module" "$extension" /usr/bin/softhsm2-util | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
 mkdir -p "$g$(dirname "$lib")"
 cp -L "$lib" "$g$lib"
done
if [[ -n ${RELEASE_CANDIDATE:-} ]]; then
 : "${RELEASE_PUBLIC_KEY:?supply independently copied public key}"
 : "${RELEASE_COMMIT:?supply expected source commit}"
 cp -a "$RELEASE_CANDIDATE" "$g/release-candidate"
 cp "$RELEASE_PUBLIC_KEY" "$g/release-public.pem"
 : "${RELEASE_SIGNER_POLICY:?supply the independent current signer policy}"
 case "$(realpath "$RELEASE_SIGNER_POLICY")" in
  "$(realpath "$RELEASE_CANDIDATE")"/*) echo "Signer policy must be external to the candidate" >&2; exit 2;;
 esac
 cp "$RELEASE_SIGNER_POLICY" "$g/release-signer-policy.json"
 cp "$source_root/scripts/release/candidate.py" "$g/verify_candidate.py"
 printf '%s\n' "$RELEASE_COMMIT" >"$g/release-commit"
 touch "$g/release-enabled"
 cp /usr/bin/openssl "$g/bin/"
 ldd /usr/bin/openssl | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
  mkdir -p "$g$(dirname "$lib")"
  cp -L "$lib" "$g$lib"
 done
fi
cat >"$g/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
chown 0:0 / /bin /usr /usr/bin /usr/lib /usr/lib/python3 /usr/lib/python3/dist-packages
chown -R 0:0 /usr/lib/x86_64-linux-gnu /usr/lib/python3/dist-packages/PyKCS11
chown 0:0 /device_root_provider.py /device_root_guest.py /replica_revocation.py /bin/citadel-api /bin/citadel /bin/hash-apikey /bin/softhsm2-util
chmod 0755 / /bin /usr /usr/bin /usr/lib /usr/lib/python3 /usr/lib/python3/dist-packages
find /usr/lib/x86_64-linux-gnu /usr/lib/python3/dist-packages/PyKCS11 -type d -exec chmod 0755 {} \;
find /usr/lib/x86_64-linux-gnu /usr/lib/python3/dist-packages/PyKCS11 -type f -exec chmod 0644 {} \;
chmod 0644 /device_root_provider.py /device_root_guest.py /replica_revocation.py
chmod 0755 /bin/citadel-api /bin/citadel /bin/hash-apikey /bin/softhsm2-util
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
ip link set lo up
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH=/usr/lib/python3/dist-packages
export SOFTHSM2_CONF=/softhsm2.conf
echo GUEST_BOOT=$(cat /proc/sys/kernel/random/boot_id)
insmod /virtio_blk.ko || poweroff -f
for n in $(seq 1 100); do [ -b /dev/vdb ] && break; sleep .1; done
mkdir -p /app /device
mount -t ext4 /dev/vda /app && mount -t ext4 /dev/vdb /device || poweroff -f
chmod 0700 /app /device
if [ -f /release-enabled ]; then
 python3 /verify_candidate.py verify --candidate /release-candidate --public-key /release-public.pem --signer-policy /release-signer-policy.json --source-commit "$(cat /release-commit)" || poweroff -f
 cmp /bin/citadel-api /release-candidate/bin/citadel-api && cmp /bin/citadel /release-candidate/bin/citadel && cmp /bin/hash-apikey /release-candidate/bin/hash-apikey && cmp /device_root_provider.py /release-candidate/tools/device_root_provider.py || poweroff -f
 echo DEVICE_RELEASE_VERIFIED phase=$(cat /phase) source=$(cat /release-commit)
fi
python3 /device_root_guest.py "$(cat /phase)"
result=$?
sync
umount /app || result=1
umount /device || result=1
echo DEVICE_GUEST_EXIT=$result
poweroff -f
INIT
chmod 0755 "$g/init"
for disk in application token; do truncate -s 128M "$results/$disk.raw"; mkfs.ext4 -q -F "$results/$disk.raw"; done
export LD_LIBRARY_PATH="$inputs/tools/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
{
 uname -a
 echo "accel=$accel"
 sha256sum "$api" "$cli" "$hash_cli" "$source_root/scripts/device_root_provider.py" "$here/device_root_guest.py" "$module" "$extension" "$inputs/inputs/kernel" "$inputs/inputs/provider-initrd.gz"
} >"$results/environment.txt"
for phase in prepare recover; do
 printf '%s\n' "$phase" >"$g/phase"
 (cd "$g"; find . -mindepth 1 -print | sort | "$inputs/tools/busybox" cpio -o -H newc 2>/dev/null | gzip -1) >"$results/$phase.overlay.gz"
 cat "$inputs/inputs/provider-initrd.gz" "$results/$phase.overlay.gz" >"$results/$phase.initrd.gz"
 "$inputs/tools/qemu-system-x86_64" -L "$inputs/tools/bios" -machine "pc,accel=$accel" -cpu "$cpu" -smp 2 -m 1024M -nodefaults -nic none -display none -serial stdio -monitor none -no-reboot \
  -drive "file=$results/application.raw,format=raw,if=virtio,cache=none" \
  -drive "file=$results/token.raw,format=raw,if=virtio,cache=none" \
  -kernel "$inputs/inputs/kernel" -initrd "$results/$phase.initrd.gz" -append 'console=ttyS0 rdinit=/init panic=1 quiet' >"$results/$phase.serial.log" 2>&1 &
 pid=$!
 deadline=$((SECONDS + 240))
 while kill -0 "$pid" 2>/dev/null; do
  if (( SECONDS >= deadline )); then kill -KILL "$pid"; wait "$pid" || true; echo 'Guest timed out' >&2; exit 1; fi
  sleep .25
 done
 set +e
 wait "$pid"
 status=$?
 set -e
 echo "$status" >"$results/$phase.host-exit"
 grep -E '^GUEST_BOOT|^DEVICE_' "$results/$phase.serial.log" || true
 [[ "$status" == 0 ]]
 grep -q '^DEVICE_GUEST_EXIT=0' "$results/$phase.serial.log"
 if [[ -n ${RELEASE_CANDIDATE:-} ]]; then
  grep -q "^DEVICE_RELEASE_VERIFIED phase=$phase source=$RELEASE_COMMIT" "$results/$phase.serial.log"
 fi
done
grep -q '^DEVICE_EXPORT_DENIED keys=2 ' "$results/prepare.serial.log"
grep -q '^DEVICE_PREPARED ' "$results/prepare.serial.log"
grep -q '^DEVICE_RECOVERY_PASS ' "$results/recover.serial.log"
boots=$(sed -n 's/^GUEST_BOOT=//p' "$results/"*.serial.log | tr -d '\r' | sort -u | wc -l)
[[ "$boots" == 2 ]]
(cd "$results"; find overlay -type f -print0 | sort -z | xargs -0 sha256sum; sha256sum *.serial.log *.host-exit *.raw environment.txt) >"$results/SHA256SUMS"
echo "DEVICE_VM_PASS distinct_boots=$boots"
