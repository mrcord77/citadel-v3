#!/usr/bin/env bash
# Run the managed provider's persistent lifecycle through two clean guest kernels.
set -euo pipefail
if (( $# != 2 )); then
    echo "Usage: $0 INPUT_FOLDER NEW_RESULTS_FOLDER" >&2
    exit 2
fi
scenario=${CITADEL_VM_SCENARIO:-managed}
case "$scenario" in
    managed) guest=managed_guest.py ;;
    import|import-rsa|import-rsa-kwp) guest=import_guest.py ;;
    custody-import) guest=custody_import_guest.py ;;
    *) echo "CITADEL_VM_SCENARIO must be managed, import or custody-import" >&2; exit 2 ;;
esac
accel=${CITADEL_VM_ACCEL:-tcg}
case "$accel" in
    kvm) cpu=host ;;
    tcg) cpu=max ;;
    *) echo "CITADEL_VM_ACCEL must be kvm or tcg" >&2; exit 2 ;;
esac
inputs=$(realpath "$1")
results=$(realpath -m "$2")
if [[ -e "$results" ]]; then
    echo "Use a new results folder to retain every prior session." >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
source_root=$(realpath "$here/..")
module=${VIRTIO_BLK_MODULE:-$inputs/inputs/virtio_blk.ko}
for file in "$inputs/inputs/provider-initrd.gz" "$inputs/inputs/kernel" \
            "$module" "$inputs/guest/client" \
            "$inputs/tools/busybox" "$inputs/tools/qemu-system-x86_64" \
            "$here/$guest"; do
    test -r "$file"
done
mkdir -p "$results/overlay"
g="$results/overlay"
cp "$here/$guest" "$g/scenario_guest.py"
cp "$here/check.py" "$source_root/sender_publication.py" "$g/"
cp "$source_root"/managed*.py "$g/"
cp "${MANAGED_CLIENT:-$inputs/guest/client}" "$g/client"
if [[ "$scenario" == custody-import ]]; then
    cp "$here/import_guest.py" "$g/"
    cp "${CITADEL_CUSTODIAN:?custody-import requires a freshly built custodian}" "$g/custodian"
fi
# Overlay a fresh build when the base image carries an earlier provider.
if [[ -n ${MANAGED_PROVIDER:-} ]]; then
    mkdir "$g/bin"
    cp "$MANAGED_PROVIDER" "$g/bin/service"
fi
cp "$module" "$g/virtio_blk.ko"
cat >"$g/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev &&
mount -t proc proc /proc &&
mount -t sysfs sys /sys &&
mount -t tmpfs -o mode=1777 tmpfs /tmp || {
    echo MANAGED_GUEST_SETUP=mount_failed
    poweroff -f
}
export PYTHONDONTWRITEBYTECODE=1
echo GUEST_BOOT=$(cat /proc/sys/kernel/random/boot_id)
insmod /virtio_blk.ko || {
    echo MANAGED_GUEST_SETUP=driver_failed
    poweroff -f
}
for n in $(seq 1 100); do
    [ -b /dev/vda ] && break
    sleep .1
done
mkdir -p /store
if ! mount -t ext4 /dev/vda /store; then
    echo MANAGED_GUEST_SETUP=store_mount_failed
    poweroff -f
fi
if [ -b /dev/vdb ]; then
    mkdir -p /witness
    mount -t ext4 /dev/vdb /witness || {
        echo MANAGED_GUEST_SETUP=witness_mount_failed
        poweroff -f
    }
fi
sha256sum /bin/service /client /managed*.py /sender_publication.py /scenario_guest.py
[ ! -f /custodian ] || sha256sum /custodian /import_guest.py
phase=$(cat /phase)
python3 /scenario_guest.py "$phase"
result=$?
for process in /proc/[0-9]*; do
    pid=${process##*/}
    [ "$pid" = 1 ] && continue
    if tr '\0' ' ' 2>/dev/null <"$process/cmdline" | grep -Eq '/managed_provision.py|/bin/service'; then
        kill "$pid" 2>/dev/null || true
    fi
done
sleep 1
sync
umount /store || result=1
[ ! -d /witness ] || umount /witness || result=1
echo MANAGED_GUEST_EXIT=$result
poweroff -f
INIT
if [[ "$scenario" == import-rsa-kwp ]]; then
    sed -i '2a export CITADEL_IMPORT_METHOD=rsa-oaep-3072-sha256-aes256-kwp' "$g/init"
fi
if [[ "$scenario" == import-rsa ]]; then
    sed -i '2a export CITADEL_IMPORT_METHOD=rsa-oaep-3072-sha256' "$g/init"
fi
chmod 755 "$g/init"
truncate -s 128M "$results/store.raw"
mkfs.ext4 -q -F "$results/store.raw"
extra_disks=()
if [[ "$scenario" == custody-import ]]; then
    truncate -s 64M "$results/witness.raw"
    mkfs.ext4 -q -F "$results/witness.raw"
    extra_disks=(-drive "file=$results/witness.raw,format=raw,if=none,id=witness,cache=none" -device virtio-blk-pci,drive=witness)
fi
export LD_LIBRARY_PATH="$inputs/tools/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
{
    printf 'source_revision='
    if [[ -n ${CITADEL_SOURCE_REVISION:-} ]]; then
        printf '%s\n' "$CITADEL_SOURCE_REVISION"
        printf 'source_status=%s\n' "${CITADEL_SOURCE_STATUS:-caller-supplied revision; see source checksums}"
    else
        git -c safe.directory="$source_root/.." -C "$source_root/.." rev-parse HEAD
        git -c safe.directory="$source_root/.." -C "$source_root/.." status --short
    fi
    echo "accel=$accel scenario=$scenario"
    uname -a
    "$inputs/tools/qemu-system-x86_64" --version | head -1
} >"$results/environment.txt" 2>&1
for phase in prepare restore; do
    echo "$phase" >"$g/phase"
    (cd "$g"; find . -type f -print | sort | "$inputs/tools/busybox" cpio -o -H newc 2>/dev/null | gzip -1) >"$results/$phase.overlay.gz"
    cat "$inputs/inputs/provider-initrd.gz" "$results/$phase.overlay.gz" >"$results/$phase.initrd.gz"
    set +e
    timeout --kill-after=15 1200 "$inputs/tools/qemu-system-x86_64" \
        -L "$inputs/tools/bios" -machine "pc,accel=$accel" -cpu "$cpu" -smp 2 -m 768M \
        -nodefaults -nic none -display none -serial stdio -monitor none -no-reboot \
        -drive "file=$results/store.raw,format=raw,if=none,id=store,cache=none" \
        -device virtio-blk-pci,drive=store \
        "${extra_disks[@]}" \
        -kernel "$inputs/inputs/kernel" -initrd "$results/$phase.initrd.gz" \
        -append 'console=ttyS0 rdinit=/init panic=1 quiet' >"$results/$phase.serial.log" 2>&1
    result=$?
    set -e
    echo "$result" >"$results/$phase.host-exit"
    grep -E '^GUEST_BOOT|^MANAGED_|^PASS |^CUT_PASS |^PREPARED |^RESTORE_PASS |^PENDING_|^IMPORT_' "$results/$phase.serial.log" || true
    if (( result != 0 )) || ! grep -q '^MANAGED_GUEST_EXIT=0' "$results/$phase.serial.log"; then
        echo "Managed $phase failed. Keep $results for diagnosis." >&2
        exit 1
    fi
    if [[ "$scenario" == custody-import ]]; then
        for algorithm in xwing ml-kem-768 ml-kem-1024; do
            grep -q "^CUSTODY_IMPORT_PASS phase=$phase custody=guarded algorithm=$algorithm" "$results/$phase.serial.log"
            grep -q "^CUSTODY_IMPORT_PASS phase=$phase custody=release algorithm=$algorithm" "$results/$phase.serial.log"
        done
        continue
    fi
    for algorithm in xwing ml-kem-768 ml-kem-1024; do
        if [[ "$scenario" == import || "$scenario" == import-rsa || "$scenario" == import-rsa-kwp ]]; then
            if [[ "$phase" == prepare ]]; then
                if [[ "$algorithm" == xwing ]]; then
                    for moment in credential enroll-committed; do
                        grep -q "^IMPORT_CANCEL_INTERRUPTED xwing $moment old_exact=true" "$results/$phase.serial.log"
                    done
                fi
                for stage in packet unwrapped activated consumed; do
                    grep -q "^IMPORT_CUT_PASS $algorithm $stage" "$results/$phase.serial.log"
                done
                grep -q "^IMPORT_PREPARED $algorithm preimport_exact=true tamper_denied=true wrong_job_denied=true retry_same=true" "$results/$phase.serial.log"
                grep -q "^IMPORT_PENDING $algorithm" "$results/$phase.serial.log"
            else
                grep -q "^IMPORT_RESTORED $algorithm preimport_exact=true retry_same=true retired_denied=true reimport_denied=true" "$results/$phase.serial.log"
                grep -q "^IMPORT_PENDING_RESUMED $algorithm same_credential=true exact=true" "$results/$phase.serial.log"
            fi
            continue
        fi
        if [[ "$phase" == prepare ]]; then
            grep -q "^PREPARED $algorithm exact=true retired_denied=true" "$results/$phase.serial.log"
            grep -q "^PENDING_ON_DISK $algorithm" "$results/$phase.serial.log"
            for stage in intent credential enrolled started verified published complete; do
                grep -q "^CUT_PASS $algorithm $stage" "$results/$phase.serial.log"
            done
        else
            grep -q "^RESTORE_PASS $algorithm retained_exact=true fresh_exact=true retired_http=403" "$results/$phase.serial.log"
            grep -q "^PENDING_RESUMED $algorithm same_credential=true exact=true" "$results/$phase.serial.log"
            grep -q "^AUTHORITY_LOSS_DENIED $algorithm" "$results/$phase.serial.log"
        fi
    done
done
first=$(sed -n 's/^GUEST_BOOT=//p' "$results/prepare.serial.log" | tr -d '\r')
second=$(sed -n 's/^GUEST_BOOT=//p' "$results/restore.serial.log" | tr -d '\r')
[[ -n "$first" && -n "$second" && "$first" != "$second" ]]
(
    cd "$results"
    find overlay -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum *.serial.log *.host-exit *.initrd.gz *.overlay.gz store.raw environment.txt
    if [[ -f witness.raw ]]; then sha256sum witness.raw; fi
    sha256sum "$inputs/inputs/provider-initrd.gz" "$inputs/inputs/kernel" \
        "$module" "$inputs/guest/client" \
        "$inputs/tools/qemu-system-x86_64" "$inputs/tools/busybox"
) >"$results/SHA256SUMS"
echo "MANAGED_REBOOT_PASS boot_ids_differ=true results=$results"
