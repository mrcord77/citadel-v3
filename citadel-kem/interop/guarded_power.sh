#!/usr/bin/env bash
# All disk writes target freshly created files. Supply the same lab environment as vm.sh.
set -euo pipefail
here=$(realpath "$(dirname "$0")")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export CITADEL_KEM_VM_CASE=power
for disk in provider witness; do
    truncate -s 48M "$work/$disk.raw"
    mkfs.ext4 -q -F "$work/$disk.raw"
done
run_vm() {
    CITADEL_POWER_PHASE=$1 bash "$here/vm.sh" "${@:2}" \
      -pidfile "$work/$1.pid" \
      -drive "file=$work/provider.raw,format=raw,if=none,id=store,cache=none" -device virtio-blk-pci,drive=store \
      -drive "file=$work/witness.raw,format=raw,if=none,id=witness,cache=none" -device virtio-blk-pci,drive=witness
}
run_vm prepare "$@"
cp "$work/provider.raw" "$work/before-disable.raw"
run_vm disable "$@" >"$work/disable.log" 2>&1 &
runner=$!
for _ in $(seq 1 1200); do
    grep -q '^WITNESS_DISABLE_ACK' "$work/disable.log" && break
    kill -0 "$runner" || { cat "$work/disable.log"; exit 1; }
    sleep .1
done
grep -q '^WITNESS_DISABLE_ACK' "$work/disable.log"
pid=$(cat "$work/disable.pid")
tr '\0' '\n' <"/proc/$pid/cmdline" | grep -Fx "$work/disable.pid" >/dev/null
kill -KILL "$pid"
if wait "$runner"; then echo "expected virtual power cut" >&2; exit 1; fi
cat "$work/disable.log"
cp "$work/before-disable.raw" "$work/provider.raw"
run_vm restore "$@"
