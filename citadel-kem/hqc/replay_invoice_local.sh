#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
p=${CITADEL_VM_TOOLS:-/home/andre/citadel-power-8aY9CA}
b=${CITADEL_VM_BINARIES:-/home/andre/citadel-upgrade-20261208-uaiJR7}
export QEMU="$p/tools/usr/bin/qemu-system-x86_64" QEMU_BIOS_DIR="$p/bios"
export LD_LIBRARY_PATH="$p/tools/usr/lib/x86_64-linux-gnu" KERNEL='/mnt/c/Program Files/WSL/tools/kernel'
export BASE_INITRD=/home/andre/citadel-three-vm-Bf3lMz/clean.gz BUSYBOX="$p/guest/bin/busybox"
out=$(realpath "$1")
cd "$src"
shift
if [[ ! -f "$out/guest.gz" ]]; then
 CITADEL_KEM_VM_CASE=release-peer CITADEL_RELEASE_IMAGE="$out/guest.gz" bash citadel-kem/interop/vm.sh "$b/provider" "$b/release-bins/citadel-custodian"
fi
timeout --kill-after=15 600 python3 -u citadel-kem/hqc/invoice_vm.py "$b/release-bins/citadel-api" "$b/provider" "$b/release-bins/citadel-custodian" "$out/guest.gz" "$out/$1.jsonl" "${@:2}"
