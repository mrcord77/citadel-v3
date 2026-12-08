#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")/../.." && pwd)
if (( $# < 2 )) || [[ ! $2 =~ ^[A-Za-z0-9_-]+$ ]]; then
 echo "Usage: $0 RESULTS_DIRECTORY SESSION [--cold-restore|--boot-check]" >&2
 exit 2
fi
: "${CITADEL_VM_BINARIES:?set the directory containing provider and release-bins}"
: "${BASE_INITRD:?set the clean busybox initrd}"
: "${KERNEL:?set the Linux kernel}"
: "${BUSYBOX:?set the static busybox executable}"
: "${QEMU:?set the QEMU executable}"
: "${QEMU_BIOS_DIR:?set the QEMU BIOS directory}"
b=$(realpath "$CITADEL_VM_BINARIES")
out=$(realpath "$1")
session=$2
shift 2
cd "$src"
image="$out/$session.guest.gz"
if [[ -e "$out/$session.jsonl" || -e "$image" ]]; then
 echo "Use a new session name to retain the previous evidence." >&2
 exit 2
fi
# Every session builds its own guest from current source and selected executables.
CITADEL_KEM_VM_CASE=release-peer CITADEL_RELEASE_IMAGE="$image" bash citadel-kem/interop/vm.sh "$b/provider" "$b/release-bins/citadel-custodian"
sha256sum "$b/provider" "$b/release-bins/"{citadel-api,citadel-custodian} "$BASE_INITRD" "$KERNEL" "$BUSYBOX" "$image" citadel-kem/interop/vm.sh citadel-kem/hqc/*.py > "$out/$session.inputs.sha256"
timeout --kill-after=15 600 python3 -u citadel-kem/hqc/invoice_vm.py "$b/release-bins/citadel-api" "$b/provider" "$b/release-bins/citadel-custodian" "$image" "$out/$session.jsonl" "$@"
