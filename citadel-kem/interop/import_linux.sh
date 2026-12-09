#!/usr/bin/env bash
# Exercise both persistence phases in fresh process namespaces on a disposable Linux runner.
set -euo pipefail
if [[ $EUID != 0 || $# -lt 2 || $# -gt 3 ]]; then
    echo "Usage (as root): bash import_linux.sh SERVICE INDEPENDENT_CLIENT [CUSTODIAN]" >&2
    exit 2
fi
here=$(realpath "$(dirname "$0")")
work=$(mktemp -d "${TMPDIR:-/tmp}/ic.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
chmod 0711 "$work"
install -m 0755 "$1" "$work/provider"
install -m 0755 "$2" "$work/client"
install -m 0644 "$here/../"{managed_import.py,managed_provision.py,sender_publication.py} "$here/"{import_guest.py,check.py} "$work/"
export CITADEL_IMPORT_STORE="$work/data" CITADEL_IMPORT_PROVIDER="$work/provider" CITADEL_IMPORT_CLIENT="$work/client"
export CITADEL_IMPORT_MANAGER="$work/managed_import.py" CITADEL_IMPORT_PROVISION="$work/managed_provision.py"
export PYTHONDONTWRITEBYTECODE=1
mkdir -m 0755 "$CITADEL_IMPORT_STORE"
scenario=import_guest.py
if [[ $# == 3 ]]; then
    scenario=custody_import_guest.py
    install -m 0644 "$here/$scenario" "$work/"
    install -m 0755 "$3" "$work/signer"
    witness=$(mktemp -d /dev/shm/citadel-witness.XXXXXXXX)
    trap 'rm -rf -- "$work" "$witness"' EXIT
    chmod 0711 "$witness"
    export CITADEL_IMPORT_WITNESSES="$witness" CITADEL_IMPORT_SIGNER="$work/signer"
fi
cd "$work"
for phase in prepare restore; do
    unshare --pid --fork --mount-proc python3 "$scenario" "$phase"
done
if [[ $# == 2 ]]; then
    unshare --pid --fork --mount-proc python3 "$here/custody_import_controls.py" "$work/provider" "$work/client"
fi
