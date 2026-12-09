#!/usr/bin/env bash
set -euo pipefail
export CITADEL_VM_SCENARIO=import
exec bash "$(dirname "$0")/managed_reboot.sh" "$@"
