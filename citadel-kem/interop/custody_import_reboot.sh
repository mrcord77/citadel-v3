#!/usr/bin/env bash
# Exercise imported guarded and release keys on separate persistent guest volumes.
set -euo pipefail
export CITADEL_VM_SCENARIO=custody-import
exec bash "$(dirname "$0")/managed_reboot.sh" "$@"
