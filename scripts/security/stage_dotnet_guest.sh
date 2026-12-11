#!/usr/bin/env bash
set -euo pipefail
guest=$1
repo=$(cd "$(dirname "$0")/../.." && pwd)
: "${CITADEL_VM_DOTNET_ROOT:?verified Linux SDK or runtime root}"
: "${CITADEL_VM_DOTNET_APP:?built .NET example directory}"
dest=$guest/dotnet-test
mkdir -p "$dest"/{runtime/shared,scripts/security,examples,app} "$guest"/{usr/lib/ssl,etc}
cp "$CITADEL_VM_DOTNET_ROOT/dotnet" "$dest/runtime"
cp -a "$CITADEL_VM_DOTNET_ROOT/host" "$dest/runtime/"
cp -a "$CITADEL_VM_DOTNET_ROOT/shared/Microsoft.NETCore.App" "$dest/runtime/shared/"
cp "$CITADEL_VM_DOTNET_APP"/CitadelRecords.{dll,deps.json,runtimeconfig.json} "$dest/app/"
cp "$repo/scripts/security/"{java_record_client,dotnet_record_client,replica_revocation}.py "$dest/scripts/security/"
cp "$repo/examples/"{managed_objects,migrate_records_sqlite}.py "$dest/examples/"
cp -L /etc/ssl/openssl.cnf "$guest/usr/lib/ssl/"
printf '127.0.0.1 localhost\n' > "$guest/etc/hosts"
ldd "$dest/runtime/dotnet" "$dest/runtime/shared/Microsoft.NETCore.App/"*/*.so |
    awk '/=> \// {print $3}' | sort -u | while read -r lib; do
        case "$lib" in "$dest"/*) continue;; esac
        mkdir -p "$guest$(dirname "$lib")"
        cp -L "$lib" "$guest$lib"
    done
