#!/usr/bin/env bash
# Stage a locally built Java test runtime and compiled reference client in a disposable guest.
set -euo pipefail
guest=$1
repo=$(cd "$(dirname "$0")/../.." && pwd)
: "${CITADEL_VM_JAVA_RUNTIME:?path to the linked Linux runtime}"
: "${CITADEL_VM_JAVA_CLASSES:?path to the compiled reference client}"
: "${CITADEL_VM_JAVA_DEPS:?path to the two pinned jars}"
test -x "$CITADEL_VM_JAVA_RUNTIME/bin/keytool"
test -f "$CITADEL_VM_JAVA_CLASSES/org/citadel/examples/RecordDemo.class"
(cd "$CITADEL_VM_JAVA_DEPS" && sha256sum -c "$repo/examples/java/DEPENDENCIES.sha256")
dest="$guest/java-test"
mkdir -p "$dest/scripts/security" "$dest/examples" "$guest/usr/lib/ssl" "$guest/etc"
cp -a "$CITADEL_VM_JAVA_RUNTIME" "$dest/runtime"
cp -a "$CITADEL_VM_JAVA_CLASSES" "$dest/classes"
cp "$CITADEL_VM_JAVA_DEPS/gson-2.15.0.jar" "$dest/gson.jar"
cp "$CITADEL_VM_JAVA_DEPS/error_prone_annotations-2.50.0.jar" "$dest/annotations.jar"
cp "$repo/scripts/security/"{java_record_client,replica_revocation}.py "$dest/scripts/security/"
cp "$repo/examples/"{managed_objects,migrate_records_sqlite}.py "$dest/examples/"
cp -L /etc/ssl/openssl.cnf "$guest/usr/lib/ssl/"
printf '127.0.0.1 localhost\n' > "$guest/etc/hosts"
ldd "$dest/runtime/lib/server/libjvm.so" "$dest/runtime/bin/java" "$dest/runtime/lib/"*.so |
    awk '/=> \// {print $3}' | sort -u | while read -r lib; do
        case "$lib" in "$dest"/*) continue;; esac
        mkdir -p "$guest$(dirname "$lib")"
        cp -L "$lib" "$guest$lib"
    done
