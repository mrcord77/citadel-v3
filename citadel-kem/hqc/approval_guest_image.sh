#!/usr/bin/env bash
# Build an ephemeral signer image. It contains no signing key.
set -euo pipefail
signer=$(realpath "$1")
: "${BUSYBOX:?provide a Linux static busybox}"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage"/{dev,proc,bin}
cp "$BUSYBOX" "$stage/bin/busybox"
ln -s busybox "$stage/bin/sh"
cp "$signer" "$stage/bin/citadel-custodian"
while read -r lib; do
    mkdir -p "$stage$(dirname "$lib")"
    cp -L "$lib" "$stage$lib"
done < <(ldd "$signer" | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u)
cat > "$stage/init" <<'INIT'
#!/bin/sh
export PATH=/bin
busybox mount -t devtmpfs dev /dev
busybox mount -t proc proc /proc
busybox stty -echo
umask 077
echo READY
while IFS= read -r command; do
    /bin/sh -c "$command"
    echo "END:$?"
done
INIT
chmod 755 "$stage/init"
(cd "$stage"; find . | "$BUSYBOX" cpio -o -H newc 2>/dev/null | gzip -1)
