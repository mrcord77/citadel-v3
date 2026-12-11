#!/usr/bin/env bash
# Boot the same identity/interop test under a separate guest kernel with no network.
set -euo pipefail
: "${BASE_INITRD:?supply the Citadel clean busybox initrd}"
: "${KERNEL:?supply a Linux bzImage}"
: "${BUSYBOX:?supply the matching static busybox}"
server=$(realpath "$1")
client=$(realpath "$2")
testfile=$(realpath "$(dirname "$0")/check.py")
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
g=$t/guest
mkdir -p "$g"/{bin,dev,sys,proc,tmp,etc,usr/bin,usr/lib}
py=$(realpath /usr/bin/python3)
pyver=$("$py" -c 'import sys;print("python%d.%d"%sys.version_info[:2])')
cp "$py" "$g/usr/bin/python3"
cp -r "/usr/lib/$pyver" "$g/usr/lib/"
cp /usr/bin/{setpriv,curl} "$g/usr/bin/"
cp "$server" "$g/bin/service"
cp "$client" "$g/bin/client"
case "${CITADEL_KEM_VM_CASE:-interop}" in
  interop)
    cp "$testfile" "$(dirname "$testfile")/publication_rotation.py" "$(dirname "$testfile")/../sender_publication.py" "$g/"
    ;;
  release-peer)
    mkdir -p "$g/citadel-kem/"{hqc,interop}
    cp "$(dirname "$testfile")/../hqc/"{release_peer,release_lease,dual_custody,link_fixture}.py "$g/citadel-kem/hqc/"
    cp "$testfile" "$g/citadel-kem/interop/"
    cp /usr/bin/openssl "$g/usr/bin/"
    mkdir -p "$g/etc/ssl"; cp -L /etc/ssl/openssl.cnf "$g/etc/ssl/"
    touch "$g/release-peer"
    ;;
  hqc-api)
    root=$(realpath "$(dirname "$0")/../..")
    mkdir -p "$g/citadel-kem/"{hqc,interop} "$g/scripts/security" "$g/examples"
    cp "$root/citadel-kem/hqc/"{native_api,dual_custody}.py "$g/citadel-kem/hqc/"
    cp "$testfile" "$g/citadel-kem/interop/"
    cp "$root/scripts/security/replica_revocation.py" "$g/scripts/security/"
    cp "$root/examples/"{migrate_records_sqlite,retire_tenant_provider,provider_inventory,export_wrapping_inventory,archive_wrapping_key}.py "$g/examples/"
    touch "$g/hqc-api-test"
    ;;
  hqc)
    node=$(realpath "${HQC_NODE:?supply a Linux Node executable}")
    cp "$node" "$g/usr/bin/node"
    cp "$client" "$g/bin/client.mjs"
    printf '#!/bin/sh\nexec /usr/bin/node /bin/client.mjs "$@"\n' > "$g/bin/client"
    cp -r "$(dirname "$client")/node_modules" "$g/bin/"
    cp "$testfile" "$g/check.py"
    touch "$g/hqc-test"
    ;;
  power)
    cases=$(realpath "$(dirname "$0")/../../scripts/security")
    cp "$cases/"{tenant_kem_records,replica_revocation}.py "$g/"
    cp "$(dirname "$testfile")/power_guest.py" "$g/check.py"
    cp "${VIRTIO_BLK_MODULE:?provide the matching guest driver}" "$g/bin/virtio_blk.ko"
    echo "${CITADEL_POWER_PHASE:?}" > "$g/power-phase"
    ;;
  records|guarded)
    cases=$(realpath "$(dirname "$0")/../../scripts/security")
    cp "$cases/replica_revocation.py" "$g/"
    cp "$cases/tenant_kem_records.py" "$g/check.py"
    if [ "${CITADEL_KEM_VM_CASE}" = guarded ]; then
      cp "$cases/tenant_qualification.py" "$cases/../../examples/"{migrate_records_sqlite,retire_tenant_provider}.py "$g/"
      touch "$g/guarded"
    fi
    touch "$g/records-test"
    ;;
  *) echo "unknown KEM VM case" >&2; exit 2 ;;
esac
for executable in "$py" /usr/bin/{setpriv,curl,openssl} "$server" "${node:-$client}" /usr/lib/"$pyver"/lib-dynload/*.so; do
 if dependencies=$(ldd "$executable" 2>&1); then
   printf '%s\n' "$dependencies"
 else
   # The documented CGO_ENABLED=0 provider has no dynamic dependencies.
   case "$(printf '%s' "$dependencies" | tr -d '[:space:]')" in
     notadynamicexecutable|staticallylinked) ;;
     *) printf '%s\n' "$dependencies" >&2; exit 1 ;;
   esac
 fi
done |
 awk '/=> \//{print $3}' | sort -u | while read -r lib; do
 mkdir -p "$g$(dirname "$lib")"
 cp -L "$lib" "$g$lib"
done
cat > "$g/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
echo GUEST_BOOT=$(cat /proc/sys/kernel/random/boot_id)
export PYTHONDONTWRITEBYTECODE=1
if [ -e /power-phase ]; then
  insmod /bin/virtio_blk.ko || exit 1
  for i in $(seq 1 100); do [ -b /dev/vdb ] && break; sleep .1; done
  mkdir /store /witness
  mount -t ext4 /dev/vda /store && mount -t ext4 /dev/vdb /witness || exit 1
  /usr/bin/python3 /check.py /bin/service /bin/client "$(cat /power-phase)"
elif [ -e /release-peer ]; then
  export OPENSSL_CONF=/etc/ssl/openssl.cnf
  if grep -q citadel_link_test=1 /proc/cmdline; then
    ip link set eth0 up && ip addr add 10.0.2.15/24 dev eth0 || exit 1
  fi
  mkdir -p /dev/shm
  mount -t tmpfs -o mode=1777 tmpfs /dev/shm
  /usr/bin/python3 /citadel-kem/hqc/release_peer.py
elif [ -e /hqc-api-test ]; then
  ip link set lo up
  mkdir -p /dev/shm
  mount -t tmpfs -o mode=1777 tmpfs /dev/shm
  /usr/bin/python3 /citadel-kem/hqc/native_api.py /bin/client /bin/service
elif [ -e /hqc-test ]; then
  /usr/bin/python3 /check.py /bin/service /bin/client --hqc
elif [ -e /records-test ]; then
  ip link set lo up
  if [ -e /guarded ]; then
    mkdir -p /dev/shm
    mount -t tmpfs -o mode=1777 tmpfs /dev/shm
    /usr/bin/python3 /check.py /bin/client /bin/service --guarded
  else
    /usr/bin/python3 /check.py /bin/client /bin/service
  fi
else
  /usr/bin/python3 /check.py /bin/service /bin/client &&
    /usr/bin/python3 /publication_rotation.py /bin/service /bin/client /sender_publication.py
fi
echo KEM_GUEST_EXIT=$?
poweroff -f
INIT
chmod 755 "$g/init"
(cd "$g"; find . | "$BUSYBOX" cpio -o -H newc 2>/dev/null | gzip -1) > "$t/overlay"
cat "$BASE_INITRD" "$t/overlay" > "$t/initrd"
if [[ ${CITADEL_KEM_VM_CASE:-} == release-peer ]]; then
  cp "$t/initrd" "${CITADEL_RELEASE_IMAGE:?provide disposable image path}"
  exit 0
fi
timeout 240 "${QEMU:-qemu-system-x86_64}" -machine pc,accel=tcg -cpu max -smp 2 -m 768M \
 "${@:3}" -nodefaults -nic none -display none -serial stdio -monitor none -no-reboot \
 -kernel "$KERNEL" -initrd "$t/initrd" -append 'console=ttyS0 rdinit=/init panic=1 quiet' | tee "$t/serial"
grep -q '^KEM_GUEST_EXIT=0' "$t/serial"
