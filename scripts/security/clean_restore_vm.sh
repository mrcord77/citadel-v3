#!/usr/bin/env bash
# A source guest exports an explicit recovery disk. A fresh guest never sees its source disk.
set -euo pipefail
if (( $# != 4 )); then
    echo "Usage: clean_restore_vm.sh BASE_INPUTS API CLI NEW_RESULTS" >&2
    exit 2
fi
inputs=$(realpath "$1")
api=$(realpath "$2")
cli=$(realpath "$3")
results=$(realpath -m "$4")
[[ ! -e "$results" ]] || { echo "Use a new results directory" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
source_root=$(realpath "$here/../..")
if [[ -f "$source_root/.git" ]]; then
    git_location=$(sed -n 's/^gitdir: //p' "$source_root/.git" | tr -d '\r')
    if [[ "$git_location" =~ ^[A-Za-z]:/ ]] && command -v wslpath >/dev/null; then
        export GIT_DIR=$(wslpath "$git_location") GIT_WORK_TREE="$source_root"
    fi
fi
guest_timeout=${CITADEL_VM_TIMEOUT_SECONDS:-300}
[[ "$guest_timeout" =~ ^[0-9]+$ ]] && (( guest_timeout >= 300 && guest_timeout <= 1800 )) || { echo "VM timeout must be 300..1800 seconds" >&2; exit 2; }
accel=${CITADEL_VM_ACCEL:-kvm}
case "$accel" in kvm) cpu=host;; tcg) cpu=max;; *) exit 2;; esac
for file in "$api" "$cli" "$inputs/inputs/kernel" "$inputs/inputs/provider-initrd.gz" \
            "$inputs/tools/busybox" "$inputs/tools/qemu-system-x86_64"; do
    test -r "$file"
done
[[ -r "$inputs/inputs/virtio_blk.ko" || -r "$inputs/inputs/guest-load-modules.sh" ]] || { echo "A block module or explicit portable module loader is required" >&2; exit 2; }
mkdir -p "$results/overlay/bin"
g="$results/overlay"
cp "$api" "$g/bin/citadel-api"
cp "$cli" "$g/bin/citadel"
cp "$here/clean_restore_guest.py" "$here/replica_revocation.py" "$g/"
if [[ -n ${CITADEL_VM_DOTNET_ROOT:-} ]]; then
    bash "$here/stage_dotnet_guest.sh" "$g"
fi
if [[ -n ${CITADEL_VM_JAVA_RUNTIME:-} ]]; then
    bash "$here/stage_java_guest.sh" "$g"
fi
if [[ ${CITADEL_VM_MLDSA_POLICY:-0} == 1 || ${CITADEL_VM_CNA_VERSION:-0} == 1 ]]; then
    : "${CITADEL_MLDSA_BEFORE_TESTS:?supply the retained baseline contract executable}"
    : "${CITADEL_MLDSA_AFTER_TESTS:?supply the corrected contract executable}"
    cp "$CITADEL_MLDSA_BEFORE_TESTS" "$g/bin/mldsa-before-tests"
    cp "$CITADEL_MLDSA_AFTER_TESTS" "$g/bin/mldsa-after-tests"
    chmod 0755 "$g/bin/mldsa-before-tests" "$g/bin/mldsa-after-tests"
    if [[ ${CITADEL_VM_CNA_VERSION:-0} == 1 ]]; then
        cp "$here/cna_version_vm.py" "$g/mldsa_policy_vm.py"
    else
        cp "$here/mldsa_policy_vm.py" "$g/"
    fi
    ldd "$g/bin/mldsa-before-tests" "$g/bin/mldsa-after-tests" | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
        mkdir -p "$g$(dirname "$lib")"
        cp -L "$lib" "$g$lib"
    done
fi
if [[ ${CITADEL_VM_SIGNING_OPERATOR:-0} == 1 ]]; then
    cp "$here/signing_policy_operator.py" "$here/ed25519_signing.py" "$g/"
fi
if [[ -n ${CITADEL_VM_TOKEN_DIR:-} ]]; then
    python3 "$here/stage_token_guest.py" "$g" "$CITADEL_VM_TOKEN_DIR"
fi
if [[ ${CITADEL_VM_READ_FAILOVER:-0} == 1 ]]; then
    cp "$here/read_failover.py" "$g/"
fi
if [[ ${CITADEL_VM_G40:-0} == 1 ]]; then
    cp "$here/g40_live_authorization.py" "$g/"
fi
if [[ ${CITADEL_VM_LOCATION:-0} == 1 ]]; then
    cp "$here/location_admission.py" "$here/location_manifest.py" "$g/"
fi
if [[ ${CITADEL_VM_LOCATION_CHECKPOINT:-0} == 1 ]]; then
    cp "$here/location_checkpoint.py" "$here/location_admission.py" "$here/publish_resource_policy.py" "$g/"
fi
if [[ ${CITADEL_VM_RING_MONITOR:-0} == 1 ]]; then
    mkdir -p "$g/monitor/scripts/security" "$g/monitor/examples"
    cp "$here/ring_key_metadata.py" "$here/resource_collections.py" "$here/replica_revocation.py" "$g/monitor/scripts/security/"
    cp "$source_root/examples/ring_usage_report.py" "$source_root/examples/migrate_records_sqlite.py" "$g/monitor/examples/"
fi
if [[ ${CITADEL_VM_TENANT_LIMITS:-0} == 1 ]]; then
    cp "$here/tenant_admission.py" "$g/"
fi
if [[ ${CITADEL_VM_FILE_LIFECYCLE:-0} == 1 ]]; then
    cp "$here/file_state_recovery.py" "$g/"
fi
if [[ ${CITADEL_VM_RECURRING_ROTATION:-0} == 1 ]]; then
    cp "$here/recurring_rotation_recovery.py" "$g/"
    touch "$g/recurring-rotation-test"
fi
if [[ ${CITADEL_VM_NATIVE_RETIREMENT:-0} == 1 || ${CITADEL_VM_ECDSA_RETIREMENT:-0} == 1 ]]; then
    cp "$here/metadata_retirement_live.py" "$g/"
fi
if [[ ${CITADEL_VM_ECDSA_RETIREMENT:-0} == 1 ]]; then
    touch "$g/ecdsa-retirement-enabled"
fi
if [[ ${CITADEL_VM_DESTRUCTION_CLOCK:-0} == 1 ]]; then
    cp "$here/destruction_wall_clock.py" "$g/"
    touch "$g/destruction-clock-guest-enabled"
fi
if [[ ${CITADEL_VM_CREATE_WITH_POLICY:-0} == 1 ]]; then
    cp "$here/create_with_policy.py" "$here/general_key_creation.py" "$g/"
    touch "$g/create-with-policy"
    CITADEL_VM_GENERAL_CREATION=1
fi
if [[ ${CITADEL_VM_GENERAL_CREATION_P384:-0} == 1 ]]; then
    touch "$g/general-create-p384"
    CITADEL_VM_GENERAL_CREATION=1
fi
if [[ ${CITADEL_VM_GENERAL_CREATION:-0} == 1 ]]; then
    cp "$here/general_key_creation.py" "$here/general_key_creation_recovery.py" "$g/"
fi
if [[ ${CITADEL_VM_SIGNING_CREATION:-0} == 1 ]]; then
    cp "$here/signing_provisioning.py" "$here/signing_provisioning_recovery.py" "$here/signing_creation_transport.py" "$g/"
fi
if [[ ${CITADEL_VM_ECDSA:-0} == 1 ]]; then
    cp "$here/ecdsa_signing.py" "$g/"
fi
if [[ ${CITADEL_VM_RSA_SIGN:-0} == 1 ]]; then
    cp "$here/rsa_signing.py" "$g/"
fi
if [[ ${CITADEL_VM_MLDSA_COHERENCE:-0} == 1 ]]; then
    : "${CITADEL_MLDSA_COHERENCE_TESTS:?supply coherence contract executable}"
    cp "$CITADEL_MLDSA_COHERENCE_TESTS" "$g/bin/mldsa-coherence-tests"
    chmod 0755 "$g/bin/mldsa-coherence-tests"
    cp "$here/mldsa_coherence_vm.py" "$g/"
fi
if [[ ${CITADEL_VM_MLDSA_PARAMETERS:-0} == 1 ]]; then
    : "${CITADEL_MLDSA_RUST_VERIFIER:?supply the Rust public verifier}"
    : "${CITADEL_MLDSA_CIRCL_VERIFIER:?supply the independent CIRCL verifier}"
    cp "$here/mldsa_parameters.py" "$g/"
    cp "$CITADEL_MLDSA_RUST_VERIFIER" "$g/bin/mldsa-rust-verify"
    cp "$CITADEL_MLDSA_CIRCL_VERIFIER" "$g/bin/mldsa-circl-verify"
    chmod 0755 "$g/bin/mldsa-rust-verify" "$g/bin/mldsa-circl-verify"
fi
if [[ ${CITADEL_VM_RSA_OAEP:-0} == 1 ]]; then
    cp "$here/rsa_oaep.py" "$here/rsa_oaep_recovery.py" "$g/"
fi
if [[ ${CITADEL_VM_ED25519:-0} == 1 ]]; then
    cp "$here/ed25519_signing.py" "$g/"
fi
if [[ ${CITADEL_VM_SLH:-0} == 1 ]]; then
    test -x "$CITADEL_SLH_GO_REFERENCE"
    cp "$here/slh_signing.py" "$g/"
    cp "$CITADEL_SLH_GO_REFERENCE" "$g/bin/slh-go-reference"
fi
if [[ ${CITADEL_VM_AUDIT_PUBLICATION:-0} == 1 ]]; then
    cp "$here/publish_audit_checkpoint.py" "$here/audit_publication_rehearsal.py" "$g/"
fi
if [[ ${CITADEL_VM_AUDIT_CHECKPOINT:-0} == 1 ]]; then
    cp "$here/audit_checkpoint_recovery.py" "$here/replica_revocation.py" "$g/"
fi
if [[ -n ${CITADEL_PUBLIC_KEY_VERIFIER:-} ]]; then
    cp "$CITADEL_PUBLIC_KEY_VERIFIER" "$g/bin/verify-public-key"
    cp "$here/public_key_integrity.py" "$g/"
fi
if [[ ${CITADEL_VM_RESOURCE_POLICY:-0} == 1 ]]; then
    cp "$here/resource_policy_recovery.py" "$g/"
fi
if [[ ${CITADEL_VM_RESOURCE_POLICY_CHECKPOINT:-0} == 1 ]]; then
    cp "$here/resource_policy_checkpoint.py" "$here/publish_resource_policy.py" "$g/"
fi
if [[ ${CITADEL_VM_ROLE_MATRIX:-0} == 1 ]]; then
    cp "$here/tenant_operation_roles.py" "$g/"
fi
if [[ ${CITADEL_VM_NATIVE_PACKAGE:-0} == 1 ]]; then
    CITADEL_VM_KEY_HANDLES=1
    touch "$g/native-package-test"
fi
if [[ ${CITADEL_VM_KEY_HANDLES:-0} == 1 ]]; then
    cp "$here/key_handle_provisioning.py" "$g/"
fi
if [[ ${CITADEL_VM_RAW_GCM:-0} == 1 ]]; then
    : "${CITADEL_RAW_GCM_FIXTURE_HELPER:?supply the known-key fixture executable}"
    : "${CITADEL_RAW_GCM_REFERENCE:?supply the independent OpenSSL EVP client}"
    cp "$here/raw_gcm_recovery.py" "$g/"
    cp "$CITADEL_RAW_GCM_FIXTURE_HELPER" "$g/bin/raw-gcm-fixture"
    cp "$CITADEL_RAW_GCM_REFERENCE" "$g/bin/raw-gcm-openssl"
    ldd "$CITADEL_RAW_GCM_FIXTURE_HELPER" "$CITADEL_RAW_GCM_REFERENCE" | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
        mkdir -p "$g$(dirname "$lib")"
        cp -L "$lib" "$g$lib"
    done
fi
if [[ -r "$inputs/inputs/virtio_blk.ko" ]]; then cp "$inputs/inputs/virtio_blk.ko" "$g/"; fi
if [[ -r "$inputs/inputs/guest-load-modules.sh" ]]; then cp "$inputs/inputs/guest-load-modules.sh" "$g/"; fi
cp /usr/bin/openssl "$g/bin/"
ldd "$api" "$cli" /usr/bin/openssl | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
    mkdir -p "$g$(dirname "$lib")"
    cp -L "$lib" "$g$lib"
done
witness=${CITADEL_VM_AUDIT_WITNESS:-0}
if [[ $witness == 1 ]]; then
    touch "$g/audit-witness-enabled"
    cp "$here/publish_audit_checkpoint.py" "$g/"
fi
rekey=0
if [[ -n ${REKEY_HELPER:-} ]]; then
    rekey=1
    cp "$here/conditional_rekey.py" "$g/"
    cp "$REKEY_HELPER" "$g/bin/citadel-rekey-artifact"
    cp "$source_root/scripts/offline_master_rekey.py" "$g/"
    ldd "$REKEY_HELPER" | awk '/=> \//{print $3}' | sort -u | while read -r lib; do
        mkdir -p "$g$(dirname "$lib")"
        cp -L "$lib" "$g$lib"
    done
fi
if [[ -n ${RELEASE_CANDIDATE:-} ]]; then
    : "${RELEASE_PUBLIC_KEY:?supply independently copied public key}"
    : "${RELEASE_COMMIT:?supply expected source commit}"
    # This explicit negative control must fail in the guest before Citadel runs.
    if [[ ${RELEASE_OMIT_CANDIDATE:-0} != 1 ]]; then
        cp -a "$RELEASE_CANDIDATE" "$g/release-candidate"
    fi
    cp "$RELEASE_PUBLIC_KEY" "$g/release-public.pem"
    : "${RELEASE_SIGNER_POLICY:?supply the independent current signer policy}"
    case "$(realpath "$RELEASE_SIGNER_POLICY")" in
        "$(realpath "$RELEASE_CANDIDATE")"/*) echo "Signer policy must be external to the candidate" >&2; exit 2;;
    esac
    cp "$RELEASE_SIGNER_POLICY" "$g/release-signer-policy.json"
    cp "$source_root/scripts/release/candidate.py" "$g/verify_candidate.py"
    printf '%s\n' "$RELEASE_COMMIT" >"$g/release-commit"
    touch "$g/release-enabled"
fi
printf '%s\n' "$rekey" >"$g/rekey-enabled"
cat >"$g/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin:/bin
/bin/busybox --install -s /bin
chmod 0755 / /bin /usr /usr/bin /usr/lib
mount -t devtmpfs dev /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs -o mode=1777 tmpfs /tmp
ip link set lo up
export PYTHONDONTWRITEBYTECODE=1
echo GUEST_BOOT=$(cat /proc/sys/kernel/random/boot_id)
if [ -x /guest-load-modules.sh ]; then
    /guest-load-modules.sh || poweroff -f
else
    insmod /virtio_blk.ko || poweroff -f
fi
for n in $(seq 1 100); do [ -b /dev/vda ] && break; sleep .1; done
mkdir -p /package
phase=$(cat /phase)
if [ "$phase" = restore ]; then
    mount -t ext4 -o ro /dev/vda /package || poweroff -f
else
    mkdir -p /source
    mount -t ext4 /dev/vda /source && mount -t ext4 /dev/vdb /package || poweroff -f
fi
if [ -f /audit-witness-enabled ]; then
    mkdir -p /witness
    if [ "$phase" = restore ]; then
        mount -t ext4 -o ro /dev/vdb /witness || poweroff -f
    else
        mount -t ext4 /dev/vdc /witness || poweroff -f
    fi
fi
python3 /run_phase.py "$phase"
result=$?
sync
if [ -f /audit-witness-enabled ]; then umount /witness || result=1; fi
umount /package || result=1
if [ "$phase" != restore ]; then umount /source || result=1; fi
echo CLEAN_RESTORE_GUEST_EXIT=$result
poweroff -f
INIT
cat >"$g/run_phase.py" <<'PY'
import os
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

os.umask(0o077)

def run(*args):
    subprocess.run(args, check=True)

phase = sys.argv[1]
if Path('/token/rehearse.py').exists():
    # CFFI loads the already-resident interpreter by its unversioned linker name.
    library, = Path('/usr/lib/x86_64-linux-gnu').glob('libpython3.*.so.1.0')
    alias = library.with_name(library.name.removesuffix('.1.0'))
    if not alias.exists():
        alias.symlink_to(library.name)
    subprocess.run(['python3', '/token/rehearse.py', '/bin/citadel-api', '/bin/citadel'],
                   cwd='/token', env=dict(os.environ, PYTHONPATH='/usr/lib/python3/dist-packages'),
                   check=True)
    result = json.loads(Path('/token/receipt.json').read_text())
    assert result['result'] == 'PASS' and len(result['checks']) >= 18
    print('TOKEN_RESULT_' + phase + ' ' + json.dumps(result), flush=True)
if Path('/read_failover.py').exists():
    run('python3', '/read_failover.py', '/bin/citadel-api', '5', '/tmp/ha')
    ha = json.loads(Path('/tmp/ha/receipt.json').read_text())
    assert ha['result'] == 'PASS' and ha['cycles'] == 5
    print('READ_FAILOVER_' + phase + ' ' + json.dumps(ha), flush=True)
rekey = Path('/rekey-enabled').read_text().strip() == '1'
if Path('/release-enabled').exists():
    assert Path('/release-candidate').is_dir(), 'requested release candidate is missing'
    run('python3', '/verify_candidate.py', 'verify', '--candidate', '/release-candidate',
        '--public-key', '/release-public.pem', '--signer-policy', '/release-signer-policy.json', '--source-commit', Path('/release-commit').read_text().strip())
    for name in ('citadel-api', 'citadel', 'citadel-rekey-artifact'):
        assert Path('/bin', name).read_bytes() == Path('/release-candidate/bin', name).read_bytes(), name
    assert Path('/offline_master_rekey.py').read_bytes() == Path('/release-candidate/tools/offline_master_rekey.py').read_bytes()
    print('RELEASE_GUEST_VERIFIED phase=' + phase + ' source=' + Path('/release-commit').read_text().strip() +
          ' signature=true executed_bytes_match=true', flush=True)
if phase == 'prepare':
    if Path('/dotnet-test').exists():
        run('env', 'DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1', 'python3',
            '/dotnet-test/scripts/security/dotnet_record_client.py', '--api', '/bin/citadel-api',
            '--cli', '/bin/citadel', '--dotnet', '/dotnet-test/runtime/dotnet',
            '--assembly', '/dotnet-test/app/CitadelRecords.dll', '--results', '/tmp/dotnet-results')
        body = Path('/tmp/dotnet-results/client-results.json').read_bytes()
        Path('/source/dotnet-client.json').write_bytes(body)
        print('DOTNET_CLIENT_SHA256 ' + hashlib.sha256(body).hexdigest(), flush=True)
    if Path('/java-test').exists():
        run('python3', '/java-test/scripts/security/java_record_client.py',
            '--api', '/bin/citadel-api', '--cli', '/bin/citadel', '--java-home', '/java-test/runtime',
            '--classes', '/java-test/classes', '--gson', '/java-test/gson.jar',
            '--annotations', '/java-test/annotations.jar', '--results', '/tmp/java-results')
        body = Path('/tmp/java-results/client-results.json').read_bytes()
        Path('/source/java-client.json').write_bytes(body)
        print('JAVA_CLIENT_SHA256 ' + hashlib.sha256(body).hexdigest(), flush=True)
    if Path('/recurring_rotation_recovery.py').exists():
        run('python3', '/recurring_rotation_recovery.py', '/bin/citadel-api', '/bin/citadel', '/tmp/recurring-rotation.json')
        record = json.loads(Path('/tmp/recurring-rotation.json').read_text())
        assert record['result'] == 'PASS'
        print('RECURRING_ROTATION_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/file_state_recovery.py').exists():
        run('python3', '/file_state_recovery.py', '/bin/citadel-api', '--cli', '/bin/citadel',
            '--output', '/tmp/file-lifecycle.json')
        receipt = json.loads(Path('/tmp/file-lifecycle.json').read_text())
        assert receipt['result'] == 'PASS'
        print('FILE_LIFECYCLE_RESULT ' + json.dumps(receipt, separators=(',', ':')), flush=True)
    if Path('/metadata_retirement_live.py').exists():
        run('python3', '/metadata_retirement_live.py', '/bin/citadel-api', '/bin/citadel', '/tmp/retirement.json')
        receipt = json.loads(Path('/tmp/retirement.json').read_text())
        assert receipt['result'] == 'PASS' and receipt['restore_checks'] == ['stale', 'missing']
        print('NATIVE_RETIREMENT_RESULT ' + json.dumps(receipt, separators=(',', ':')), flush=True)
        if Path('/ecdsa-retirement-enabled').exists():
            for key_type in ('EcdsaP256', 'EcdsaP384', 'EcdsaSecp256k1'):
                output = '/tmp/retirement-' + key_type + '.json'
                run('python3', '/metadata_retirement_live.py', '/bin/citadel-api', '/bin/citadel', output, key_type)
                record = json.loads(Path(output).read_text())
                assert record['result'] == 'PASS' and record['openssl_signature_verified']
                print('ECDSA_RETIREMENT_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/signing_policy_operator.py').exists():
        run('python3', '/signing_policy_operator.py', '/bin/citadel-api', '/bin/citadel', '/source/signing-operator.json')
        record = json.loads(Path('/source/signing-operator.json').read_text())
        assert record['result'] == 'PASS'
        print('SIGNING_OPERATOR_SHA256 ' + hashlib.sha256(Path('/source/signing-operator.json').read_bytes()).hexdigest(), flush=True)
    if Path('/mldsa_policy_vm.py').exists():
        run('python3', '/mldsa_policy_vm.py', '/tmp/mldsa-policy.json')
        print('MLDSA_POLICY ' + json.dumps(json.loads(Path('/tmp/mldsa-policy.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/mldsa_coherence_vm.py').exists():
        run('python3', '/mldsa_coherence_vm.py', '/tmp/mldsa-coherence.json')
        print('MLDSA_COHERENCE_RESULT ' + json.dumps(json.loads(Path('/tmp/mldsa-coherence.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/mldsa_parameters.py').exists():
        run('python3', '/mldsa_parameters.py', '/bin/citadel-api', '/bin/citadel', '/bin/mldsa-rust-verify', '/bin/mldsa-circl-verify', '/tmp/mldsa-parameters.json', '--recovery-package', '/package/mldsa-parameters')
        record = json.loads(Path('/tmp/mldsa-parameters.json').read_text())
        assert record['result'] == 'PASS'
        print('MLDSA_PARAMETERS_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/rsa_signing.py').exists():
        run('python3', '/rsa_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/rsa-sign.json', '--recovery-package', '/package/rsa-sign')
        record = json.loads(Path('/tmp/rsa-sign.json').read_text())
        assert record['result'] == 'PASS'
        print('RSA_SIGN_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/ecdsa_signing.py').exists():
        run('python3', '/ecdsa_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/ecdsa.json', '--recovery-package', '/package/ecdsa')
        record = json.loads(Path('/tmp/ecdsa.json').read_text())
        assert record['result'] == 'PASS'
        print('ECDSA_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/rsa_oaep.py').exists():
        run('python3', '/rsa_oaep.py', '/bin/citadel-api', '/bin/citadel', '/tmp/rsa-oaep.json')
        record = json.loads(Path('/tmp/rsa-oaep.json').read_text())
        assert record['result'] == 'PASS'
        print('RSA_OAEP_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/slh_signing.py').exists():
        os.environ['CITADEL_SLH_GO_REFERENCE']='/bin/slh-go-reference'
        run('python3', '/slh_signing.py', '/bin/citadel-api', '/bin/citadel', '/source/slh.json', '--recovery-package', '/package/slh')
        evidence=Path('/source/slh.json').read_bytes()
        record=json.loads(evidence)
        assert record['result']=='PASS'
        print('SLH_GUEST_SHA256 '+hashlib.sha256(evidence).hexdigest(),flush=True)
        print('SLH_GUEST_SUMMARY '+json.dumps({key:record[key] for key in ('result','checks','independent_verification_checks','circl_verification_checks','openssl_verification_checks','api_sha256','cli_sha256')},separators=(',', ':')),flush=True)
    if Path('/ed25519_signing.py').exists():
        run('python3', '/ed25519_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/ed25519.json')
        record = json.loads(Path('/tmp/ed25519.json').read_text())
        assert record['result'] == 'PASS'
        print('ED25519_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/monitor/scripts/security/ring_key_metadata.py').exists():
        run('python3', '/monitor/scripts/security/ring_key_metadata.py', '/bin/citadel-api')
        print('RING_MONITOR_GUEST_PASS', flush=True)
    if Path('/tenant_admission.py').exists():
        run('python3', '/tenant_admission.py', '/bin/citadel-api')
        print('TENANT_LIMITS_GUEST_PASS', flush=True)
    if Path('/audit_publication_rehearsal.py').exists():
        import tempfile
        from audit_publication_rehearsal import exercise as publish_rehearsal
        with tempfile.TemporaryDirectory() as temp:
            record = publish_rehearsal(Path('/bin/citadel'), Path(temp))
        print('AUDIT_PUBLICATION_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/audit_checkpoint_recovery.py').exists():
        import tempfile
        from audit_checkpoint_recovery import exercise
        with tempfile.TemporaryDirectory() as temp:
            record = exercise(Path('/bin/citadel-api'), Path('/bin/citadel'), Path(temp))
        print('AUDIT_CHECKPOINT_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/native-package-test').exists() and Path('/audit_checkpoint_recovery.py').exists():
        os.environ['CITADEL_TEST_RETAINED_AUDIT'] = '1'
    if Path('/key_handle_provisioning.py').exists():
        command = ['python3', '/key_handle_provisioning.py', '/bin/citadel-api', '/bin/citadel', '/tmp/key-handles.json']
        if Path('/native-package-test').exists():
            command.append('--native-package')
        run(*command)
        record = json.loads(Path('/tmp/key-handles.json').read_text())
        assert record['result'] == 'PASS'
        print('KEY_HANDLES_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/raw_gcm_recovery.py').exists():
        run('python3', '/raw_gcm_recovery.py', '/bin/citadel-api', '/bin/citadel', '/bin/raw-gcm-fixture', '/bin/raw-gcm-openssl', '/tmp/raw-gcm.json', '--recovery-package', '/package/raw-gcm')
        record = json.loads(Path('/tmp/raw-gcm.json').read_text())
        assert record['result'] == 'PASS'
        print('RAW_GCM_GUEST_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/public_key_integrity.py').exists():
        run('python3', '/public_key_integrity.py', '/bin/citadel-api', '/bin/verify-public-key', '/tmp/public-integrity.json')
        print('PUBLIC_INTEGRITY ' + json.dumps(json.loads(Path('/tmp/public-integrity.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/resource_policy_checkpoint.py').exists():
        run('python3', '/resource_policy_checkpoint.py', '/bin/citadel-api', '/bin/citadel', '/tmp/policy-checkpoint.json', '--package', '/package/policy-checkpoint')
        print('RESOURCE_POLICY_CHECKPOINT ' + json.dumps(json.loads(Path('/tmp/policy-checkpoint.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/resource_policy_recovery.py').exists():
        run('python3', '/resource_policy_recovery.py', '/bin/citadel-api', '/bin/citadel', '/tmp/resource-policy.json')
        print('RESOURCE_POLICY ' + json.dumps(json.loads(Path('/tmp/resource-policy.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/tenant_operation_roles.py').exists():
        run('python3', '/tenant_operation_roles.py', '/bin/citadel-api', '/bin/citadel', '/tmp/role-matrix.json')
        print('TENANT_ROLE_MATRIX ' + json.dumps(json.loads(Path('/tmp/role-matrix.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/rsa_oaep_recovery.py').exists():
        run('python3', '/rsa_oaep_recovery.py', 'prepare')
    if rekey:
        run('python3', '/conditional_rekey.py', '/bin/citadel-api', '/bin/citadel', '/bin/citadel-rekey-artifact',
            '/tmp/conditional-rekey.json', '--coordinator', '/offline_master_rekey.py')
        print('CONDITIONAL_REKEY_RESULT ' + Path('/tmp/conditional-rekey.json').read_text().replace('\n', ''), flush=True)
    if Path('/destruction_wall_clock.py').exists():
        run('python3','/destruction_wall_clock.py','/bin/citadel-api','/bin/citadel','guest-prepare','/source/destruction-clock')
    if Path('/g40_live_authorization.py').exists():
        run('python3', '/g40_live_authorization.py', '/bin/citadel-api', '/bin/citadel', '/source/g40.json')
        evidence = Path('/source/g40.json').read_bytes()
        record = json.loads(evidence)
        assert record['result'] == 'PASS'
        print('G40_GUEST_SHA256 ' + hashlib.sha256(evidence).hexdigest(), flush=True)
    if Path('/create-with-policy').exists():
        run('python3', '/create_with_policy.py', '/bin/citadel-api', '/bin/citadel', '/tmp/create-with-policy.json')
        print('CREATE_WITH_POLICY ' + json.dumps(json.loads(Path('/tmp/create-with-policy.json').read_text()), separators=(',', ':')), flush=True)
    if Path('/signing_provisioning_recovery.py').exists():
        run('python3', '/signing_provisioning_recovery.py', 'prepare', '/bin/citadel-api', '/bin/citadel', '/source/signing-create.json', '--source', '/source/signing-create.work', '--package', '/package/signing-create')
        body=Path('/source/signing-create.json').read_bytes()
        assert json.loads(body)['result']=='PASS'
        print('SIGNING_CREATION_PREPARE_SHA256 '+hashlib.sha256(body).hexdigest(),flush=True)
    if Path('/general_key_creation.py').exists():
        suite_args = ['--record-suite','p384-mlkem1024'] if Path('/general-create-p384').exists() else []
        run('python3','/general_key_creation.py','/bin/citadel-api','/bin/citadel','/source/general-create.json','--package','/package/general-create-recovery',*suite_args)
        record=json.loads(Path('/source/general-create.json').read_text())
        assert record['result']=='PASS'
        print('GENERAL_CREATION_GUEST_RESULT '+json.dumps(record,separators=(',',':')),flush=True)
    if Path('/location_checkpoint.py').exists():
        run('python3', '/location_checkpoint.py', '/bin/citadel-api', '/bin/citadel', '/source/location-checkpoint.json', '--prepare-package', '/package/location-checkpoint')
        record = json.loads(Path('/source/location-checkpoint.json').read_text())
        assert record['result'] == 'PASS'
        print('LOCATION_CHECKPOINT_SHA256 ' + hashlib.sha256(Path('/source/location-checkpoint.json').read_bytes()).hexdigest(), flush=True)
    if Path('/location_admission.py').exists() and not Path('/location_checkpoint.py').exists():
        os.environ['CITADEL_VM_INVENTORY'] = '1'
        run('python3', '/location_admission.py', '/bin/citadel-api', '/bin/citadel', '/tmp/location-primary.json', '--prepare-package', '/package/location')
        record = json.loads(Path('/tmp/location-primary.json').read_text())
        assert record['result'] == 'PASS'
        print('LOCATION_PRIMARY_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    run('python3', '/clean_restore_guest.py', 'prepare')
    if rekey:
        os.environ.update(CITADEL_REVOCATION_DIR='/source/state/journal',
                          CITADEL_CHECKPOINT_DIR='/source/state/checkpoint')
        import secrets
        path = Path('/source/state/next.key')
        path.write_bytes(secrets.token_bytes(32))
        path.chmod(0o600)
        shutil.copy2('/source/state/root.key', '/source/state/old.key')
        tokens = json.loads(Path('/source/state/tokens.json').read_text())
        bad = Path('/source/state/wrong-tokens.json')
        bad.write_text(json.dumps({key: 'wrong-active-token' for key in tokens}))
        before = {name: hashlib.sha256(Path('/source/state', name).read_bytes()).hexdigest()
                  for name in ('root.key', 'api-keys.json', 'retained-0.ctdlbak', 'retained-1.ctdlbak')}
        rejected = subprocess.run(['python3', '/offline_master_rekey.py', 'prepare', '/source/state/rekey.json',
                                  '--helper', '/bin/citadel-rekey-artifact', '--tokens', str(bad)], capture_output=True)
        assert rejected.returncode != 0 and b'credential verification failed' in rejected.stderr, rejected.stderr
        for name, digest in before.items():
            assert hashlib.sha256(Path('/source/state', name).read_bytes()).hexdigest() == digest
        run('python3', '/offline_master_rekey.py', 'cancel', '/source/state/rekey.json')
        assert not Path('/source/state/data/.external-master-rekey').exists()
        print('REKEY_WRONG_TOKEN_DENIED unchanged=true cancelled=true', flush=True)
        run('python3', '/offline_master_rekey.py', 'prepare', '/source/state/rekey.json',
            '--helper', '/bin/citadel-rekey-artifact', '--tokens', '/source/state/tokens.json')
        stale = json.loads(Path('/source/state/rekey.json').read_text())
        stale['backups'].pop()
        Path('/source/state/omitted-backup.json').write_text(json.dumps(stale))
        omitted = subprocess.run(['python3', '/offline_master_rekey.py', 'commit', '/source/state/omitted-backup.json'],
                                 capture_output=True)
        assert omitted.returncode != 0 and b'manifest or live inventory changed' in omitted.stderr, omitted.stderr
        print('REKEY_OMITTED_BACKUP_DENIED changed_manifest=true', flush=True)
        run('python3', '/offline_master_rekey.py', 'commit', '/source/state/rekey.json', '--limit', '1')
        assert Path('/source/state/data/.external-master-rekey').exists()
        from clean_restore_guest import environment
        env = environment(Path('/source/state/root.key'), Path('/source/state/api-keys.json'),
                          Path('/source/state/journal'), Path('/source/state/checkpoint'))
        proc = subprocess.run(['/bin/citadel-api'], env=dict(env, CITADEL_DATA_DIR='/source/state/data',
                              CITADEL_PORT='0'), capture_output=True, timeout=30)
        assert proc.returncode != 0 and b'offline ExternalMaster rotation in progress' in proc.stderr, proc.stderr
        os.sync()
        print('REKEY_CUT_READY startup_fenced=true', flush=True)
        while True:
            time.sleep(1)
    run('python3', '/clean_restore_guest.py', 'export')
elif phase == 'resume':
    from clean_restore_guest import environment
    for index in range(1, 257):
        run('python3', '/offline_master_rekey.py', 'commit', '/source/state/rekey.json', '--limit', '1')
        proc = subprocess.run(['python3', '/offline_master_rekey.py', 'verify', '/source/state/rekey.json'],
                              capture_output=True)
        if proc.returncode == 0:
            print('REKEY_ALL_REPLACEMENTS_VERIFIED checkpoints=' + str(index), flush=True)
            break
        assert b'rotation incomplete:' in proc.stderr, proc.stderr
        assert Path('/source/state/data/.external-master-rekey').exists()
        env = environment(Path('/source/state/root.key'), Path('/source/state/api-keys.json'),
                          Path('/source/state/journal'), Path('/source/state/checkpoint'))
        blocked = subprocess.run(['/bin/citadel-api'], env=dict(env, CITADEL_DATA_DIR='/source/state/data',
                                 CITADEL_PORT='0'), capture_output=True, timeout=30)
        assert blocked.returncode != 0 and b'offline ExternalMaster rotation in progress' in blocked.stderr, blocked.stderr
        print('REKEY_STAGE_DENIED checkpoint=' + str(index) + ' incomplete_receipt=true startup_fenced=true', flush=True)
    else:
        raise RuntimeError('rotation did not complete within declared fixture bound')
    assert not Path('/source/state/data/.external-master-rekey').exists()
    rejected = subprocess.run(['/bin/citadel-rekey-artifact', 'backup', '/source/state/old.key',
                               '/source/state/next.key', '/source/state/retained-0.ctdlbak',
                               '/tmp/wrong-root-backup'], capture_output=True)
    assert rejected.returncode != 0 and not Path('/tmp/wrong-root-backup').exists(), rejected.stderr
    print('REKEY_OLD_CUSTODY_DENIED rotated_backup=true', flush=True)
    run('python3', '/clean_restore_guest.py', 'export')
    print('REKEY_RESUMED verified=true', flush=True)
else:
    if Path('/resource_policy_checkpoint.py').exists():
        run('python3', '/resource_policy_checkpoint.py', '/bin/citadel-api', '/bin/citadel', '/tmp/policy-checkpoint-restore.json', '--restore-package', '/package/policy-checkpoint')
        record = json.loads(Path('/tmp/policy-checkpoint-restore.json').read_text())
        assert record['result'] == 'PASS' and record['source_disk_absent']
        print('RESOURCE_POLICY_CHECKPOINT_RESTORE ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/mldsa_parameters.py').exists():
        run('python3', '/mldsa_parameters.py', '/bin/citadel-api', '/bin/citadel', '/bin/mldsa-rust-verify', '/bin/mldsa-circl-verify', '/tmp/mldsa-parameters-restore.json', '--restore-package', '/package/mldsa-parameters')
        record = json.loads(Path('/tmp/mldsa-parameters-restore.json').read_text())
        assert record['result'] == 'PASS' and record['source_disk_absent']
        print('MLDSA_PARAMETERS_RESTORE_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/rsa_signing.py').exists():
        run('python3', '/rsa_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/rsa-sign-restore.json', '--restore-package', '/package/rsa-sign')
        record = json.loads(Path('/tmp/rsa-sign-restore.json').read_text())
        assert record['result'] == 'PASS' and record['source_disk_absent']
        print('RSA_SIGN_RESTORE_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/location_checkpoint.py').exists():
        run('python3', '/location_checkpoint.py', '/bin/citadel-api', '/bin/citadel', '/tmp/location-checkpoint-restore.json', '--restore-package', '/package/location-checkpoint')
        record = json.loads(Path('/tmp/location-checkpoint-restore.json').read_text())
        assert record['result'] == 'PASS' and record['distinct_boots'] and record['source_disk_absent']
        print('LOCATION_CHECKPOINT_RESTORE_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/location_admission.py').exists() and not Path('/location_checkpoint.py').exists():
        os.environ['CITADEL_VM_INVENTORY'] = '1'
        run('python3', '/location_admission.py', '/bin/citadel-api', '/bin/citadel', '/tmp/location-fallback.json', '--restore-package', '/package/location', '--require-distinct-boot')
        record = json.loads(Path('/tmp/location-fallback.json').read_text())
        assert record['result'] == 'PASS' and record['distinct_boots'] and record['source_disk_absent']
        print('LOCATION_FALLBACK_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/slh_signing.py').exists():
        os.environ['CITADEL_SLH_GO_REFERENCE']='/bin/slh-go-reference'
        run('python3', '/slh_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/slh-restore.json', '--restore-package', '/package/slh')
        record=json.loads(Path('/tmp/slh-restore.json').read_text())
        assert record['result']=='PASS' and record['source_disk_absent']
        print('SLH_RESTORE_RESULT '+json.dumps(record,separators=(',', ':')),flush=True)
    if Path('/ecdsa_signing.py').exists():
        run('python3', '/ecdsa_signing.py', '/bin/citadel-api', '/bin/citadel', '/tmp/ecdsa-restore.json', '--restore-package', '/package/ecdsa')
        record = json.loads(Path('/tmp/ecdsa-restore.json').read_text())
        assert record['result'] == 'PASS' and record['source_disk_absent']
        print('ECDSA_RESTORE_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    if Path('/raw_gcm_recovery.py').exists():
        run('python3', '/raw_gcm_recovery.py', '/bin/citadel-api', '/bin/citadel', '/bin/raw-gcm-fixture', '/bin/raw-gcm-openssl', '/tmp/raw-gcm-restore.json', '--restore-package', '/package/raw-gcm')
        record = json.loads(Path('/tmp/raw-gcm-restore.json').read_text())
        assert record['result'] == 'PASS' and record['source_disk_absent']
        print('RAW_GCM_RESTORE_RESULT ' + json.dumps(record, separators=(',', ':')), flush=True)
    run('python3', '/clean_restore_guest.py', 'restore')
    if Path('/signing_provisioning_recovery.py').exists():
        run('python3', '/signing_provisioning_recovery.py', 'restore', '/bin/citadel-api', '/bin/citadel', '/tmp/signing-create-restored.json', '--package', '/package/signing-create', '--root', '/tmp/signing-create-restored', '--require-source-detached')
        body=Path('/tmp/signing-create-restored.json').read_bytes()
        record=json.loads(body)
        assert record['result']=='PASS' and record['source_disk_absent']
        import base64
        encoded=base64.b64encode(body).decode('ascii')
        chunks=[encoded[i:i+120] for i in range(0,len(encoded),120)]
        for index,chunk in enumerate(chunks):
            print(f'SIGNING_CREATION_RESTORE_CHUNK {index}/{len(chunks)} {chunk}',flush=True)
        print('SIGNING_CREATION_RESTORE_SHA256 '+hashlib.sha256(body).hexdigest(),flush=True)
    if Path('/general_key_creation_recovery.py').exists():
        run('python3','/general_key_creation_recovery.py')
    if Path('/destruction_wall_clock.py').exists():
        run('python3','/destruction_wall_clock.py','/bin/citadel-api','/bin/citadel','guest-recover','/tmp/destruction-recovered')
    if Path('/rsa_oaep_recovery.py').exists():
        run('python3', '/rsa_oaep_recovery.py', 'restore')
    if Path('/release-enabled').exists():
        run('/release-candidate/bin/citadel', '--help')
        # The helper uses positional arguments and may print usage with a nonzero exit.
        proc = subprocess.run(['/release-candidate/bin/citadel-rekey-artifact', '--help'], capture_output=True)
        assert b'Usage' in proc.stderr + proc.stdout or b'usage' in proc.stderr + proc.stdout
        print('RELEASE_CLEAN_VM_PASS signature=true source=true cli_executed=true helper_executed=true', flush=True)
PY
chmod 755 "$g/init"
disk_names=(source package)
if [[ $witness == 1 ]]; then disk_names+=(witness); fi
for disk in "${disk_names[@]}"; do
    truncate -s 128M "$results/$disk.raw"
    mkfs.ext4 -q -F "$results/$disk.raw"
done
export LD_LIBRARY_PATH="$inputs/tools/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
{
    uname -a
    echo "accel=$accel"
    git -c safe.directory="$source_root" -C "$source_root" rev-parse HEAD
    git -c safe.directory="$source_root" -C "$source_root" status --short
    sha256sum "$api" "$cli" "$inputs/inputs/kernel" "$inputs/inputs/provider-initrd.gz"
} >"$results/environment.txt"
phases=(prepare restore)
if (( rekey )); then phases=(prepare resume restore); fi
for phase in "${phases[@]}"; do
    printf '%s\n' "$phase" >"$g/phase"
    (cd "$g"; find . -mindepth 1 -print | sort | "$inputs/tools/busybox" cpio -o -H newc 2>/dev/null | gzip -1) >"$results/$phase.overlay.gz"
    cat "$inputs/inputs/provider-initrd.gz" "$results/$phase.overlay.gz" >"$results/$phase.initrd.gz"
    disks=(-drive "file=$results/package.raw,format=raw,if=virtio,cache=none,readonly=on")
    if [[ "$phase" != restore ]]; then
        disks=(-drive "file=$results/source.raw,format=raw,if=virtio,cache=none" \
               -drive "file=$results/package.raw,format=raw,if=virtio,cache=none")
    fi
    if [[ $witness == 1 ]]; then
        access=off
        if [[ "$phase" == restore ]]; then access=on; fi
        disks+=(-drive "file=$results/witness.raw,format=raw,if=virtio,cache=none,readonly=$access")
    fi
    "$inputs/tools/qemu-system-x86_64" -L "$inputs/tools/bios" \
        -machine "pc,accel=$accel" -cpu "$cpu" -smp 2 -m 1024M \
        -nodefaults -nic none -display none -serial stdio -monitor none -no-reboot \
        "${disks[@]}" -kernel "$inputs/inputs/kernel" -initrd "$results/$phase.initrd.gz" \
        -append 'console=ttyS0 rdinit=/init panic=1 quiet' >"$results/$phase.serial.log" 2>&1 &
    pid=$!
    deadline=$((SECONDS + guest_timeout))
    cut=0
    while kill -0 "$pid" 2>/dev/null; do
        if (( rekey )) && [[ "$phase" == prepare ]] && grep -q '^REKEY_CUT_READY' "$results/$phase.serial.log"; then
            kill -KILL "$pid"
            cut=1
            break
        fi
        if (( SECONDS >= deadline )); then
            kill -KILL "$pid"
            wait "$pid" || true
            echo "Guest timed out. Retaining $results" >&2
            exit 1
        fi
        sleep .25
    done
    set +e
    wait "$pid"
    status=$?
    set -e
    echo "$status" >"$results/$phase.host-exit"
    grep -E '^GUEST_BOOT|^RESTORE_|^CLEAN_RESTORE_|^REKEY_|^RELEASE_|^LIVE_CUTOVER_' "$results/$phase.serial.log" || true
    if (( cut )); then
        [[ "$status" == 137 ]]
    else
        [[ "$status" == 0 ]]
        grep -q '^CLEAN_RESTORE_GUEST_EXIT=0' "$results/$phase.serial.log"
    fi
    if [[ -n ${RELEASE_CANDIDATE:-} ]]; then
        grep -q "^RELEASE_GUEST_VERIFIED phase=$phase source=$RELEASE_COMMIT signature=true executed_bytes_match=true" "$results/$phase.serial.log"
    fi
done
if [[ ${CITADEL_VM_SIGNING_OPERATOR:-0} == 1 ]]; then
    debugfs -R 'cat /signing-operator.json' "$results/source.raw" > "$results/signing-operator.json"
    actual=$(sha256sum "$results/signing-operator.json" | cut -d ' ' -f1)
    grep -Eq "^SIGNING_OPERATOR_SHA256 ${actual}[[:space:]]*$" "$results/prepare.serial.log"
fi
if [[ ${CITADEL_VM_G40:-0} == 1 ]]; then
    debugfs -R 'cat /g40.json' "$results/source.raw" > "$results/g40.json"
    actual=$(sha256sum "$results/g40.json" | cut -d ' ' -f1)
    grep -Eq "^G40_GUEST_SHA256 ${actual}[[:space:]]*$" "$results/prepare.serial.log"
fi
if [[ ${CITADEL_VM_MLDSA_POLICY:-0} == 1 || ${CITADEL_VM_CNA_VERSION:-0} == 1 ]]; then
    grep '^MLDSA_POLICY ' "$results/prepare.serial.log" | sed 's/^MLDSA_POLICY //' > "$results/mldsa-policy.json"
fi
if [[ ${CITADEL_VM_MLDSA_COHERENCE:-0} == 1 ]]; then
    grep '^MLDSA_COHERENCE_RESULT ' "$results/prepare.serial.log" | sed 's/^MLDSA_COHERENCE_RESULT //' > "$results/mldsa-coherence.json"
fi
if [[ ${CITADEL_VM_MLDSA_PARAMETERS:-0} == 1 ]]; then
    grep '^MLDSA_PARAMETERS_RESULT ' "$results/prepare.serial.log" | sed 's/^MLDSA_PARAMETERS_RESULT //' > "$results/mldsa-parameters.json"
    grep '^MLDSA_PARAMETERS_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^MLDSA_PARAMETERS_RESTORE_RESULT //' > "$results/mldsa-parameters-restore.json"
fi
if [[ ${CITADEL_VM_RSA_SIGN:-0} == 1 ]]; then
    grep '^RSA_SIGN_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^RSA_SIGN_GUEST_RESULT //' > "$results/rsa-sign.json"
    grep '^RSA_SIGN_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^RSA_SIGN_RESTORE_RESULT //' > "$results/rsa-sign-restore.json"
fi
if [[ ${CITADEL_VM_LOCATION_CHECKPOINT:-0} == 1 ]]; then
    debugfs -R 'cat /location-checkpoint.json' "$results/source.raw" > "$results/location-checkpoint.json"
    actual=$(sha256sum "$results/location-checkpoint.json" | cut -d ' ' -f1)
    grep -Eq "^LOCATION_CHECKPOINT_SHA256 ${actual}[[:space:]]*$" "$results/prepare.serial.log"
    grep '^LOCATION_CHECKPOINT_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^LOCATION_CHECKPOINT_RESTORE_RESULT //' > "$results/location-checkpoint-restore.json"
fi
if [[ ${CITADEL_VM_LOCATION:-0} == 1 ]]; then
    grep '^LOCATION_PRIMARY_RESULT ' "$results/prepare.serial.log" | sed 's/^LOCATION_PRIMARY_RESULT //' > "$results/location-primary.json"
    grep '^LOCATION_FALLBACK_RESULT ' "$results/restore.serial.log" | sed 's/^LOCATION_FALLBACK_RESULT //' > "$results/location-fallback.json"
fi
if [[ ${CITADEL_VM_ECDSA:-0} == 1 ]]; then
    grep '^ECDSA_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^ECDSA_GUEST_RESULT //' > "$results/ecdsa.json"
    grep '^ECDSA_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^ECDSA_RESTORE_RESULT //' > "$results/ecdsa-restore.json"
fi
if [[ ${CITADEL_VM_SLH:-0} == 1 ]]; then
    debugfs -R 'cat /slh.json' "$results/source.raw" > "$results/slh.json"
    actual=$(sha256sum "$results/slh.json" | cut -d ' ' -f1)
    grep -Eq "^SLH_GUEST_SHA256 ${actual}[[:space:]]*$" "$results/prepare.serial.log"
    grep '^SLH_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^SLH_RESTORE_RESULT //' > "$results/slh-restore.json"
fi
if [[ ${CITADEL_VM_ED25519:-0} == 1 ]]; then
    grep '^ED25519_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^ED25519_GUEST_RESULT //' > "$results/ed25519.json"
fi
if [[ ${CITADEL_VM_AUDIT_PUBLICATION:-0} == 1 ]]; then
    grep '^AUDIT_PUBLICATION_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^AUDIT_PUBLICATION_GUEST_RESULT //' > "$results/audit-publication.json"
fi
if [[ ${CITADEL_VM_RSA_OAEP:-0} == 1 ]]; then
    grep -q '^RSA_TWO_BOOT_PASS ' "$results/restore.serial.log"
    grep '^RSA_TWO_BOOT_PASS ' "$results/restore.serial.log" | sed 's/^RSA_TWO_BOOT_PASS //' > "$results/rsa-two-boot.json"
    grep '^RSA_OAEP_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^RSA_OAEP_GUEST_RESULT //' > "$results/rsa-oaep.json"
fi
if [[ ${CITADEL_VM_AUDIT_CHECKPOINT:-0} == 1 ]]; then
    grep '^AUDIT_CHECKPOINT_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^AUDIT_CHECKPOINT_GUEST_RESULT //' > "$results/audit-checkpoint.json"
fi
if [[ ${CITADEL_VM_KEY_HANDLES:-0} == 1 ]]; then
    grep '^KEY_HANDLES_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^KEY_HANDLES_GUEST_RESULT //' > "$results/key-handles.json"
fi
if [[ ${CITADEL_VM_NATIVE_RETIREMENT:-0} == 1 ]]; then
    grep '^NATIVE_RETIREMENT_RESULT ' "$results/prepare.serial.log" | sed 's/^NATIVE_RETIREMENT_RESULT //' > "$results/native-retirement.json"
fi
if [[ ${CITADEL_VM_ECDSA_RETIREMENT:-0} == 1 ]]; then
    grep '^ECDSA_RETIREMENT_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^ECDSA_RETIREMENT_GUEST_RESULT //' > "$results/ecdsa-retirement.jsonl"
fi
if [[ ${CITADEL_VM_FILE_LIFECYCLE:-0} == 1 ]]; then
    grep '^FILE_LIFECYCLE_RESULT ' "$results/prepare.serial.log" | sed 's/^FILE_LIFECYCLE_RESULT //' > "$results/file-lifecycle.json"
fi
if [[ ${CITADEL_VM_RAW_GCM:-0} == 1 ]]; then
    grep '^RAW_GCM_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^RAW_GCM_GUEST_RESULT //' > "$results/raw-gcm.json"
    grep '^RAW_GCM_RESTORE_RESULT ' "$results/restore.serial.log" | sed 's/^RAW_GCM_RESTORE_RESULT //' > "$results/raw-gcm-restore.json"
fi
if [[ ${CITADEL_VM_RECURRING_ROTATION:-0} == 1 ]]; then
    grep '^RECURRING_ROTATION_RESULT ' "$results/prepare.serial.log" | sed 's/^RECURRING_ROTATION_RESULT //' > "$results/recurring-rotation.json"
    grep -q '^RECURRING_CLEAN_RESTORE_PASS archive=0 same_policy=true source_disk_absent=true' "$results/restore.serial.log"
    grep -q '^RECURRING_CLEAN_RESTORE_PASS archive=1 same_policy=true source_disk_absent=true' "$results/restore.serial.log"
fi

if [[ -n ${CITADEL_VM_JAVA_RUNTIME:-} ]]; then
    debugfs -R 'cat /java-client.json' "$results/source.raw" > "$results/java-client.json"
    expected=$(awk '/^JAVA_CLIENT_SHA256 /{print $2}' "$results/prepare.serial.log" | tr -d '\r')
    [[ $(sha256sum "$results/java-client.json" | cut -d' ' -f1) == "$expected" ]]
fi
if [[ -n ${CITADEL_VM_DOTNET_ROOT:-} ]]; then
    debugfs -R 'cat /dotnet-client.json' "$results/source.raw" > "$results/dotnet-client.json"
    expected=$(awk '/^DOTNET_CLIENT_SHA256 /{print $2}' "$results/prepare.serial.log" | tr -d '\r')
    [[ $(sha256sum "$results/dotnet-client.json" | cut -d' ' -f1) == "$expected" ]]
fi
if [[ ${CITADEL_VM_DESTRUCTION_CLOCK:-0} == 1 ]]; then
    grep '^DESTRUCTION_CLOCK_RESULT ' "$results/restore.serial.log" | sed 's/^DESTRUCTION_CLOCK_RESULT //' > "$results/destruction-clock.json"
    grep -q 'PASS_SECONDARY_CLOCK_ONLY' "$results/destruction-clock.json"
fi

if [[ ${CITADEL_VM_CREATE_WITH_POLICY:-0} == 1 ]]; then
    grep '^CREATE_WITH_POLICY ' "$results/prepare.serial.log" | sed 's/^CREATE_WITH_POLICY //' > "$results/create-with-policy.json"
fi
if [[ ${CITADEL_VM_SIGNING_CREATION:-0} == 1 ]]; then
    debugfs -R 'cat /signing-create.json' "$results/source.raw" > "$results/signing-create.json"
    actual=$(sha256sum "$results/signing-create.json" | cut -d ' ' -f1)
    grep -Eq "^SIGNING_CREATION_PREPARE_SHA256 ${actual}[[:space:]]*$" "$results/prepare.serial.log"
    python3 "$here/signing_creation_receipt.py" "$results/restore.serial.log" "$results/signing-create-restored.json"
fi
if [[ ${CITADEL_VM_GENERAL_CREATION:-0} == 1 ]]; then
    grep '^GENERAL_CREATION_GUEST_RESULT ' "$results/prepare.serial.log" | sed 's/^GENERAL_CREATION_GUEST_RESULT //' > "$results/general-creation.json"
    grep '^GENERAL_CREATION_RECOVERY_RESULT ' "$results/restore.serial.log" | sed 's/^GENERAL_CREATION_RECOVERY_RESULT //' > "$results/general-creation-recovery.json"
    grep -q '"result":"PASS"' "$results/general-creation-recovery.json"
fi
grep -q '^CLEAN_RESTORE_PASS archive=0 ' "$results/restore.serial.log"
grep -q '^CLEAN_RESTORE_PASS archive=1 ' "$results/restore.serial.log"
if [[ ${CITADEL_VM_NATIVE_PACKAGE:-0} == 1 ]]; then
    grep -q '^NATIVE_HANDLE_CLEAN_RESTORE_PASS archive=0 exact=true source_disk_absent=true' "$results/restore.serial.log"
    grep -q '^NATIVE_HANDLE_CLEAN_RESTORE_PASS archive=1 exact=true source_disk_absent=true' "$results/restore.serial.log"
fi
if [[ $witness == 1 ]]; then
    for index in 0 1; do
        grep -q "^AUDIT_WITNESS_RESTORE archive=$index missing=denied stale=denied current=accepted" "$results/restore.serial.log"
    done
fi
if (( rekey )); then
    grep '^CONDITIONAL_REKEY_RESULT ' "$results/prepare.serial.log" | sed 's/^CONDITIONAL_REKEY_RESULT //' > "$results/conditional-rekey.json"
fi
if [[ ${CITADEL_VM_RESOURCE_POLICY_CHECKPOINT:-0} == 1 ]]; then
    grep '^RESOURCE_POLICY_CHECKPOINT ' "$results/prepare.serial.log" | sed 's/^RESOURCE_POLICY_CHECKPOINT //' > "$results/policy-checkpoint.json"
    grep '^RESOURCE_POLICY_CHECKPOINT_RESTORE ' "$results/restore.serial.log" | sed 's/^RESOURCE_POLICY_CHECKPOINT_RESTORE //' > "$results/policy-checkpoint-restore.json"
fi
if [[ ${CITADEL_VM_RESOURCE_POLICY:-0} == 1 ]]; then
    grep '^RESOURCE_POLICY ' "$results/prepare.serial.log" | sed 's/^RESOURCE_POLICY //' > "$results/resource-policy.json"
fi
if [[ ${CITADEL_VM_ROLE_MATRIX:-0} == 1 ]]; then
    grep '^TENANT_ROLE_MATRIX ' "$results/prepare.serial.log" | sed 's/^TENANT_ROLE_MATRIX //' > "$results/role-matrix.json"
fi
if [[ -n ${CITADEL_PUBLIC_KEY_VERIFIER:-} ]]; then
    grep '^PUBLIC_INTEGRITY ' "$results/prepare.serial.log" | sed 's/^PUBLIC_INTEGRITY //' > "$results/public-integrity.json"
fi
boots=$(sed -n 's/^GUEST_BOOT=//p' "$results/"*.serial.log | tr -d '\r' | sort -u | wc -l)
[[ "$boots" == "${#phases[@]}" ]]
if [[ -n ${RELEASE_CANDIDATE:-} ]]; then
    grep -q '^RELEASE_CLEAN_VM_PASS ' "$results/restore.serial.log"
fi
(
    cd "$results"
    find overlay -type f -print0 | sort -z | xargs -0 sha256sum
    sha256sum *.serial.log *.host-exit *.raw environment.txt
    for receipt in signing-create.json signing-create-restored.json slh.json slh-restore.json dotnet-client.json java-client.json policy-checkpoint.json policy-checkpoint-restore.json location-primary.json location-fallback.json rsa-sign.json rsa-sign-restore.json create-with-policy.json general-creation.json general-creation-recovery.json g40.json public-integrity.json resource-policy.json role-matrix.json conditional-rekey.json destruction-clock.json file-lifecycle.json native-retirement.json ecdsa.json ecdsa-restore.json ed25519.json ecdsa-retirement.jsonl key-handles.json audit-checkpoint.json audit-publication.json rsa-oaep.json rsa-two-boot.json raw-gcm.json raw-gcm-restore.json recurring-rotation.json; do
        if [[ -f $receipt ]]; then sha256sum "$receipt"; fi
    done
) >"$results/SHA256SUMS"
# A successful guest exit cannot establish that a serial-derived receipt survived transport.
python3 - "$results" <<'PYTHON'
import json
from pathlib import Path
import sys

for receipt in Path(sys.argv[1]).glob('*.json'):
    json.loads(receipt.read_bytes())
for receipt in Path(sys.argv[1]).glob('*.jsonl'):
    for line in receipt.read_bytes().splitlines():
        json.loads(line)
PYTHON
echo "CLEAN_RESTORE_VM_PASS distinct_boots=$boots source_disk_detached=true"
