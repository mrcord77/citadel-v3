"""Exercise a device-custody API inside fresh, persistent-disk QEMU guests."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time

from replica_revocation import request, server, server_process


APP = Path('/app')
DEVICE = Path('/device')
HELPER = '/device_root_provider.py'
MODULE = '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so'


def call(operation, config=DEVICE / 'config.json', **fields):
    proc = subprocess.run(['/usr/bin/python3', HELPER, str(config)],
                          input=json.dumps(dict(operation=operation, **fields)).encode(),
                          capture_output=True, timeout=20)
    assert proc.returncode == 0, (operation, proc.stderr.decode())
    return json.loads(proc.stdout)


def env():
    clean = {k: v for k, v in os.environ.items() if not k.startswith('CITADEL_')}
    clean.update(CITADEL_PROFILE='device-root', CITADEL_ENV='production',
                 CITADEL_REPLAY_STORE='file', CITADEL_DEVICE_HELPER=HELPER,
                 CITADEL_DEVICE_CONFIG=str(DEVICE / 'config.json'),
                 CITADEL_RATE_LIMIT_BURST='10000')
    return clean


def create(port, token, name, kind, parent=None):
    value = dict(name=name, key_type=kind)
    if parent:
        value['parent_id'] = parent
    status, result = request(port, 'POST', '/api/keys', token, value)
    assert status == 201, (status, result)
    kid = result['key_id']
    assert request(port, 'POST', f'/api/keys/{kid}/activate', token, {})[0] == 200
    return kid


def encrypt(port, token, kid, text):
    status, value = request(port, 'POST', f'/api/keys/{kid}/encrypt', token,
                            dict(plaintext=text, aad='device-canary', context='device-custody'))
    assert status == 200, (status, value)
    return dict(key=kid, plaintext=text, blob=value)


def decrypt(port, token, record):
    return request(port, 'POST', '/api/decrypt', token,
                   dict(blob=record['blob'], aad='device-canary', context='device-custody'))


def exact(port, token, record):
    status, value = decrypt(port, token, record)
    assert status == 200 and value['plaintext'] == record['plaintext'], (status, value)


def startup_denied(api, environment, expected):
    proc = subprocess.run([api], env=dict(environment, CITADEL_DATA_DIR=str(APP / 'data'),
                          CITADEL_PORT='0'), capture_output=True, timeout=30)
    assert proc.returncode != 0, 'service started with device unavailable'
    assert expected.encode() in proc.stderr, proc.stderr
    print('DEVICE_STARTUP_DIAGNOSTIC ' + json.dumps(dict(expected=expected, stderr_sha256=hashlib.sha256(proc.stderr).hexdigest())), flush=True)
    print('DEVICE_STARTUP_DENIED exit=' + str(proc.returncode), flush=True)


def prepare(api):
    import PyKCS11
    (DEVICE / 'tokens').mkdir(mode=0o700)
    pin = secrets.token_hex(16)
    (DEVICE / 'pin').write_text(pin)
    (DEVICE / 'pin').chmod(0o600)
    Path('/softhsm2.conf').write_text('directories.tokendir = /device/tokens\nobjectstore.backend = file\nlog.level = ERROR\n')
    result = subprocess.run(['/bin/softhsm2-util', '--init-token', '--free', '--label', 'Citadel-A2',
                             '--so-pin', secrets.token_hex(16), '--pin', pin], capture_output=True)
    assert result.returncode == 0, result.stderr
    lib = PyKCS11.PyKCS11Lib()
    lib.load(MODULE)
    serials = [lib.getTokenInfo(slot).serialNumber.strip() for slot in lib.getSlotList(tokenPresent=True)
               if lib.getTokenInfo(slot).label.strip() == 'Citadel-A2']
    assert len(serials) == 1
    config = dict(module=MODULE, module_sha256=hashlib.sha256(Path(MODULE).read_bytes()).hexdigest(),
                  token_serial=serials[0], wrap_key_id='01', mac_key_id='02', pin_file='/device/pin')
    (DEVICE / 'config.json').write_text(json.dumps(config))
    (DEVICE / 'config.json').chmod(0o600)
    call('init')
    probe = call('probe')
    assert probe['non_exportable'] is True and probe['hardware_backed'] is False, probe
    APP.joinpath('probe.json').write_text(json.dumps(probe))
    print('DEVICE_PROBE ' + json.dumps(probe, sort_keys=True), flush=True)
    # Read the token independently from the helper and attempt direct key export.
    slot = next(slot for slot in lib.getSlotList(tokenPresent=True)
                if lib.getTokenInfo(slot).serialNumber.strip() == serials[0])
    session = lib.openSession(slot, PyKCS11.CKF_SERIAL_SESSION)
    session.login(pin)
    for key_id in (b'\x01', b'\x02'):
        objects = session.findObjects([(PyKCS11.CKA_ID, key_id), (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY)])
        assert len(objects) == 1
        attrs = session.getAttributeValue(objects[0], [PyKCS11.CKA_SENSITIVE, PyKCS11.CKA_EXTRACTABLE,
                                                     PyKCS11.CKA_ALWAYS_SENSITIVE, PyKCS11.CKA_NEVER_EXTRACTABLE])
        assert attrs == [True, False, True, True], attrs
        try:
            raw = session.getAttributeValue(objects[0], [PyKCS11.CKA_VALUE])[0]
        except PyKCS11.PyKCS11Error as error:
            assert error.value == PyKCS11.CKR_ATTRIBUTE_SENSITIVE, error
        else:
            assert raw is None, 'token returned secret key value'
    session.logout()
    session.closeSession()
    print('DEVICE_EXPORT_DENIED keys=2 sensitive=true extractable=false', flush=True)
    token = secrets.token_hex(32)
    environment = env()
    reference_hash = call('mac', message_hex=token.encode().hex())['mac_hex']
    proc = subprocess.run(['/bin/hash-apikey', '--stdin'], input=token.encode(), env=environment,
                          capture_output=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    cli_hash = proc.stdout.decode().strip().removeprefix('HASH:')
    assert cli_hash == reference_hash
    environment['CITADEL_API_KEY_HASH'] = cli_hash
    print('DEVICE_BOOTSTRAP_HASH_PASS stdin=true independent_provider_match=true', flush=True)
    APP.joinpath('fixture.json').write_text(json.dumps(dict(token=token)))
    (APP / 'data').mkdir(mode=0o700)
    fd = os.open(APP / 'data', os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        startup_denied(api, environment, 'device custody enrollment denied')
        assert not (APP / 'data/.device-root-v1').exists()
    finally:
        os.close(fd)
    print('DEVICE_ENROLLMENT_LEASE_DENIED competing_reader=true', flush=True)
    with server(api, APP / 'data', environment) as port:
        top = create(port, token, 'device-root', 'Root')
        domain = create(port, token, 'device-domain', 'Domain', top)
        kek = create(port, token, 'device-kek', 'KeyEncrypting', domain)
        dek = create(port, token, 'device-data', 'DataEncrypting', kek)
        records = [encrypt(port, token, dek, f'pre-reboot device record {i} {secrets.token_hex(32)}\n\u03bb')
                   for i in range(6)]
        exact(port, token, records[0])
        status, scoped = request(port, 'POST', '/api/auth/keys', token,
                                 dict(name='device-domain-reader', scopes=['read', 'encrypt'],
                                      allowed_domains=[domain]))
        assert status == 201, (status, scoped)
        scoped_token, scoped_id = scoped['api_key'], scoped['key_id']
        assert request(port, 'GET', '/api/auth/whoami', scoped_token)[0] == 200
        exact(port, scoped_token, records[4])
        assert request(port, 'DELETE', '/api/auth/keys/' + scoped_id, token)[0] == 200
        denied, _ = decrypt(port, scoped_token, records[5])
        assert denied == 401
    upper = [json.loads((APP / 'data/keys' / (kid + '.json')).read_text()) for kid in (top, domain)]
    assert all(version['secret_key_hex'].startswith('dkw:') for key in upper for version in key['versions'])
    assert not list(APP.rglob('*.key')), 'unexpected software master key file'
    print('DEVICE_UPPER_WRAPPING_PASS device_materials=2 software_master_files=0', flush=True)
    APP.joinpath('fixture.json').write_text(json.dumps(dict(token=token, scoped_token=scoped_token, records=records)))
    print('DEVICE_PREPARED preexisting_records=6 hierarchy=4 first_exact=true scoped_credential_exact=true scoped_revoked_denied=true', flush=True)


def recover(api):
    fixture = json.loads(APP.joinpath('fixture.json').read_text())
    token, records = fixture['token'], fixture['records']
    environment = env()
    with server_process(api, APP / 'data', environment) as (port, process):
        exact(port, token, records[1])
        revoked, _ = decrypt(port, fixture['scoped_token'], records[5])
        assert revoked == 401
        print('DEVICE_SCOPED_REVOKED_RESTART_DENIED status=401', flush=True)
        # Move the complete token store away from the configured path.
        DEVICE.joinpath('tokens').rename(DEVICE / 'tokens-offline')
        try:
            status, body = decrypt(port, token, records[2])
            assert status in (400, 401, 503) and 'plaintext' not in (body or {}), (status, body)
            assert process.poll() is None, 'device failure terminated API'
            health, _ = request(port, 'GET', '/health', '')
            assert health == 503, health
            print('DEVICE_LIVE_OUTAGE_DENIED status=' + str(status), flush=True)
        finally:
            DEVICE.joinpath('tokens-offline').rename(DEVICE / 'tokens')
        exact(port, token, records[2])
    DEVICE.joinpath('tokens').rename(DEVICE / 'tokens-offline')
    try:
        startup_denied(api, environment, 'invalid device custody configuration')
    finally:
        DEVICE.joinpath('tokens-offline').rename(DEVICE / 'tokens')
    cli = subprocess.run(['/bin/citadel', '--data-dir', str(APP / 'data'), 'key', 'graph'],
                         env=environment, capture_output=True, timeout=30)
    assert cli.returncode != 0 and b'device' in cli.stderr.lower(), cli.stderr
    print('DEVICE_UNSUPPORTED_CLI_DENIED enrolled_store=true', flush=True)
    original = DEVICE.joinpath('config.json').read_bytes()
    config = json.loads(original)
    config['token_serial'] = 'invalid-token'
    DEVICE.joinpath('config.json').write_text(json.dumps(config))
    try:
        startup_denied(api, environment, 'invalid device custody configuration')
    finally:
        DEVICE.joinpath('config.json').write_bytes(original)
    downgraded = dict(environment)
    downgraded.pop('CITADEL_PROFILE')
    downgraded.pop('CITADEL_DEVICE_CONFIG')
    downgraded.pop('CITADEL_DEVICE_HELPER')
    downgraded['CITADEL_MASTER_KEY'] = secrets.token_bytes(32).hex()
    startup_denied(api, downgraded, 'store requires device-root custody')
    print('DEVICE_FILE_DOWNGRADE_DENIED enrolled_store=true', flush=True)
    # Replace both objects while preserving the configured token serial and IDs.
    import PyKCS11
    shutil.copytree(DEVICE / 'tokens', DEVICE / 'tokens-original')
    lib = PyKCS11.PyKCS11Lib()
    lib.load(MODULE)
    slot = next(slot for slot in lib.getSlotList(tokenPresent=True)
                if lib.getTokenInfo(slot).serialNumber.strip() == json.loads(original)['token_serial'])
    session = lib.openSession(slot, PyKCS11.CKF_SERIAL_SESSION | PyKCS11.CKF_RW_SESSION)
    session.login((DEVICE / 'pin').read_text())
    for key_id in (b'\x01', b'\x02'):
        found = session.findObjects([(PyKCS11.CKA_ID, key_id), (PyKCS11.CKA_CLASS, PyKCS11.CKO_SECRET_KEY)])
        assert len(found) == 1
        session.destroyObject(found[0])
    session.logout()
    session.closeSession()
    before = call('init')
    assert before['identity'] != json.loads(APP.joinpath('probe.json').read_text())['identity']
    startup_denied(api, environment, 'device-root token keys do not match enrollment')
    shutil.rmtree(DEVICE / 'tokens')
    DEVICE.joinpath('tokens-original').rename(DEVICE / 'tokens')
    print('DEVICE_SAME_ID_SUBSTITUTION_DENIED enrollment_bound=true', flush=True)
    with server(api, APP / 'data', environment) as port:
        exact(port, token, records[3])
        replay, _ = decrypt(port, token, records[0])
        assert replay == 400
    print('DEVICE_RECOVERY_PASS fresh_boot_exact=true live_outage_denied=true startup_outage_denied=true wrong_token_denied=true device_restored_exact=true replay_denied=true', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['prepare', 'recover'])
    parser.add_argument('--api', default='/bin/citadel-api')
    args = parser.parse_args()
    os.umask(0o077)
    os.environ['SOFTHSM2_CONF'] = '/softhsm2.conf'
    os.environ['PYTHONPATH'] = '/usr/lib/python3/dist-packages'
    Path('/softhsm2.conf').write_text('directories.tokendir = /device/tokens\nobjectstore.backend = file\nlog.level = ERROR\n')
    {'prepare': prepare, 'recover': recover}[args.phase](args.api)


if __name__ == '__main__':
    main()
