"""Exercise persisted software recurrence, real invoice reads and interrupted publication."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from replica_revocation import request, server_process

def exercise(api, cli, root):
    master, admin = (secrets.token_bytes(32), secrets.token_hex(32))
    data = root / 'data'
    env = {k: v for k, v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production', CITADEL_REPLAY_STORE='file', CITADEL_MASTER_KEY=master.hex(), CITADEL_ENABLE_SCHEDULED_ROTATION='1', CITADEL_RATE_LIMIT_RPS='1000', CITADEL_RATE_LIMIT_BURST='10000', CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest())
    for name, var in [('journal', 'CITADEL_REVOCATION_DIR'), ('checkpoint', 'CITADEL_CHECKPOINT_DIR')]:
        directory = root / name
        directory.mkdir()
        env[var] = str(directory)
    subprocess.run([cli, 'backup', 'init-revocations'], env=dict(env, CITADEL_DATA_DIR=str(data)), capture_output=True, check=True)
    with server_process(api, data, env):
        pass
    authority = root / 'credentials.json'
    (data / 'api-keys.json').rename(authority)
    env['CITADEL_API_KEYS_PATH'] = str(authority)
    checks, observed, samples = ([], [], [])

    def check(label, condition):
        assert condition, label
        checks.append(label)

    def call(method, path, body=None, token=admin, status=200):
        code, value = request(port, method, path, token, body)
        observed.append([method, path, code])
        assert code == status, (method, path, code, status, value)
        return value

    def key(kind, parent=None):
        body = dict(name='recurring-invoice', key_type=kind)
        if parent:
            body['parent_id'] = parent
        kid = call('POST', '/api/keys', body, status=201)['key_id']
        call('POST', f'/api/keys/{kid}/activate', {})
        return kid

    def job(kid):
        return f'/api/v2/kms/keys/{kid}/rotation-schedule'

    def schedule(kid, period=2, token=admin):
        revision = call('GET', f'/api/v2/kms/keys/{kid}/primary')['primary_revision']
        body = dict(operation_id=secrets.token_hex(16), expected_revision=revision, rotate_at=datetime.fromtimestamp(int(time.time()) + 2, timezone.utc).isoformat(), period_seconds=period)
        result = call('POST', job(kid), body, token)
        samples.append(result)
        return (body, result['schedule'])

    def await_schedule(kid, predicate):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            value = call('GET', job(kid))['schedule']
            if predicate(value):
                return value
            time.sleep(0.15)
        raise AssertionError('scheduled recurrence did not reach the required state')
    binding = dict(aad='invoice', context='recurring-recovery')

    def encrypt(kid, message):
        return call('POST', f'/api/v1/keys/{kid}/records/invoice/encrypt', dict(binding, plaintext=message))

    def decrypt(blob):
        return call('POST', '/api/v1/records/invoice/decrypt', dict(binding, blob=blob))
    with server_process(api, data, env) as (port, process):
        top = key('Root')
        tenant = key('Domain', top)
        parent = key('KeyEncrypting', tenant)
        periodic = key('DataEncrypting', parent)
        fault_key = key('DataEncrypting', parent)
        issuer_key = key('DataEncrypting', parent)
        revoked_key = key('DataEncrypting', parent)
        disabled_key = key('DataEncrypting', parent)
        manager = call('POST', '/api/auth/keys', dict(name='rotation-issuer', scopes=['manage', 'read'], allowed_domains=[tenant]), status=201)
        reader = call('POST', '/api/auth/keys', dict(name='rotation-reader', scopes=['read'], allowed_domains=[tenant]), status=201)['api_key']
        original_message = 'Original recurring invoice ' + secrets.token_hex(16)
        original = encrypt(periodic, original_message)
        fault_message = 'Original interrupted invoice ' + secrets.token_hex(16)
        fault_blob = encrypt(fault_key, fault_message)
        body, accepted = schedule(periodic)
        call('POST', job(periodic), body, reader, 403)
        check('Exact initial recurrence request is idempotent', call('POST', job(periodic), body)['schedule'] == accepted)
        call('POST', job(periodic), dict(body, period_seconds=3), status=409)
        call('POST', job(issuer_key), dict(body, operation_id='zero', period_seconds=0), status=409)
        process.kill()
        process.wait(timeout=5)
    deadline = datetime.fromisoformat(body['rotate_at']).timestamp()
    with server_process(api, data, dict(env, CITADEL_ENABLE_SCHEDULED_ROTATION='0')) as (port, _):
        time.sleep(max(0, deadline + 1 - time.time()))
        call('GET', job(periodic), status=404)
        check('Disabled scheduler retains a due recurrence without rotating', call('GET', f'/api/v2/kms/keys/{periodic}/primary')['version'] == 1)
    with server_process(api, data, env) as (port, _):
        running = await_schedule(periodic, lambda value: value.get('recurrence', {}).get('completed_rotations', 0) >= 2)
        check('Persisted recurrence executes more than once after restart', running['status'] == 'pending')
        cancelled = call('POST', job(periodic) + '/cancel', dict(operation_id=body['operation_id'], scheduled_revision=accepted['scheduled_revision']))['schedule']
        count = cancelled['recurrence']['completed_rotations']
        primary = call('GET', f'/api/v2/kms/keys/{periodic}/primary')
        check('Each completed recurrence produced one version', primary['version'] == count + 1)
        check('Historical invoice survives recurring rotations', decrypt(original) == {'plaintext': original_message})
        check('Exact retry returns cancelled recurrence', call('POST', job(periodic), body)['schedule'] == cancelled)
        cancel_body = dict(operation_id=body['operation_id'], scheduled_revision=accepted['scheduled_revision'])
        check('Cancellation retry is idempotent', call('POST', job(periodic) + '/cancel', cancel_body)['schedule'] == cancelled)
        next_deadline = datetime.fromisoformat(cancelled['recurrence']['next_rotate_at'].replace('Z', '+00:00')).timestamp()
        time.sleep(max(0, next_deadline + 1 - time.time()))
        check('Cancellation prevents later recurrence', call('GET', f'/api/v2/kms/keys/{periodic}/primary')['version'] == primary['version'])
        schedule(issuer_key, token=manager['api_key'])
        call('DELETE', '/api/auth/keys/' + manager['key_id'])
        blocked = await_schedule(issuer_key, lambda value: value['status'] == 'blocked')
        check('Current issuer revocation blocks recurrence', blocked['recurrence']['completed_rotations'] == 0)
        check('Revoked issuer creates no version', call('GET', f'/api/v2/kms/keys/{issuer_key}/primary')['version'] == 1)
        schedule(revoked_key)
        call('POST', f'/api/keys/{revoked_key}/revoke', dict(reason='recurrence fixture'))
        await_schedule(revoked_key, lambda value: value['status'] == 'blocked')
        check('Revoked native key creates no scheduled version', len(json.loads((data / 'keys' / (revoked_key + '.json')).read_bytes())['versions']) == 1)
        _, disabled_schedule = schedule(disabled_key)
        call('POST', f'/api/v2/kms/keys/{disabled_key}/versions/1/state', dict(expected_revision=disabled_schedule['scheduled_revision'], disabled=True))
        await_schedule(disabled_key, lambda value: value['status'] == 'blocked')
        check('A disabled primary invalidates the recurring policy', len(json.loads((data / 'keys' / (disabled_key + '.json')).read_bytes())['versions']) == 1)
    with server_process(api, data, env) as (port, process):
        fault_body, fault_schedule = schedule(fault_key, period=60)
        audit = data / 'citadel-audit.jsonl'
        saved = root / 'audit-before-recurring-cut.jsonl'
        audit_before = hashlib.sha256(audit.read_bytes()).hexdigest()
        audit.rename(saved)
        os.mkfifo(audit, 384)
        blocked_threads = []
        snapshot = None
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                snapshot = json.loads((data / 'keys' / (fault_key + '.json')).read_bytes())
                recurring = snapshot['rotation_schedule']['recurrence']
                if recurring['completed_rotations'] == 1:
                    blocked_threads = []
                    for thread in (Path('/proc') / str(process.pid) / 'task').iterdir():
                        try:
                            waiting = (thread / 'wchan').read_text().strip()
                        except FileNotFoundError:
                            continue
                        if waiting == 'wait_for_partner':
                            blocked_threads.append(dict(thread=thread.name, wait=waiting))
                    if blocked_threads:
                        break
                time.sleep(0.005)
            print('RECURRING_ROTATION_CUT ' + json.dumps(dict(version=snapshot['current_version'], recurrence=recurring, blocked_threads=blocked_threads, audit_before_sha256=audit_before)), flush=True)
            check('Rotation and its next deadline commit before the audit gate', snapshot['current_version'] == 2 and recurring['completed_rotations'] == 1 and bool(blocked_threads))
            process.kill()
            process.wait(timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            if audit.is_fifo():
                audit.unlink()
            saved.rename(audit)
        audit_restored = hashlib.sha256(audit.read_bytes()).hexdigest()
        check('The interruption preserves exact prior audit bytes', audit_restored == audit_before)
    with server_process(api, data, dict(env, CITADEL_ENABLE_SCHEDULED_ROTATION='0')) as (port, _):
        check('Committed recurring version survives a disabled restart', call('GET', f'/api/v2/kms/keys/{fault_key}/primary')['version'] == 2)
    next_due = snapshot['rotation_schedule']['recurrence']['next_rotate_at']
    check('The observed next deadline is still in the future', datetime.fromisoformat(next_due.replace('Z', '+00:00')).timestamp() > time.time() + 3)
    with server_process(api, data, env) as (port, _):
        time.sleep(2)
        resumed = call('GET', job(fault_key))['schedule']
        check('Restart does not repeat the committed occurrence', resumed['recurrence']['completed_rotations'] == 1 and resumed['recurrence']['next_rotate_at'] == next_due)
        check('Restart retains exactly one new version', call('GET', f'/api/v2/kms/keys/{fault_key}/primary')['version'] == 2)
        check('The original interrupted invoice remains exact', decrypt(fault_blob) == {'plaintext': fault_message})
        call('POST', job(fault_key) + '/cancel', dict(operation_id=fault_body['operation_id'], scheduled_revision=fault_schedule['scheduled_revision']))
    events = [json.loads(line) for line in audit.read_text().splitlines()]
    scheduled_events = [event['action']['RotationScheduled'] for event in events
                        if isinstance(event.get('action'), dict) and 'RotationScheduled' in event['action']]
    check('Audit events retain each explicit recurrence period',
          {2, 60}.issubset({event.get('period_seconds') for event in scheduled_events}))
    return dict(result='PASS', http=observed, checks=checks, samples=samples, interruption=dict(gate='audit-fifo-open', blocked_threads=blocked_threads, audit_before_sha256=audit_before, audit_restored_sha256=audit_restored, committed_version=2, next_rotate_at=next_due), api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(), cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(), scope='Software single-writer file profile on one physical host')
if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='citadel-recurring-') as directory:
        result = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory))
    text = json.dumps(result, indent=2)
    Path(sys.argv[3]).write_text(text + '\n')
    print(text)
