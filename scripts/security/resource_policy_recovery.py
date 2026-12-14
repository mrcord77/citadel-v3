"""Exercise operator-retained inherited denials at real native encryption and recovery."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from replica_revocation import request, server


def exercise(api, cli, root):
    data = root / 'data'
    master, admin = secrets.token_bytes(32), secrets.token_hex(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production', CITADEL_REPLAY_STORE='file', CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, admin.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS='1000', CITADEL_RATE_LIMIT_BURST='10000')
    for name, var in [('journal', 'CITADEL_REVOCATION_DIR'), ('checkpoint', 'CITADEL_CHECKPOINT_DIR')]:
        directory = root / name
        directory.mkdir()
        env[var] = str(directory)
    observed, checks, commands = [], [], []

    def check(label, value):
        assert value, label
        checks.append(label)

    def offline(directory, *args):
        p = subprocess.run([cli, 'backup', *args], env=dict(env, CITADEL_DATA_DIR=str(directory)),
                           capture_output=True, text=True, timeout=60)
        commands.append(dict(arguments=list(args), exit=p.returncode, stdout=p.stdout, stderr=p.stderr))
        assert p.returncode == 0, p.stderr

    def call(method, path, body=None, token=None, expected=200):
        code, value = request(port, method, path, token or admin, body)
        observed.append([method, path, code])
        assert code == expected, (method, path, code, expected, value)
        return value

    def key(kind, parent=None):
        body = dict(name='policy-invoice', key_type=kind)
        if parent:
            body['parent_id'] = parent
        kid = call('POST', '/api/keys', body, expected=201)['key_id']
        call('POST', f'/api/keys/{kid}/activate', {})
        return kid

    def rule(resource, principal, effect='deny', **conditions):
        return dict(resource=resource, principal=principal, effect=effect, **conditions)

    policy = root / 'resource-policy.json'
    snapshots = []

    def publish(revision, rules):
        content = json.dumps(dict(revision=revision, rules=rules)).encode()
        temporary = policy.with_suffix('.new')
        temporary.write_bytes(content)
        temporary.chmod(0o600)
        temporary.replace(policy)
        snapshots.append(dict(revision=revision, sha256=hashlib.sha256(content).hexdigest()))
        return content

    offline(data, 'init-revocations')
    with server(api, data, env):
        pass
    authority = root / 'credentials.json'
    (data / 'api-keys.json').rename(authority)
    env['CITADEL_API_KEYS_PATH'] = str(authority)
    invoice = b'policy invoice 307\0USD\xff'
    aad = b'project-billing'
    plaintext = dict(plaintext_hex=invoice.hex(), aad_hex=aad.hex())
    with server(api, data, env) as port:
        top = key('Root')
        tenants = [key('Domain', top) for _ in range(2)]
        parent = key('KeyEncrypting', tenants[0])
        native = [key('Symmetric', parent) for _ in range(3)]
        workers = [call('POST', '/api/auth/keys', dict(name='policy-worker', scopes=['read', 'manage', 'data-encrypt', 'data-decrypt'], allowed_domains=[t]), expected=201) for t in [tenants[0], tenants[0], tenants[1]]]
        rings = []
        for tenant in tenants:
            call('POST', '/api/v2/kms/tenants', dict(id=tenant), expected=201)
            for project in ['billing', 'billing2']:
                root_path = f'/api/v2/kms/tenants/{tenant}/projects'
                call('POST', root_path, dict(id=project), expected=201)
                call('POST', root_path + f'/{project}/locations', dict(id='lab-a'), expected=201)
                collection = root_path + f'/{project}/locations/lab-a/key-rings'
                call('POST', collection, dict(id='invoices'), expected=201)
                rings.append(collection.removeprefix('/api/v2/kms/') + '/invoices')
        for kid, ring in zip(native[:2], rings[:2]):
            call('POST', '/api/v2/kms/' + ring + '/keys', dict(id=kid), expected=201)
        worker, peer, other = [w['api_key'] for w in workers]
        enc = lambda kid: f'/api/v2/kms/keys/{kid}/symmetric-encrypt'
        dec = lambda kid: f'/api/v2/kms/keys/{kid}/symmetric-decrypt'
        blob = call('POST', enc(native[0]), plaintext, worker)
        check('Unconfigured baseline encrypts and recovers exact binary invoice', call('POST', dec(native[0]), dict(blob=blob, aad_hex=aad.hex()), worker) == dict(plaintext_hex=invoice.hex()))
    stale_credentials = authority.read_bytes()
    archive = root / 'before-denial.ctdlbak'
    offline(data, 'create-native', str(archive))
    publish(1, [])
    env['CITADEL_RESOURCE_POLICY_PATH'] = str(policy)
    project = f'tenants/{tenants[0]}/projects/billing'
    deny = rule(project, workers[0]['key_id'])
    grant = rule(rings[0], workers[0]['key_id'], 'allow')
    with server(api, data, env) as port:
        call('POST', enc(native[0]), plaintext, worker)
        call('POST', enc(native[0]), plaintext, other, 403)
        call('POST', enc(native[2]), plaintext, worker, 403)
        check('Configured profile rejects unbound native aliases', True)
        inspection = lambda kid: f'/api/v2/kms/keys/{kid}/test-permissions'
        permissions = dict(permissions=['data-encrypt','data-decrypt'])
        check('Permission preflight reports the same allowed native scope grants',
              call('POST',inspection(native[0]),permissions,worker)['permissions']==['data-decrypt','data-encrypt'])
        publish(2, [grant, deny])
        call('GET', '/api/v2/kms/' + rings[0], token=worker, expected=403)
        call('POST', enc(native[0]), plaintext, worker, 403)
        call('POST', dec(native[0]), dict(blob=blob, aad_hex=aad.hex()), worker, 400)
        check('Ancestor denial defeats an explicit child allow at actual encryption and decryption', True)
        check('Permission preflight retains ancestor deny precedence',
              call('POST',inspection(native[0]),permissions,worker)['permissions']==[])
        check('Permission preflight preserves allowed peer grants',
              call('POST',inspection(native[0]),permissions,peer)['permissions']==['data-decrypt','data-encrypt'])
        call('POST', enc(native[0]), plaintext, peer)
        call('POST', enc(native[1]), plaintext, worker)
        check('Different verified principal and sibling project remain usable', True)
        visible = call('GET', '/api/keys', token=worker)
        visible_ids = {key['id'] for key in visible}
        check('Legacy ID inventory shows the allowed sibling and hides denied and unbound keys', native[1] in visible_ids and visible_ids.isdisjoint([native[0], native[2]]))
        call('POST', '/api/v2/kms/' + project + '/locations', dict(id='denied-child'), worker, 403)
        check('Denied project cannot gain a new child', True)
        publish(3, [rule(f'tenants/{tenants[0]}', '*'), grant])
        call('POST', enc(native[0]), plaintext, admin, 403)
        call('POST', enc(native[1]), plaintext, peer, 403)
        check('Wildcard deny also restricts administrator permission preflight',call('POST',inspection(native[0]),permissions,admin)['permissions']==[])
        check('Wildcard tenant deny also restricts global administrator key use', True)
        now = int(__import__('time').time())
        future = datetime.fromtimestamp(now + 3600, timezone.utc).isoformat()
        past = datetime.fromtimestamp(now - 3600, timezone.utc).isoformat()
        publish(4, [rule(rings[0], workers[0]['key_id'], not_before=future)])
        call('POST', enc(native[0]), plaintext, worker)
        publish(5, [rule(rings[0], workers[0]['key_id'], not_before=past)])
        call('POST', enc(native[0]), plaintext, worker, 403)
        good = publish(6, [deny, grant])
        call('POST', enc(native[0]), plaintext, worker, 403)
        publish(6, [])
        call('POST', enc(native[0]), plaintext, worker, 503)
        publish(5, [])
        call('POST', enc(native[0]), plaintext, worker, 503)
        policy.unlink()
        call('POST', enc(native[1]), plaintext, worker, 503)
        call('POST',inspection(native[1]),permissions,worker,503)
        check('Changed same revision, lower revision and unavailable policy all fail closed', True)
        good = publish(7, [deny, grant])
        call('POST', enc(native[1]), plaintext, worker)
    # An unreadable audit history must surface as an error, even when listing a collection.
    with server(api, data, env) as port:
        audit = data / 'citadel-audit.jsonl'
        held = data / 'retained-audit'
        audit.rename(held)
        audit.mkdir()
        try:
            call('GET', '/api/v2/kms/' + project + '/locations', token=peer, expected=503)
        finally:
            audit.rmdir()
            held.rename(audit)
        check('Audit append failure withholds the collection and returns service unavailable', True)
    with server(api, data, env) as port:
        call('POST', enc(native[0]), plaintext, worker, 403)
        check('Current independent denial survives API restart', True)
        call('POST', dec(native[0]), dict(blob=blob, aad_hex=aad.hex()), peer)
    restored = root / 'restored'
    offline(restored, 'restore-native', str(archive))
    check('Native package never installs policy authority into restored store', not (restored / policy.name).exists())
    with server(api, restored, env) as port:
        call('POST', enc(native[0]), plaintext, worker, 403)
        check('Stale native archive cannot undo the independently retained policy', True)
        check('Authorized peer recovers exact original invoice from stale native archive', call('POST', dec(native[0]), dict(blob=blob, aad_hex=aad.hex()), peer) == dict(plaintext_hex=invoice.hex()))
        call('DELETE', '/api/auth/keys/' + workers[0]['key_id'])
        call('POST', enc(native[1]), plaintext, worker, 401)
    authority.write_bytes(stale_credentials)
    with server(api, restored, env) as port:
        call('POST', enc(native[1]), plaintext, worker, 401)
        check('Stale credential snapshot cannot undo separately retained revocation', True)
    policy.unlink()
    proc = subprocess.run([api], env=dict(env, CITADEL_DATA_DIR=str(restored), CITADEL_PORT='0'), capture_output=True, timeout=15)
    check('Configured missing policy refuses startup', proc.returncode != 0)
    policy.write_bytes(good)
    policy.chmod(0o600)
    events = [json.loads(line) for line in (data / 'citadel-audit.jsonl').read_text().splitlines()]
    decisions = [x['action']['ResourcePolicyEvaluated'] for x in events if isinstance(x.get('action'), dict) and 'ResourcePolicyEvaluated' in x['action']]
    check('Audit retains immutable policy revision, digest and both decision outcomes', decisions and {True, False}.issubset({d['allowed'] for d in decisions}) and all(len(d['sha256']) == 64 for d in decisions))
    return dict(result='PASS', http=observed, checks=checks, snapshots=snapshots, audit_decisions=decisions, offline_commands=commands,
                archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                api_sha256=hashlib.sha256(Path(api).read_bytes()).hexdigest(), cli_sha256=hashlib.sha256(Path(cli).read_bytes()).hexdigest(),
                scope='Operator-retained denial ceiling, native software single-writer file API')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='citadel-policy-') as directory:
        result = exercise(str(Path(sys.argv[1]).resolve()), str(Path(sys.argv[2]).resolve()), Path(directory))
    text = json.dumps(result, indent=2)
    Path(sys.argv[3]).write_text(text + '\n')
    print(text)