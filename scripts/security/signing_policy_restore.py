"""Functional stale-backup/relaxed-policy test for independently retained signing budgets.

Requires the operator policy loader plus the generic retained signing reservation.
A baseline without that reservation is expected to FAIL, not to be reported as a pass.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from urllib.error import HTTPError
from urllib.request import Request, urlopen


def request(port, method, path, token, body):
    req = Request(f'http://127.0.0.1:{port}{path}', method=method,
                  headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'},
                  data=None if body is None else json.dumps(body).encode())
    try:
        response = urlopen(req, timeout=120)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            value = json.loads(raw or b'null')
        except json.JSONDecodeError:
            value = raw.decode('utf8')
        return response.status, value
from replica_revocation import server

PROFILES = (
    ('Signing', 'mldsa65', 'sign', 0),
    ('MlDsa87', 'mldsa87', 'sign', 0),
    ('EcdsaP256', 'p256', 'sign-digest', 32),
    ('EcdsaP384', 'p384', 'sign-digest', 48),
    ('EcdsaSecp256k1', 'secp256k1', 'sign-digest', 32),
    ('RsaPss3072Sha256', 'rsa-pss', 'sign-digest', 32),
    ('RsaPkcs13072Sha256', 'rsa-pkcs1', 'sign-digest', 32),
    ('Ed25519', 'ed25519', 'sign-message', 0),
)
SLH_PROFILE = ('SlhDsaSha2128s', 'slh128s', 'sign-message', 0)


def signing_request(kid, endpoint, digest_bytes):
    if endpoint == 'sign':
        return f'/api/keys/{kid}/sign', {'payload_hex': b'retained signing floor'.hex()}
    body = {'digest_hex': 'ab' * digest_bytes} if endpoint == 'sign-digest' else {'message_hex': b'retained signing floor'.hex()}
    return f'/api/v2/kms/keys/{kid}/{endpoint}', body


def bundle(profiles, limit):
    return dict(version=1, policies=[dict(id='signing-' + tag, name='Retained ' + tag,
                applies_to=[kind], max_signatures=limit, max_age_seconds=None)
                for kind, tag, _, _ in profiles])


def exercise(api, cli, root, include_slh=False):
    profiles = PROFILES + ((SLH_PROFILE,) if include_slh else ())
    token, master = secrets.token_hex(32), secrets.token_bytes(32)
    env = {k: v for k, v in os.environ.items() if not k.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production', CITADEL_REPLAY_STORE='file', CITADEL_MASTER_KEY=master.hex(),
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest(),
               CITADEL_RATE_LIMIT_RPS='1000', CITADEL_RATE_LIMIT_BURST='1000')
    policy = root / 'signing.json'
    policy.write_text(json.dumps(bundle(profiles, 2)))
    policy.chmod(0o600)
    env['CITADEL_SIGNING_POLICY_FILE'] = str(policy)
    for name, variable in [('retained-journal', 'CITADEL_REVOCATION_DIR'), ('retained-checkpoint', 'CITADEL_CHECKPOINT_DIR')]:
        path = root / name
        path.mkdir()
        env[variable] = str(path)
    data, restored, archive = root / 'data', root / 'stale-restored', root / 'before-use.ctdlbak'
    evidence, keys = [], []

    def offline(directory, *args):
        proc = subprocess.run([cli, *args], env=dict(env, CITADEL_DATA_DIR=str(directory)),
                              capture_output=True, text=True, timeout=90)
        assert proc.returncode == 0, (args, proc.returncode, proc.stderr)

    offline(data, 'backup', 'init-revocations')

    def call(method, path, body=None, codes=(200,)):
        code, result = request(port, method, path, token, body)
        evidence.append(dict(method=method, path=path, status=code))
        assert code in codes, (evidence[-1], result, codes)
        if code >= 400:
            assert not isinstance(result, dict) or 'signature_hex' not in result
        return result

    def generate(kind, parent=None, policy_id=None):
        body = dict(name='retained-signing-restore', key_type=kind)
        if parent:
            body['parent_id'] = parent
        if policy_id:
            body['policy_id'] = policy_id
        kid = call('POST', '/api/keys', body, (201,))['key_id']
        call('POST', f'/api/keys/{kid}/activate', {})
        return kid

    def count(kid):
        return call('GET', f'/api/keys/{kid}')['usage_count']

    def sign(entry, codes=(200,)):
        path, body = signing_request(entry['key_id'], entry['endpoint'], entry['digest_bytes'])
        return call('POST', path, body, codes)

    with server(api, data, env) as port:
        parent = generate('KeyEncrypting', generate('Domain', generate('Root')))
        for kind, tag, endpoint, digest_bytes in profiles:
            kid = generate(kind, parent, 'signing-' + tag)
            assert count(kid) == 0
            keys.append(dict(key_id=kid, profile=kind, endpoint=endpoint, digest_bytes=digest_bytes))
    # Capture the REAL encrypted archive while every counter is zero; retained paths stay outside it.
    offline(data, 'backup', 'create', str(archive))
    offline(data, 'backup', 'verify', str(archive))
    archive_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
    with server(api, data, env) as port:
        for entry in keys:
            for used in (1, 2):
                signature = sign(entry)
                assert len(bytes.fromhex(signature['signature_hex'])) > 0
                if entry['profile'] == SLH_PROFILE[0] and os.environ.get('CITADEL_SLH_GO_REFERENCE'):
                    from slh_signing import evp_verifier
                    verify, _ = evp_verifier()
                    public = call('GET', f"/api/v2/kms/keys/{entry['key_id']}/versions/1/public-key?format=raw")
                    _, body = signing_request(entry['key_id'], entry['endpoint'], entry['digest_bytes'])
                    pk = bytes.fromhex(public['public_key_hex'])
                    sig = bytes.fromhex(signature['signature_hex'])
                    message = bytes.fromhex(body['message_hex'])
                    assert verify(pk, sig, message) and not verify(pk, sig, message + b'.')

                assert count(entry['key_id']) == used
            sign(entry, (400, 403))
            assert count(entry['key_id']) == 2
    with server(api, data, env) as port:
        for entry in keys:
            sign(entry, (400, 403))
            assert count(entry['key_id']) == 2
    # Privileged operator attempts to raise limits; old retained ceilings must still win.
    policy.write_text(json.dumps(bundle(profiles, 99)))
    policy.chmod(0o600)
    offline(restored, 'backup', 'restore', str(archive))
    results = []
    with server(api, restored, env) as port:
        for entry in keys:
            observed = count(entry['key_id'])
            assert observed == 0, ('stale archive did not actually restore zero count', entry, observed)
            sign(entry, (400, 403))
            assert count(entry['key_id']) == 0, 'denial must not manufacture a successful metadata count'
            results.append(dict(profile=entry['profile'], restored_count_before=observed,
                                restored_count_after=0, old_limit=2, requested_limit=99,
                                signature_released=False, decision='DENIED_BY_RETAINED_CEILING'))
    # Recovery restart must continue to withhold; no rerun can replenish the old ceiling.
    with server(api, restored, env) as port:
        for entry in keys:
            sign(entry, (400, 403))
    return dict(result='PASS', profiles=results, http=evidence, archive_sha256=archive_sha,
                retained_material_outside_archive=True, include_slh=include_slh,
                slh_independently_verified=include_slh and bool(os.environ.get("CITADEL_SLH_GO_REFERENCE")),
                source='real encrypted zero-use archive restored into a fresh directory',
                limit='Single enrolled software deployment; no physical independent-host or retained-checkpoint rollback claim.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('api'); parser.add_argument('cli'); parser.add_argument('receipt')
    parser.add_argument('--include-slh', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='citadel-signing-floor-restore-') as folder:
        result = exercise(args.api, args.cli, Path(folder), args.include_slh)
    Path(args.receipt).write_text(json.dumps(result, indent=2) + '\n')
