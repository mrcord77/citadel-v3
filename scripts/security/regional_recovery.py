"""Measure acknowledged-record recovery on a disposable same-host standby."""
import argparse
import hashlib
if not __debug__:
    raise RuntimeError("Functional checks require assertions")
import hmac
import json
import os
from pathlib import Path
import secrets
import shutil
import time

from replica_revocation import request
from destruction_wall_clock import server_process


def run(api, root, prestage=False):
    root.mkdir(parents=True, exist_ok=False)
    master, token = secrets.token_bytes(32), secrets.token_hex(24)
    env = {key: value for key, value in os.environ.items() if not key.startswith('CITADEL_')}
    env.update(CITADEL_ENV='production', CITADEL_MASTER_KEY=master.hex(),
               CITADEL_REPLAY_STORE='file', CITADEL_RATE_LIMIT_RPS='1000',
               CITADEL_RATE_LIMIT_BURST='10000',
               CITADEL_API_KEY_HASH=hmac.new(master, token.encode(), hashlib.sha256).hexdigest())
    data, standby = root / 'primary', root / 'standby'
    observations = []
    def call(port, method, path, body=None, expected=200):
        status, result = request(port, method, path, token, body)
        observations.append(dict(method=method, path=path, status=status))
        assert status == expected, (method, path, status)
        return result
    messages = [secrets.token_hex(32) for _ in range(3)]
    blobs = []
    with server_process(str(api), data, env) as (port, process):
        parent = None
        for kind in ('Root', 'Domain', 'KeyEncrypting', 'DataEncrypting'):
            body = dict(name='regional recovery fixture', key_type=kind)
            if parent:
                body['parent_id'] = parent
            parent = call(port, 'POST', '/api/keys', body, 201)['key_id']
            call(port, 'POST', '/api/keys/' + parent + '/activate', {})
        for index, message in enumerate(messages):
            if index == 2:
                # Quiescent fixture. Check both older records before counting loss.
                shutil.copytree(data, root / 'stale')
                call(port, 'POST', f'/api/keys/{parent}/rotate', {})
            blobs.append(call(port, 'POST', f'/api/v1/keys/{parent}/records/invoice-{index}/encrypt',
                              dict(plaintext=message, aad='region', context='recovery')))
        if not prestage:
            outage = time.monotonic()
            process.kill()
            process.wait(timeout=10)
    copy_start = time.monotonic()
    shutil.copytree(data, standby)
    copy_seconds = time.monotonic() - copy_start
    if prestage:
        # Snapshot taken with writer stopped. Resume the primary for reads only.
        with server_process(str(api), data, env) as (port, process):
            for index, message in enumerate(messages):
                result = call(port, 'POST', f'/api/v1/records/invoice-{index}/decrypt',
                              dict(aad='region', context='recovery', blob=blobs[index]))
                assert result['plaintext'] == message
            outage = time.monotonic()
            process.kill()
            process.wait(timeout=10)
        data.rename(root / 'offline-primary')
        assert not data.exists()
    def verify_cutover(port):
        recovered = []
        missing = []
        for index, message in enumerate(messages):
            path = f'/api/v1/records/invoice-{index}/decrypt'
            status, result = request(port, 'POST', path, token,
                                     dict(aad='region', context='recovery', blob=blobs[index]))
            observations.append(dict(method='POST', path=path, status=status))
            if status == 200 and result.get('plaintext') == message:
                recovered.append(index)
            elif status == 400 and 'plaintext' not in result:
                missing.append(index)
            else:
                raise RuntimeError(f'unexpected record result for {index}: {status}')
        return dict(eligible=bool(recovered) and not missing, recovered=recovered, missing=missing)

    with server_process(str(api), standby, env) as (port, _):
        current = verify_cutover(port)
        recovery_seconds = time.monotonic() - outage
        if not current['eligible']:
            raise RuntimeError('current copy failed the recovery gate')
        start = time.monotonic()
        for _ in range(10):
            if not verify_cutover(port)['eligible']:
                raise RuntimeError('standby lost a record during repeated reads')
        seconds = time.monotonic() - start
    with server_process(str(api), root / 'stale', env) as (port, _):
        stale = verify_cutover(port)
        if stale != dict(eligible=False, recovered=[0, 1], missing=[2]):
            raise RuntimeError('unexpected stale copy result')
    return dict(stale_snapshot=stale, current_snapshot=current,
                sequential_reads=30, sequential_reads_per_second=30/seconds,
                result='PASS', scope=('Pre-staged stopped-writer copy with read-only interval' if prestage
                                      else 'Cold file-store copy after process kill on one WSL host'),
                primary_path_absent_at_promotion=not data.exists(),
                api_sha256=hashlib.sha256(api.read_bytes()).hexdigest(),
                acknowledged_records=3, exact_recovered_records=3, lost_acknowledged_records=0,
                measured_recovery_seconds=recovery_seconds, copy_seconds=copy_seconds,
                observations=observations,
                limits='No geographic failure, live replication, physical host loss, or production SLA measured')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('api', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--prestage', action='store_true',
                        help='Copy during a planned stop, then resume primary reads before failure')
    args = parser.parse_args()
    result = run(args.api, args.directory, args.prestage)
    (args.directory / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))
