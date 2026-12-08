"""Exercise catalog retirement policy with SQLite fixtures and an explicit verifier stub.

These checks cover dependency selection and disable gating. Provider cryptography
and actual disable behavior are covered by the guarded provider integration runs.
"""
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'examples'))
from provider_inventory import inspect


def exercise(root):
    ids = [c * 32 for c in '1234']
    old_version = 'xwing-' + 'a' * 64
    new_version = 'xwing-' + 'b' * 64
    root_id, domain, old, new = ids
    verified = []
    disabled = []

    def pin(name, value):
        path = root / name
        data = json.dumps(value).encode()
        path.write_bytes(data)
        return dict(path=name, sha256=hashlib.sha256(data).hexdigest())

    keys = [dict(id=k, parent_id=p, key_type=t, version=1) for k, p, t in (
        (root_id, None, 'Root'), (domain, root_id, 'Domain'),
        (old, domain, 'KeyEncrypting'), (new, domain, 'KeyEncrypting'))]
    wraps = [dict(id=k, version=1, mode='master') for k in (root_id, domain)]
    wraps += [dict(id=k, version=1, mode='parent', wrapping_key_id=domain,
                   wrapping_key_version=1) for k in (old, new)]
    app = dict(name='fixture', live='live.sqlite', retained=['backup.sqlite'],
               inventory='inventory.json', keys=pin('keys.json', keys),
               bindings=pin('bindings.json', []), cold_key_archives=[],
               key_stores=[pin('wraps.json', wraps)])
    catalog = root / 'catalog.json'

    def database(name, key=None, provider=None):
        with sqlite3.connect(root / name) as db:
            db.execute('CREATE TABLE IF NOT EXISTS records(id TEXT, blob TEXT, aad TEXT, context TEXT)')
            db.execute('DELETE FROM records')
            if key:
                blob = dict(format='citadel-record-xwing-v2', provider_version=provider,
                            protected_key=dict(key_id=key, key_version=1, ciphertext_hex='ab'),
                            payload_hex='ab')
                db.execute('INSERT INTO records VALUES(?,?,?,?)',
                           ('control', json.dumps(blob), 'a', 'c'))

    def write_catalog():
        (root / 'inventory.json').write_text(json.dumps(dict(live='live.sqlite', backups=[
            dict(path='backup.sqlite', sha256=hashlib.sha256((root/'backup.sqlite').read_bytes()).hexdigest())])))
        catalog.write_text(json.dumps(dict(format='citadel-provider-inventory-v1', applications=[app])))

    def run():
        return inspect(catalog, old, old_version,
                       lambda fmt, rid, body: verified.append((fmt, rid)),
                       lambda: disabled.append(True))

    database('live.sqlite')
    database('backup.sqlite', old, old_version)
    write_catalog()
    assert run()['status'] == 'dependencies-found'
    assert not disabled and verified
    print('retained-record-reference-blocks-disable=pass')

    database('backup.sqlite', new, new_version)
    app['bindings'] = pin('bindings.json', [dict(key_id=old, domain=domain, version=old_version)])
    write_catalog()
    assert run()['status'] == 'dependencies-found' and not disabled
    print('writer-binding-blocks-disable=pass')

    app['bindings'] = pin('bindings.json', [])
    child = '5' * 32
    keys.append(dict(id=child, parent_id=old, key_type='DataEncrypting', version=1))
    app['keys'] = pin('keys.json', keys)
    wraps.append(dict(id=child, version=1, mode='parent', wrapping_key_id=old, wrapping_key_version=1))
    app['key_stores'] = [pin('wraps.json', wraps)]
    write_catalog()
    assert run()['status'] == 'dependencies-found' and not disabled
    print('wrapped-child-reference-blocks-disable=pass')

    wraps[-1]['wrapping_key_id'] = new
    keys[-1]['parent_id'] = new
    app['keys'] = pin('keys.json', keys)
    app['key_stores'] = [pin('wraps.json', wraps)]
    write_catalog()
    assert run()['status'] == 'no-references-in-declared-catalog'
    assert len(disabled) == 1
    print('clear-declared-catalog-invokes-disable=pass')

    app['key_stores'][0]['sha256'] = '0' * 64
    write_catalog()
    try:
        run()
    except ValueError as error:
        assert 'checksum' in str(error)
    else:
        raise AssertionError('tampered wrapping inventory accepted')
    assert len(disabled) == 1
    print('checksum-failure-blocks-disable=pass')

    app['key_stores'] = [pin('wraps.json', wraps)]
    app['retained'] = []
    write_catalog()
    try:
        run()
    except ValueError as error:
        assert 'coverage' in str(error)
    else:
        raise AssertionError('retained catalog mismatch accepted')
    assert len(disabled) == 1
    print('retained-coverage-mismatch-blocks-disable=pass')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as temp:
        exercise(Path(temp))
