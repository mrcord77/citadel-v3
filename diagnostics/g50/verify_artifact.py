"""Pin and verify the already released artifact without rebuilding any binary."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile

SOURCE = 'd09b74878fb31dbbdeb7c635581d066ca9d8916b'
ARCHIVE_SHA256 = '88f059f4345bafa380ee99be3d3c7821e1be84665945bbc700be60bf21ea874e'
BINARIES = {
    'citadel-api': '3beba257c2f44d70955f31d3b26508f2588ecacf7ee4c7156b9a0d8bb7d33f08',
    'citadel': '40ef47ec9c8a48c2df5624079764e8d4680808704dc5ed8d94ab3d2a0ae22d08',
}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('public_key', type=Path)
    parser.add_argument('receipt', type=Path)
    args = parser.parse_args()
    assert digest(args.archive) == ARCHIVE_SHA256
    assert not args.destination.exists()
    args.destination.mkdir()
    with tarfile.open(args.archive) as archive:
        for member in archive.getmembers():
            path = PurePosixPath(member.name)
            assert not path.is_absolute() and '..' not in path.parts
            assert member.isdir() or member.isfile()
        archive.extractall(args.destination, filter='data')
    candidate = args.destination / 'candidate'
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(args.public_key),
                    '-in', str(candidate/'manifest.json'), '-sigfile', str(candidate/'manifest.sig')], check=True)
    manifest = json.loads((candidate/'manifest.json').read_bytes())
    for name, expected in manifest['files'].items():
        assert digest(candidate/name) == expected, name
    provenance = json.loads((candidate/'provenance.json').read_bytes())
    assert provenance['source_commit'] == SOURCE and provenance['dependency_profile'] == 'software-patched'
    for name, expected in BINARIES.items():
        assert manifest['files']['bin/'+name] == digest(candidate/'bin'/name) == expected
    args.receipt.write_text(json.dumps(dict(result='EXACT_FROZEN_ARTIFACT_VERIFIED',source=SOURCE,
        dependency_profile='software-patched',archive_sha256=ARCHIVE_SHA256,binaries=BINARIES,
        public_key_sha256=digest(args.public_key),signature='verified against pinned selected fixture key',
        build_performed=False),indent=2)+'\n')


if __name__ == '__main__':
    main()
