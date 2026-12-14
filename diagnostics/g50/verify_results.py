"""Require complete current coverage and preserve the unchanged baseline evidence."""
import argparse
import hashlib
import json
from pathlib import Path

from verify_artifact import BINARIES, SOURCE, digest

EXTERNAL = 'POST /api/v2/kms/external-connection/verify'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('binary_dir', type=Path)
    args = parser.parse_args()
    root = args.results
    old = json.loads((root/'baseline/receipt.json').read_bytes())
    current = json.loads((root/'current/receipt.json').read_bytes())
    mapping = json.loads((root/'current/mapping.json').read_bytes())
    observations = json.loads((root/'current/observations.json').read_bytes())
    assert old['result'] == current['result'] == 'PASS'
    assert old['warning_operations'] == 62 and old['positive_operations'] == 61
    assert current['warning_operations'] == len(mapping) == 78 and current['positive_operations'] == 77
    assert current['warning_memberships'] == 143
    assert {row['operation'] for row in mapping if row['positive'] == 0} == {EXTERNAL}
    refused = [row for row in observations if row['operation'] == EXTERNAL]
    assert refused and all(row['status'] == 404 for row in refused)
    assert all(row['response_json']['error'] == 'external connection not configured' for row in refused)
    assert any(row['status'] >= 400 for row in observations)
    for receipt in (old,current):
        assert receipt['positive_request_schema_mismatches'] == receipt['positive_response_schema_mismatches'] == 0
        assert receipt['api_sha256'] == BINARIES['citadel-api'] and receipt['cli_sha256'] == BINARIES['citadel']
    for name,expected in BINARIES.items():
        assert digest(args.binary_dir/name) == expected
    result = dict(result='PASS_ALL_77_CONFIGURED_NATIVE_POSITIVES_AND_DEFAULT_EXTERNAL_REFUSAL',
        source=SOURCE,dependency_profile='software-patched',binary_hashes=BINARIES,
        baseline=old,current=current,negative_observations=sum(row['status']>=400 for row in observations),
        expected_default_refusal=EXTERNAL,default_refusal_status=404,
        builds_performed=0,scope='Provisioned named native software fixtures; source and binaries pinned. No external configured-provider success or hardware/residency claim.')
    (root/'decision.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


if __name__ == '__main__':
    main()
