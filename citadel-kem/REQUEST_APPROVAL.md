# Binding business requests to ciphertext release

The experimental request-bound workflow connects an independently reviewed
business request to both provider leases. It records the deployment, tenant,
object ID, source revision and SHA-256, operation, destination, exact provider
witnesses and versions, exact ciphertext digests, and validity window. Each
custodian signs the complete context and each of the two provider lease messages.
A provider administrator verifies both receipts before publishing a component
lease. The provider still checks its exact ciphertext and signatures on every
private request.

## Trusted request source

The independently approved request must come from the application's protected
catalog and approval channel. Provision its deployment, tenant identity and
provider witness IDs independently of the API. For the SQLite staged record
adapter, create the request on the trusted application host after preparation:

```sh
python3 examples/create_release_request.py app.sqlite invoice-17 DESTINATION_KEY \
  DEPLOYMENT_SHA256 TENANT XWING_WITNESS_ID HQC_WITNESS_ID START END > request.json
```

The exporter reads the current source revision and pending stage in one database
transaction, rejects a stale stage, computes the source blob hash itself, and
includes both pending ciphertext targets. The database and its stage table
belong to the trusted application administrator. Transfer this request through
the independent approval channel and retain it with the business authorization.
Both custodians review its complete contents.

By default the exporter labels its target evidence `api-reported`. The source
hash comes from the trusted application database, while the target digests come
from saved API responses. The exporter makes this provenance explicit. An omitted evidence field in a
legacy v1 receipt also means API-reported. That mode authenticates the reviewed mapping and prevents later
substitutions. It requires a trusted writer to establish a truthful mapping.

For independent verification of actual candidate components, install the
read-only `citadel-inspect-record` executable on the protected application host.
Provide an independently trusted destination domain, an encrypted key metadata
snapshot, and its private root wrapping key file:

```sh
python3 examples/create_release_request.py app.sqlite invoice-17 DESTINATION_KEY \
  DEPLOYMENT_SHA256 TENANT XWING_WITNESS_ID HQC_WITNESS_ID START END \
  --inspector /opt/citadel/citadel-inspect-record \
  --root-key-file /run/citadel-inspector/root.key \
  --key-snapshot /srv/citadel-inspector/keys --domain TRUSTED_DOMAIN > request.json
```

The exporter invokes the independently root-controlled inspector directly with
the exact staged candidate, record identity, AAD, context and source revision.
The inspector performs the authorized local unwrap and hashes the actual
authenticated component ciphertexts. The exporter requires the returned identity,
source hash, candidate hash and provider versions to match, and refuses API
digests that differ from the actual components. The resulting signed request
labels evidence `authenticated-candidate-components-v1` and includes the
canonical candidate SHA-256. Signatures bind both the evidence label and hash.

This inspection host becomes a trusted holder of the destination hierarchy's
unwrapping capability. Keep its root key and encrypted metadata snapshot under
independent administration. Provision these inputs through the deployment's
trusted backup/enrollment process. The standalone inspector fails closed when
its local snapshot requires live-KEK provider recovery. It has no network
provider connection. Such deployments still need a separate trusted inspection
path or trusted writer. Successful component inspection establishes the actual
candidate-to-target association. The protected application catalog supplies the
business identity and intended destination.

## Offline signing and protected publication

Build `citadel-release-request` with the pinned workspace dependencies. Use the
existing `citadel-custodian keygen` command to create distinct private authority
seeds. Keep each custodian's private seed on their own signing host.

Each custodian obtains their own approved request copy and compares the proposed
request against it. Every field must match before the tool creates a receipt:

```sh
citadel-release-request sign authority.seed independently-approved.json \
  < proposed-request.json > receipt.json
```

The signature over the full request uses a separate domain label,
`citadel-business-release-v1` followed by one zero byte and compact serialization
of the validated typed request. The component signatures retain the existing
`citadel-kem-release-v1` message format and work with the enrolled release providers.
Unknown fields, malformed identifiers, invalid target order, control characters
and windows longer than 900 seconds are rejected. The authenticated evidence label and candidate hash are signed. For compatibility,
canonical v1 signing omits the default API-reported label. Absence always means
API-reported. Authenticated mode requires the explicit label and candidate hash.

Install the reviewed request and verifier under root-controlled paths on each
provider witness host. Keep all parent directories protected. Each provider
already has independently enrolled `release-keys.json` with both custodian keys.
The provider administrator publishes only through the bound workflow:

```sh
python3 citadel-kem/hqc/bound_release.py /opt/citadel/citadel-release-request \
  /etc/citadel/requests/approved.json /srv/citadel/witness 0 first.json second.json
```

Use target 0 for X-Wing and 1 for HQC. Publication compares the actual witness ID,
loads its existing authority pins, verifies both complete request signatures and
all four component signatures, checks the current window, and then uses the
existing locked, atomic, synced lease publisher. Retain the approved request and
both receipts independently for audit. Publication is idempotent for the same
request. A failure publishing one provider leaves the other provider's state
observable, and operators can safely retry during the same window.

The root provider administrator remains trusted. They can change authority pins
or invoke legacy raw publication, and holders of signing seeds can use other
signing software. Configure the actual operator workflow to use request-bound
publication and independently retain its inputs and receipts. Provider data-plane
callers cannot publish leases through their KEM socket.

## Verification performed

The Rust tests change every context and target field, reject repeated custodians,
copied receipts, switched component signatures, premature use and expiry.
The executable rehearsal `citadel-kem/hqc/bound_request_trial.py` runs real
Citadel API and X-Wing/HQC provider binaries. It refuses eight proposed business
context substitutions, denies reads with no leases and with one provider lease,
recovers the exact original plaintext after both request-bound publications, and
rejects a receipt with altered tenant context. Fixture identities and the source
snapshot are synthetic and the writer is trusted in this rehearsal.
