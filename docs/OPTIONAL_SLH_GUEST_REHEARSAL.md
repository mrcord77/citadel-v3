# Optional ninth signer guest rehearsal

The `Optional ninth signer detached guest restore` workflow builds the API and
CLI from product commit `d09b74878fb31dbbdeb7c635581d066ca9d8916b` with the existing
`slh-signing` feature. Its separate rehearsal branch changes test and CI code.
The independent verifier builds the pinned Cloudflare CIRCL v1.6.5 Go module.

A source guest creates nine completed signing reservations and nine real
post-material, pre-publication reservations. Each pending case is interrupted by
killing its API process while the required audit append is blocked. A fresh guest
receives the explicit encrypted native recovery package and retained authorities.
The source disk is detached. Both completed and pending identities must survive
duplicate requests, actual signing and an additional API restart with their exact
key material preserved.

SLH signatures are verified inside both guests using CIRCL. The public collector
reruns valid-message, changed-message, altered-signature and changed-context
controls against five public signature vectors using the same hashed independent
executable on the runner. Read-only credentials must fail all 36 restored signing
attempts. A separately withdrawn SLH key must refuse signing after restore and
restart. The revoked creator remains denied, and retries preserve the existing
reservation identity.

The workflow records its actual KVM or TCG accelerator, distinct boot identities,
Ubuntu input provenance, product and rehearsal revisions, tool versions and the
three executable hashes. Its uploaded directory contains those binaries,
allowlisted public outcomes and public verification vectors. Private package
contents, master keys, credential tables, overlays, disks and full serial logs
remain outside that directory.

Run the workflow on the rehearsal branch, then retain the public artifact and its
checksum. A missing reference, failed control, incomplete receipt or unsuccessful
guest phase fails qualification. The separate eight-profile receipt remains an
eight-profile result. Qualification of this optional ninth-profile run requires
its own successful completed workflow receipt.
