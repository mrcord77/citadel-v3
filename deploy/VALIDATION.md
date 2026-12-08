# Deployment validation scope

The local December 8, 2026 campaign exercised synthetic data on one physical Windows computer. Linux services ran under WSL, provider services ran in separate QEMU kernels and the Kubernetes cluster ran under Docker. These results establish the listed local behavior. Use the [deployment guide](../DEPLOYMENT.md) for configuration and the [validation matrix](../VALIDATION_MATRIX.md) for the wider test record.

| Environment | Completed checks | Remaining deployment assumptions |
| --- | --- | --- |
| Docker Compose | Fresh default Redis-capable image; 43 positive API operations; exact Unicode/NUL record recovery; migration, signatures and assertions; 13 persistence checks; six log canary checks; concurrent single-use decrypts; recreation of both containers with retained replay and revocation state | Intended host, traffic, secret provisioning and durable storage |
| systemd | Normal fresh-store doctor advisory accepted; invalid production configuration refused; actual unprivileged API with the unit's hardening settings and temporary Redis; exact invoice and denial state after service restart | Installed paths, user/group, environment file and retained volumes on deployment host |
| Kubernetes | Eight objects checked against v1.32 API schemas; actual kind v1.32.2 cluster; application and Redis pods replaced with unchanged PVC identities; exact invoice, tenant scopes and retained replay/key/credential denials | Production storage driver, ingress, image distribution, scheduling and independent hosts |
| Windows | Fresh native MSVC default-feature API; 19 HTTP/startup checks in each of two sessions; exact plaintext before/after restart; paths containing spaces; direct child-process wait and output handling | Independent deployment configuration and production workload |
| Experimental Linux X-Wing/HQC | Separate provider VM identities; scoped invoice readers; project conversion; two custodians; each provider outage; complete service restore, fresh grants and continued revocation/disable denial | Independent operators, separate physical hosts and retained backup media |

The default Docker image's checks use the ordinary Rust record path. The HQC-enabled provider deployments are built and enrolled explicitly. The [invoice rehearsal](../citadel-kem/hqc/INVOICE_REHEARSAL.md) records the latter's acceptance criteria and replay commands.

On both Kubernetes rollouts, the API initially refused startup while Redis was unavailable and became healthy after Redis started. Both pod IDs changed during replacement, while the application and Redis PVC identities remained unchanged. The cluster was disposable and removed after verification. The systemd service also kept replay, revoked-key and revoked-credential access denied after its restart.

Citadel serves authenticated JSON metrics at `/api/metrics` on its API port. A Prometheus deployment needs an authenticated JSON exporter or adapter. Operators can check enrolled provider reachability through the [provider diagnostic](../scripts/ops/README.md). A separately authorized known-content record canary checks actual decryption.

All service backups and signing identities in these rehearsals were synthetic and locally administered. The WSL orchestration kernel stayed up during provider cold recovery. Physical-host loss, real-drive power failure, independent human recovery, external security review and production capacity require their corresponding evidence. The separate [private-byte timing question](../TIMING.md) remains open.
