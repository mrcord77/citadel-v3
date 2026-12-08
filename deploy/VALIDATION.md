# Deployment validation scope

The Dockerfile and production Compose configuration have been built and run locally with disposable application and Redis volumes. The live operations campaign verifies ordinary API operations, exact stored-record recovery, signatures, assertions, concurrency, log canaries and container recreation with retained revocations and replay state.

The systemd doctor preflight accepts exit 0 and advisory exit 2. A fresh store produces advisory exit 2 because its hierarchy has not yet been provisioned. Doctor failures exit 1 and block the service. This behavior has been exercised through disposable systemd units whose main command was true. A second local check ran the actual API as an unprivileged transient service with the unit's hardening settings, a disposable Redis instance and local executable paths. After restarting the service, the original record was readable and consumed ciphertext, a revoked key and a revoked credential remained denied. Native executable paths must be installed before checking the unit at its installation paths.

The Kubernetes templates have been checked offline against the official Kubernetes v1.32.0 API schemas, accounting for the API's IntOrString schema format. Eight objects pass that check. A real cluster deployment, storage driver behavior, ingress and host scheduling require a cluster rehearsal. Configure an actual image reference and fill the secret template for that environment.

Citadel serves authenticated JSON metrics at /api/metrics on its API port. A Prometheus deployment needs an authenticated JSON exporter or an application-specific adapter. The templates expose the API port. Provider reachability diagnostics are available to operators through scripts/ops/provider_health.py. An authorized exact-content record canary establishes decryption readiness.

These local checks complement the independent-provider VM invoice and cold recovery campaigns. Deployment templates alone provide no evidence of multi-site durability or production hardware behavior.
