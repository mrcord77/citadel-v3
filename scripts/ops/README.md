# Provider operator diagnostics

Run the probe as root on the API host, using the same binding manifest and local client UID as the API. For example, run `sudo python3 scripts/ops/provider_health.py --bindings /etc/citadel/kek-bindings.json --client-uid 49052`.

The manifest must be a root-owned regular file without group or other write access. Symlinks are rejected. Its ancestors must satisfy the probe's root ownership and directory permission checks. The probe drops to the API client UID to request each provider's versioned public key through its configured Unix socket. In a remote deployment this exercises the existing authenticated TLS link client as well. It checks the public-key length and SHA-256 identifier against the configured version. It emits per-provider JSON, elapsed milliseconds and aggregate transport readiness. Exit 0 means every configured public key was reachable and matched. Exit 1 means a provider failed. Exit 2 means an invalid invocation, unsafe configuration or diagnostic error.

Run the probe separately for CITADEL_KEM_BINDINGS, CITADEL_KEK_BINDINGS and CITADEL_KEK_PREVIOUS_BINDINGS when all three are configured. Supply the UID configured in the deployment.

A successful public-key read establishes reachability and matching enrollment. An authorized record canary is required to establish decryption readiness, since signed release leases and record-specific policy can deny a particular operation. Keep that canary's expected content and credential under operator control and verify the returned plaintext exactly. Public API decrypt failures continue to use their existing error behavior.

The invoice VM rehearsal invokes this tool while each provider VM is suspended and after it resumes. It separately verifies denial and exact invoice recovery through the same running API process. It also confirms the application UID cannot invoke the root-only diagnostic CLI. Diagnostics add no public HTTP route and return no secret keys.
