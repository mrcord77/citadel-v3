# Integrated stored-invoice workload

This rehearsal measures a billing application reading saved invoices and encrypting new ones while an operator rotates a data key, revokes a credential and creates an encrypted metadata backup. Two API services share the credential authority and checkpoint on a third Linux VM. Each API owns a separate file-backed key store. The fixture uses the ordinary API record path and the local master key. Results apply to that configuration on the tested host.

## What counts as a successful operation

- A saved-invoice read must return the exact plaintext for the selected ciphertext, including its embedded NUL and Unicode text.
- A newly encrypted invoice must decrypt with the expected context and associated data to the unique message that the client submitted.
- The wrong-domain and revoked credentials must receive the expected refusal without plaintext. A surviving credential must remain usable.
- Operators must change the active data-key version and preserve access to old ciphertext. A credential that worked before the measured revocation must subsequently fail on both replicas. The metadata backup must be usable for offline recovery.

The application retains its ciphertexts. The backup command archives key metadata. Schedule the backup after the key-version change has committed while invoice traffic continues. Keep the external credential and revocation authorities current during restore.

## Interpreting capacity

Clients use a closed loop. Each worker starts its next operation when its previous one finishes. Record encrypt and readback as separate HTTP requests, and count authorized business work separately from expected denials. Report durations including outstanding requests at shutdown. The combined rate needs a common host interval because the two guest clocks have separate origins.

Report request counts, response statuses, exact-content results, and p50, p95 and p99 latencies by operation. Measure growth of the application data files separately from the guest filesystem that also contains measurement logs and the backup. Guest emulation, the client running inside each service VM, virtual storage and the one physical host are part of the measured configuration.
