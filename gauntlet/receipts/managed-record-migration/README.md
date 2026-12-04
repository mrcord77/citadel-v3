# Managed record and revocation measurements

The API source for the four performance runs and the retained PUT trial was fe0ebd0. The original POST trial used c12faf0. The default provider was ml-kem 0.3.3. The comparison binary used the same API source with ml-kem 0.3.4 and module-lattice 0.2.4. Each environment file identifies the exact binaries. The candidate was built for measurement only.

## Performance

Each directory contains 12 paired batches with 128 measured requests per arm at each of 8 and 32 concurrent clients. The stored workload verified exact plaintext on each read and also exercised repeat reads and a wrong record ID outside the measured interval. The single-use workload used unique messages. All four runs used Linux loopback on WSL2 with file replay storage and independently configured history directories on the same host. The load driver and server shared a machine. The CPU counter has process tick granularity.

Both same-binary controls and both provider comparisons met the repository's existing relative p95 and throughput gates at both loads on this build. An earlier same-binary control using the previously built release binary missed the gate. Its individual observations were in temporary storage and are unavailable. These runs do not establish deployment capacity, independent-host repeatability or private-key timing assurance.

Run `scripts/security/compare_api_decrypt.py CURRENT CANDIDATE OUTPUT --history-cli CLI --concurrency 8 32 --pairs 12 --requests 128 --check-budget`. Add `--stored-records` for repeatable records. For each workload run the same binary in both slots before comparing providers. The raw samples are gzip-compressed CSV.

## Whole-guest fault trials

Both trials began with an existing key hierarchy and a known, readable stored record. The guest used ext4 and a virtual block device that retained flushed writes and discarded outstanding volatile writes when disconnected. The test forcibly terminated QEMU after the service acknowledged the revocation and restarted it using the same disks.

* With a device-mapper I/O error on the journal, the retained PUT returned 202, a record read returned 503, and the recovered API completed the request and denied the record.
* With injected journal flush failures, the original administrator POST returned 202, and the recovered API completed the request and denied the record. The virtual-disk counters include the resulting durability errors.

Each JSON receipt records the tested binary digest and observed outcome. These two trials complement the repository regression tests that remove each authority, terminate the service, and restore stale backups. Physical drives and geographically separate authorities were outside these trials.
