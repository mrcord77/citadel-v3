# Release pilot on 8f6d586

Both release API builds passed the stored-record lifecycle against the repo's Compose Redis, including discarded-response retry, domain and scope isolation, concurrent rotation, source deletion, restore and revocation. The CLI used the current provider in both trials. The candidate used the provider manifest from 002f37c and the lockfile from 033260b. The only changed package versions were ml-kem and module-lattice.

The separate capacity comparison measured the legacy replay-protected API with the registered 12-pair protocol. All 6,144 measured responses recovered the original payload. At concurrency 8, median paired candidate/current p95 was 1.127 and throughput was 0.944. At 32 the respective point estimates were 1.031 and 1.028, with bounds too wide to qualify. Neither load qualified on this WSL2 host. The capacity results apply to the replay-protected endpoint. The stored-record workload was tested for correctness.

The raw timings, batch order, binary hashes, environment and computed summary are included. No release dependencies were changed by this trial.
