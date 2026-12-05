# Supplemental provider performance review

The primary frozen API comparison is in PR #18. These follow-ups are diagnostic
runs from the same WSL2 host. They do not supersede the primary trial. The
draft provider is held and the separate private-byte observation is open.

The [repeat Redis trial](redis-confirmation/summary.json) used the corrected
harness at `32a4030`, the same servers as PR #19 and a new order seed.
All 6,144 measured decryptions returned the original bytes. After replacement
of Redis and restart of the API, the previously read record remained blocked
and the unread control decrypted correctly. At concurrency 8 both bounds met
the budget (1.012 upper p95 ratio and 0.985 lower throughput ratio). At 32,
the bounds were 1.355 and 0.591. The repeat therefore also missed the two-load
qualification gate. Both Redis trials are retained.

- **A/A at concurrency 32.** Both executable hashes are identical. The median
  throughput ratio was 1.002, but its lower bound was 0.871. The p95 upper
  bound was 1.181. This setup can fail to qualify identical software.
  [Full control results](same-binary-control/summary.json)
- **Linux-native checkpoint sensitivity.** Repeated the protected comparison,
  changing the checkpoint parent from a Windows-mounted directory to a Linux
  filesystem directory. At 8 concurrency, median paired throughput was 0.904
  times current, below the provisional 0.95 minimum. At 32 the result was
  inconclusive. The runs occurred at different times; moving the checkpoint
  alone cannot be identified as the cause. This placement is a performance
  sensitivity test and supplies no independent storage-retention guarantee.
  [Full sensitivity results](native-checkpoint/summary.json)

The two subdirectories retain the raw observations, binaries' hashes and batch
results. The A/A run used seed 20261206; the sensitivity run used the primary
seed and workload. Every measured response, including those in slow batches,
returned its original plaintext.

## Ordinary public workload profile

Build the public decap_workload example separately for each provider from the
two source configurations documented in PR #18, with identical release options.

```sh
CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --release --locked -p citadel-envelope --features kat --example decap_workload
valgrind --tool=callgrind --callgrind-out-file=arm.callgrind target/release/examples/decap_workload
callgrind_annotate --threshold=100 --auto=no --show-percs=no arm.callgrind
```

Callgrind 3.24.0 counted **720,421,237** instructions for current and
**988,707,625** for candidate, including setup and warmup. Summing exclusive
counts on annotated entries where the symbol contains `ml_kem::algebra::Ntt`
(including the inverse transform) gives 63,550,320 and 244,286,496 respectively,
or about 67% of the total increase. Inlining affects symbol attribution. This
localizes work for a performance review. It neither identifies a particular
upstream change as the cause nor supports weakening arithmetic protections.

The compressed Callgrind traces have normalized build-machine path prefixes.
They contain aggregate instruction counts on deterministic public fixtures.
