# HTTP decrypt qualification on WSL2

The candidate qualified at concurrency 8. At concurrency 32 the point estimates
were within budget, but the uncertainty was too large to qualify. The two-load
release gate therefore did not pass. All 6,144 measured decryptions, plus warmup,
returned the exact original 1 KiB UTF-8 payload.

| Concurrent requests | Build | p50 ms | p95 ms | Verified decrypts/s | Server CPU ms/decrypt |
|---:|---|---:|---:|---:|---:|
| 8 | Current | 35.65 | 44.14 | 213.06 | 3.20 |
| 8 | Candidate | 35.77 | 42.23 | 212.46 | 3.36 |
| 32 | Current | 144.02 | 181.91 | 194.97 | 3.24 |
| 32 | Candidate | 146.60 | 173.09 | 193.95 | 3.48 |

These are medians of 12 batch measurements for each arm and concurrency.
Qualification uses ratios *within each pair*. At 8 the upper p95 ratio was
1.051 (limit 1.10), and the lower throughput ratio was 0.997 (minimum 0.95).
At 32 those bounds were 1.904 and 0.696. All batches, including slow ones,
are included. Serial dependence or changing host load limits interpretation.

## Workload and provenance

- Server source for both builds was `f2d0c98b8c749e8f5e2c4bbd97a8f8daf040b579`.
  The candidate used the envelope manifest from `002f37cd388ed1f92bacbc5ae4ef788e198201fc`.
  The resulting lockfile changed only ml-kem 0.3.3 to 0.3.4 and module-lattice
  0.2.3 to 0.2.4. Each binary was built with `cargo build --release --locked -p citadel-api`.
- The protocol and budgets were committed in `798ef89` after exploratory runs and
  before confirmation. The same saved unread ciphertexts and the same initial
  store were used for every arm. The order of the two arms was balanced and
  shuffled. Fixture encryption, copying, startup and warmup were outside the clock.
- Loopback HTTP was used with production mode, file-backed replay protection,
  shared-file credential mode, retained revocations, and high rate limits to
  avoid measuring throttling. The server and client shared one WSL2 host.
  Data and journal were on the Linux filesystem. The checkpoint was on the
  Windows-mounted filesystem. Physical site isolation and network TLS were
  outside this experiment.
- [Request timings](requests.csv), [batch measurements](batches.csv),
  [computed bounds](summary.json), [binary hashes and workload configuration](environment.json),
  and [toolchain and lockfile hashes](build.txt) are retained here. Corpus plaintext
  and keys are ephemeral and excluded from the receipts.

## Recheck

Follow the build and invocation in [TIMING.md](../../../TIMING.md#api-decrypt-release-comparison)
for a fresh trial. To recompute the published summary without generating keys,
copy this receipt directory and run the following from the repository root.

```sh
PYTHONPATH=scripts/security python3 -c 'from pathlib import Path; from compare_api_decrypt import summarize; import sys; print(summarize(Path(sys.argv[1])))' COPIED_RECEIPT_DIRECTORY
```

This experiment measures API capacity for ordinary valid decryptions. The earlier
63–65% measurement concerned the isolated hybrid decapsulation workload. Neither
experiment attributes elapsed time to individual private bytes.
