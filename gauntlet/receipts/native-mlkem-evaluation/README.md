# Portable mlkem-native evaluation

The candidate API and CLI were built from the implementation in commit 2a596005803df5f6218ef57447bfca6c06ea7856. The baseline uses the default provider and the same Cargo lockfile. Both release API builds enabled redis-backend. The workload selected file replay and file-backed protected history on WSL2 tmpfs. The retained API and CLI were also exercised independently of the rebuilt baseline. hashes.txt identifies all six executables. symbols.txt records the linked ML-KEM and Keccak symbols from the candidate API.

Each interoperability direction produced and restored six keys, decrypted four records from two key generations and two suites, and rejected the four corrupted records. The logs identify the writer and reader. Independent review of the compiled code and independent hardware measurements remain outstanding.

| Workload | Clients | Baseline vs itself | Candidate vs baseline |
| --- | ---: | --- | --- |
| Stored records | 8 | Within budget | Within budget |
| Stored records | 32 | Within budget | Within budget |
| Single-use messages | 8 | Within budget | Comparison withheld |
| Single-use messages | 32 | Inconclusive | Comparison withheld |

The existing compare_api_decrypt.py acceptance rule requires both concurrency levels to pass the control before running the candidate. Each run used 12 pairs of 128 requests at both levels. Each workload directory contains the request observations, batch measurements, host metadata and computed verdict. These measurements characterize application capacity on one shared host.
