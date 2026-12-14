# Sequential paced VM endurance

`scripts/security/endurance_progression.py` supervises a preregistered 1-hour, 24-hour and 72-hour campaign using one fixed signed API and CLI pair. Its plan and state live on C:, alongside separate output directories for every stage. The existing held 24-hour campaign keeps its own outputs and supervisor.

Register the stage durations, seeds, existing guest image paths, frozen harness files and frozen `verify_paced_endurance.py` before starting. Select a final signed candidate after its integrated checks pass. A candidate registration names its signed tar archive and expected SHA-256, extracted binary directory, exact API and CLI hashes, source commit, dependency profile, and the prior artifact verification receipt with its expected checksum.

The queue checks the selected archive, its recorded provenance, signed manifest binary hashes, both archive executable bytes, both installed executable bytes and the pinned verification receipt. The receipt records the earlier signature verification. Its signer trust scope belongs to that verification record. The queue keeps this candidate fixed across all three stages.

```sh
python scripts/security/endurance_progression.py status QUEUE_DIRECTORY
python scripts/security/endurance_progression.py preflight QUEUE_DIRECTORY
python scripts/security/endurance_progression.py bind QUEUE_DIRECTORY --candidate REGISTRATION_JSON
python scripts/security/endurance_progression.py run-sequence QUEUE_DIRECTORY
```

Before launch, the queue requires a selected verified artifact, a terminal state from the held campaign's supervisor, available registered VM inputs and the registered free-space threshold. It checks that the output trial is fresh. Only one stage can run. Each later stage requires the preceding stage's verified pass. The held older campaign is a scheduling prerequisite and retains its own result and binary identity.

The runner uses the existing three-guest KVM/TAP harness under a separate network namespace. Every service runs one paced request stream with an eight-second pause. The frozen verifier requires exact original and rotated message recovery, correct denials, complete raw request records, matching seeds and both exact executables, the full registered duration and a maximum request gap of sixty seconds.

The foreground command remains available for the campaign duration. A Windows child console stays hidden. `state.json` updates the child PID and heartbeat every thirty seconds, and `status` reads it together with the held supervisor. A second coordinator sees the existing stage and refuses duplicate launch. If the chat disconnects while the supervisor process remains alive, the process continues writing state and verification results.

Each stage retains its command, log, raw evidence, exit status and verification result. Failed or interrupted stages stop progression and keep their original directory. A fresh attempt needs a fresh registered queue or stage after reviewing the retained failure. A stale heartbeat with no recorded exit requires process inspection. Reconnecting can verify a completed existing attempt with `verify QUEUE_DIRECTORY --index INDEX` and continue the sequence after its pass. This preserves consumed fixtures and avoids claiming a pass from a disappeared process.

The queue unit checks use synthetic candidate metadata to test scheduling and integrity rules. Actual duration and VM behavior are established by the paced campaigns and their raw-data verifier. Preparing this queue establishes future work and produces no endurance result.
