# Destruction deadline and recovery qualification

The production deadline remains at least 86,400 seconds. This rehearsal does not add a production clock override or shorten the minimum.

`destruction_wall_clock.py` creates a disposable production-mode file store and independently retained credential, journal and checkpoint directories. It proves a read-only credential cannot cancel, another current manager can cancel before the deadline, cancellation leaves the version disabled, explicit re-enable recovers the original record, self-approval is refused, and an uncleared retention attestation is refused. A second approved request survives a real process restart before its deadline, and early execution is refused. The sibling version remains readable.

The VM-only phase requires an explicit marker and a prepare-phase/source-disk guard. It advances only the isolated guest's system time past the unchanged deadline while the service is stopped. It checks the target metadata bytes are unchanged across that step. It exercises actual API due-time checks rather than editing request or persisted timestamps. This is **secondary clock evidence**, not a 24-hour elapsed-duration pass. A synthetic stored wrapping reference makes execution fail without destroying material; removing that fault permits explicit execution. The synthetic reference tests the native dependency scan and does not represent a valid leaf-as-parent wrapping hierarchy.

The recovery package retains both supported archive profiles: standalone authority-bound schema 2 and native catalog-attached schema 3. A fresh second guest receives the package disk without the source disk. It restores stale archives, refuses the destroyed historical version, reads the exact sibling plaintext, refuses cancellation/re-enable with current revision, and retries the retained execution result. It also refuses both versions of separately revoked and retired keys, before and after service restart. Standalone restore excludes those whole keys; native restore may retain terminal metadata without permitting secret use.

The first three VM runs found an actual standalone restore defect: its filter excluded the entire key if any historical version had been destroyed. The sibling could not be recovered. The repair applies only independently retained per-version destruction overlays before the existing whole-key filter. The denied version is stripped and disabled; healthy siblings remain exact. Whole-key revocation, destruction, pending revocation and retirement exclusions remain unchanged. The native schema already applied its authority overlays and was not changed by this repair. Failed runs remain in the evidence.

## Real-duration continuation

A separate fixture can be prepared on the actual host:

```sh
python3 scripts/security/destruction_wall_clock.py API CLI prepare NEW_STATE_DIRECTORY
python3 scripts/security/destruction_wall_clock.py API CLI execute STATE_DIRECTORY
```

Preparation sets a real deadline more than 24 hours ahead and stops the service. There is no daemon or hidden background monitor. Before executing, continuation requires the exact prepared binaries, the same Linux boot ID, the wall-clock deadline to have arrived, and at least the declared interval to have elapsed on that boot's monotonic clock. An early attempt does not start the service or execute destruction. A reboot produces inconclusive clock continuity and requires a new real-duration fixture or a separately reviewed external time record. Do not change the system clock. Keeping Ubuntu running preserves this continuation test; it does not require the disposable API service to stay online.

The local receipt records the real fixture and resume command. Its result stays **pending** until the interval actually elapses. Actual-host continuation restores both archive types in separate clean directories on the same host. The separate VM experiment supplies the detached-source/fresh-guest evidence. Neither establishes a second physical machine or an independently trusted time source.
