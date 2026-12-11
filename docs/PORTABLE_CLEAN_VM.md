# Portable Ubuntu clean-VM inputs

`build_ubuntu_vm_inputs.py` assembles the existing clean-restore input layout from installed distribution packages. It reads no home directories, private keys or application data. Run it with distribution `/usr/bin/python3` after installing the prerequisites used by `.github/workflows/portable-location-vm.yml`.

```sh
sudo /usr/bin/python3 scripts/security/build_ubuntu_vm_inputs.py NEW_INPUTS
CITADEL_VM_LOCATION_CHECKPOINT=1 CITADEL_VM_ACCEL=tcg \
CITADEL_VM_TIMEOUT_SECONDS=900 bash scripts/security/clean_restore_vm.sh \
  NEW_INPUTS API CLI NEW_RESULTS
```

The builder selects an installed generic kernel, follows `modprobe --show-depends` for virtio PCI/block and ext4, decompresses modules, and loads them in dependency order. It includes the distribution Python standard library and extension-library dependencies, static BusyBox, QEMU and BIOS data. `manifest.json` records package versions, kernel release, module order and input hashes. It supplies `virtio_blk.ko` when that driver is a module. A distribution kernel with a built-in block driver uses an explicit generated module loader instead. A generated optional loader brings in all required modules; older input bundles keep their original single-module behavior. A separately configurable300..1800-second guest deadline preserves the original300-second default.

The focused workflow builds using the Rust runner cache, uses KVM if the runner can create a KVM VM and otherwise explicitly selects TCG. QEMU networking is disabled; only guest loopback exists. Prepare and restore use distinct guest boot IDs. The restore guest receives only the retained package disk, mounted read-only, with the original source disk detached. The first profile is logical-location checkpoint recovery; its original message, revoked credential denial, stale-policy refusal and source-detached restore are checked by the existing functional harness. These are VMs on one physical runner, not an independent-machine or hardware-residency claim.

Only `portable_vm_public.py`'s allowlisted outcome is uploaded. It requires both successful guest exits, distinct boots, a source-detached functional restore, exact original message and revoked-credential denial. It publishes package versions, hashes, boot IDs, counts and explicit pass/fail booleans. Raw disks, initrds, overlays, environment variables, serial output, fixture archives and credentials stay private to the disposable runner and are not artifacts. A build or control failure yields a public FAILED receipt and a failed workflow; no missing run is inferred to pass.

The original local base-input contract is retained. This infrastructure topic has its own path-triggered workflow; general CI remains unchanged. Runtime results must be recorded from the actual workflow, not inferred from source/static checks.

## Recorded qualification

GitHub run [48734797200](https://github.com/mrcord77/citadel-v3/actions/runs/48734797200), source "87088fa", passed with Ubuntu kernel "6.8.0-155-generic", Python "3.12.3" and actual TCG acceleration. Prepare and restore had distinct guest boot IDs and zero exit codes. The logical-location checkpoint receipt recorded 28 source HTTP checks, five denial controls and two startup controls; the detached restore recorded four HTTP checks, exact original plaintext and continued revoked-credential denial. Both package/source disks remained isolated according to the existing harness. No private fixture material was uploaded.

The initial run48734264591 failed before boot because the builder incorrectly required a module for a driver built into that distribution kernel. That failed receipt is retained. The corrected version accepts a real explicit loader for built-in-driver kernels and preserves the old single-module bundle path. This qualification covers the named installed Ubuntu kernel with these drivers built in. The loadable-module dependency planner has fast positive/negative controls; a different future kernel/module combination still needs its own actual boot check.

A collector-only follow-up hashes raw serial/environment bytes rather than newline-normalized text and exports only fixed diagnostic labels and source file/line positions. Four fast controls cover dependency order, prohibited module sources/commands, private-marker exclusion, raw hashes, missing outcomes and same-boot rejection. This follow-up does not change the executables or guest operations measured by the recorded VM run.
