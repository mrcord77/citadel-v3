# Reconcile declared native and provider inventory

`examples/operator_inventory.py` combines the authenticated public inventory of native archives with the existing provider dependency scanner. It reports the exact wrapping versions retained in the current frozen native snapshot, declared older native snapshots, and prepared or completed native import jobs. Live KEK rows retain their X-Wing and HQC provider pins.

Prepare an independent public wrapping export while the source store is fenced and idle, using the existing `examples/export_wrapping_inventory.py` procedure. Create a native recovery snapshot during the same idle interval. Declare that snapshot as `current_native`, bind it to the wrapping export by checksum, and explicitly list retained native archives. An example manifest follows.

```json
{
  "format": "citadel-operator-inventory-v1",
  "current_native": {
    "path": "current.ctdlbak",
    "sha256": "<archive SHA-256>",
    "wrapping_inventory": {"path": "wrapping.json", "sha256": "<export SHA-256>"}
  },
  "retained_native": [
    {"path": "retained.ctdlbak", "sha256": "<archive SHA-256>"}
  ]
}
```

Paths resolve relative to the manifest. An empty retained list declares only the current snapshot for this inspection. The report always states `coverage=declared-inputs-only`, `external_copies=not-enumerated` and `retirement_decision=not-assessed`. It measures a frozen snapshot. Its checks cannot establish that an operator enumerated every external copy or that a running store has stayed unchanged.

Optionally add `provider_catalog` with `path`, `sha256` and `application`. This names an existing `citadel-provider-inventory-v1` catalog and selects its application whose current wrapping export must match the authenticated current native snapshot. The existing scanner also checks the catalog's record stores, retained stores, cold key archives, writer bindings and public provider pins. Its normal trusted HTTPS API verifier remains required for cryptographic record and cold-archive checks. The existing provider scanner and its callers keep their interfaces. Optional record verification calls its existing authenticated decrypt routes and can produce the service's normal audit and accounting effects. Native archive inspection itself reads the supplied snapshots.

Run with the custody key configured through the CLI's existing environment interface.

```sh
python3 examples/operator_inventory.py inventory.json LOGICAL_KEY PROVIDER_VERSION --cli /trusted/bin/citadel
```

Exit 1 reports dependencies. Exit 0 reports that the declared inputs contained no matching references. Exit 2 reports incomplete inspection. None grants retirement permission or calls a disable operation. Missing archives, checksum changes, wrong master keys, unsupported wrapping modes, inconsistent current exports and unaccounted import parent versions produce incomplete inspection. Device and plaintext archive wrapping need a dedicated adapter.

The tool accepts a manifest up to 1 MiB, one current and at most 255 retained snapshots, and public wrapping inventories up to 16 MiB. Native archives are streamed for hashing. The trusted CLI authenticates each archive and returns public metadata. Its diagnostics are withheld from the report, and the report accepts only the expected public fields. Keep the CLI and its dependencies qualified for the archive sizes used in deployment.

Replay `scripts/security/operator_inventory.py API CLI RECEIPT`. It creates real native archives before and after normal parent migration, prepares and completes native import jobs, and verifies retained parent references. Controls cover mismatched exports, missing retained archives, wrong master, checksums, unchanged input archives and private-key exclusion. The provider catalog reconciliation control uses an empty record store, so it exercises catalog consistency while existing provider integration campaigns remain responsible for record cryptography.
