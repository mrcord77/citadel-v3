# Signing budget inventory

`GET /api/v2/kms/keys/{id}/signing-budget` requires the Read scope and access to the key's owning domain. It exposes the metadata count and the independently retained charge as separate values. A restored archive can contain an older metadata count while the retained authority still records the signatures already charged.

The count covers native signatures across all versions of one key. The effective ceiling is the smaller of the applicable current policy ceiling and the retained ceiling. Raising a policy limit cannot reset a retained budget. Remaining reservations use the greater of the observed count and retained charge. A failed operation can consume a reservation, so a charge is not a count of successfully delivered signatures.

`authority.mode` identifies the accounting source. `retained_authority` authenticates the configured checkpoint and journal, `metadata_only` describes an unenrolled file backend, and `not_reported` describes a backend without an inventory implementation. Unknown backends return null effective counts and ceilings. A missing or invalid configured authority returns an error. Reads never create an authority lock, allocate a budget, reconcile history, or reserve a signature.

`stock_application_cap` is null. Citadel does not automatically impose a product quota. `counter_numeric_max` describes the integer representation. Neither value states a cryptographic security limit. The response also reports policy availability. Operators must resolve an unavailable or inapplicable policy before interpreting eligibility. The inventory does not authorize signing or promise an atomic snapshot across separate HTTP requests.

Add `--include-signing-budgets` to `examples/ring_usage_report.py` to include this information for signing keys. The report flags exhausted budgets and differences between metadata and retained charges. If a key's observed count changes between requests, the report asks for a fresh read.

Replay the functional recovery checks after building the API and CLI.

```sh
python3 scripts/security/signing_budget_inventory.py target/debug/citadel-api target/debug/citadel signing-budget.json
```

The replay uses a real native archive taken before signing, exhausts two native signing profiles, relaxes the configured policy, restores the stale archive, and checks the retained ceiling and denied signatures. It also checks Read/domain isolation, repeated nonmutating reads, missing-authority refusal and the explicit metadata-only mode. The receipt records the exercised boundary. Other provider profiles and independent physical-host validation require their own evidence.
