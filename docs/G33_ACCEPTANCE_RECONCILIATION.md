# G33 acceptance reconciliation

The original normative register's G33 row says:

| Field | Original value |
| --- | --- |
| Stage | 1 |
| Capability | External connection management/health |
| Phase | A7 |
| Minimum acceptance | Authenticated verify and no fallback |

The original PARITY_REGISTER.csv and retained plan copy are identical, SHA256 `9d1404742899330368c4b102475f95fa153668a809c28c34bcc668c88dfbefef`. The accompanying ENGINEERING_SPEC states that this register is normative for feature coverage. Its section 4.1 calls external connection create/get/list/verify **proposed operations**; it does not make a full connection registry a prerequisite for G33's stated minimum. WORK_PACKAGES A7 requires no silent fallback, demonstrated non-exportability at the labeled lab/hardware scope and denial on provider errors.

## Selected local result

The stated G33 minimum is met for the selected, explicitly labeled OpenBao external-software lab profile. The existing operator configuration, helper probe and global-administrator-only native verifier supply the feasible operator-facing operation. No new CRUD subsystem or active-key replacement path is required to close that local minimum.

Measured evidence includes:

- A current global administrator verified the configured endpoint/key identity over authenticated TLS. Ordinary readers and domain-scoped administrators were refused. Unknown endpoint overrides were rejected.
- The remote key references and versions, checked policy and cryptographic continuity are pinned. Every native external wrap/unwrap/MAC request supplies its captured identity before any remote cryptographic request.
- External outage denied native access and reported unavailable readiness; the original encrypted message recovered when the retained provider returned. Token replacement preserved the enrolled identity.
- A replacement provider using the same endpoint, certificate, key names and version numbers was rejected. The strengthened native control also required the actual custody startup diagnostic, four unchanged key metadata hashes, and successful original-provider startup followed by exact recovery of the original ciphertext.
- Default software operation and the existing PKCS11 lab profile retained separate functional regression evidence.

The original feature evidence is the a48a91e candidate, raw archive `Citadel_G32_G33_External_20261210_a48a91e.zip`, SHA256 `f69ae2974ad0a114896c208978b293813a983d4833daad5177e41a81eb435ccf`. The independently replayed combined control reports source `f2cc004`, harness `beedc99`, held API SHA256 `ffe2b6ed89714d9d65e0825f175559a30099fe137ae0092ffe10c6678e045c2d`, and PASS in `substitution-qualification.json`. Its raw `Citadel-native-provider-substitution.zip` SHA256 is `73c1c6231eb4596fd4773d7daef388de3f2c2bb23db3d0043c3cc02c523fc4b6`.

At this documentation branch's efbc21f baseline, the external verifier, profile selector, scope/global-admin guards, provider transport and device operation boundary are unchanged from f2cc004. Subsequent changes in the aggregate main/keystore files concern assertion signing/version selection, not these connection operations. This is a source-path comparison, not a claim that the entire newer executable was rerun by this documentation-only change.

## What remains a broader roadmap

Connection registry CRUD, multiple managed connections, active-key/provider migration, provider-backed destruction acknowledgment, operational scaling, physical hardware/site qualification, negotiated post-quantum external TLS and independent human/security review retain their own scope. They are not silently implemented by a verifier, and their absence must not be presented as failure of G33's narrower original local minimum. Future management work must preserve the enrolled identity and cannot relabel metadata to replace an active wrapping key.

This reconciliation changes the tracker classification, not cryptographic behavior. It neither rewrites the original register nor declares full Google KMS parity or production readiness.