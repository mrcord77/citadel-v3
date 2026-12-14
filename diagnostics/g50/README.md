# Frozen G50 contract diagnostic

This branch reuses the selected d09b748 signed software-patched artifact. It builds no executable and changes no Rust source, dependency lock or API schema. The archive and both executed binaries have independently pinned SHA-256 values.

The workflow first reruns the original unmodified 62-operation observer and its original 61-positive gate. It then observes the 78 operations from the completed current warning log. The current gate requires 77 successful configured native operations, zero positive request/response schema discrepancies and the expected unconfigured external health refusal. The existing lifecycle, signing, AES, MAC, RSA, record, version, signing-budget and location fixtures retain their semantic assertions. A public customer AES fixture additionally checks import, exact original invoice recovery, cancellation, restart and rejected post-cancellation submission.

The current observer derives from the frozen observer and adds the current warning inventory and four fixture suites. It retains per-operation statuses, sanitized JSON messages, raw message digests and schema-error locations. Credential, private-key and assertion values are redacted. Original fixture failures and negative responses remain visible. Private console logs and temporary keystore material stay outside the uploaded results.

The ordinary CI push trigger is excluded only on this diagnostic branch to avoid duplicate builds. The diagnostic workflow downloads the already qualified artifact and runs the real fixtures remotely. The branch is separate from the frozen candidate and is intended for test evidence.
