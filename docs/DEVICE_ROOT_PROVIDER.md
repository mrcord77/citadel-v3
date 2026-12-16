# PKCS#11 root custody

The Linux `device-root` profile asks a PKCS#11 token to encrypt and decrypt upper-hierarchy secrets. Its AES-256 wrapping key and a separate credential HMAC key are generated inside the token as sensitive, nonextractable private token objects. The service receives operation results and unwrapped hierarchy secrets in memory. The provider validates both objects on each process invocation. It reports the module's actual hardware-slot flag. SoftHSM reports software emulation.

## Client compatibility

Citadel uses a vendor module as a PKCS#11 client for root custody. Applications reach Citadel through its service API. Its C library exposes the Citadel envelope API. OpenSC loaded the SoftHSM module and reported Cryptoki 2.40. On the Citadel FFI build from `fdd6a62`, OpenSC refused the library and inspection found none of the three standard function-list or interface discovery entry points. A separate [experimental Linux module](PKCS11_COMPATIBILITY_PLAN.md) supports selected client operations in a local lab.

## Prepare the provider

Install the system Python PyKCS11 package and the selected vendor's PKCS#11 module. The local emulator rehearsal uses Ubuntu packages `python3-pykcs11`, `softhsm2` and `opensc`. Keep the helper, module and their parent paths under the service owner's or root's control. Use canonical absolute paths. Configuration and PIN files require service ownership, one hard link and mode 0600. Private parent directories should be mode 0700. Preserve a trusted checksum for the selected module.

For SoftHSM, configure a private token directory through an operator-controlled `SOFTHSM2_CONF`. Initialize a new token with `softhsm2-util --init-token --free --label Citadel-A2`, entering its administrative and user PINs interactively. Use `softhsm2-util --show-slots` to record the resulting serial. Store the user PIN in an owner-only file using secure input. A physical device uses its vendor's provisioning and recovery procedures.

Create the following owner-only JSON configuration, substituting the canonical module path, its SHA-256 and the actual initialized token serial. The AES and HMAC object IDs must be distinct hexadecimal byte strings. Use a new pair for a new custody authority.

```json
{
  "module": "/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
  "module_sha256": "SHA256_OF_SELECTED_MODULE",
  "token_serial": "SERIAL_FROM_INITIALIZED_TOKEN",
  "wrap_key_id": "c101",
  "mac_key_id": "c102",
  "pin_file": "/var/lib/citadel-device/user.pin"
}
```

Create the two cryptographic keys, then probe their policy and identity.

```sh
printf '%s\n' '{"operation":"init"}' | /usr/bin/python3 /opt/citadel/scripts/device_root_provider.py /var/lib/citadel-device/config.json
printf '%s\n' '{"operation":"probe"}' | /usr/bin/python3 /opt/citadel/scripts/device_root_provider.py /var/lib/citadel-device/config.json
```

Initialization refuses preexisting configured object IDs. If initialization is interrupted after creating one object, inspect the token and finish provisioning through its administration procedure. Preserve existing keys and their recovery policy. The probe rejects missing or duplicate IDs, incorrect key types or lengths, extractability, weak usage permissions and modified object policies. The AES object permits encryption and decryption. The separate HMAC object permits signing. Both deny key wrapping, key unwrapping, derivation, copying and attribute modification.

## Start a fresh device deployment

Configure the API using canonical private paths and a persistent replay store.

```sh
export CITADEL_PROFILE=device-root
export CITADEL_ENV=production
export CITADEL_DATA_DIR=/var/lib/citadel-device/data
export CITADEL_DEVICE_HELPER=/opt/citadel/scripts/device_root_provider.py
export CITADEL_DEVICE_CONFIG=/var/lib/citadel-device/config.json
export CITADEL_REPLAY_STORE=file
```

This profile requires a Linux build outside the optional FIPS feature configuration. The service persists the cryptographic identity in `.device-root-v1` before enrolling keys. Retain this marker with the store. The identity includes the token serial, both object IDs and fixed cryptographic check values from the actual keys. Recreating keys under the same serial and IDs changes the identity. Each wrapping, unwrapping and credential MAC operation returns this identity for the Rust caller to verify. Key IDs, versions and the identity are authenticated when wrapping hierarchy secrets.

Use `hash-apikey --stdin` under the device profile to produce the bootstrap verifier from one token on private standard input. Bootstrap uses `CITADEL_API_KEY_HASH` produced by the same device HMAC operation over the bootstrap token. The request is `{"operation":"mac","message_hex":"HEX_UTF8_TOKEN"}` and the response contains `mac_hex` and `identity`. Supply tokens over private input or an owner-only temporary file, and capture only the resulting verifier in the bootstrap environment. Keep plaintext tokens out of command arguments and logs. The existing API credential provisioning then works under this verifier. The hardware policy and enrollment configuration must be protected together.

A file-backed `CITADEL_MASTER_KEY` or `CITADEL_ROOT_KEY_FILE`, plaintext-key settings and the direct plaintext bootstrap environment conflict with the device profile. A device-enrolled store requires its original profile and token identity on subsequent startup. Existing file-backed stores need a separately qualified conversion before enrollment. The current offline file-master rotation rejects device-wrapped inventories.

When a trusted vendor module receives a security update or moves to another path, update the pinned module path and digest using the deployment's configuration process. The durable token identity excludes module path and digest, preserving existing ciphertext with the same token and key objects. The helper still verifies module code and permissions on every invocation. Replacing the token or its keys requires an explicit migration and recovery procedure.

## Operation protocol

The helper accepts exactly one JSON object on standard input and returns one JSON object on standard output. The only command argument is the private configuration path. Requests are bounded and fields are exact.

| Operation | Required request fields | Response |
| --- | --- | --- |
| `init`, `probe` | `operation` | `provider`, `identity`, `hardware_backed`, `non_exportable` |
| `wrap` | `operation`, `key_id`, positive `version`, `plaintext_hex` | `ciphertext_hex`, `identity` |
| `unwrap` | `operation`, `key_id`, positive `version`, `ciphertext_hex` | `plaintext_hex`, `identity` |
| `mac` | `operation`, `message_hex` | `mac_hex`, `identity` |

AES-GCM uses a device-generated 12-byte nonce and 128-bit tag. Its authenticated data includes a domain separator, durable provider identity, key ID and version. The stored packet is the nonce followed by ciphertext and tag. The all-zero nonce is reserved for a fixed, constant internal identity-check plaintext and authenticated data. Production wraps exclude that nonce. The credential HMAC input and identity HMAC input use distinct domains.

Operation failure exits nonzero with a generic diagnostic and no response bytes. An unavailable token, invalid PIN, module checksum mismatch or changed object policy prevents successful operations. The profile exposes this failure through service authorization and decrypt denial. A custody emulator exercises this behavior through PKCS#11. Physical devices require their own module compatibility, recovery and availability qualification.

## Local replay

Run the actual helper and negative controls against a new disposable token store on a filesystem supporting Linux ownership and permissions.

```sh
/usr/bin/python3 scripts/security/device_provider_trial.py --helper scripts/device_root_provider.py --work-dir /private/new-provider-trial
```

The trial verifies exact secret recovery, randomized encryption, key-ID/version/tag rejection, credential HMAC consistency across sessions, module relocation, module and token substitution refusal, private-file permissions, independent export-policy queries, forbidden attribute and signing operations, same-ID key replacement and token unavailability. Its token and PIN are synthetic. Retain only the result JSON and public module/helper hashes when sharing evidence. Fresh guest functional tests use `scripts/security/device_root_vm.sh` and verify real authorized messages around restart and device loss.

The separate `external-root` profile now supports an authenticated OpenBao Transit software service through the same operation-based boundary. It does not replace `device-root` or make that profile accept another protocol. See [external software custody](EXTERNAL_KMS_PROVIDER.md) for its supported operations, pinned identity, software-protection reporting and qualification limits.