# Public RSA signing fixtures

The JSON fixture contains the ten SHA-256, 3072-bit cases from each of NIST CAVS 11.4 `SigGen15_186-3.txt` and `SigGenPSS_186-3.txt`. These are public disposable test keys. The PKCS#8 encoding was produced using Python cryptography's RSA number and prime-recovery APIs from the published n, e and d values. The published message and signature bytes are retained exactly.

NIST publishes the archive at https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip . The first download attempt returned HTTP 403. The text files were initially fetched from the coruus/nist-testvectors mirror under `csrc.nist.gov/groups/STM/cavp/documents/dss/186-3rsatestvectors/` and their raw SHA-256 values were retained. A later direct download from NIST succeeded. Its complete text files differ from the mirror. An independent comparison matched all twenty extracted fixture tuples against the original archive, including n, e, d, message, signature and the PSS salt length.

- SigGen15_186-3.txt SHA-256 a86f8e50725124966f94a55fec665663de2af48fbc6886602fae4126956e905d
- SigGenPSS_186-3.txt SHA-256 55d67ce12f9bd7fa4044c10beea15ccf786d6eb2da3371404281b80db068f924

The original NIST archive has SHA-256 `8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c`. Its SigGen15 file has SHA-256 `19c49b8fc7102cc12476e215854cd228f1f8c0d316f0ea2df6c183f167e9724a`. Its SigGenPSS file has SHA-256 `46de7f2fccb5f89516e64b5bdb1c4fd456a09c9cc680dd64e0756e62ff5000ec`. The evidence bundle retains the original archive and comparison receipts.

The PKCS#1 v1.5 signatures must equal the published bytes. PSS uses fresh randomness. The produced PSS signatures and the original published PSS signatures are independently verified against their messages and public keys using OpenSSL, with a 32-byte salt and MGF1-SHA256. Published vectors support informal implementation checks. They confer no CAVP validation or FIPS certification.
