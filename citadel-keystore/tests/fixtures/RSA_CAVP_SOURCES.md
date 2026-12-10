# Public RSA signing fixtures

The JSON fixture contains the ten SHA-256, 3072-bit cases from each of NIST CAVS 11.4 `SigGen15_186-3.txt` and `SigGenPSS_186-3.txt`. These are public disposable test keys. The PKCS#8 encoding was produced using Python cryptography's RSA number and prime-recovery APIs from the published n, e and d values. The published message and signature bytes are retained exactly.

NIST publishes the archive at https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip . The download returned HTTP 403 in this environment. The identical-format text files were fetched from the coruus/nist-testvectors mirror under `csrc.nist.gov/groups/STM/cavp/documents/dss/186-3rsatestvectors/` and their raw SHA-256 values were retained.

- SigGen15_186-3.txt SHA-256 a86f8e50725124966f94a55fec665663de2af48fbc6886602fae4126956e905d
- SigGenPSS_186-3.txt SHA-256 55d67ce12f9bd7fa4044c10beea15ccf786d6eb2da3371404281b80db068f924

The PKCS#1 v1.5 signatures must equal the published bytes. PSS uses fresh randomness. The produced PSS signatures and the original published PSS signatures are independently verified against their messages and public keys using OpenSSL, with a 32-byte salt and MGF1-SHA256. Published vectors support informal implementation checks. They confer no CAVP validation or FIPS certification.
