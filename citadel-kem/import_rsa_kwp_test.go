//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRSAKWPImportIndependentOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("independent OpenSSL is required:", err)
	}
	for _, algorithm := range []string{"xwing", "ml-kem-768", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			dir := t.TempDir()
			file := func(name string) string { return filepath.Join(dir, name) }
			seed := make([]byte, algorithms[algorithm].seedSize)
			rand.Read(seed)
			version, err := importSeedVersion(algorithm, seed)
			if err != nil {
				t.Fatal(err)
			}
			os.WriteFile(file("seed"), seed, 0600)
			os.WriteFile(file("context"), []byte("tenant=one;operation=RSA;expected=none"), 0600)
			if err = importCreateRSAMethod(importRSAKWPSuite, algorithm, version, file("context"), file("private"), file("public")); err != nil {
				t.Fatal(err)
			}
			var job importPublic
			if err = importJSON(file("public"), &job, false); err != nil {
				t.Fatal(err)
			}
			os.WriteFile(file("spki.der"), job.PublicKey, 0600)
			// OpenSSL constructs the ciphertext; Citadel's wrapping function is not used.
			args := []string{"import_oaep_openssl.py", file("public"), file("seed"), file("independent-envelope"), jobFingerprint(t, file("public"))}
			if out, err := exec.Command("python3", args...).CombinedOutput(); err != nil {
				t.Fatalf("independent sender: %s %v", out, err)
			}
			var independent importEnvelope
			if err = importJSON(file("independent-envelope"), &independent, false); err != nil {
				t.Fatal(err)
			}
			ciphertext := independent.Wrapped
			if len(ciphertext) != 384+len(seed)+8 {
				t.Fatal("noncanonical ciphertext")
			}
			envelope := importEnvelope{"citadel-wrapped-seed-v1", job.JobID, ciphertext}
			if err = importWriteJSON(file("envelope"), envelope, 0600); err != nil {
				t.Fatal(err)
			}
			if err = importUnwrap(file("private"), file("envelope"), file("context"), version, file("credential")); err != nil {
				t.Fatal(err)
			}
			loaded, err := load(algorithm, file("credential"), "")
			if err != nil || loaded.id != version {
				t.Fatal("loaded customer identity", err)
			}
			raw, _ := os.ReadFile(file("credential"))
			if !bytes.Equal(raw, append([]byte(seedPrefix(algorithm, "")), seed...)) {
				t.Fatal("customer key changed")
			}
			// Provider wrapping interoperates in the other direction as well.
			if err = importWrap(file("public"), file("seed"), file("provider-envelope"), jobFingerprint(t, file("public"))); err != nil {
				t.Fatal(err)
			}
			var sealed importEnvelope
			importJSON(file("provider-envelope"), &sealed, false)
			var private importPrivate
			importJSON(file("private"), &private, true)
			os.WriteFile(file("pkcs8.der"), private.RSAPKCS8, 0600)
			os.WriteFile(file("provider-ciphertext"), sealed.Wrapped[:384], 0600)
			args = []string{"pkeyutl", "-decrypt", "-keyform", "DER", "-inkey", file("pkcs8.der"), "-in", file("provider-ciphertext"), "-out", file("wrapping-key"), "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256", "-pkeyopt", "rsa_oaep_label:" + hex.EncodeToString(importRSALabel(job))}
			if out, err := exec.Command("openssl", args...).CombinedOutput(); err != nil {
				t.Fatalf("OpenSSL: %s %v", out, err)
			}
			os.WriteFile(file("kwp-material"), sealed.Wrapped[384:], 0600)
			// OpenSSL EVP unwraps KWP directly; no wrapping key is exposed in argv.
			script := "from import_oaep_openssl import openssl_kwp;from pathlib import Path;import sys;Path(sys.argv[3]).write_bytes(openssl_kwp(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]).read_bytes(),False))"
			if out, err := exec.Command("python3", "-c", script, file("wrapping-key"), file("kwp-material"), file("opened")).CombinedOutput(); err != nil {
				t.Fatalf("OpenSSL KWP reverse: %s %v", out, err)
			}
			opened, _ := os.ReadFile(file("opened"))
			if !bytes.Equal(opened, seed) {
				t.Fatal("independent decryption differs")
			}
			// Changes to authenticated public parameters cannot yield a credential.
			for _, change := range []string{"context", "job", "version", "suite", "mixed", "short", "label", "kwp-integrity", "extra", "truncate-kwp", "downgrade"} {
				t.Run(change, func(t *testing.T) {
					altered := private
					altered.Public.Context = bytes.Clone(private.Public.Context)
					wrapped := bytes.Clone(ciphertext)
					switch change {
					case "context":
						altered.Public.Context[0] ^= 1
					case "job":
						altered.Public.JobID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					case "version":
						altered.Public.Version = algorithm + "-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					case "suite":
						altered.Public.Suite = "HPKE-X-Wing-HKDF-SHA256-AES-256-GCM"
					case "mixed":
						altered.Seed = []byte{1}
					case "short":
						wrapped = wrapped[:383]
					case "kwp-integrity":
						wrapped[384] ^= 1
					case "extra":
						wrapped = append(wrapped, make([]byte, 8)...)
					case "truncate-kwp":
						wrapped = wrapped[:len(wrapped)-8]
					case "downgrade":
						altered.Public.Suite = importRSASuite
					case "label":
						wrapped[0] ^= 1
					}
					if result, err := importOpen(altered, wrapped); err == nil {
						clear(result)
						t.Fatal("modified import accepted")
					}
				})
			}
			if err = importUnwrap(file("private"), file("envelope"), file("context"), version, file("credential")); err == nil {
				t.Fatal("existing credential overwritten")
			}
			if err = importWrap(file("public"), file("seed"), file("bad-fingerprint"), hex.EncodeToString(make([]byte, sha256.Size))); err == nil {
				t.Fatal("unapproved descriptor accepted")
			}
			encoded, _ := json.Marshal(job)
			if len(encoded) == 0 {
				t.Fatal("empty descriptor")
			}
		})
	}
}
func TestRSAKWPImportRejectUnsupportedProtection(t *testing.T) {
	for _, profile := range []string{"guarded", "release"} {
		job := importPublic{Algorithm: "xwing", Custody: &importCustody{Profile: profile, WitnessID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
		if importValidateRSA(job) == nil {
			t.Fatal("unsupported custody accepted")
		}
	}
	if importCreateRSAMethod(importRSAKWPSuite, "hqc-1-v5.1", "", "", "", "") == nil {
		t.Fatal("HQC target accepted")
	}
}
