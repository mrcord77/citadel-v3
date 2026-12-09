//go:build linux

package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func jobFingerprint(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func importFixture(t *testing.T, algorithm string) (string, string, string, string, string, string) {
	t.Helper()
	dir := t.TempDir()
	context := filepath.Join(dir, "context")
	seedPath := filepath.Join(dir, "seed")
	private := filepath.Join(dir, "private")
	public := filepath.Join(dir, "public")
	seed := make([]byte, algorithms[algorithm].seedSize)
	rand.Read(seed)
	if err := os.WriteFile(context, []byte("tenant=one;operation=import-001;expected=none"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedPath, seed, 0600); err != nil {
		t.Fatal(err)
	}
	version, err := importSeedVersion(algorithm, seed)
	if err != nil {
		t.Fatal(err)
	}
	if err = importCreate(algorithm, version, context, private, public); err != nil {
		t.Fatal(err)
	}
	return dir, context, seedPath, private, public, version
}

func TestImportedSeedHPKERoundTrip(t *testing.T) {
	for _, algorithm := range []string{"xwing", "ml-kem-768", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			dir, context, seedPath, private, public, version := importFixture(t, algorithm)
			envelope := filepath.Join(dir, "wrapped")
			credential := filepath.Join(dir, "credential")
			if err := importWrap(public, seedPath, envelope, jobFingerprint(t, public)); err != nil {
				t.Fatal(err)
			}
			if err := importUnwrap(private, envelope, context, version, credential); err != nil {
				t.Fatal(err)
			}
			loaded, err := load(algorithm, credential, "")
			if err != nil || loaded.id != version {
				t.Fatalf("imported identity %v", err)
			}
			seed, _ := os.ReadFile(seedPath)
			raw, _ := os.ReadFile(credential)
			if !bytes.Equal(raw, append([]byte(seedPrefix(algorithm, "")), seed...)) {
				t.Fatal("seed changed")
			}
			if info, _ := os.Stat(credential); info.Mode().Perm() != 0400 {
				t.Fatal("credential permissions")
			}
			if err := importUnwrap(private, envelope, context, version, credential); err == nil {
				t.Fatal("overwrite succeeded")
			}
			still, _ := os.ReadFile(credential)
			if !bytes.Equal(raw, still) {
				t.Fatal("retry changed output")
			}
		})
	}
}

func TestImportedCustodyCredentials(t *testing.T) {
	for algorithm := range algorithms {
		if _, err := importTransportFor(algorithm); err != nil {
			continue
		}
		for _, profile := range []string{"guarded", "release"} {
			t.Run(algorithm+"/"+profile, func(t *testing.T) {
				dir, context, seedPath, _, _, version := importFixture(t, algorithm)
				witness := filepath.Join(dir, "witness")
				if err := os.Mkdir(witness, 0700); err != nil {
					t.Fatal(err)
				}
				if err := initWitness(witness); err != nil {
					t.Fatal(err)
				}
				private, public := filepath.Join(dir, "bound-private"), filepath.Join(dir, "bound-public")
				if err := run([]string{"import-job-create-" + profile, algorithm, version, context, private, public, witness}); err != nil {
					t.Fatal(err)
				}
				envelope, credential := filepath.Join(dir, "wrapped"), filepath.Join(dir, "credential")
				if err := importWrap(public, seedPath, envelope, jobFingerprint(t, public)); err != nil {
					t.Fatal(err)
				}
				if err := importUnwrap(private, envelope, context, version, credential); err == nil {
					t.Fatal("single-authority command accepted bound import")
				}
				otherProfile := "guarded"
				if profile == "guarded" {
					otherProfile = "release"
				}
				if err := run([]string{"import-unwrap-" + otherProfile, private, envelope, context, version, credential, witness}); err == nil {
					t.Fatal("different custody mode accepted")
				}
				otherWitness := filepath.Join(dir, "other-witness")
				os.Mkdir(otherWitness, 0700)
				initWitness(otherWitness)
				if err := run([]string{"import-unwrap-" + profile, private, envelope, context, version, credential, otherWitness}); err == nil {
					t.Fatal("different witness accepted")
				}
				if _, err := os.Stat(credential); !os.IsNotExist(err) {
					t.Fatal("failed unwrap published credential")
				}
				if err := run([]string{"import-unwrap-" + profile, private, envelope, context, version, credential, witness}); err != nil {
					t.Fatal(err)
				}
				id, _ := readWitness(witness)
				binding := id
				if profile == "release" {
					binding = "release-v1:" + id
				}
				loaded, err := load(algorithm, credential, binding)
				if err != nil || loaded.id != version {
					t.Fatalf("bound key identity changed: %v", err)
				}
				seed, _ := os.ReadFile(seedPath)
				actual, _ := os.ReadFile(credential)
				if !bytes.Equal(actual, append([]byte(seedPrefix(algorithm, binding)), seed...)) {
					t.Fatal("import changed customer key bytes")
				}
				if _, err := load(algorithm, credential, ""); err == nil {
					t.Fatal("bound credential accepted as single-authority key")
				}
			})
		}
	}
}

func TestImportCustodyAuthenticatedByEnvelope(t *testing.T) {
	dir, context, seed, private, public, version := importFixture(t, "xwing")
	var secret importPrivate
	if err := importJSON(private, &secret, true); err != nil {
		t.Fatal(err)
	}
	secret.Public.Custody = &importCustody{"guarded", strings.Repeat("1", 64)}
	boundPrivate, boundPublic := filepath.Join(dir, "bound-private"), filepath.Join(dir, "bound-public")
	importWriteJSON(boundPrivate, secret, 0400)
	importWriteJSON(boundPublic, secret.Public, 0644)
	envelope := filepath.Join(dir, "wrapped")
	if err := importWrap(boundPublic, seed, envelope, jobFingerprint(t, boundPublic)); err != nil {
		t.Fatal(err)
	}
	// Alter both local metadata and expected profile. HPKE must still reject
	// the packet sealed for the original custody policy.
	secret.Public.Custody.Profile = "release"
	tampered := filepath.Join(dir, "tampered-private")
	importWriteJSON(tampered, secret, 0400)
	output := filepath.Join(dir, "credential")
	if err := importUnwrapWithCustody(tampered, envelope, context, version, output, secret.Public.Custody); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("custody edit bypassed HPKE authentication: %v", err)
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("tampered policy created credential")
	}
	// Historical descriptors omit custody completely so their context stays stable.
	raw, _ := os.ReadFile(public)
	if bytes.Contains(raw, []byte("custody")) {
		t.Fatal("legacy job encoding changed")
	}
}

func TestImportBindingAndCorruption(t *testing.T) {
	dir, context, seedPath, private, public, version := importFixture(t, "ml-kem-768")
	envelope := filepath.Join(dir, "wrapped")
	if err := importWrap(public, seedPath, envelope, jobFingerprint(t, public)); err != nil {
		t.Fatal(err)
	}
	var wrapped importEnvelope
	if err := importJSON(envelope, &wrapped, false); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		modify func(importEnvelope) importEnvelope
	}{
		{"ciphertext", func(e importEnvelope) importEnvelope {
			e.Wrapped = bytes.Clone(e.Wrapped)
			e.Wrapped[len(e.Wrapped)-1] ^= 1
			return e
		}},
		{"job", func(e importEnvelope) importEnvelope { e.JobID = "another"; return e }},
		{"truncated", func(e importEnvelope) importEnvelope { e.Wrapped = e.Wrapped[:len(e.Wrapped)-1]; return e }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			data, _ := json.Marshal(test.modify(wrapped))
			input := filepath.Join(dir, test.name)
			os.WriteFile(input, data, 0600)
			output := filepath.Join(dir, test.name+".credential")
			if err := importUnwrap(private, input, context, version, output); err == nil {
				t.Fatal("bad envelope accepted")
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("bad envelope created credential")
			}
		})
	}
	other := filepath.Join(dir, "other-context")
	os.WriteFile(other, []byte("tenant=two"), 0600)
	if err := importUnwrap(private, envelope, other, version, filepath.Join(dir, "wrong-target")); err == nil {
		t.Fatal("context change accepted")
	}
	_, _, _, otherPrivate, _, _ := importFixture(t, "ml-kem-768")
	if err := importUnwrap(otherPrivate, envelope, context, version, filepath.Join(dir, "wrong-job")); err == nil {
		t.Fatal("cross job accepted")
	}
}

func TestImportIndependentHPKEWrapping(t *testing.T) {
	// Direct standard-library HPKE senders bypass the import-wrap command.
	for _, algorithm := range []string{"xwing", "ml-kem-768", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			dir, context, seedPath, private, public, version := importFixture(t, algorithm)
			var job importPublic
			if err := importJSON(public, &job, false); err != nil {
				t.Fatal(err)
			}
			var kem hpke.KEM
			var encapsulationSize int
			switch algorithm {
			case "xwing":
				kem = hpke.MLKEM768X25519()
				encapsulationSize = 1120
			case "ml-kem-768":
				kem = hpke.MLKEM768()
				encapsulationSize = 1088
			case "ml-kem-1024":
				kem = hpke.MLKEM1024()
				encapsulationSize = 1568
			}
			key, err := kem.NewPublicKey(job.PublicKey)
			if err != nil {
				t.Fatal(err)
			}
			seed, _ := os.ReadFile(seedPath)
			ct, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(job), seed)
			if err != nil {
				t.Fatal(err)
			}
			if len(ct) != encapsulationSize+len(seed)+16 {
				t.Fatal("wrong transport size")
			}
			envelope := filepath.Join(dir, "external")
			if err = importWriteJSON(envelope, importEnvelope{"citadel-wrapped-seed-v1", job.JobID, ct}, 0600); err != nil {
				t.Fatal(err)
			}
			if err = importUnwrap(private, envelope, context, version, filepath.Join(dir, "credential")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestImportRejectsWrongSeedAndPrivateFiles(t *testing.T) {
	dir, _, seedPath, _, public, _ := importFixture(t, "xwing")
	seed, _ := os.ReadFile(seedPath)
	seed[0] ^= 1
	os.WriteFile(seedPath, seed, 0600)
	if err := importWrap(public, seedPath, filepath.Join(dir, "wrong"), jobFingerprint(t, public)); err == nil {
		t.Fatal("wrong customer identity accepted")
	}
	os.Chmod(seedPath, 0644)
	if err := importWrap(public, seedPath, filepath.Join(dir, "public-secret"), jobFingerprint(t, public)); err == nil {
		t.Fatal("public secret accepted")
	}
	link := filepath.Join(dir, "link")
	os.Symlink(seedPath, link)
	if _, err := importRead(link, 64, true); err == nil {
		t.Fatal("symlink secret accepted")
	}
}

func TestImportRejectsUnapprovedJob(t *testing.T) {
	dir, _, seed, _, public, _ := importFixture(t, "ml-kem-768")
	output := filepath.Join(dir, "rejected-envelope")
	if err := importWrap(public, seed, output, strings.Repeat("0", 64)); err == nil {
		t.Fatal("unapproved descriptor accepted")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("unapproved descriptor produced output")
	}
}

func TestImportedSeedsMatchStandardPublicIdentities(t *testing.T) {
	for _, algorithm := range []string{"xwing", "ml-kem-768", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			seed := make([]byte, algorithms[algorithm].seedSize)
			rand.Read(seed)
			var scheme hpke.KEM
			switch algorithm {
			case "xwing":
				scheme = hpke.MLKEM768X25519()
			case "ml-kem-768":
				scheme = hpke.MLKEM768()
			case "ml-kem-1024":
				scheme = hpke.MLKEM1024()
			}
			key, err := scheme.NewPrivateKey(seed)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(key.PublicKey().Bytes())
			expected := algorithm + "-" + hex.EncodeToString(digest[:])
			actual, err := importSeedVersion(algorithm, seed)
			if err != nil || actual != expected {
				t.Fatal("CIRCL and Go standard library seed identities differ")
			}
		})
	}
}

func TestImportRejectsTransportDowngrade(t *testing.T) {
	for _, algorithm := range []string{"xwing", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			dir, context, seed, private, public, version := importFixture(t, algorithm)
			var job importPublic
			if err := importJSON(public, &job, false); err != nil {
				t.Fatal(err)
			}
			job.Suite = "HPKE-ML-KEM-768-HKDF-SHA256-AES-256-GCM"
			lower, _ := hpke.MLKEM768().GenerateKey()
			job.PublicKey = lower.PublicKey().Bytes()
			downgraded := filepath.Join(dir, "downgraded")
			if err := importWriteJSON(downgraded, job, 0644); err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, "packet")
			if err := importWrap(downgraded, seed, out, jobFingerprint(t, downgraded)); err == nil {
				t.Fatal("approved packet accepted mismatched suite")
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatal("downgrade wrote envelope")
			}
			var secret importPrivate
			if err := importJSON(private, &secret, true); err != nil {
				t.Fatal(err)
			}
			secret.Public.Suite = job.Suite
			validEnvelope := filepath.Join(dir, "valid-envelope")
			if err := importWrap(public, seed, validEnvelope, jobFingerprint(t, public)); err != nil {
				t.Fatal(err)
			}
			lowerPrivate := filepath.Join(dir, "wrong-private-suite")
			if err := importWriteJSON(lowerPrivate, secret, 0400); err != nil {
				t.Fatal(err)
			}
			if err := importUnwrap(lowerPrivate, validEnvelope, context, version, filepath.Join(dir, "credential")); err == nil || !strings.Contains(err.Error(), "format or suite") {
				t.Fatalf("mismatched recipient suite did not fail suite validation: %v", err)
			}
		})
	}
}

func TestImportTransportTamperRejected(t *testing.T) {
	for _, algorithm := range []string{"xwing", "ml-kem-768", "ml-kem-1024"} {
		t.Run(algorithm, func(t *testing.T) {
			dir, context, seed, private, public, version := importFixture(t, algorithm)
			envelope := filepath.Join(dir, "wrapped")
			if err := importWrap(public, seed, envelope, jobFingerprint(t, public)); err != nil {
				t.Fatal(err)
			}
			var packet importEnvelope
			if err := importJSON(envelope, &packet, false); err != nil {
				t.Fatal(err)
			}
			packet.Wrapped[0] ^= 1
			tampered := filepath.Join(dir, "tampered")
			if err := importWriteJSON(tampered, packet, 0600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(dir, "credential")
			if err := importUnwrap(private, tampered, context, version, output); err == nil {
				t.Fatal("tampered transport accepted")
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("tampered transport created credential")
			}
		})
	}
}
