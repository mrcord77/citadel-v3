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
	// Direct standard-library HPKE sender bypasses the import-wrap command.
	dir, context, seedPath, private, public, version := importFixture(t, "xwing")
	var job importPublic
	if err := importJSON(public, &job, false); err != nil {
		t.Fatal(err)
	}
	key, err := hpke.MLKEM768().NewPublicKey(job.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := os.ReadFile(seedPath)
	ct, err := hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(job), seed)
	if err != nil {
		t.Fatal(err)
	}
	envelope := filepath.Join(dir, "external")
	if err = importWriteJSON(envelope, importEnvelope{"citadel-wrapped-seed-v1", job.JobID, ct}, 0600); err != nil {
		t.Fatal(err)
	}
	if err = importUnwrap(private, envelope, context, version, filepath.Join(dir, "credential")); err != nil {
		t.Fatal(err)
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
