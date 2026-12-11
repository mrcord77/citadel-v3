//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	kwp "github.com/tink-crypto/tink-go/v2/kwp/subtle"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRSAKWPRejectNonprofileMaterialAndKEK(t *testing.T) {
	dir := t.TempDir()
	file := func(n string) string { return filepath.Join(dir, n) }
	seed := make([]byte, 32)
	rand.Read(seed)
	version, err := importSeedVersion("xwing", seed)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(file("context"), []byte("tenant=profile;operation=bounded-kwp"), 0600)
	if err = importCreateRSAMethod(importRSAKWPSuite, "xwing", version, file("context"), file("private"), file("public")); err != nil {
		t.Fatal(err)
	}
	var secret importPrivate
	if err = importJSON(file("private"), &secret, true); err != nil {
		t.Fatal(err)
	}
	defer clear(secret.RSAPKCS8)
	public, err := importRSAPublic(secret.Public)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 7, 8, 9, 15, 16, 24, 31, 33, 64, 65} {
		if _, err := importRSAKWPSeal(secret.Public, public, make([]byte, size)); err == nil {
			t.Fatalf("unsupported seed length%d accepted", size)
		}
	}
	value, err := x509.ParsePKCS8PrivateKey(secret.RSAPKCS8)
	if err != nil {
		t.Fatal(err)
	}
	key := value.(*rsa.PrivateKey)
	for _, test := range []struct {
		name              string
		kekSize, seedSize int
	}{{"aes128-kek", 16, 32}, {"aes192-kek", 24, 32}, {"short-seed-same-wire-size", 32, 31}, {"different-approved-seed", 32, 32}} {
		t.Run(test.name, func(t *testing.T) {
			kek := make([]byte, test.kekSize)
			rand.Read(kek)
			defer clear(kek)
			materialKey := kek
			if len(kek) == 24 {
				materialKey = make([]byte, 16)
			}
			primitive, err := kwp.NewKWP(materialKey)
			if err != nil {
				t.Fatal(err)
			}
			material := make([]byte, test.seedSize)
			rand.Read(material)
			if bytes.Equal(seed, material) {
				t.Fatal("unexpected identical control")
			}
			wrappedSeed, err := primitive.Wrap(material)
			if err != nil {
				t.Fatal(err)
			}
			wrappedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, kek, importRSALabel(secret.Public))
			if err != nil {
				t.Fatal(err)
			}
			envelope := importEnvelope{"citadel-wrapped-seed-v1", secret.Public.JobID, append(wrappedKey, wrappedSeed...)}
			name := file(test.name)
			if err = importWriteJSON(name, envelope, 0600); err != nil {
				t.Fatal(err)
			}
			output := file(test.name + "-credential")
			if err = importUnwrap(file("private"), name, file("context"), version, output); err == nil {
				t.Fatal("nonprofile or unapproved material accepted")
			}
			if _, err = os.Stat(output); !os.IsNotExist(err) {
				t.Fatal("failure published a credential", err)
			}
		})
	}
}
func TestImportReadRefusesNonregularWithoutFIFOBlocking(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "regular")
	os.WriteFile(regular, []byte("regular"), 0600)
	if data, err := importRead(regular, 32, true); err != nil || string(data) != "regular" {
		t.Fatal(data, err)
	}
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(regular, symlink); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, symlink, fifo} {
		done := make(chan error, 1)
		go func() { _, err := importRead(path, 32, false); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("nonregular accepted", path)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("nonregular blocked", path)
		}
	}
}
