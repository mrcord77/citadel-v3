//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// The unchanged published corpus tests the standard provider directly; the
// service additionally fixes its OAEP label to the authenticated descriptor.
func TestRSAImportProviderPublishedConformance(t *testing.T) {
	data, err := os.ReadFile("../citadel-keystore/tests/fixtures/rsa_oaep_3072_sha256_mgf1sha256_test.json")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != "c8122302f522bfd539650c71c4aa966bd1f89acb50c6f4c190030fdb9b2684a4" {
		t.Fatal("published fixture changed")
	}
	var corpus struct {
		NumberOfTests int
		TestGroups    []struct {
			PrivateKeyPkcs8 string
			Tests           []struct {
				TcID                   int
				Msg, Ct, Label, Result string
			}
		}
	}
	if err = json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, group := range corpus.TestGroups {
		der, err := hex.DecodeString(group.PrivateKeyPkcs8)
		if err != nil {
			t.Fatal(err)
		}
		value, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			t.Fatal(err)
		}
		key := value.(*rsa.PrivateKey)
		for _, vector := range group.Tests {
			count++
			t.Run(strconv.Itoa(vector.TcID), func(t *testing.T) {
				ciphertext, _ := hex.DecodeString(vector.Ct)
				label, _ := hex.DecodeString(vector.Label)
				expected, _ := hex.DecodeString(vector.Msg)
				result, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ciphertext, label)
				if vector.Result == "valid" {
					if err != nil || !bytes.Equal(result, expected) {
						t.Fatalf("published valid case differs: %v", err)
					}
				} else if err == nil {
					t.Fatal("published invalid case accepted")
				}
			})
		}
	}
	if count != 37 || count != corpus.NumberOfTests {
		t.Fatalf("incomplete corpus %d", count)
	}
}
