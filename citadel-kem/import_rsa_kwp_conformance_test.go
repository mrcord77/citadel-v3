//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	kwp "github.com/tink-crypto/tink-go/v2/kwp/subtle"
	"os"
	"testing"
)

func TestRSAKWPProviderPublishedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/aes_kwp_wycheproof.json")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	if hex.EncodeToString(hash[:]) != "e89624734deeba8bb937acba5381a5cb137c7050bf8bfd0bd70bd8438170b436" {
		t.Fatal("published vector file changed")
	}
	var corpus struct {
		TestGroups []struct {
			KeySize int
			Tests   []struct {
				TcID                 int
				Key, Msg, Ct, Result string
			}
		}
	}
	if err = json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	positive, negative, outside := 0, 0, 0
	for _, group := range corpus.TestGroups {
		if group.KeySize != 256 {
			continue
		}
		for _, row := range group.Tests {
			key, _ := hex.DecodeString(row.Key)
			msg, _ := hex.DecodeString(row.Msg)
			ct, _ := hex.DecodeString(row.Ct)
			primitive, err := kwp.NewKWP(key)
			if err != nil {
				t.Fatalf("case %d: %v", row.TcID, err)
			}
			if row.Result == "valid" && len(msg) < kwp.MinWrapSize {
				outside++
				continue
			}
			opened, err := primitive.Unwrap(ct)
			if row.Result == "invalid" {
				if err == nil {
					t.Fatalf("invalid case %d accepted", row.TcID)
				}
				negative++
				continue
			}
			if row.Result != "valid" {
				t.Fatalf("unclassified result %s", row.Result)
			}
			if err != nil || !bytes.Equal(opened, msg) {
				t.Fatalf("case %d unwrap mismatch: %v", row.TcID, err)
			}
			sealed, err := primitive.Wrap(msg)
			if err != nil || !bytes.Equal(sealed, ct) {
				t.Fatalf("case %d wrap mismatch: %v", row.TcID, err)
			}
			positive++
		}
	}
	if positive != 10 || negative != 69 || outside != 15 {
		t.Fatal(positive, negative, outside)
	}
	t.Logf("Published AES256 KWP: %d exact positive, %d negative; %d valid short-material cases outside provider wrapping policy (our profile accepts only32/64 bytes)", positive, negative, outside)
}
