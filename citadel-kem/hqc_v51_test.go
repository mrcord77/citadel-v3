//go:build linux && amd64 && cgo && hqc_v51

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestHQCReferenceVectors(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("CITADEL_HQC_KATS"))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e" {
		t.Fatal("unexpected KAT file")
	}
	count := 0
	for _, record := range strings.Split(strings.TrimSpace(string(raw)), "\n\n") {
		if !strings.HasPrefix(record, "count = ") {
			continue
		}
		fields := map[string][]byte{}
		for _, line := range strings.Split(record, "\n")[1:] {
			k, v, ok := strings.Cut(line, " = ")
			if !ok {
				t.Fatal("invalid KAT row")
			}
			fields[k], err = hex.DecodeString(v)
			if err != nil {
				t.Fatal(err)
			}
		}
		pk, open, err := deriveHQC(fields["sk"])
		if err != nil || !bytes.Equal(pk, fields["pk"]) {
			t.Fatalf("vector %d public key mismatch", count)
		}
		ss, err := open(fields["ct"])
		if err != nil || !bytes.Equal(ss, fields["ss"]) {
			t.Fatalf("vector %d secret mismatch", count)
		}
		count++
	}
	if count != 100 {
		t.Fatalf("expected 100 vectors, got %d", count)
	}
}
