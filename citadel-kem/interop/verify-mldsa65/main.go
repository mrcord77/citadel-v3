// Verify a public Citadel ML-DSA-65 fixture independently using CIRCL.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type fixture struct {
	Algorithm string `json:"algorithm"`
	Public    string `json:"public_key_hex"`
	Payload   string `json:"payload_hex"`
	Signature string `json:"signature_hex"`
	Expected  *bool  `json:"expected_valid"`
}

func check(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	if f.Expected == nil {
		return errors.New("missing expected verdict")
	}
	public, err := hex.DecodeString(f.Public)
	if err != nil {
		return err
	}
	payload, err := hex.DecodeString(f.Payload)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(f.Signature)
	if err != nil {
		return err
	}
	var valid bool
	switch f.Algorithm {
	case "", "ml-dsa-65":
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(public); err != nil {
			return err
		}
		if len(sig) != mldsa65.SignatureSize {
			return errors.New("invalid signature length")
		}
		valid = mldsa65.Verify(&pk, payload, nil, sig)
	case "ml-dsa-87":
		var pk mldsa87.PublicKey
		if err := pk.UnmarshalBinary(public); err != nil {
			return err
		}
		if len(sig) != mldsa87.SignatureSize {
			return errors.New("invalid signature length")
		}
		valid = mldsa87.Verify(&pk, payload, nil, sig)
	default:
		return errors.New("unsupported algorithm")
	}
	if valid != *f.Expected {
		return errors.New("unexpected signature verdict")
	}
	return nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: verify-mldsa65 fixture.json")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
