// Independent test-only verifier. No Citadel or Rust cryptographic implementation is linked.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/cloudflare/circl/sign/slhdsa"
	"io"
	"os"
)

type input struct {
	Public    string `json:"public_key_hex"`
	Message   string `json:"message_hex"`
	Signature string `json:"signature_hex"`
	Context   string `json:"context_hex"`
}

func run() error {
	var request input
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 2*1024*1024+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return err
	}
	var extra interface{}
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("expected one request")
	}
	public, err := hex.DecodeString(request.Public)
	if err != nil {
		return err
	}
	message, err := hex.DecodeString(request.Message)
	if err != nil {
		return err
	}
	signature, err := hex.DecodeString(request.Signature)
	if err != nil {
		return err
	}
	context, err := hex.DecodeString(request.Context)
	if err != nil {
		return err
	}
	key := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err = key.UnmarshalBinary(public); err != nil {
		return err
	}
	valid := slhdsa.Verify(&key, slhdsa.NewMessage(message), signature, context)
	return json.NewEncoder(os.Stdout).Encode(map[string]interface{}{"valid": valid, "algorithm": "SLH-DSA-SHA2-128s", "implementation": "Cloudflare CIRCL v1.6.5"})
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
