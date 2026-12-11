//go:build linux

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"

	kwp "github.com/tink-crypto/tink-go/v2/kwp/subtle"
)

// Standard RSA-AES key wrap composition. OAEP authenticates this job descriptor
// as its label; the maintained Tink primitive supplies RFC5649 KWP unchanged.
// The only supported target materials are the existing 32/64-byte KEM seeds.
func importRSAKWPSeal(job importPublic, public *rsa.PublicKey, seed []byte) ([]byte, error) {
	if job.Custody != nil || rsaKWPSeedSize(job.Algorithm) == 0 || len(seed) != rsaKWPSeedSize(job.Algorithm) {
		return nil, errors.New("unsupported RSA AES-KWP seed target or length")
	}
	wrappingKey := make([]byte, 32)
	defer clear(wrappingKey)
	if _, err := rand.Read(wrappingKey); err != nil {
		return nil, err
	}
	primitive, err := kwp.NewKWP(wrappingKey)
	if err != nil {
		return nil, err
	}
	material, err := primitive.Wrap(seed)
	if err != nil {
		return nil, err
	}
	wrappedKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, public, wrappingKey, importRSALabel(job))
	if err != nil {
		return nil, err
	}
	return append(wrappedKey, material...), nil
}

func importRSAKWPOpen(job importPublic, key *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	failure := errors.New("invalid RSA AES-KWP import wrapping")
	if job.Custody != nil || rsaKWPSeedSize(job.Algorithm) == 0 || len(wrapped) != 384+rsaKWPSeedSize(job.Algorithm)+8 {
		return nil, failure
	}
	wrappingKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, wrapped[:384], importRSALabel(job))
	defer clear(wrappingKey)
	if err != nil || len(wrappingKey) != 32 {
		return nil, failure
	}
	primitive, err := kwp.NewKWP(wrappingKey)
	if err != nil {
		return nil, failure
	}
	seed, err := primitive.Unwrap(wrapped[384:])
	if err != nil {
		return nil, failure
	}
	if len(seed) != rsaKWPSeedSize(job.Algorithm) {
		clear(seed)
		return nil, failure
	}
	return seed, nil
}

func rsaKWPSeedSize(algorithm string) int {
	switch algorithm {
	case "xwing":
		return 32
	case "ml-kem-768", "ml-kem-1024":
		return 64
	default:
		return 0
	}
}
