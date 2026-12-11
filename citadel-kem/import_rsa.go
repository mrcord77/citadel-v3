//go:build linux

package main

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
)

// RSA is an explicit classical transport. It never replaces the default HPKE
// method or silently substitutes for an unsupported custody profile.
const importRSASuite = "RSA-OAEP-3072-SHA256-Citadel-context-v1"
const importRSAKWPSuite = "RSA-OAEP-3072-SHA256-AES-256-KWP-Citadel-context-v1"

func isRSAImportSuite(suite string) bool {
	return suite == importRSASuite || suite == importRSAKWPSuite
}

func importRSAPublic(job importPublic) (*rsa.PublicKey, error) {
	value, err := x509.ParsePKIXPublicKey(job.PublicKey)
	if err != nil {
		return nil, errors.New("invalid RSA import public key")
	}
	public, ok := value.(*rsa.PublicKey)
	if !ok || public.N.BitLen() != 3072 || public.E != 65537 {
		return nil, errors.New("RSA import requires 3072 bits and exponent 65537")
	}
	return public, nil
}
func importValidateRSA(job importPublic) error {
	if job.Custody != nil || (job.Algorithm != "xwing" && job.Algorithm != "ml-kem-768" && job.Algorithm != "ml-kem-1024") {
		return errors.New("unsupported RSA import protection or target")
	}
	_, err := importRSAPublic(job)
	return err
}

// This standard OAEP label authenticates the complete existing descriptor:
// job ID, approved target version, destination context, suite, and recipient
// SPKI. An independent sender hashes importInfo(job) and supplies that digest
// as its OAEP label; ciphertext itself is the ordinary 384-byte RSA encoding.
func importRSALabel(job importPublic) []byte {
	digest := sha256.Sum256(importInfo(job))
	return digest[:]
}
func importCreateRSA(algorithm, version, contextPath, privatePath, publicPath string) error {
	return importCreateRSAMethod(importRSASuite, algorithm, version, contextPath, privatePath, publicPath)
}
func importCreateRSAMethod(suite, algorithm, version, contextPath, privatePath, publicPath string) error {
	if !isRSAImportSuite(suite) {
		return errors.New("unsupported RSA import suite")
	}
	if algorithm != "xwing" && algorithm != "ml-kem-768" && algorithm != "ml-kem-1024" {
		return errors.New("unsupported RSA import target")
	}
	context, err := importRead(contextPath, 4096, false)
	if err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(private)
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		return err
	}
	job := importPublic{Format: "citadel-import-job-v1", Suite: suite, JobID: hex.EncodeToString(id), Algorithm: algorithm, Version: version, Context: context, PublicKey: public}
	if err = importValidatePublic(job); err != nil {
		return err
	}
	if err = importWriteJSON(privatePath, importPrivate{Public: job, RSAPKCS8: private}, 0400); err != nil {
		return err
	}
	return importWriteJSON(publicPath, job, 0644)
}
func importSeal(job importPublic, seed []byte) ([]byte, error) {
	if isRSAImportSuite(job.Suite) {
		public, err := importRSAPublic(job)
		if err != nil {
			return nil, err
		}
		if job.Suite == importRSAKWPSuite {
			return importRSAKWPSeal(job, public, seed)
		}
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, public, seed, importRSALabel(job))
	}
	transport, err := importTransportFor(job.Algorithm)
	if err != nil {
		return nil, err
	}
	public, err := transport.kem.NewPublicKey(job.PublicKey)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(job), seed)
}
func importOpen(secret importPrivate, wrapped []byte) ([]byte, error) {
	job := secret.Public
	if isRSAImportSuite(job.Suite) {
		expected := 384
		if job.Suite == importRSAKWPSuite {
			expected += algorithms[job.Algorithm].seedSize + 8
		}
		if len(secret.Seed) != 0 || len(secret.RSAPKCS8) == 0 || len(wrapped) != expected {
			return nil, errors.New("invalid RSA import wrapping credential or length")
		}
		value, err := x509.ParsePKCS8PrivateKey(secret.RSAPKCS8)
		if err != nil {
			return nil, errors.New("invalid RSA import wrapping credential")
		}
		key, ok := value.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("invalid RSA import wrapping credential")
		}
		public, err := importRSAPublic(job)
		if err != nil {
			return nil, err
		}
		if key.Validate() != nil || key.E != public.E || key.N.Cmp(public.N) != 0 {
			return nil, errors.New("import wrapping credential differs from job")
		}
		if job.Suite == importRSAKWPSuite {
			return importRSAKWPOpen(job, key, wrapped)
		}
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, wrapped, importRSALabel(job))
	}
	if len(secret.RSAPKCS8) != 0 {
		return nil, errors.New("unexpected RSA import wrapping credential")
	}
	transport, err := importTransportFor(job.Algorithm)
	if err != nil {
		return nil, err
	}
	key, err := transport.kem.NewPrivateKey(secret.Seed)
	if err != nil {
		return nil, errors.New("invalid import wrapping credential")
	}
	if !bytes.Equal(key.PublicKey().Bytes(), job.PublicKey) {
		return nil, errors.New("import wrapping credential differs from job")
	}
	if len(wrapped) != transport.encapsulationSize+16+algorithms[job.Algorithm].seedSize {
		return nil, errors.New("invalid wrapped seed length")
	}
	return hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), importInfo(job), wrapped)
}
