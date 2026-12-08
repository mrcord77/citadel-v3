//go:build linux && amd64 && cgo && hqc_v51

package main

/*
#include "hqc-kem.h"
int citadel_hqc_public(unsigned char *pk, const unsigned char *seed);
*/
import "C"
import (
	"bytes"
	"errors"
	"unsafe"
)

func init() {
	algorithms["hqc-1-v5.1"] = algorithm{C.CRYPTO_SECRETKEYBYTES, C.CRYPTO_CIPHERTEXTBYTES, deriveHQC}
}

func deriveHQC(seed []byte) ([]byte, decapsulator, error) {
	if len(seed) != C.CRYPTO_SECRETKEYBYTES {
		return nil, nil, errors.New("invalid HQC seed length")
	}
	pk := make([]byte, C.CRYPTO_PUBLICKEYBYTES)
	if C.citadel_hqc_public((*C.uint8_t)(unsafe.Pointer(&pk[0])), (*C.uint8_t)(unsafe.Pointer(&seed[0]))) != 0 {
		return nil, nil, errors.New("HQC public key derivation failed")
	}
	private := bytes.Clone(seed) // load wipes its credential buffer before serving.
	return pk, func(ct []byte) ([]byte, error) {
		if len(ct) != C.CRYPTO_CIPHERTEXTBYTES {
			return nil, errors.New("invalid HQC ciphertext length")
		}
		ss := make([]byte, C.CRYPTO_BYTES)
		if C.hqc_kem_decaps((*C.uint8_t)(unsafe.Pointer(&ss[0])), (*C.uint8_t)(unsafe.Pointer(&private[0])), (*C.uint8_t)(unsafe.Pointer(&ct[0]))) != 0 {
			clear(ss)
			return nil, errors.New("HQC decapsulation failed")
		}
		return ss, nil
	}, nil
}
