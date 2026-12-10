// Read a Citadel public-key response from stdin and emit verified key bytes on stdout.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"os"
)

type publicKey struct {
	ID        string  `json:"key_id"`
	Version   uint32  `json:"version"`
	Algorithm string  `json:"algorithm"`
	Format    string  `json:"format"`
	Encoding  string  `json:"encoding"`
	Hex       *string `json:"public_key_hex"`
	PEM       *string `json:"public_key_pem"`
	Size      int     `json:"public_key_bytes"`
	SHA256    string  `json:"sha256"`
	CRC32C    *uint32 `json:"crc32c"`
}

func verified(input io.Reader, id string, version uint64, algorithm, format string) ([]byte, error) {
	const maxJSON = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(input, maxJSON+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxJSON {
		return nil, errors.New("public key response exceeds 64 KiB")
	}
	var key publicKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, err
	}
	if key.ID != id || uint64(key.Version) != version || key.Algorithm != algorithm || key.Format != format {
		return nil, errors.New("public key resource, algorithm or format differs from request")
	}
	var data []byte
	switch {
	case format == "SubjectPublicKeyInfo-PEM" && key.Encoding == "pem" && key.PEM != nil && key.Hex == nil:
		data = []byte(*key.PEM)
	case format != "SubjectPublicKeyInfo-PEM" && key.Encoding == "hex" && key.Hex != nil && key.PEM == nil:
		data, err = hex.DecodeString(*key.Hex)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unexpected public key encoding")
	}
	if len(data) == 0 || key.Size != len(data) {
		return nil, errors.New("public key length mismatch")
	}
	digest := sha256.Sum256(data)
	expected, err := hex.DecodeString(key.SHA256)
	if err != nil || !bytes.Equal(expected, digest[:]) {
		return nil, errors.New("public key SHA-256 mismatch")
	}
	if key.CRC32C == nil || *key.CRC32C != crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)) {
		return nil, errors.New("public key CRC-32C missing or mismatched")
	}
	return data, nil
}

func run() error {
	id := flag.String("key", "", "expected Citadel key ID")
	version := flag.Uint64("version", 0, "expected key version")
	algorithm := flag.String("algorithm", "", "expected Citadel algorithm ID")
	format := flag.String("format", "", "expected response format, such as SubjectPublicKeyInfo-PEM")
	flag.Parse()
	parsed, err := hex.DecodeString(*id)
	if flag.NArg() != 0 || err != nil || len(parsed) != 16 || *id != hex.EncodeToString(parsed) || *version == 0 || *version > 0xffffffff || *algorithm == "" || *format == "" {
		return errors.New("supply -key, -version, -algorithm and -format for the requested public key")
	}
	data, err := verified(os.Stdin, *id, *version, *algorithm, *format)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
