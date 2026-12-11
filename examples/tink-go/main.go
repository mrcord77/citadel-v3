// Client-side Tink envelope encryption backed by the Citadel v1 record API.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"time"

	"github.com/tink-crypto/tink-go/v2/aead"
)

type recordKey struct {
	origin, id, record, token string
	client                    *http.Client
}

type blob struct {
	KeyID   string `json:"key_id"`
	Version uint32 `json:"key_version"`
	Cipher  string `json:"ciphertext_hex"`
	Created string `json:"encrypted_at"`
}

func (k *recordKey) post(path string, body any, dest any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	r, err := http.NewRequest("POST", k.origin+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+k.token)
	response, err := k.client.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Citadel HTTP %d", response.StatusCode)
	}
	const limit = 1 << 17
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return err
	}
	if len(data) > limit {
		return errors.New("oversized key response")
	}
	return json.Unmarshal(data, dest)
}

func fields(ad []byte) map[string]any {
	return map[string]any{"aad": fmt.Sprintf("%x", sha256.Sum256(ad)), "context": "tink-envelope-dek-v1"}
}

func (k *recordKey) Encrypt(dek, ad []byte) ([]byte, error) {
	if len(dek) == 0 || len(dek) > 4096 {
		return nil, errors.New("invalid envelope key length")
	}
	b := fields(ad)
	b["plaintext"] = base64.StdEncoding.EncodeToString(dek)
	var result blob
	if err := k.post("/api/v1/keys/"+k.id+"/records/"+k.record+"/encrypt", b, &result); err != nil {
		return nil, err
	}
	cipher, err := hex.DecodeString(result.Cipher)
	if err != nil || len(cipher) == 0 || len(cipher) > 32764 || result.KeyID != k.id || result.Version == 0 {
		return nil, errors.New("invalid wrapping response")
	}
	return append(binary.BigEndian.AppendUint32(nil, result.Version), cipher...), nil
}

func (k *recordKey) Decrypt(wrapped, ad []byte) ([]byte, error) {
	if len(wrapped) <= 4 || len(wrapped) > 32768 {
		return nil, errors.New("invalid wrapped key length")
	}
	ver := binary.BigEndian.Uint32(wrapped[:4])
	if ver == 0 {
		return nil, errors.New("invalid wrapped key version")
	}
	b := fields(ad)
	b["blob"] = blob{KeyID: k.id, Version: ver, Cipher: hex.EncodeToString(wrapped[4:]), Created: "1970-01-01T00:00:00Z"}
	var result struct {
		Plaintext string `json:"plaintext"`
	}
	if err := k.post("/api/v1/records/"+k.record+"/decrypt", b, &result); err != nil {
		return nil, err
	}
	dek, err := base64.StdEncoding.Strict().DecodeString(result.Plaintext)
	if err != nil || len(dek) == 0 || len(dek) > 4096 {
		return nil, errors.New("invalid envelope key")
	}
	return dek, nil
}

func run() error {
	if len(os.Args) != 5 {
		return errors.New("usage: tink-go encrypt|decrypt KEY_ID RESOURCE AAD < input > output")
	}
	mode, id, resource, ad := os.Args[1], os.Args[2], os.Args[3], []byte(os.Args[4])
	token := os.Getenv("CITADEL_API_KEY")
	u, err := url.Parse(os.Getenv("CITADEL_API_URL"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return errors.New("expected an HTTPS origin")
	}
	if !regexp.MustCompile("^[0-9a-f]{32}$").MatchString(id) || resource == "" || token == "" {
		return errors.New("missing resource, key or credential")
	}
	k := &recordKey{origin: "https://" + u.Host, id: id, record: fmt.Sprintf("%x", sha256.Sum256([]byte(resource))), token: token,
		client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	primitive := aead.NewKMSEnvelopeAEAD2(aead.AES256GCMKeyTemplate(), k)
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var output []byte
	switch mode {
	case "encrypt":
		output, err = primitive.Encrypt(input, ad)
	case "decrypt":
		output, err = primitive.Decrypt(input, ad)
	default:
		return errors.New("invalid operation")
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(output)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
