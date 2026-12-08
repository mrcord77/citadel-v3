//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Only the provider administrator can provision pins or publish leases in the
// independently retained witness. The API supplies only the raw KEM ciphertext.
func readReleaseJSON(path string, dst any) error {
	// A workload-writable ancestor could otherwise redirect both trusted pins.
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("absolute release path required")
	}
	dir := "/"
	for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return errors.New("release path is not operator-owned")
		}
		if dir == path {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
				return errors.New("invalid release file permissions")
			}
		} else if !info.IsDir() || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return errors.New("invalid release directory permissions")
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 32768 {
		return errors.New("invalid release file")
	}
	d := json.NewDecoder(io.LimitReader(f, 32769))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing release data")
	}
	return nil
}

type releaseLease struct {
	Start      int64    `json:"start"`
	End        int64    `json:"end"`
	Signatures []string `json:"signatures"`
}

func (l releaseLease) current(now int64) bool {
	return l.Start > 0 && l.Start <= now && now < l.End && l.End-l.Start <= 900
}

func allowRelease(witness, wid, version string, ciphertext []byte) error {
	dir := filepath.Join(witness, version)
	var pins struct {
		Keys []string `json:"public_keys"`
	}
	if err := readReleaseJSON(filepath.Join(dir, "release-keys.json"), &pins); err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(ciphertext))
	var lease releaseLease
	if err := readReleaseJSON(filepath.Join(dir, "leases", digest+".json"), &lease); err != nil {
		return err
	}
	denied := errors.New("release not authorized")
	if !lease.current(time.Now().Unix()) || len(pins.Keys) != 2 || len(lease.Signatures) != 2 {
		return denied
	}
	msg := []byte(fmt.Sprintf("citadel-kem-release-v1\x00%s\n%s\n%s\n%d\n%d\n", wid, version, digest, lease.Start, lease.End))
	for i, encoded := range pins.Keys {
		raw, err := hex.DecodeString(encoded)
		if err != nil || hex.EncodeToString(raw) != encoded || (i == 1 && encoded == pins.Keys[0]) {
			return denied
		}
		var pk mldsa65.PublicKey
		if pk.UnmarshalBinary(raw) != nil {
			return denied
		}
		signature, err := hex.DecodeString(lease.Signatures[i])
		if err != nil || !mldsa65.Verify(&pk, msg, nil, signature) {
			return denied
		}
	}
	if !lease.current(time.Now().Unix()) {
		return denied
	}
	return nil
}
