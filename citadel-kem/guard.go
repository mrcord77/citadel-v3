//go:build linux

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// The witness lives outside the provider recovery set and has a separately
// provisioned identity. Both the seed and authority bind to that identity.
func seedPrefix(algorithm, id string) string {
	if id == "" {
		return algorithm + "\n"
	}
	return algorithm + "@witness-v1:" + id + "\n"
}
func writeMarker(path, value string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
	if err != nil {
		return err
	}
	defer f.Close()
	// Markers contain public lifecycle metadata and must remain readable by
	// the runtime identity even when the operator uses umask 077.
	if err = f.Chmod(0444); err != nil {
		return err
	}
	if _, err = f.WriteString(value); err != nil {
		return err
	}
	return f.Sync()
}
func initWitness(root string) error {
	var id [32]byte
	rand.Read(id[:])
	// Atomic publish of fully synced contents without replacing an existing identity.
	tmp, err := os.MkdirTemp(root, ".identity-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	path := filepath.Join(tmp, "id")
	if err = writeMarker(path, hex.EncodeToString(id[:])); err != nil {
		return err
	}
	if err = os.Link(path, filepath.Join(root, "witness-id")); err != nil {
		return err
	}
	d, err := os.Open(root)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readWitness(root string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(root, "witness-id"))
	if err != nil {
		return "", err
	}
	if len(raw) != 64 {
		return "", errors.New("invalid witness identity")
	}
	_, err = hex.DecodeString(string(raw))
	return string(raw), err
}
func verifyStores(root, witness, id string) error {
	actual, err := readWitness(witness)
	if err != nil || actual != id {
		return errors.New("current witness unavailable or wrong identity")
	}
	var a, b syscall.Stat_t
	if err = syscall.Stat(root, &a); err != nil {
		return err
	}
	if err = syscall.Stat(witness, &b); err != nil {
		return err
	}
	for _, stat := range []syscall.Stat_t{a, b} {
		if stat.Mode&syscall.S_IFMT != syscall.S_IFDIR || stat.Mode&0022 != 0 {
			return errors.New("guard roots must be non-publicly-writable directories")
		}
	}
	if a.Dev == b.Dev {
		return errors.New("witness requires a separately retained filesystem")
	}
	return nil
}
func marker(dir, expected string) error {
	value, err := os.ReadFile(filepath.Join(dir, "guard"))
	if err != nil || string(value) != expected {
		return errors.New("guard identity mismatch")
	}
	return nil
}
func active(dir string) error {
	info, err := os.Lstat(filepath.Join(dir, "active"))
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("invalid active marker")
	}
	return nil
}
func enrollGuarded(root, witness, wid, id string) error {
	if err := verifyStores(root, witness, wid); err != nil {
		return err
	}
	// Missing local state can be rebuilt only with an enrolled, still-active witness.
	_, localErr := os.Lstat(filepath.Join(root, id))
	if localErr != nil && !os.IsNotExist(localErr) {
		return localErr
	}
	if os.IsNotExist(localErr) {
		if err := enrollSlot(witness, id, "witness:"+wid); err != nil && !os.IsExist(err) {
			return err
		}
	}
	if err := syncDirectory(witness); err != nil {
		return err
	}
	return withLock(filepath.Join(witness, id), syscall.LOCK_SH, func(w *os.File) error {
		if err := marker(w.Name(), "witness:"+wid); err != nil {
			return err
		}
		if err := active(w.Name()); err != nil {
			return err
		}
		if err := enrollSlot(root, id, "local:"+wid); err != nil {
			if !os.IsExist(err) {
				return err
			}
			if err = marker(filepath.Join(root, id), "local:"+wid); err != nil {
				return err
			}
			if err = active(filepath.Join(root, id)); err != nil {
				return err
			}
			return syncDirectory(root)
		}
		return nil
	})
}
func disableGuarded(root, witness, wid, id string) error {
	if !validID(id) {
		return errors.New("invalid version ID")
	}
	if err := verifyStores(root, witness, wid); err != nil {
		return err
	}
	return withLock(filepath.Join(witness, id), syscall.LOCK_EX, func(w *os.File) error {
		if err := marker(w.Name(), "witness:"+wid); err != nil {
			return err
		}
		if err := clearActive(w); err != nil {
			return err
		}
		// Enrollment publishes the witness before the local slot. Cancelling
		// during that interval must retain the witness tombstone permanently.
		// Its exclusive lock also prevents enrollment from publishing locally.
		if _, err := os.Lstat(filepath.Join(root, id)); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
		// An interrupted operation already denies via the witness. A retry finishes locally.
		return withLock(filepath.Join(root, id), syscall.LOCK_EX, func(l *os.File) error {
			if err := marker(l.Name(), "local:"+wid); err != nil {
				return err
			}
			return clearActive(l)
		})
	})
}
func authorized(root, witness, wid, id string, use func() error) error {
	local := func() error {
		return withLock(filepath.Join(root, id), syscall.LOCK_SH, func(l *os.File) error {
			if wid != "" {
				if err := marker(l.Name(), "local:"+wid); err != nil {
					return err
				}
			} else if _, err := os.Lstat(filepath.Join(l.Name(), "guard")); !os.IsNotExist(err) {
				return errors.New("witness required")
			}
			if err := active(l.Name()); err != nil {
				return err
			}
			return use()
		})
	}
	if wid == "" {
		return local()
	}
	if err := verifyStores(root, witness, wid); err != nil {
		return err
	}
	return withLock(filepath.Join(witness, id), syscall.LOCK_SH, func(w *os.File) error {
		if err := marker(w.Name(), "witness:"+wid); err != nil {
			return err
		}
		if err := active(w.Name()); err != nil {
			return err
		}
		return local()
	})
}
