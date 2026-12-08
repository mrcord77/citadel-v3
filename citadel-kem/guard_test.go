//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Simulate interruption after the witness commit but before primary cleanup,
// then restore pre-disable primary data. Retrying must complete without revival.
func TestGuardedInterruptedDisable(t *testing.T) {
	local := t.TempDir()
	w, err := os.MkdirTemp("/dev/shm", "citadel-witness-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(w) })
	if err = initWitness(w); err != nil {
		t.Fatal(err)
	}
	wid, err := readWitness(w)
	if err != nil {
		t.Fatal(err)
	}
	id := "xwing-" + strings.Repeat("1", 64)
	if err = enrollGuarded(local, w, wid, id); err != nil {
		t.Fatal(err)
	}
	if err = disable(local, id); err == nil {
		t.Fatal("unguarded disable acknowledged guarded version")
	}
	slot := filepath.Join(local, id)
	backup := filepath.Join(local, "old")
	if err = os.Rename(slot, backup); err != nil {
		t.Fatal(err)
	}
	if err = disableGuarded(local, w, wid, id); err == nil {
		t.Fatal("missing local cleanup should require retry")
	}
	if _, err = os.Stat(filepath.Join(w, id, "active")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("witness not durably denied: %v", err)
	}
	if err = os.Rename(backup, slot); err != nil {
		t.Fatal(err)
	}
	if err = authorized(local, w, wid, id, func() error { t.Fatal("released restored key"); return nil }); err == nil {
		t.Fatal("expected denial")
	}
	if err = enrollGuarded(local, w, wid, id); err == nil {
		t.Fatal("reenrolled disabled version")
	}
	if err = disableGuarded(local, w, wid, id); err != nil {
		t.Fatal(err)
	}
	if err = disableGuarded(local, w, wid, id); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(w, id), filepath.Join(w, "saved")); err != nil {
		t.Fatal(err)
	}
	if err = enrollGuarded(local, w, wid, id); err == nil {
		t.Fatal("existing primary recreated missing witness slot")
	}
	if err = verifyStores(w, w, wid); err == nil {
		t.Fatal("accepted co-located witness")
	}
}
