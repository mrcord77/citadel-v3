//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPublicMarkersWithPrivateOperatorUmask(t *testing.T) {
	const childEnv = "CITADEL_PUBLIC_MARKERS_CHILD"
	guardedID := "xwing-" + strings.Repeat("3", 64)
	legacyID := "xwing-" + strings.Repeat("4", 64)
	if root := os.Getenv(childEnv); root != "" {
		witness := os.Getenv("CITADEL_PUBLIC_MARKERS_WITNESS")
		id, err := readWitness(witness)
		if err != nil {
			t.Fatal("runtime cannot read witness identity", err)
		}
		if err := authorized(root, witness, id, guardedID, func() error { return nil }); err != nil {
			t.Fatal("runtime cannot authorize guarded key", err)
		}
		if err := authorized(root, "", "", legacyID, func() error { return nil }); err != nil {
			t.Fatal("runtime cannot authorize legacy key", err)
		}
		for _, path := range []string{
			filepath.Join(root, guardedID, "active"),
			filepath.Join(root, legacyID, "active"),
			filepath.Join(witness, guardedID, "active"),
		} {
			if _, err := os.ReadFile(path); err != nil {
				t.Fatal("runtime cannot read public active marker", err)
			}
		}
		if _, err := os.ReadFile(filepath.Join(root, "private-control")); !os.IsPermission(err) {
			t.Fatalf("private control file protection changed: %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root to execute authorization under a separate runtime UID")
	}
	root, err := os.MkdirTemp("/tmp", "citadel-public-markers-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	witness, err := os.MkdirTemp("/dev/shm", "citadel-public-markers-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(witness) })
	for _, path := range []string{root, witness} {
		if err := os.Chmod(path, 0755); err != nil {
			t.Fatal(err)
		}
	}
	previous := syscall.Umask(0077)
	t.Cleanup(func() { syscall.Umask(previous) })
	if err := initWitness(witness); err != nil {
		t.Fatal(err)
	}
	wid, err := readWitness(witness)
	if err != nil {
		t.Fatal(err)
	}
	if err := enrollGuarded(root, witness, wid, guardedID); err != nil {
		t.Fatal(err)
	}
	if err := enroll(root, legacyID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "private-control"), []byte("private"), 0400); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(root, "runtime-test")
	if err := os.WriteFile(child, program, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(child, 0755); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(child, "-test.run=^TestPublicMarkersWithPrivateOperatorUmask$", "-test.v")
	command.Env = append(os.Environ(), childEnv+"="+root, "CITADEL_PUBLIC_MARKERS_WITNESS="+witness)
	command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 49051, Gid: 49051}}
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged runtime authorization failed: %v\n%s", err, output)
	} else {
		t.Logf("runtime UID 49051 authorized both profiles after umask 077 enrollment\n%s", output)
	}
}
