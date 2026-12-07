package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Duplicate enrollment must never replace the tombstone, including during a disable.
func TestConcurrentEnrollmentAndDisable(t *testing.T) {
	root := t.TempDir()
	id := "xwing-" + strings.Repeat("a", 64)
	var wins atomic.Int32
	var done sync.WaitGroup
	for range 16 {
		done.Go(func() {
			err := enroll(root, id)
			if err == nil {
				wins.Add(1)
				if err := disable(root, id); err != nil {
					t.Error(err)
				}
			} else if !errors.Is(err, os.ErrExist) {
				t.Error(err)
			}
		})
	}
	done.Wait()
	if wins.Load() != 1 {
		t.Fatalf("successful enrollments = %d", wins.Load())
	}
	if _, err := os.Stat(filepath.Join(root, id, "active")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active marker after disable: %v", err)
	}
	if err := disable(root, id); err != nil {
		t.Fatal(err)
	}
}
