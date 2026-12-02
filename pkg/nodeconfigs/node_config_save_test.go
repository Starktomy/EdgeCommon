package nodeconfigs

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFileAtomic0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.json")

	// Simulate an older install leaving node.json world-readable (0644).
	if err := os.WriteFile(path, []byte("old-secret"), 0o644); err != nil {
		t.Fatalf("seed legacy file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod legacy file: %v", err)
	}

	want := []byte("new-encrypted-payload")
	if err := writeFileAtomic0600(path, want); err != nil {
		t.Fatalf("writeFileAtomic0600: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("got perm %04o, want 0600", perm)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got content %q, want %q", got, want)
	}
}
