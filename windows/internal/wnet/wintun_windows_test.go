package wnet

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWintunMovePreservesExistingDLL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wintun.dll")
	temp := filepath.Join(dir, "wintun.tmp")
	for name, payload := range map[string]string{path: "existing", temp: "replacement"} {
		if err := os.WriteFile(name, []byte(payload), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := moveWintun(temp, path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("want destination exists, got %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "existing" {
		t.Fatalf("existing DLL was modified: %q, %v", got, err)
	}
}

func TestWintunOpenBlocksModification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wintun.dll")
	if err := os.WriteFile(path, []byte("verified DLL"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := openWintun(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.WriteFile(path, nil, 0o644); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("want sharing violation, got %v", err)
	}
}
