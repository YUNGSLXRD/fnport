package wnet

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWintunErrorOmitsInstallPath(t *testing.T) {
	err := wintunFileError(&os.PathError{Op: "open", Path: "ExampleUser/wintun.dll", Err: os.ErrPermission})
	if !errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "ExampleUser") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVerifyWintun(t *testing.T) {
	payload := []byte("known Wintun test payload")
	want := fmt.Sprintf("%x", sha256.Sum256(payload))
	for _, tc := range []struct {
		name string
		data []byte
		why  string
	}{
		{"original", payload, ""},
		{"empty", nil, "пуст"},
		{"changed", []byte("foreign DLL"), "SHA-256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wintun.dll")
			if err := os.WriteFile(path, tc.data, 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			err = verifyWintun(f, want)
			if tc.why == "" && err != nil || tc.why != "" && (err == nil || !strings.Contains(err.Error(), tc.why)) {
				t.Fatalf("want %q, got %v", tc.why, err)
			}
		})
	}
}

func TestExtractWintun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wintun.dll")
	payload := []byte("known Wintun test payload")
	want := fmt.Sprintf("%x", sha256.Sum256(payload))
	if err := extractWintun(path, []byte("damaged payload"), want, os.Link); err == nil {
		t.Fatal("extracted a payload with the wrong SHA-256")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bad payload left a file: %v", err)
	}

	blocked := func(_, _ string) error { return os.ErrPermission }
	if err := extractWintun(path, payload, want, blocked); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("want permission error, got %v", err)
	}
	if entries, err := os.ReadDir(filepath.Dir(path)); err != nil || len(entries) != 0 {
		t.Fatalf("failed extraction left files: %v, %v", entries, err)
	}

	if err := extractWintun(path, payload, want, os.Link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("existing DLL"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := extractWintun(path, payload, want, os.Link); !errors.Is(err, os.ErrExist) {
		t.Fatalf("want destination exists, got %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "existing DLL" {
		t.Fatalf("existing DLL was modified: %q, %v", got, err)
	}
}
