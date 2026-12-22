package wnet

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

var (
	wintunOnce       sync.Once
	wintunPrepareErr error
	// Keep the verified file open while the executable can request the loaded DLL by name.
	wintunFile *os.File
)

// PrepareWintun extracts the embedded DLL if needed, verifies its bytes, and loads it.
// Cache the first result for the process so a blocked or quarantined file is not recreated.
func PrepareWintun(payload []byte) error {
	wintunOnce.Do(func() {
		exe, err := os.Executable()
		if err != nil {
			wintunPrepareErr = fmt.Errorf("не удалось определить папку для wintun.dll: %w", err)
			return
		}
		wintunFile, wintunPrepareErr = loadWintun(filepath.Join(filepath.Dir(exe), "wintun.dll"), payload)
	})
	return wintunPrepareErr
}

func loadWintun(path string, payload []byte) (*os.File, error) {
	want := strings.TrimSpace(wintunSHA256)
	f, err := openWintun(path)
	if errors.Is(err, os.ErrNotExist) {
		if len(payload) == 0 {
			return nil, fmt.Errorf("wintun.dll отсутствует рядом с программой. Распакуйте архив целиком или используйте готовую сборку fnport.")
		}
		if err := extractWintun(path, payload, want, moveWintun); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("не удалось извлечь wintun.dll рядом с программой: %w", wintunFileError(err))
		}
		f, err = openWintun(path)
	}
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть wintun.dll: %w", err)
	}
	if err := verifyWintun(f, want); err != nil {
		f.Close()
		return nil, err
	}
	_, err = windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("Windows не загрузила wintun.dll: %w", err)
	}
	return f, nil
}

func openWintun(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

func moveWintun(from, to string) error {
	oldName, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	newName, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFile(oldName, newName)
}
