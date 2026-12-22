package wnet

import (
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed wintun.sha256
var wintunSHA256 string

// Do not put an installation path or Windows user name in the support log.
func wintunFileError(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

func verifyWintun(f *os.File, expected string) error {
	st, err := f.Stat()
	if err != nil {
		return fmt.Errorf("не удалось проверить wintun.dll: %w", wintunFileError(err))
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("wintun.dll должен быть обычным файлом")
	}
	if st.Size() == 0 {
		return fmt.Errorf("wintun.dll пуст. Уберите файл из папки и перезапустите fnport.")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return fmt.Errorf("не удалось прочитать wintun.dll: %w", wintunFileError(err))
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		return fmt.Errorf("SHA-256 файла wintun.dll не совпадает. Уберите файл из папки и перезапустите fnport.")
	}
	return nil
}

// Write to a temporary file in the same directory, then publish without replacing a DLL
// installed by another process. A failed write must never leave a partial wintun.dll.
func extractWintun(path string, payload []byte, expected string, publish func(string, string) error) error {
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != expected {
		return fmt.Errorf("SHA-256 встроенной wintun.dll не совпадает. Используйте заново скачанную сборку fnport.")
	}
	f, err := os.CreateTemp(filepath.Dir(path), "wintun-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(payload)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return publish(f.Name(), path)
}

func wintunErr(err error) error {
	if !strings.Contains(strings.ToLower(err.Error()), "wintun.dll") {
		return fmt.Errorf("адаптер Wintun не создан: %w", err)
	}
	return fmt.Errorf("Windows не загрузила wintun.dll: %w", err)
}
