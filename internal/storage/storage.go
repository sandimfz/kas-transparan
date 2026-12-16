// Package storage persists the ledger as JSON and stores receipt photos.
package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"kas/internal/ledger"
)

const (
	DataFile   = "kas.json"
	ReceiptDir = "receipts"
)

func Load() ([]ledger.Entry, error) {
	b, err := os.ReadFile(DataFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []ledger.Entry
	return list, json.Unmarshal(b, &list)
}

func Save(list []ledger.Entry) error {
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(DataFile+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(DataFile+".tmp", DataFile)
}

// ReceiptIntact ensures the receipt file contents still match the hash in its name.
func ReceiptIntact(name string) bool {
	if name == "" {
		return true
	}
	if name != filepath.Base(name) {
		return false
	}
	b, err := os.ReadFile(filepath.Join(ReceiptDir, name))
	if err != nil {
		return false
	}
	sum := sha256.Sum256(b)
	return strings.TrimSuffix(name, filepath.Ext(name)) == hex.EncodeToString(sum[:])
}

// SaveReceiptBytes stores a receipt photo (JPG or PNG) under its content hash.
func SaveReceiptBytes(b []byte) (string, error) {
	ext := map[string]string{"image/jpeg": ".jpg", "image/png": ".png"}[http.DetectContentType(b)]
	if ext == "" {
		return "", errors.New("receipt must be JPG or PNG")
	}
	sum := sha256.Sum256(b)
	name := hex.EncodeToString(sum[:]) + ext
	if err := os.MkdirAll(ReceiptDir, 0o700); err != nil {
		return "", err
	}
	return name, os.WriteFile(filepath.Join(ReceiptDir, name), b, 0o600)
}
