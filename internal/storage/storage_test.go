package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestReceiptReplacementDetected(t *testing.T) {
	origDir, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	content := []byte("original photo")
	sum := sha256.Sum256(content)
	name := hex.EncodeToString(sum[:]) + ".jpg"
	if err := os.Mkdir(ReceiptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ReceiptDir, name), content, 0o600); err != nil {
		t.Fatal(err)
	}

	if !ReceiptIntact(name) {
		t.Fatal("original receipt reported corrupt")
	}
	if err := os.WriteFile(filepath.Join(ReceiptDir, name), []byte("fake photo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ReceiptIntact(name) {
		t.Fatal("replaced receipt not detected")
	}
}

func TestSaveReceiptBytes(t *testing.T) {
	origDir, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origDir)

	// 1x1 PNG
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...)
	png[12], png[13], png[14], png[15] = 'I', 'H', 'D', 'R' // sniffing only needs the PNG signature
	name, err := SaveReceiptBytes(png)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(png)
	if want := hex.EncodeToString(sum[:]) + ".png"; name != want {
		t.Fatalf("receipt name = %s, want %s", name, want)
	}
	if !ReceiptIntact(name) {
		t.Fatal("saved receipt reported corrupt")
	}
	if _, err := SaveReceiptBytes([]byte("not an image")); err == nil {
		t.Fatal("non-image content accepted as receipt")
	}
}
