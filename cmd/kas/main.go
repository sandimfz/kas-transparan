// Command kas is the Kas Transparan application entry point.
package main

import (
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"kas/internal/auth"
	"kas/internal/ledger"
	"kas/internal/storage"
	"kas/internal/web"
)

func main() {
	legacy := flag.Bool("sign-legacy", false, "sign existing unsigned entries, then exit")
	flag.Parse()

	entries, err := storage.Load()
	if err != nil {
		log.Fatal(err)
	}
	hasSignatures := false
	for _, e := range entries {
		hasSignatures = hasSignatures || e.Sig != ""
	}
	key, err := auth.LoadKey(hasSignatures)
	if err != nil {
		log.Fatal(err)
	}
	if *legacy {
		if err := signLegacy(entries, key); err != nil {
			log.Fatal(err)
		}
		log.Println("legacy data signed")
		return
	}
	password := os.Getenv("KAS_PASSWORD")
	if len(password) < 12 {
		log.Fatal("set KAS_PASSWORD to at least 12 characters")
	}
	log.Println("Open http://localhost:8080")
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", web.New(auth.New(password, key)).Handler()))
}

// signLegacy is a one-time migration for pre-signature (v1/v2) data.
func signLegacy(entries []ledger.Entry, key ed25519.PrivateKey) error {
	if n := ledger.VerifyHashChain(entries); n != 0 {
		return fmt.Errorf("hash chain corrupt at entry %d, not signing", n)
	}
	for i, e := range entries {
		if e.Sig != "" {
			return errors.New("some entries are already signed, aborting")
		}
		if !storage.ReceiptIntact(e.Receipt) {
			return fmt.Errorf("receipt corrupt at entry %d, not signing", i+1)
		}
	}
	for i := range entries {
		entries[i].Sig = auth.Sign(key, entries[i].Hash)
	}
	return storage.Save(entries)
}
