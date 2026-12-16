// Package ledger contains the core ledger logic: records, hashing,
// and hash-chain verification. It performs no file or network I/O.
package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Entry is a single ledger record. JSON tags are the on-disk storage
// format and must stay unchanged: existing hashes and signatures were
// computed over them.
type Entry struct {
	Number      int    `json:"no"`
	Time        string `json:"waktu"`
	Kind        string `json:"jenis"` // "in"/"out" for new entries; legacy entries use "masuk"/"keluar"
	Amount      int64  `json:"jumlah"`
	Description string `json:"keterangan"`
	Receipt     string `json:"nota,omitempty"` // file name: <sha256>.jpg/.png
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
	Sig         string `json:"sig,omitempty"` // treasurer signature over Hash
}

// ComputeHash locks in the whole record contents, including the previous hash.
func ComputeHash(e Entry) string {
	e.Hash, e.Sig = "", ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyHashChain returns the number of the first entry whose numbering,
// previous-hash link, or hash is broken, or 0 if the chain is intact.
// Receipt contents and signatures are verified by the storage and auth
// packages respectively.
func VerifyHashChain(entries []Entry) int {
	prev := ""
	for i, e := range entries {
		if e.Number != i+1 || e.PrevHash != prev || e.Hash != ComputeHash(e) {
			return i + 1
		}
		prev = e.Hash
	}
	return 0
}

// Balance sums all entries. Legacy entries store "masuk"/"keluar";
// new entries store "in"/"out".
func Balance(entries []Entry) int64 {
	var balance int64
	for _, e := range entries {
		if e.Kind == "in" || e.Kind == "masuk" {
			balance += e.Amount
		} else {
			balance -= e.Amount
		}
	}
	return balance
}
