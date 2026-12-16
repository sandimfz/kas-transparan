# Kas Transparan
A cash book that cannot be changed quietly.
## Goals
1. Every transaction is chained to the previous one with a hash.
2. Anyone can see whether old data has been changed.
3. Long term: many cash books whose copies are kept by many nodes.

## How it works
```mermaid
flowchart LR
  A[User fills in the form] --> B[Compute hash = contents + previous hash]
  B --> C[Save]
  C --> D[Ledger page + verification]
```
## Scope
Available: record transactions, balance, receipt photos, hash chain, treasurer login, Ed25519 signatures. The page and receipt photos can be viewed by anyone; only logged-in users can record.
Not yet: a second approver, many books, many nodes.
## Limitations
Anyone who controls the server can take `kas.key` and then rewrite the data. Deleting the last entry is also undetected. Copies on other nodes and OpenTimestamps close these gaps. Record the public key elsewhere so key replacement is detected. Back up `kas.key`.
