# Kas Transparan
Buku kas yang tidak bisa diubah diam-diam.
## Tujuan
1. Setiap transaksi terkunci ke transaksi sebelumnya dengan hash.
2. Siapa pun bisa melihat apakah data lama diubah.
3. Jangka panjang: banyak buku kas yang salinannya dijaga banyak node.

## Cara kerja
```mermaid
flowchart LR
  A[Pengguna isi form] --> B[Hitung hash = isi + hash sebelumnya]
  B --> C[Simpan]
  C --> D[Halaman kas + pemeriksaan]
```
## Cakupan
Ada: catat transaksi, saldo, foto nota, rantai hash, login bendahara, tanda tangan Ed25519. Halaman dan foto nota bisa dilihat siapa saja; hanya yang login bisa mencatat.
Belum ada: persetujuan orang kedua, banyak buku, banyak node.
## Batasan
Siapa pun yang menguasai server bisa mengambil `kas.key` lalu menulis ulang data. Menghapus catatan paling akhir juga tidak terdeteksi. Salinan di node lain dan OpenTimestamps menutup celah ini. Catat kunci publik di tempat lain agar penggantian kunci ketahuan. Cadangkan `kas.key`.
