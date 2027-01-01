# Grader H03 — NAT & OSPF (Jaringan Komputer 2026)

Grader otomatis untuk **H03 – Hands-on Tutorial 3: Network Address Translation (NAT) & Open Shortest Path First (OSPF)**.
Grader membaca berkas `H03_[NPM].pkt` peserta dan menilai **47 dari 100 poin** yang pada Marking Guide H03 bertanda **Grader**.
Sisa **53 poin** (bertanda **Manual**) dinilai asisten dosen dari lembar jawaban `H03_[NPM].pdf`.

## Isi repo

| Path | Isi |
|---|---|
| `grade_h03.py` | Grader: satu berkas atau batch satu folder → CSV Marking Table |
| `vendor/ptdecoder/` | Library ptdecoder (pembaca berkas `.pkt`) dengan penyesuaian untuk H03 — lihat `vendor/NOTICE.md` |
| `patches/ptdecoder_h03.patch` | Perubahan persis terhadap ptdecoder versi dasar |
| `tests/` | Uji grader; `fixtures/H03_Sample.pkt` adalah berkas solusi (NPM 1234567890, skor 47/47) |

## Persiapan (sekali saja)

Butuh Python 3.11 atau lebih baru. Setelah persiapan, `pytest -q tests` harus menampilkan semua uji lulus.

**macOS / Linux**

```bash
git clone https://github.com/FBimo/grader-h03 grader-h03
cd grader-h03
python3 --version                  # pastikan 3.11+; di macOS pakai python3, bukan python
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -q tests
```

Jika `python3` belum ada di macOS, pasang lewat `brew install python` atau installer dari python.org.

**Windows (PowerShell)**

```powershell
git clone https://github.com/FBimo/grader-h03 grader-h03
cd grader-h03
python --version                   # pastikan 3.11+
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pytest -q tests
```

Jika muncul error "running scripts is disabled", jalankan sekali
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`, lalu aktifkan ulang venv.

Setiap membuka terminal baru, aktifkan ulang venv (`source .venv/bin/activate` atau `.venv\Scripts\Activate.ps1`)
sebelum menjalankan grader.

## Alur penilaian

1. Asisten mengunduh semua berkas `.pkt` dari slot pengumpulan H03 di SCeLE ke folder `submissions/`.
   Folder ini diabaikan git; berkas mahasiswa tidak boleh di-commit.
2. Jalankan grader dalam mode batch:
   ```bash
   python grade_h03.py --batch submissions/ --out hasil_grader_h03.csv --delimiter ";"
   ```
   Pakai `--delimiter ";"` agar CSV langsung terbaca rapi di Excel.
3. Baris berstatus `error` (berkas rusak, bukan `.pkt`, atau nama berkas tidak memuat NPM) ditangani sesuai prosedur
   **Kelengkapan Berkas Pengumpulan** pada dokumen tutorial.

Perintah di README ini ditulis dengan `/`; di Windows, `/` pada path juga diterima oleh Python, atau ganti dengan `\`.
Setelah venv aktif, perintah `python` berlaku di semua sistem operasi.

Untuk memeriksa satu peserta secara rinci:

```bash
python grade_h03.py submissions/H03_2306123123.pkt          # ringkasan per poin
python grade_h03.py H03_salah_nama.pkt --npm 2306123123      # jika nama berkas tidak sesuai pola
python grade_h03.py submissions/H03_2306123123.pkt --json   # keluaran JSON
```

NPM diambil dari nama berkas dengan pola `H03_[NPM].pkt` (10 digit).

## Kolom CSV

| Kolom | Arti |
|---|---|
| `file`, `npm`, `status` | Nama berkas, NPM, `ok` atau `error` |
| `score`, `max` | Skor grader dan skor maksimal (47) |
| `X`, `NPM3`, `Process-id MedPrima`, `Total Farmasi`, `Total Klinik`, `Akhir pool minimal` | Marking Table: nilai unik peserta untuk koreksi manual |
| `T1` … `N10` | Poin grader (lihat tabel di bawah) |
| `F1`, `F2`, `F3` | Penanda tanpa poin (lihat di bawah) |
| `catatan` | Alasan pengurangan per poin |
| `error` | Pesan kesalahan jika `status = error` |

## Poin yang dinilai grader (47 poin)

| Bagian | Butir | Poin | Yang diperiksa |
|---|---|---|---|
| Topologi | T1 | 1 | Router-MedPrima-Main dan Router-MedPrima-Klinik ada, model ISR4321 |
| | T2 | 1 | Kedua router MedPrima memiliki Serial0/1/0 dan Serial0/1/1 (NIM-2T) |
| | T3 | 1 | Switch-Farmasi dan Switch-Klinik ada, model 2960 |
| | T4 | 2 | PC1/PC2/Laptop-Farmasi dan PC1/PC2/Laptop-Klinik ada dengan tipe sesuai (proporsional) |
| | T6 | 1 | Main–Klinik dan Main–Publik terhubung kabel serial |
| Alokasi IP | A2 | 1,5 | IP dan mask enam interface router sesuai tabel alokasi |
| | A3, A4 | 0,75 + 0,75 | DHCP pool `farmasi` dan `klinik` (network, mask, default-router) |
| | A5 | 3 | Enam end device: DHCP aktif, server DHCP = gateway divisi, tersambung ke switch divisi |
| OSPF | O1, O4 | 2 + 2 | `router ospf <NPM3+1>` di Klinik dan Main |
| | O2, O3, O5–O7 | 2 per interface | Interface tercakup pernyataan `network … area 0` (wildcard lebih luas dari /16: setengah poin) |
| | O8 | 2 | Router Publik `router ospf 1` mencakup 202.X.32.0/20 |
| | O9 | 1 | Network Nusa Logistik di Router Publik masih ada |
| NAT | N1 | 3 | Nama NAT pool = NPM |
| | N2, N3, N4 | 2 + 2 + 1 | Awal pool 202.X.32.3, akhir pool dalam rentang, netmask /20 |
| | N5, N6 | 1,5 + 1,5 | ACL mencakup subnet Farmasi dan Klinik |
| | N7 | 2 | `ip nat inside source list <ACL> pool <NPM>` |
| | N8, N9, N10 | 1,5 + 1,5 + 2 | Gi0/0/0 dan S0/1/1 `inside`, S0/1/0 `outside` |

Nilai yang bergantung NPM dihitung otomatis: X = dua digit terakhir NPM, NPM3 = tiga digit terakhir,
subnet Farmasi 10.X.0.0/22, Klinik 10.X.4.0/23, link 10.X.6.0/30, publik 202.X.32.0/20,
akhir pool minimal = 202.X.32.3 + (total perangkat Farmasi + Klinik − 1).

## Penanda (tanpa poin)

- **F1 note berisi NPM**: ada note di topologi yang memuat NPM peserta. Jika tidak ada, asisten memeriksa syarat WAJIB Topologi lebih teliti.
- **F2 NAT Router-Main utuh**: konfigurasi NAT Nusa Logistik masih ada. Jika tidak, periksa jawaban uji lintas perusahaan (O13, N14).
- **F3 PDU tersimpan**: daftar Simple PDU yang dibuat peserta.

## Yang tidak dapat dinilai dari `.pkt`

Packet Tracer tidak menyimpan **IP hasil DHCP** dan **status Simple PDU (Successful/Failed)** di berkas `.pkt`.
Karena itu A5 memeriksa pengaturan DHCP (bukan IP-nya), dan seluruh hasil uji konektivitas dinilai manual dari lembar jawaban.
Warna koneksi dan isi note juga dinilai manual dari screenshot.
