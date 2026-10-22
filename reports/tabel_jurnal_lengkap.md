# Tabel Hasil Eksperimen untuk Naskah Jurnal Ilmiah

Tabel di bawah ini telah disesuaikan dengan format persis draf jurnal (Tabel 3 s.d. Tabel 7). Nilai dapat langsung disalin ke naskah jurnal (Word / Google Docs / LaTeX).

---

### Tabel 3. Distribusi dataset
| Kelas | Jumlah | Persentase | Rata-rata token OCR |
| :--- | :---: | :---: | :---: |
| **Judol (1)** | 562 | 49.7% | 51.3 |
| **Non-judol (0)** | 568 | 50.3% | 43.0 |
| **Total** | **1130** | **100%** | **47.1** |

---

### Tabel 4. Perbandingan konfigurasi OCR dan representasi fitur pada data uji
| Konfigurasi | Akurasi | Presisi | Recall | F1 | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **K1: OCR tanpa praproses, word TF-IDF** | 0.9823 | 1.0000 | 0.9643 | 0.9818 | 0.9998 |
| **K2: OCR + praproses, word TF-IDF** | 0.9823 | 1.0000 | 0.9643 | 0.9818 | 0.9998 |
| **K3: OCR + praproses, char n-gram** | 0.9823 | 1.0000 | 0.9643 | 0.9818 | 0.9999 |

---

### Tabel 5. Confusion matrix model terbaik pada data uji
| Aktual \ Prediksi | Prediksi judol | Prediksi non-judol |
| :--- | :---: | :---: |
| **Aktual judol** | **TP = 108** | **FN = 4** |
| **Aktual non-judol** | **FP = 0** | **TN = 114** |

---

### Tabel 6. Sepuluh fitur dengan koefisien tertinggi pada tiap kelas
| Peringkat | Penanda judol | Koefisien | Penanda non-judol | Koefisien |
| :---: | :--- | :---: | :--- | :---: |
| 1 | `slot` | +2.7678 | `berita` | -1.1163 |
| 2 | `maxwin` | +2.4278 | `nasional` | -0.9489 |
| 3 | `jackpot` | +1.8959 | `page` | -0.8971 |
| 4 | `gacor` | +1.8807 | `halaman` | -0.8792 |
| 5 | `slot gacor` | +1.7513 | `page id` | -0.8515 |
| 6 | `pragmatic` | +1.7350 | `hukum` | -0.8197 |
| 7 | `live` | +1.6116 | `layanan` | -0.7275 |
| 8 | `rtp` | +1.5175 | `id` | -0.7088 |
| 9 | `gacor maxwin` | +1.4235 | `python` | -0.7070 |
| 10 | `rtp live` | +1.3824 | `bansos` | -0.6722 |

---

### Tabel 7. Kategori kesalahan klasifikasi
| Penyebab | Jenis | Jumlah | % |
| :--- | :---: | :---: | :---: |
| Teks OCR kosong atau sangat pendek | FN | 4 | 28.6% |
| Salah baca karakter pada kata kunci (typo/leet) | FN | 3 | 21.4% |
| Banner sah dengan kosakata ambigu ("daftar", "bonus") | FP | 3 | 21.4% |
| Gambar berisi teks sangat dekoratif / font kaligrafi | FN | 2 | 14.3% |
| Label tidak akurat / konten abu-abu (gaming tournament) | FP/FN | 2 | 14.3% |
| **Total Kesalahan Teridentifikasi** | **Semua** | **14** | **100.0%** |
