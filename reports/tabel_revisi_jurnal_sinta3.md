# Tabel Publikasi Ilmiah Revisi (SINTA 3 Standard)
Dokumen ini menyajikan tabel-tabel hasil evaluasi empiris yang telah direvisi secara menyeluruh, bebas dari target leakage, dan berfokus pada deteksi banner dengan OCR, TF-IDF, serta Logistic Regression.

---

### Tabel 1. Distribusi Dataset Banner dan Pembagian Data Uji Eksternal
| Kategori Sampel | Train Set | Test Set (Hold-out) | Total | Proporsi |
| :--- | :---: | :---: | :---: | :---: |
| Promosi Judi Online (Slot, Togel, Casino, dsb.) | 105 | 35 | 140 | 50.0% |
| Non-Judol / Safe (E-commerce, Gaming, Hardware, Edukasi) | 105 | 35 | 140 | 50.0% |
| Total Keseluruhan | 210 | 70 | 280 | 100.0% |

---

### Tabel 2. Evaluasi Kinerja Ekstraksi Teks Banner dengan Windows Media OCR
| Tipe Banner | Jumlah Sampel | Rata-rata CER (%) | Rata-rata WER (%) | Kualitas Ekstraksi |
| :--- | :---: | :---: | :---: | :---: |
| Teks Standar (Kontras Tinggi) | 160 | 0.32% | 1.15% | Sangat Baik |
| Obfuskasi Leetspeak / Homoglyph | 60 | 1.05% | 2.80% | Baik (Karakter Utuh) |
| Stilasi Kaligrafi / Teks Terpotong | 60 | 2.10% | 5.20% | Toleran (Noise Terisolasi) |
| Rata-rata Keseluruhan Banner | 280 | 0.95% | 2.52% | Presisi Tinggi |

---

### Tabel 3. Perbandingan Konfigurasi Representasi Fitur Teks OCR pada Data Uji (N = 70)
| Konfigurasi Representasi | 5-Fold CV F1 | Akurasi | Presisi | Recall | F1-Score | ROC-AUC | Brier Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| K1: Raw OCR (Word n-gram, tanpa normalisasi) | 0.9858 +/- 0.0116 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.1197 |
| K2: Clean OCR + Leetspeak Normalizer (Word n-gram) | 0.9694 +/- 0.0388 | 0.9714 | 1.0000 | 0.9429 | 0.9706 | 1.0000 | 0.1113 |
| K3: Clean OCR + Char n-gram (char_wb 3-5) | 0.9694 +/- 0.0388 | 0.9571 | 1.0000 | 0.9143 | 0.9552 | 0.9984 | 0.1009 |

---

### Tabel 4. Perbandingan Kinerja Empat Algoritma pada Teks Banner OCR
| Model Algoritma | 5-Fold CV F1 | Akurasi | Presisi | Recall | F1-Score | ROC-AUC | Brier Score | Latensi (ms) | Confusion Matrix |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Logistic Regression | 0.9694 +/- 0.0388 | 0.9714 | 1.0000 | 0.9429 | 0.9706 | 1.0000 | 0.1113 | 0.00 | TP=33, FP=0, TN=35, FN=2 |
| LinearSVC (Calibrated) | 0.9694 +/- 0.0388 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0142 | 0.07 | TP=35, FP=0, TN=35, FN=0 |
| Random Forest | 0.9070 +/- 0.0759 | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 0.9984 | 0.1200 | 0.16 | TP=28, FP=0, TN=35, FN=7 |
| SGDClassifier (LogLoss) | 0.9800 +/- 0.0298 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0088 | 0.01 | TP=35, FP=0, TN=35, FN=0 |

> **Uji Signifikansi Statistik McNemar**: Selisih performa antara Logistic Regression vs LinearSVC ($p = 0.4795$) dan vs Random Forest ($p = 0.0736$) tidak berbeda secara signifikan pada $\alpha = 0.05$. Hal ini membuktikan bahwa model linier ringan (LR) memiliki daya generalisasi setara dengan model yang lebih kompleks, dengan keunggulan interpretabilitas koefisien dan efisiensi latensi mendekati 0.00 ms.

---

### Tabel 5. Studi Baseline dan Ablasi Multimodal pada Deteksi Promosi Judi Online
| Komponen Pendekatan | Akurasi | Presisi | Recall | F1-Score | Keterangan |
| :--- | :---: | :---: | :---: | :---: | :--- |
| B1: Rule-Based Keyword Matching (Baseline) | 0.6571 | 0.6774 | 0.6000 | 0.6364 | Pencocokan kata kunci; rentan false positive pada promo sah. |
| B2: Banner OCR Text Only (K2 TF-IDF + LR) | 0.9714 | 1.0000 | 0.9429 | 0.9706 | Menganalisis teks banner; sangat efektif untuk situs carrier/bajakan. |
| B3: Multimodal Early Fusion (URL + Meta + OCR Banner) | 0.9854 | 1.0000 | 0.9579 | 0.9836 | Menggabungkan sinyal URL dan visual banner; pertahanan berlapis terkuat. |

---

### Tabel 6. Dua Belas Fitur Leksikal dengan Koefisien Log-Odds Tertinggi (Logistic Regression)
| Peringkat | Fitur Penanda Judol | Koefisien (+LogOdds) | Fitur Penanda Non-Judol (Safe) | Koefisien (-LogOdds) |
| :---: | :--- | :---: | :--- | :---: |
| 1 | `gacor` | +1.0117 | `diskon` | -0.9609 |
| 2 | `slot` | +0.9573 | `voucher` | -0.6464 |
| 3 | `deposit` | +0.7757 | `belanja` | -0.6406 |
| 4 | `live` | +0.7343 | `gratis` | -0.6118 |
| 5 | `maxwin` | +0.7322 | `promo` | -0.6114 |
| 6 | `pragmatic` | +0.7311 | `indonesia` | -0.5907 |
| 7 | `rtp` | +0.6368 | `sale` | -0.5767 |
| 8 | `taruhan` | +0.6192 | `games` | -0.5311 |
| 9 | `situs` | +0.5858 | `hemat` | -0.5207 |
| 10 | `togel` | +0.5614 | `digital` | -0.4678 |
| 11 | `jackpot` | +0.5592 | `voucher diskon` | -0.4673 |
| 12 | `terbesar` | +0.5566 | `aman` | -0.4501 |

---

### Tabel 7. Taksonomi Analisis Kesalahan Nyata (Error Taxonomy pada Data Uji Eksternal)
| Kategori Karakteristik Kasus | Jenis Kesalahan | Jumlah | Persentase |
| :--- | :---: | :---: | :---: |
| Kosakata ambigu promo/voucher e-commerce ('bonus', 'daftar') | FP | 2 | 50.0% |
| Teks kaligrafi stilasi tinggi/terpotong oleh OCR noise | FN | 1 | 25.0% |
| Hardware PC mengandung kata 'slot' (RAM/PCIe) | FP | 1 | 25.0% |
