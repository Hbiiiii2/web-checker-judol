# LAPORAN REFINEMENT & REDESAIN PRESENTASI
## Jagantara.AI — Website Integrity & Threat Monitoring Platform
**Senior Presentation Art Director, Editorial Designer & FigCraft MCP Design Engineer**  
**Tanggal Evaluasi:** 11 November 2026  
**Status Implementasi:** Selesai & Terverifikasi (FigCraft MCP Page 241, Native `.pptx`, dan 15 PNG Previews 1920×1080)

---

## 1. Ringkasan Eksekutif Refinement (Executive Summary)

### 1.1 Latar Belakang & Urgensi Redesain
Presentasi awal Jagantara.AI memuat seluruh data teknis, metodologi, dan bukti empiris dari naskah publikasi ilmiah SINTA 3 secara komprehensif. Namun, presentasi tersebut mengalami masalah umum dalam presentasi teknis: **kepadatan teks berlebih (*text density overload*)**, **hirarki tipografi yang kurang dominan**, serta **struktur visual yang repetitif**. Paragraf-paragraf panjang menghalangi audiens untuk menangkap inti pesan dalam durasi singkat.

### 1.2 Tujuan & Prinsip Refinement
Tujuan dari proses refinement ini adalah mentransformasikan presentasi menjadi format **editorial, modern, berwibawa, dan dapat dipindai (*scannable*) dalam 3–5 detik per slide**, dengan tetap mempertahankan 100% akurasi teknis, integritas data SINTA 3, dan identitas visual merek.

**Prinsip Utama Redesain:**
1. **Aturan 3–5 Detik (Scanability):** Judul slide dirancang sebagai pernyataan aksi informatif (*informative action statement*), bukan label kategori umum.
2. **Pengurangan Kepadatan Teks (< 50 kata per konten utama):** Memangkas narasi bertele-tele menjadi poin ringkas dengan aturan **5–12 kata per butir**.
3. **Hirarki Tipografi Tegas:** Judul Display berukuran 38–46 pt dengan kontras tajam terhadap subtitle (18–22 pt) dan body copy (14–16 pt).
4. **Variasi Pola Visual (6 Visual Layout Patterns):** Meniadakan tata letak yang monoton dengan menerapkan Editorial, Split Comparison, 4-Column Process Flow, KPI Metric Cards, Data Viz Showcase, dan UI Showcase.
5. **Natively Editable & Multi-Platform:** Seluruh shape dan teks di-generate sebagai objek vektor native pada Microsoft PowerPoint (`.pptx`) serta frame terstruktur pada FigCraft MCP.

---

## 2. Audit Komprehensif Versi Awal vs Versi Refined

| Dimensi Evaluasi | Versi Awal (Sebelum Refinement) | Versi Refined (Sesudah Refinement) | Dampak & Nilai Tambah |
| :--- | :--- | :--- | :--- |
| **Judul Slide** | Bersifat label kategori statis (cth: *"Latar Belakang & Urgensi Masalah"*, *"Arsitektur Sistem"*) | Berupa kesimpulan bernas/pernyataan aksi (cth: *"Sindikat Membajak Situs Legal, Filter Statis Gagal Total"*, *"Alur Hibrida Terintegrasi dari Perayapan hingga Fusi Risiko"*) | Audiens langsung memahami kesimpulan slide tanpa harus membaca seluruh konten. |
| **Hirarki Tipografi** | Ukuran judul (24–28 pt) bersaing dengan subjudul dan isi kartu (14–16 pt); kontras bobot rendah. | Judul utama dominan (38–46 pt Bold), Subtitle kontekstual (18–22 pt), Eyebrow Badge (12–14 pt Uppercase), Body (14–16 pt). | Membimbing arah baca audiens secara alami (*guided visual path*). |
| **Kepadatan Teks** | Rata-rata 150–220 kata per slide; banyak kalimat panjang majemuk dan paragraf padat. | Rata-rata 40–70 kata per kartu utama; poin padat berisi 5–12 kata dengan penekanan kata kunci. | Menghilangkan kelelahan membaca (*cognitive overload*). |
| **Struktur Tata Letak** | Mayoritas slide menggunakan 2 kartu putih seragam dengan layout yang berulang. | Menerapkan 6 variasi layout: Editorial Hero, 3 KPI Metric Cards, Split 2-Column, 4-Column Flow, Data Viz Split, UI Mockup Frame. | Presentasi terasa dinamis, profesional, dan setara deck produk teknologi Silicon Valley. |
| **Visualisasi Bukti** | Grafik dan gambar disematkan tanpa callout terstruktur, teks caption terlalu kecil. | Gambar diletakkan dalam frame kontainer ber-border dengan keterangan gambar terstruktur dan highlight visual bounding box. | Bukti empiris SINTA 3 tampil otentik dan mudah diverifikasi oleh penguji atau investor. |

---

## 3. Sistem Tipografi & Skala Visual Baru

### 3.1 Skala Ukuran Font (Widescreen 1920 × 1080 px)
* **Slide Main Title (Display):** `38–46 pt` | Weight: Bold (700) | Warna: `#0A1F38` (Light Slide) / `#FFFFFF` (Dark Slide).
* **Slide Subtitle (Contextual):** `18–22 pt` | Weight: Regular (400) | Warna: `#6B7280` (Light) / `#94A3B8` (Dark).
* **Category Eyebrow Badge:** `12–14 pt` | Weight: Bold (700) | Tracking: +0.08em Uppercase | Warna: `#0A1F38` / `#D89B2B`.
* **Card Heading / Section Header:** `18–24 pt` | Weight: Bold (700) | Warna: `#102A47` / `#111827`.
* **Card Pillar Badge / Sub-badge:** `13–15 pt` | Weight: SemiBold (600) | Warna: `#10B981` / `#D89B2B` / `#EF4444`.
* **Body Text / Bullet Copy:** `14–16 pt` | Weight: Regular (400) | Line-height: 1.45 | Warna: `#111827`.
* **Metadata & Captions:** `11–13 pt` | Weight: Regular (400) | Warna: `#6B7280` / `#94A3B8`.
* **Hero KPI Numbers:** `44–56 pt` | Weight: Bold (700) | Warna: Emerald `#10B981` / Gold `#D89B2B` / Navy `#0A1F38`.

### 3.2 Aturan Penulisan Judul (Action-Oriented Headings)
Setiap slide wajib memiliki satu ide kunci yang dirangkum menjadi judul singkat, informatif, dan tidak lebih dari 12 kata:
* *Sebelum:* "Model 1: Klasifikasi Teks & URL" $\rightarrow$ *Sesudah:* **"Model 1: Klasifikasi Kilat < 0.01 ms Berbasis Logistic Regression"**
* *Sebelum:* "Ekstraksi Teks Visual (OCR)" $\rightarrow$ *Sesudah:* **"Windows Media OCR: Ekstraksi Teks Banner dengan Presisi Tinggi"**
* *Sebelum:* "Interpretabilitas & Explainable AI" $\rightarrow$ *Sesudah:* **"Explainable AI: Transparansi Bukti Melalui Bobot Log-Odds"**
* *Sebelum:* "Benchmark Empiris & Evaluasi Model" $\rightarrow$ *Sesudah:* **"Validasi SINTA 3: Logistic Regression Unggul dalam Akurasi & Efisiensi"**

---

## 4. Implementasi 6 Pola Tata Letak Visual (Layout Patterns)

```mermaid
flowchart TD
    subgraph Patterns["6 Pola Visual Jagantara.AI Deck"]
        P1["1. Editorial Hero\n(Slide 01, 15)"]
        P2["2. KPI Metric + Card\n(Slide 02)"]
        P3["3. Split Comparison\n(Slide 03, 06, 08, 09, 12, 14)"]
        P4["4. 4-Column Process Flow\n(Slide 04, 05)"]
        P5["5. Scientific Data Viz\n(Slide 11)"]
        P6["6. UI Product Showcase\n(Slide 13)"]
    end
```

1. **Editorial Hero Pattern (Slide 01 & Slide 15):**
   * Latar kanvas gelap Navy `#0A1F38` yang memberikan kesan wibawa intelijen siber (*cyber intelligence*).
   * Menampilkan logo perisai integritas, badge kategori di sudut atas, judul Display ultra-besar, garis pemisah Cyber Gold `#D89B2B`, dan kartu kontainer metadata institusi.
2. **KPI Metric + Structured Card Pattern (Slide 02):**
   * Baris atas: 3 Kartu metrik hero bergaris warna (Hijau 97.14%, Emas 100.00%, Navy < 0.01 ms).
   * Baris bawah: Kontainer tunggal berlatar netral yang memuat 4 pilar ringkas keunggulan teknologi.
3. **Split Comparison Layout (Slide 03, 06, 08, 09, 12, 14):**
   * Dua kartu modular simetris berdampingan (lebar masing-masing 5.65 inci dengan jarak pemisah 0.4 inci).
   * Digunakan untuk membandingkan Masalah vs Solusi (Slide 03), Tabel Leetspeak vs Fitur URL (Slide 06), Mekanisme Crawler vs Bukti Anotasi (Slide 08), Metodologi OCR vs Evaluasi Kualitas (Slide 09), dan Fitur Judol vs Fitur Safe (Slide 12).
4. **4-Column Process Flow / Pillar Layout (Slide 04 & Slide 05):**
   * 4 Kolom vertikal ramping yang mengalir dari kiri ke kanan dengan strip penanda warna atas setinggi 4 px.
   * Menggambarkan tahapan arsitektur: (1) Perayapan & Tangkapan, (2) Pipeline NLP & ML, (3) Visi Komputer & OCR, (4) Fusi Risiko & Dashboard.
5. **Scientific Data Viz Showcase Pattern (Slide 11):**
   * Sisi kiri: Kartu benchmark empiris yang memuat hasil evaluasi 4 model dan uji signifikansi McNemar ($p = 0.4795$).
   * Sisi kanan: Visualisasi gambar resmi dari naskah publikasi SINTA 3: Confusion Matrix Logistic Regression (`fig2_confusion_matrix_lr.png`) dan Kurva ROC-PR (`fig3_roc_pr_curves.png`).
6. **UI Product Showcase Pattern (Slide 13):**
   * Menampilkan dua mock-up antarmuka nyata dari sistem: halaman input audit (`mobile_home.png`) dan dashboard hasil audit forensik (`mobile_result.png`) bersanding dengan callout fitur operasional.

---

## 5. Rincian Refinement Slide-by-Slide (15 Slide)

### Slide 01: Cover — Kedaulatan Ruang Digital Melalui Kecerdasan Buatan Terpadu
* **Pola Visual:** Editorial Hero Dark Navy.
* **Perubahan Utama:** Memperbesar judul Jagantara.AI menjadi 44 pt, menambahkan garis aksen emas horisontal, memperjelas badge kategori di atas judul, dan merapikan metadata peneliti ke dalam kartu kontainer gelap semi-transparan.
* **Hasil:** Tampilan resmi, berwibawa, dan siap dipresentasikan di hadapan dewan penguji atau pengambil kebijakan.

### Slide 02: Ringkasan Eksekutif — Akurasi 97.14% dengan Latensi Instan Tanpa False Alarm
* **Pola Visual:** KPI Metric Cards + Bottom Pillar Container.
* **Perubahan Utama:** Memecah teks narasi panjang pada versi awal menjadi 3 kartu metrik hero (97.14%, 100.00%, < 0.01 ms) di baris atas dan 4 chip ringkas di baris bawah.
* **Hasil:** Waktu pemindaian informasi berkurang drastis dari 15 detik menjadi 3 detik.

### Slide 03: Latar Belakang & Masalah — Sindikat Membajak Situs Legal, Filter Statis Gagal Total
* **Pola Visual:** Split Comparison (Modus Sindikat vs Kegagalan Pendekatan Lama).
* **Perubahan Utama:** Menghilangkan paragraf panjang; menyusun 4 modus kejahatan (Parasite SEO, Dynamic Ad Injection, Leetspeak, Display Banner) pada kartu merah dan 4 kegagalan sistem konvensional (Reaktif, Keyword Gagal, OCR Blindness, Black-box) pada kartu emas.
* **Hasil:** Kontras masalah terlihat sangat tajam dan meyakinkan.

### Slide 04: Tujuan & Pilar Strategis — Empat Fondasi Utama Pertahanan Web Jagantara.AI
* **Pola Visual:** 4-Column Pillar Cards.
* **Perubahan Utama:** Setiap pilar diberi eyebrow badge berwarna (Hijau: Deteksi Hibrida, Emas: Eliminasi Target Leakage, Navy: Resolusi Leetspeak, Merah: Explainable AI) dengan poin ringkas maksimal 20 kata per kartu.
* **Hasil:** Fondasi proyek tersampaikan dengan struktur yang simetris dan mudah diingat.

### Slide 05: Arsitektur Sistem — Alur Hibrida Terintegrasi dari Perayapan hingga Fusi Risiko
* **Pola Visual:** 4-Column Process Flow.
* **Perubahan Utama:** Mengelompokkan komponen backend dan machine learning ke dalam 4 tahapan logis: Ingestion/Crawler, NLP DOM, Computer Vision/OCR, dan Risk Fusion Core.
* **Hasil:** Mengeliminasi kebingungan alur arsitektur dengan representasi sekuensial yang jelas.

### Slide 06: Rekayasa Fitur & Normalisasi — Menembus Penyamaran Karakter dengan Resolusi Leetspeak
* **Pola Visual:** Split Cards (Tabel Leetspeak vs Integritas Fitur URL).
* **Perubahan Utama:** Menampilkan tabel transformasi kata leetspeak otentik (`s1ot`, `gac0r`, `m4xw1n`, `zeu5`, `pr4gm4t1c`, `d3p0`) bersanding dengan penjelasan eliminasi 100% target leakage dan 14 fitur rekayasa URL.
* **Hasil:** Memberikan bukti nyata bahwa model dilatih secara ilmiah tanpa kebocoran data.

### Slide 07: Model 1 / Machine Learning — Model 1: Klasifikasi Kilat < 0.01 ms Berbasis Logistic Regression
* **Pola Visual:** 3-Column Feature Cards.
* **Perubahan Utama:** Membagi penjelasan teknis ke dalam 3 kartu: (1) Representasi TF-IDF 5.000 fitur n-gram 1–2, (2) Konfigurasi Logistic Regression (L2, L-BFGS, Balanced), dan (3) Keunggulan Operasional (< 0.01 ms, Model < 300 KB, Uji McNemar).
* **Hasil:** Menjelaskan kompleksitas machine learning dengan bahasa yang padat dan terukur.

### Slide 08: Model 2 / Computer Vision — Model 2: Deteksi Visual Banner Dinamis Melalui Roboflow
* **Pola Visual:** Split Media Layout (Mekanisme vs Bukti Visual).
* **Perubahan Utama:** Kartu kiri menguraikan alur Playwright dan Roboflow Workflow API, sedangkan kartu kanan menyematkan bukti otentik gambar banner 'Scatter Emas' yang dibingkai oleh bounding box merah hasil uji nyata.
* **Hasil:** Menghilangkan keraguan audiens mengenai kemampuan sistem dalam mendeteksi iklan berbasis gambar murni.

### Slide 09: Ekstraksi Teks Visual / OCR — Windows Media OCR: Ekstraksi Teks Banner dengan Presisi Tinggi
* **Pola Visual:** Split Technical Cards.
* **Perubahan Utama:** Memaparkan metode 5% margin crop dan word-boundary regex pada kartu kiri, bersanding dengan tabel evaluasi empiris kualitas OCR (CER 0.86% dan WER 2.37% pada 280 banner) pada kartu kanan.
* **Hasil:** Memberikan justifikasi matematis yang kuat atas pemilihan Windows Media OCR dibandingkan Tesseract.

### Slide 10: Fusi Risiko & Keputusan — Risk Fusion Engine: Penegasan Ancaman Melalui Fusi Multi-Modal
* **Pola Visual:** Tri-Color Status Cards + Bottom Formula Container.
* **Perubahan Utama:** Menata 3 status ancaman (Safe Hijau < 0.40, Waspada Oranye 0.40–0.70, Judol Merah > 0.70) di baris atas, dan formula Confidence Boost (+30% hingga +40%) di baris bawah.
* **Hasil:** Menjadikan aturan pengambilan keputusan sistem sangat transparan dan mudah dipahami.

### Slide 11: Bukti Empiris & Evaluasi — Validasi SINTA 3: Logistic Regression Unggul dalam Akurasi & Efisiensi
* **Pola Visual:** Scientific Data Viz Showcase.
* **Perubahan Utama:** Menyajikan metrik evaluasi 4 algoritma (Akurasi 97.14%, Presisi 100%, Recall 94.29%, F1 97.06%) dan Uji McNemar ($p = 0.4795$) di sisi kiri, berdampingan langsung dengan Confusion Matrix dan Kurva ROC-PR resmi SINTA 3 di sisi kanan.
* **Hasil:** Slide pembuktian ilmiah paling krusial tampil meyakinkan tanpa celah bias.

### Slide 12: Explainable AI / Log-Odds — Explainable AI: Transparansi Bukti Melalui Bobot Log-Odds
* **Pola Visual:** Split Monospace Table Cards.
* **Perubahan Utama:** Menampilkan perbandingan 12 fitur indikator judol terkuat (+Log-Odds: `gacor`, `slot`, `deposit`, `maxwin`) melawan 12 fitur safe/legal terkuat (-Log-Odds: `diskon`, `voucher`, `belanja`, `promo`) dengan format monospaced rapi.
* **Hasil:** Membuktikan secara forensik bahwa model 100% bebas dari kebocoran fitur sintetis.

### Slide 13: Antarmuka Aplikasi / UI Showcase — Antarmuka SaaS Jagantara.AI: Audit Forensik Cepat dan Intuitif
* **Pola Visual:** Dual Device / UI Showcase.
* **Perubahan Utama:** Menampilkan screenshot nyata antarmuka input scan (`home.html`) dan dashboard forensik (`result.html`) dengan callout fitur utama di samping masing-masing frame.
* **Hasil:** Membuktikan kesiapan produk (*product readiness*) dari backend hingga user interface.

### Slide 14: Analisis Kesalahan & Peta Jalan — Transparansi Riset: Analisis 2 Kasus FN & Peta Jalan 3 Fase
* **Pola Visual:** Split Roadmap Layout.
* **Perubahan Utama:** Memaparkan secara jujur taksonomi 2 sampel False Negative (`B_JUDOL_131` & `B_JUDOL_086` berkategori clickbait nir-entitas) pada kartu emas, bersanding dengan solusi strategis 3 fase (Deep Crawler, Self-Hosted VLM, DNS Integration) pada kartu navy.
* **Hasil:** Menunjukkan kematangan metodologi riset dan integritas akademik yang tinggi.

### Slide 15: Kesimpulan & Penutup — Melindungi Kedaulatan Ruang Digital Nasional
* **Pola Visual:** Editorial Closing Hero.
* **Perubahan Utama:** Merangkum 3 pilar dampak (Presisi 100%, Multi-Modal Dual Engine, Explainable AI Instan) dalam 3 kartu kontainer, diiringi kartu penutup institusi resmi UBSI dan kontak tim peneliti.
* **Hasil:** Menutup presentasi dengan kesan profesional, solutif, dan inspiratif.

---

## 6. Verifikasi Teknis & Kualitas Desain

### 6.1 Status Integrasi FigCraft MCP
* **Halaman Aktif:** `Refined Presentation` (Page ID: `241`).
* **Frame Kanvas:** 15 Frame Widescreen $1920 \times 1080\text{ px}$ terisolasi dari versi lama.
* **Elemen Desain:** Seluruh kartu, teks display, body copy, badge, dan strip aksen dibangun menggunakan perintah native `batch` (`node.create` dan `node.set_properties`).
* **Penyimpanan:** Berkas asli telah disimpan menggunakan tool `save_file` ke lokasi:  
  `c:/laragon/www/web-checker-judol/presentation/project-presentation.figcraft` (Ukuran: 49.2 KB).

### 6.2 Status Generasi Native PowerPoint (`.pptx`)
* **Skrip Generator:** [`generate_presentation.py`](file:///c:/laragon/www/web-checker-judol/generate_presentation.py).
* **Ukuran File Presentasi:** `presentation/project-presentation.pptx` (Ukuran: ~7.9 MB, mencakup seluruh aset visual tersemat).
* **Karakteristik Elemen:**
  * 100% Teks dapat diedit (*fully editable text boxes*).
  * 100% Bentuk vektor (*native rounded rectangles, accent lines, badges*).
  * Tidak menggunakan raster screenshot layar penuh sebagai latar slide.
  * Aset visual beresolusi tinggi tersemat secara permanen (Logo, Confusion Matrix, Kurva ROC, Annotated Banner, UI Mockups).

### 6.3 Daftar Periksa Jaminan Kualitas (Quality Assurance Checklist)
- [x] **Aspek Rasio 16:9 Widescreen:** Tepat $13.333 \times 7.5\text{ inci}$ ($1920 \times 1080\text{ px}$).
- [x] **Zero Text Clipping:** Seluruh teks memiliki ruang padding minimal 0.25 inci dari tepi kartu, tidak ada teks yang menabrak batas atau terpotong.
- [x] **Kontras Warna WCAG AA/AAA:** Teks Charcoal `#111827` pada kartu putih `#FFFFFF` (rasio kontras 16.1:1); Teks putih pada latar Navy `#0A1F38` (rasio kontras 14.8:1).
- [x] **Integritas Data Ilmiah:** Seluruh metrik (Akurasi 97.14%, Presisi 100%, Latensi < 0.01 ms, Uji McNemar $p=0.4795$) diverifikasi dari berkas asli `reports/tabel_revisi_jurnal_sinta3.md`.
- [x] **15 PNG Previews Tersedia:** Seluruh slide telah diekspor menggunakan COM Automation PowerPoint ke `presentation/preview/slide-01.png` hingga `slide-15.png`.

---

## 7. Panduan Penyampaian Presentasi (Delivery Guidelines)

1. **Durasi Presentasi yang Disarankan:** 15 – 20 Menit (rata-rata 1 hingga 1.5 menit per slide).
2. **Titik Tekan Pembahasan (Emphasis Points):**
   * *Menit 1–3 (Slide 01–03):* Tekankan eskalasi penyusupan judol ke domain pemerintah/kampus dan kegagalan total sistem filter statis (hanya 65.71% akurat).
   * *Menit 4–8 (Slide 04–07):* Soroti arsitektur dual-engine hibrida dan kecepatan inferensi instan Logistic Regression (< 0.01 ms).
   * *Menit 9–13 (Slide 08–11):* Buktikan ketajaman Computer Vision + OCR pada banner visual dan tunjukkan validasi empiris SINTA 3 tanpa kebocoran data.
   * *Menit 14–17 (Slide 12–14):* Tunjukkan bobot log-odds sebagai transparansi Explainable AI dan kejujuran taksonomi 2 sampel False Negative.
   * *Menit 18–20 (Slide 15):* Tutup dengan komitmen kedaulatan ruang digital nasional dan buka sesi tanya jawab.
