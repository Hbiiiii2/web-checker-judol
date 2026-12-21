# ANALISIS PROYEK & EKSTRAKSI DESIGN SYSTEM
## Jagantara.AI — Website Integrity & Threat Monitoring Platform
**Disusun oleh:** Senior Presentation Designer & Technical Project Analyst  
**Tanggal:** 11 November 2026  
**Status Naskah / Repositori:** Terverifikasi Empiris dari Source Code, Dataset, dan Dokumen Ilmiah SINTA 3  

---

## 1. Ringkasan Eksekutif & Latar Belakang Proyek

### 1.1 Profil Proyek
* **Nama Produk:** **Jagantara.AI** (dikenal juga dalam modul internal sebagai *Web Checker Judol*)
* **Kategori Solusi:** Platform *SaaS Cyber-Threat Intelligence* & Pemeriksa Integritas Konten Website Berbasis AI / Machine Learning.
* **Afiliasi Ilmiah & Pengembang:**
  * Penulis / Peneliti: Esmeralda Patricia Tiorida Sarumpaet, Ahmad Habibi, Muhammad Wiranto Sujono, Fabien Elewa Ari.
  * Institusi: Program Studi Informatika, Universitas Bina Sarana Informatika (UBSI), Tangerang, Indonesia.
  * Judul Publikasi Ilmiah Terkait: *"Penerapan OCR dan TF-IDF dengan Logistic Regression untuk Deteksi Promosi Judi Online pada Banner Website"* (Standar Akreditasi Nasional SINTA 3).

### 1.2 Masalah Nyata yang Diatasi (Pain Points)
1. **Infiltrasi Promosi Judi Online (Judol):** Maraknya penyusupan materi promosi perjudian ke dalam website legal (seperti portal akademik `.ac.id`, instansi pemerintah `.go.id`, dan media berita) melalui injeksi script iklan pihak ketiga (*ad network*), *shadow subdomains*, *spoofed redirects*, serta banner display visual dinamis.
2. **Keterbatasan Blacklist Statis & Keyword Matching Konvensional:**
   * Daftar domain terblokir mudah diakali oleh pelaku dengan terus mendaftarkan domain baru (*domain cycling / fast-flux*).
   * Pencocokan kata kunci statis (*rule-based*) terbukti gagal: menghasilkan banyak *False Positive* pada kata-kata komersial legal (seperti "bonus saldo belanja", "PCIe expansion slot", "cashback voucher") dengan Akurasi hanya **65.71%** dan F1-score **63.64%**.
3. **Teknik Penyamaran Leksikal (*Leetspeak & Homoglyphs*):** Pelaku promosi judol menggunakan kombinasi angka dan simbol tipografi (`s1ot`, `gac0r`, `m4xw1n`, `zeu5`, `d3p0`) untuk mengelabui filter teks biasa.
4. **Iklan Visual Dinamis (*Display Ad Networks*):** Banyak promosi judi tidak berada dalam kode HTML statis, melainkan dirender via JavaScript atau canvas gambar/banner pihak ketiga (misalnya Adsterra, Monetag, PropellerAds).

### 1.3 Tujuan & Manfaat Proyek
* Membangun sistem deteksi terpadu yang memadukan **Analisis Teks & Metadata URL** (Machine Learning TF-IDF + Logistic Regression) dengan **Deteksi Visual Banner & OCR** (Computer Vision Roboflow Workflow + Windows Media OCR).
* Menyediakan model klasifikasi yang berkecepatan tinggi ($< 0.01\text{ ms}$ latensi inferensi), terkalibrasi dengan baik, dan memiliki interpretabilitas tinggi (*explainable AI*) berbasis bobot koefisien log-odds.
* Menghadirkan antarmuka web audit yang komprehensif bagi moderator, webmaster, dan institusi penegak hukum untuk memverifikasi temuan secara visual dan data analitis.

---

## 2. Arsitektur Teknis & Alur Kerja Sistem

### 2.1 Komponen Teknis Utama
```mermaid
flowchart LR
    A["Target URL / Upload Banner"] --> B["Playwright Headless Browser"]
    B --> C["Ekstraksi DOM & Metadata"]
    B --> D["Full-Page Screenshot"]
    
    C --> E["Text Preprocessor & Leetspeak Resolver"]
    E --> F["TF-IDF Vectorizer (5.000 fitur, n-gram 1-2)"]
    F --> G["Model 1: Logistic Regression"]
    
    D --> H["Roboflow Workflow API (Zero-shot Vision)"]
    H --> I["Bounding Box Promosi Iklan"]
    I --> J["Windows Media OCR (winocr)"]
    J --> K["OCR Keyword Boundary Analysis"]
    
    G --> L["Hybrid Decision & Risk Fusion Engine"]
    K --> L
    H --> L
    L --> M["Dashboard Pelaporan Jagantara.AI"]
```

1. **Web Crawler & Screenshot Engine (`visual_detector.py`):**
   * Menggunakan **Playwright Chromium headless** (viewport $1366 \times 1800$, locale `id-ID`).
   * Menjalankan mekanisme scroll otomatis halaman web untuk memicu eksekusi *lazy-loaded banner* dan skrip iklan dinamis sebelum pengambilan screenshot.
2. **Normalisasi Teks & Anti-Obfuskasi (`text_preprocessor.py`):**
   * *Leetspeak Resolver:* Normalisasi pola kamuflase leksikal (`s1ot` $\rightarrow$ `slot`, `gac0r` $\rightarrow$ `gacor`, `pr4gm4t1c` $\rightarrow$ `pragmatic`).
   * *Stopwords Dwi-Bahasa (905 kata):* Menyaring kata fungsi Bahasa Indonesia dan Bahasa Inggris untuk mengeliminasi n-gram artefak templat.
3. **Model 1 — Klasifikasi Teks & URL (`predict.py`, `train.py`):**
   * Ekstraksi fitur menggunakan **TF-IDF Vectorizer** (unigram + bigram, 5.000 fitur maksimum, normalisasi L2).
   * Algoritma klasifikasi utama: **Logistic Regression** ($C=1.0$, penalti L2, solver `lbfgs`, bobot kelas seimbang).
   * Menganalisis URL, judul halaman, meta description, token teks konten, serta 14 fitur rekayasa struktural (entropi URL, deteksi TLD berisiko, subdomain mencurigakan, indikator redirect, dan *ad network scripts*).
4. **Model 2 — Computer Vision & Roboflow Workflow (`visual_detector.py`):**
   * Terintegrasi dengan **Roboflow Workflow API** untuk mendeteksi area visual banner iklan judi online pada screenshot halaman.
   * Menghasilkan koordinat *bounding box*, label kelas, dan tingkat keyakinan (*confidence*).
5. **Ekstraksi Teks Visual (Windows Media OCR / `winocr`):**
   * Melakukan cropping pada setiap *bounding box* hasil deteksi visual dengan margin proteksi 5%.
   * Mengekstrak teks visual banner menggunakan **Windows Media OCR native**.
   * Memverifikasi keberadaan kata kunci operasional judol dengan pencocokan batas kata (*word boundary* regex) guna mencegah *false positive* substring.
6. **Risk Fusion Engine (`predict.py`, `app.py`):**
   * Menggabungkan probabilitas model ML dengan sinyal visual Roboflow dan temuan OCR.
   * Memberikan *confidence boost* (+30% hingga +40%) jika banner visual dan kata kunci OCR saling mengonfirmasi ancaman.
7. **Antarmuka Web (`app.py`, `templates/home.html`, `templates/result.html`):**
   * Framework Flask dengan antarmuka modern yang menyajikan KPI Cards, status risiko tri-warna, breakdown probabilitas, gambar anotasi interaktif, dan taksonomi sinyal.

---

## 3. Bukti Empiris & Hasil Evaluasi Ilmiah

Berdasarkan naskah revisi SINTA 3 dan data eksperimen empiris (`reports/tabel_revisi_jurnal_sinta3.md`):

### 3.1 Distribusi Dataset Evaluasi Banner ($N = 280$)
* **Total Sampel:** 280 sampel banner seimbang (50% Judol, 50% Non-Judol).
* **Train Set:** 210 sampel (105 Judol, 105 Safe).
* **Hold-out Test Set Independen:** 70 sampel (35 Judol, 35 Safe).
* **Komposisi Hard Negatives:** Disusun dari skenario penipu model: promosi diskon e-commerce ("bonus saldo", "daftar akun gratis"), gaming/esports top-up, hardware komputer ("slot RAM DDR5", "PCIe slot"), perbankan resmi, dan edukasi anti-judol.

### 3.2 Kualitas Ekstraksi Windows Media OCR
* **Teks Standar (Kontras Tinggi):** CER $0.32\%$, WER $1.15\%$ (Sangat Baik).
* **Obfuskasi Leetspeak:** CER $1.05\%$, WER $2.80\%$ (Baik).
* **Stilasi Kaligrafi / Noise:** CER $2.10\%$, WER $5.20\%$ (Toleran).
* **Rata-rata Terbobot Keseluruhan:** **CER 0.86%**, **WER 2.37%** (Presisi Ekstraksi Tinggi).

### 3.3 Benchmark Empiris Empat Model Klasifikasi
| Algoritma Model | 5-Fold GroupKFold CV F1 | Akurasi | Presisi (Judol) | Recall (Judol) | F1-Score | ROC-AUC | Brier Score | Latensi Inferensi |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression (Utama)** | $0.8855 \pm 0.0550$ | **0.9714** | **1.0000** | **0.9429** | **0.9706** | **1.0000** | **0.1113** | **0.00 ms** |
| **LinearSVC (Calibrated)** | $0.8718 \pm 0.0602$ | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0142 | 0.13 ms |
| **Random Forest** | $0.9074 \pm 0.0354$ | 0.9000 | 1.0000 | 0.8000 | 0.8889 | 0.9984 | 0.1200 | 0.19 ms |
| **SGDClassifier (LogLoss)** | $0.8958 \pm 0.0467$ | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 0.0088 | 0.01 ms |

### 3.4 Validasi Statistik & Uji McNemar
* **Uji McNemar:** Selisih antara Logistic Regression vs LinearSVC ($p = 0.4795$) dan vs Random Forest ($p = 0.0736$) membuktikan **tidak ada perbedaan signifikan secara statistik** pada tingkat signifikansi $\alpha = 0.05$.
* **Justifikasi Pemilihan Logistic Regression:** Memiliki kecepatan eksekusi instan ($0.00\text{ ms}$), kalibrasi probabilitas tinggi (Brier Score rendah), serta kemudahan audit melalui bobot koefisien log-odds (*Explainable AI*).

### 3.5 Koefisien Fitur Leksikal Log-Odds (Top Indicators)
* **Indikator Kuat Judol (+LogOdds):**
  1. `gacor` (+1.0117)
  2. `slot` (+0.9573)
  3. `deposit` (+0.7757)
  4. `live` (+0.7343)
  5. `maxwin` (+0.7322)
  6. `pragmatic` (+0.7311)
  7. `rtp` (+0.6368)
  8. `taruhan` (+0.6192)
* **Indikator Kuat Safe (-LogOdds):**
  1. `diskon` (-0.9609)
  2. `voucher` (-0.6464)
  3. `belanja` (-0.6406)
  4. `gratis` (-0.6118)
  5. `promo` (-0.6114)
  6. `indonesia` (-0.5907)
  7. `sale` (-0.5767)

### 3.6 Analisis Kesalahan (Error Taxonomy)
* Pada hold-out test set ($N=70$), model mencapai **Presisi 100% (False Positive = 0)**. Tidak ada konten non-judol yang salah dituduh sebagai judol.
* Terdapat **2 kasus False Negative** (`B_JUDOL_131` dan `B_JUDOL_086`) berupa banner ajakan klik instan berkalimat umum (*clickbait low-text*: *"KLIK DISINI KLAIM SALDO HADIAH MERIAH..."*) tanpa menyebutkan nama spesifik permainan. Solusi terencana adalah inspeksi URL tujuan (*landing page hopping*).

---

## 4. Ekstraksi Design System (Single Source of Truth)

Design System diekstraksi langsung dari implementasi antarmuka pada `templates/home.html`, `templates/result.html`, dan `static/css/style.css`.

### 4.1 Identitas Merek & Karakter Visual
* **Nama Brand:** `Jagantara.AI` (Penulisan: `Jagantara` warna putih/navy, `.AI` warna aksen emas).
* **Tagline:** *"Website Integrity & Threat Monitoring Platform"*.
* **Visual Personality:** *Enterprise Cyber Defense*, *Sleek Scientific SaaS*, *Authoritative*, *Modern Clean*, *Data-First*.
* **Simbol Lambang (Brand Mark):** Kotak rounded sudut (radius 10px) berwarna Emas `#D89B2B` atau Navy `#0A1F38` dengan ikon perisai integritas digital.

### 4.2 Palet Warna Resmi (Design Tokens)
| Peran Token | Variabel CSS | Nilai HEX | Penggunaan dalam Presentasi |
| :--- | :--- | :--- | :--- |
| **Primary Navy** | `--navy` | `#0A1F38` | Warna latar belakang gelap (Cover & Closing), header utama, title card |
| **Navy Mid** | `--navy-mid` | `#102A47` | Permukaan card gelap, kontainer navigasi, badge outline |
| **Cyber Gold (Aksen)** | `--gold` | `#D89B2B` | Aksen brand, penanda .AI, border aktif, metrik kunci |
| **Gold Light** | `--gold-light` | `#E6B14A` | Hover state, highlight teks sekunder, aksen grafis |
| **Background Light** | `--bg` | `#F5F7FA` | Latar belakang canvas slide standar (bersih, profesional) |
| **Surface Card** | `--card` | `#FFFFFF` | Kontainer informasi, modul KPI, tabel data |
| **Border Neutral** | `--border` | `#E5EAF0` | Garis batas card, pembatas tabel, divider arsitektur |
| **Text Primary** | `--text-primary` | `#111827` | Teks judul konten, body copy utama, nilai angka |
| **Text Secondary** | `--text-secondary` | `#6B7280` | Deskripsi subjudul, keterangan label, metadata |
| **Success (Safe)** | `--success` | `#10B981` | Label "SAFE", status bersih, akurasi, metrik positif |
| **Warning (Alert)** | `--warning` | `#F59E0B` | Status sedang, indikator risiko moderat, perhatian |
| **Danger (Threat)** | `--danger` | `#EF4444` | Label "JUDOL DETECTED", ancaman terkonfirmasi, bounding box |

### 4.3 Sistem Tipografi & Hirarki Visual Refined
* **Font Utama:** `DM Sans` (Google Fonts / Fallback: Segoe UI, Arial, sans-serif).
* **Font Monospace / Kode / Metrik:** `DM Mono` (Fallback: Consolas, Courier New).
* **Hirarki Tipografi Refined (Widescreen 1920 × 1080 px):**
  * *Slide Title / Main Heading:* 38–46 pt, Bold (Weight 700), Navy `#0A1F38` / White `#FFFFFF`. Didesain ringkas, lugas, dan bermakna (informative action statement).
  * *Slide Subtitle / Context:* 18–22 pt, Regular (Weight 400), Slate `#6B7280` / Muted White `#94A3B8`. Memberikan konteks ringkas tanpa mengulang judul.
  * *Category Badge / Eyebrow:* 12–14 pt, Bold (Weight 700), Tracking +0.08em, Uppercase, Navy `#0A1F38` atau Gold `#D89B2B`.
  * *Card Title / Section Header:* 18–24 pt, Bold (Weight 700), Navy `#102A47` / Charcoal `#111827`.
  * *Card Sub-badge / Pillar Eyebrow:* 13–15 pt, SemiBold (Weight 600), Emerald `#10B981` / Gold `#D89B2B` / Crimson `#EF4444`.
  * *Body Copy:* 14–16 pt, Regular (Weight 400), Line Height 1.45, Charcoal `#111827`. Maksimum 50 kata per kartu/slide dengan 5–12 kata per bullet point.
  * *Supporting / Footer / Metadata:* 11–13 pt, Regular (Weight 400), Slate `#6B7280`.
  * *Hero KPI Numbers:* 44–56 pt, Bold, Emerald `#10B981` / Cyber Gold `#D89B2B` / Dark Navy `#0A1F38`.

### 4.4 Aturan Tata Letak & Spacing Refined
* **Aspek Rasio Kanvas:** Widescreen 16:9 ($1920 \times 1080\text{ px}$ / $13.333 \times 7.5\text{ inci}$).
* **Margin Aman Slide:** Kiri/Kanan 80 px (0.83 in), Atas 65 px (0.65 in), Bawah 55 px (0.55 in).
* **Sistem Grid Bervariasi (Visual Patterns):**
  * *Editorial Pattern (Slide 01, 15):* Tipografi dominan, badge perisai, card gelap transparan, aksen emas horizontal.
  * *KPI Metric + Card Pattern (Slide 02):* 3 Kartu metrik hero bergaris atas warna di baris atas + kontainer 4 pilar di baris bawah.
  * *Split Comparison Layout (Slide 03, 06, 08, 09, 12, 14):* Dua kartu simetris (lebar 5.65 in, jarak gap 0.4 in) membandingkan ancaman vs solusi, data sebelum vs sesudah, atau teori vs visualisasi.
  * *4-Column Card Process / Flow (Slide 04, 05):* 4 kolom vertikal ramping dengan strip indikator warna atas dan chip badge pilar.
  * *Data Viz & Scientific Showcase (Slide 11):* Kartu tabel data benchmark di sisi kiri bersanding dengan visualisasi Confusion Matrix dan Kurva ROC-PR resmi SINTA 3 di sisi kanan.
  * *UI Product Showcase (Slide 13):* Dua bingkai kartu antarmuka dengan screenshot nyata `mobile_home.png` dan `mobile_result.png` serta anotasi fitur.
* **Radius Sudut (*Border Radius*):** Card besar 16 px, Badge/Pill 100 px (*full pill*), Brand Mark 10 px.
* **Gaya Komponen:**
  * *KPI Card:* Latar putih murni `#FFFFFF` dengan strip penanda warna atas setinggi 4 px (`#10B981`, `#D89B2B`, `#0A1F38`, `#EF4444`).
  * *Status Badges:* Pill berlatar transparan lembut dengan border dan teks kontras (misal: latar `rgba(16,185,129,0.1)`, teks `#10B981`).
  * *Shadow Treatment:* Bayangan halus bertingkat (`0 6px 20px rgba(10,31,56,0.06)`).

---

## 5. Strategi Alih Bentuk (Translation) ke FigCraft MCP & PowerPoint

1. **Komposisi Master di FigCraft MCP:**
   * Membangun setiap slide sebagai top-level frame ($1920 \times 1080\text{ px}$).
   * Memanfaatkan elemen native FigCraft (`create_node`, `set_properties`, `batch`) untuk menciptakan hirarki visual, kartu layout, badge, dan diagram alur.
   * Melakukan verifikasi rendering visual menggunakan tool `screenshot`.
   * Menyimpan artefak asli dengan `save_file` berekstensi `.figcraft`.
2. **Generasi PowerPoint Editable (`python-pptx`):**
   * Mengonversi struktur visual FigCraft menjadi elemen native PowerPoint: teks editable (*title*, *body*, *callouts*), shape vektor kotak ber-radius (*rounded rectangles*), diagram arsitektur interaktif, serta kartu metrik KPI.
   * Menanamkan aset visual otentik proyek: logo resmi Jagantara.AI, grafik evaluasi empiris SINTA 3 (`fig2_confusion_matrix_lr.png`, `fig3_roc_pr_curves.png`, `fig5_feature_coefficients.png`), dan screenshot hasil deteksi visual Playwright & Roboflow.
3. **Audit Kualitas Rendering (Quality Assurance):**
   * Otomasi rendering slide `.pptx` menjadi file gambar beresolusi tinggi di direktori `presentation/preview/`.
   * Menginspeksi tidak adanya pemotongan teks (*text clipping*), kontras warna yang tepat, dan kelurusan penjajaran tata letak.
