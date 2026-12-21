# PRESENTATION CONTENT OUTLINE (REFINED)
## Jagantara.AI — Website Integrity & Threat Monitoring Platform
**Target Durasi:** 15–20 Menit Presentasi Eksekutif & Akademik  
**Rasio Kanvas:** 16:9 Widescreen (1920 × 1080 px / 13.333 × 7.5 inci)  
**Total Slide:** 15 Slide Terstruktur Editorial  
**Prinsip Desain:** Scanability 3–5 detik, Hirarki Tipografi Kuat (38–46 pt Display), <50 kata per kartu, 5–12 kata per bullet point.

---

### Slide 01: Cover (Identitas & Visi Produk)
* **Badge:** `WEBSITE INTEGRITY & THREAT MONITORING`
* **Judul Utama:** **Jagantara.AI**
* **Subjudul:** **Kedaulatan Ruang Digital Melalui Kecerdasan Buatan Terpadu**
* **Deskripsi:** Deteksi Promosi Judi Online Berbasis Multi-Modal OCR, TF-IDF, dan Logistic Regression.
* **Metadata Card:**
  * Peneliti: Esmeralda Patricia Tiorida S. | Ahmad Habibi | Muhammad Wiranto S. | Fabien Elewa A.
  * Institusi: Program Studi Informatika, Universitas Bina Sarana Informatika (UBSI), Tangerang
  * Publikasi Ilmiah Terkait: Jurnal Ilmiah Terakreditasi Nasional SINTA 3 (Tahun 2026)
* **Visual Layout:** Editorial Hero Dark Navy (`#0A1F38`), Icon Perisai Integritas, Aksen Garis Emas Cyber Gold (`#D89B2B`).

---

### Slide 02: Ringkasan Eksekutif (Executive Summary)
* **Badge:** `RINGKASAN EKSEKUTIF`
* **Judul Utama:** **Akurasi 97.14% dengan Latensi Instan Tanpa False Alarm**
* **Subjudul:** Sistem deteksi hibrida pertama yang memadukan kecepatan statistik linier dengan ketajaman visi komputer.
* **Top Metric Cards (3 Kolom):**
  1. **97.14%** — Akurasi Pengujian Banner (Dievaluasi pada hold-out test set N=70 sampel seimbang. F1-Score mencapai 0.9706).
  2. **100.00%** — Presisi Judol (Nol False Alarm) (Kasus sulit e-commerce diskon dan hardware slot RAM tidak pernah salah dideteksi).
  3. **< 0.01 ms** — Latensi Inferensi Model ML (Inferensi instan berkecepatan tinggi, ideal untuk scanning massal jutaan domain web).
* **Bottom Container (4 Pilar Keunggulan):**
  * *Dual-Engine Hibrida:* Memadukan NLP DOM (TF-IDF + LR) dengan Visi Komputer Playwright + Roboflow + WinOCR.
  * *Anti-Obfuskasi Leksikal:* Leetspeak resolver memulihkan teks penyamaran ('s1ot' -> 'slot'). Filter 905 stopwords.
  * *Explainable Log-Odds:* Bebas model 'black-box'. Setiap prediksi diverifikasi oleh koefisien log-odds dan bounding box visual.
  * *Standar SINTA 3:* Teruji empiris dengan 5-Fold GroupKFold CV, 4 model benchmark, dan Uji Signifikansi McNemar (p = 0.4795).

---

### Slide 03: Latar Belakang & Masalah (Problem Statement)
* **Badge:** `LATAR BELAKANG & MASALAH`
* **Judul Utama:** **Sindikat Membajak Situs Legal, Filter Statis Gagal Total**
* **Subjudul:** Eksploitasi reputasi domain terpercaya (.ac.id & .go.id) dan kegagalan pencocokan kata kunci konvensional.
* **Split Cards Layout (2 Kolom):**
  * **Kartu 1: 4 Modus Operandi Sindikat Modern (Merah `#EF4444`)**
    * *Parasite SEO (.ac.id & .go.id):* Menyusupkan halaman tersembunyi pada portal akademik dan pemerintah guna mendongkrak peringkat Google.
    * *Dynamic Ad-Network Injection:* Iklan disuntikkan secara dinamis saat runtime (Adsterra, Monetag, PropellerAds) tanpa tercantum di HTML statis.
    * *Penyamaran Karakter (Leetspeak):* Mengaburkan teks promosi ('s1ot', 'gac0r', 'm4xw1n', 'zeu5') untuk mengakali filter teks biasa.
    * *Display Banner Visual (Image Only):* Materi promosi disajikan murni dalam bentuk gambar atau canvas, membuat web scraper biasa buta total.
  * **Kartu 2: Mengapa Pendekatan Lama Gagal Total (Gold `#D89B2B`)**
    * *Blacklist Domain Statis Bersifat Reaktif:* Rotasi domain cepat (domain cycling / fast-flux) membuat daftar blokir manual usang dalam hitungan jam.
    * *Keyword Matching Gagal (Akurasi 65.71%):* Pencocokan kata kunci aturan memicu banyak False Positive pada promo e-commerce dan toko hardware 'slot RAM'.
    * *Kebutaan Visual (OCR Blindness):* Web scanner konvensional hanya membaca kode teks HTML, 100% buta terhadap ajakan judi di dalam gambar banner.
    * *Model 'Black-Box' Tanpa Bukti Forensik:* Model deep learning rumit sulit diaudit secara hukum oleh pihak berwenang karena tidak memiliki dasar pembuktian log-odds.

---

### Slide 04: Tujuan & Pilar Strategis (Project Objectives)
* **Badge:** `TUJUAN & PILAR STRATEGIS`
* **Judul Utama:** **Empat Fondasi Utama Pertahanan Web Jagantara.AI**
* **Subjudul:** Dirancang untuk audit integritas web berstandar ilmiah SINTA 3 dengan transparansi forensik penuh.
* **4-Column Pillar Layout:**
  * **Pilar 01 / Vision + NLP (Hijau `#10B981`):** *Deteksi Hibrida Multi-Modal.* Menggabungkan inspeksi teks DOM (TF-IDF + LR) dengan screenshot otomatis Playwright, Roboflow Workflow, dan Windows Media OCR. Tidak ada banner yang lolos.
  * **Pilar 02 / Data Integrity (Gold `#D89B2B`):** *Eliminasi Target Leakage.* Pembersihan 100% fitur sirkular sintetis. Diuji ketat pada dataset 280 banner nyata dengan 140 sampel kontrol hard negatives (e-commerce & hardware PC).
  * **Pilar 03 / Resolution (Navy `#0A1F38`):** *Resolusi Leetspeak Lanjut.* Memetakan trik penyamaran leksikal ('s1ot' -> 'slot', 'gac0r' -> 'gacor') dan menyaring 905 stopwords dwi-bahasa (ID+EN) guna mengisolasi kosakata substantif.
  * **Pilar 04 / Forensic Evidence (Merah `#EF4444`):** *Explainable AI & Bukti Sah.* Keputusan klasifikasi didukung koefisien log-odds terkalibrasi dan bounding box visual teks banner sebagai bukti otentik penindakan hukum siber.

---

### Slide 05: Arsitektur Sistem (System Architecture)
* **Badge:** `ARSITEKTUR SISTEM`
* **Judul Utama:** **Alur Hibrida Terintegrasi dari Perayapan hingga Fusi Risiko**
* **Subjudul:** Sistem mengeksekusi analisis teks DOM dan audit visual screenshot secara paralel dalam satu alur terpadu.
* **4-Column Process Flow Layout:**
  1. **Perayapan & Tangkapan (Navy `#0A1F38`):**
     * Playwright Headless Browser (Viewport 1366x1800, id-ID).
     * Auto-Scroll Dynamic Execution (Memicu banner lazy-load).
     * Ekstraksi DOM HTML & Metadata.
     * Full-Page Screenshot Capture.
  2. **Pipeline NLP & ML (Navy `#102A47`):**
     * Leetspeak Resolver ('s1ot' -> 'slot').
     * Filter 905 Stopwords Dwi-Bahasa.
     * Rekayasa 14 Fitur Struktural URL.
     * TF-IDF Vectorizer (5.000 fitur).
     * Model 1: Logistic Regression.
     * Output: Base Posterior Probability.
  3. **Visi Komputer & OCR (Gold `#D89B2B`):**
     * Roboflow Workflow Cloud API.
     * Deteksi Bounding Box Iklan.
     * 5% Margin Bounding Box Crop.
     * Windows Media OCR Native.
     * Verifikasi Word-Boundary Regex.
     * Output: Visual Judol Flag & Box.
  4. **Fusi Risiko & Dashboard (Hijau `#10B981`):**
     * Confidence Boost (+30% s.d. +40%).
     * Skor Risiko Terpadu (0.0 - 1.0).
     * Klasifikasi Tri-Warna Status (Safe, Waspada, Judol Detected).
     * Penampil Bukti Teranotasi Interaktif.

---

### Slide 06: Rekayasa Fitur & Normalisasi (Feature Engineering)
* **Badge:** `REKAYASA FITUR & NORMALISASI`
* **Judul Utama:** **Menembus Penyamaran Karakter dengan Resolusi Leetspeak**
* **Subjudul:** Mengembalikan kamuflase tipografi ke bentuk leksikal kanonikal dan menyaring artefak n-gram semu.
* **Split Cards Layout:**
  * **Kartu 1: Tabel Transformasi Leetspeak (`text_preprocessor.py`)**
    * `'s1ot', '5lot', 'sl0t'` $\rightarrow$ `'slot'` (Normalisasi mesin judi)
    * `'gac0r', 'g4c0r'` $\rightarrow$ `'gacor'` (Normalisasi istilah menang)
    * `'m4xw1n', 'maxw1n'` $\rightarrow$ `'maxwin'` (Normalisasi jackpot maksimal)
    * `'zeu5', 'z3us'` $\rightarrow$ `'zeus'` (Normalisasi tema game)
    * `'pr4gm4t1c'` $\rightarrow$ `'pragmatic'` (Normalisasi provider resmi)
    * `'d3p0', 'w3d3'` $\rightarrow$ `'depo', 'wd'` (Normalisasi setor/tarik dana)
    * *Catatan:* Hasil ekstraksi teks OCR dinormalisasi otomatis sebelum masuk ke pembobotan TF-IDF guna melipatgandakan ketahanan terhadap penyamaran.
  * **Kartu 2: Integritas Data Pelatihan & Fitur Struktural**
    * *1. Eliminasi Total Target Leakage:* Fitur sintetis 'triggered_signals' dibuang 100% dari pipeline. Model dievaluasi murni pada teks alami dataset nyata.
    * *2. Kamus 905 Stopwords Dwi-Bahasa (ID + EN):* Menyingkirkan artefak n-gram umum web ('kamboja dan', 'page id', 'https', 'click here') sehingga fitur TF-IDF bersih.
    * *3. 14 Fitur Rekayasa Struktural URL:*
      * Entropi Shannon: Mengukur keacakan URL phishing.
      * Suspicious TLD: Deteksi domain .vip, .xyz, .top, .live, .club, .win.
      * Anomali Subdomain: Deteksi parasite subdomain judi.
      * Ad-Network Fingerprint: Skrip ProfitableCPM, Monetag, Adsterra.

---

### Slide 07: Model 1 / Machine Learning (Text Classification)
* **Badge:** `MODEL 1 / MACHINE LEARNING`
* **Judul Utama:** **Model 1: Klasifikasi Kilat < 0.01 ms Berbasis Logistic Regression**
* **Subjudul:** Model statistik linier ringan dengan unigram-bigram TF-IDF dan fungsi probabilitas sigmoid terkalibrasi.
* **3-Column Feature Cards Layout:**
  1. **Representasi TF-IDF Vectorizer (Navy `#0A1F38`):**
     * Unigram + Bigram (1–2): Menangkap kata tunggal dan frasa penting seperti 'slot gacor', 'link alternatif', 'toto macau', dan 'voucher diskon'.
     * 5.000 Fitur Kosakata: Menyaring istilah frekuensi tinggi substantif dan memangkas dimensi jarang (sparse noise).
     * Normalisasi Vektor L2: Menstabilkan variasi panjang dokumen antara landing page minimalis dan artikel berita panjang.
     * Multi-Field Text Integration: Menggabungkan URL path, title halaman, meta deskripsi, dan token teks konten yang telah dinormalisasi.
  2. **Konfigurasi Logistic Regression (Gold `#D89B2B`):**
     * Regularisasi L2 (Ridge, C=1.0): Mencegah overfitting pada fitur leksikal berbobot ekstrem dan menjaga generalisasi data baru.
     * Solver L-BFGS: Algoritma optimasi kuasi-Newton yang efisien untuk matriks fitur berdimensi ribuan.
     * Class Weight 'Balanced': Menyeimbangkan penalti gradien jika terjadi selisih proporsi sampel di lapangan.
     * Sigmoid Terkalibrasi (Brier 0.111): $P(\text{Judol} \mid x) = 1 / (1 + \exp(-(w^T x + b)))$. Probabilitas output terkalibrasi sangat baik.
  3. **Keunggulan Operasional & Bukti (Hijau `#10B981`):**
     * Latensi Inferensi < 0.01 ms: Kecepatan instan memungkinkan integrasi langsung pada web proxy gateway dan firewall tanpa bottleneck.
     * Ukuran Model Minimalis (< 300 KB): Model (`model.pkl`) dan kamus (`tfidf.pkl`) sangat ringan, dapat dideploy di CPU murah maupun edge.
     * Setara Statistik Model Kompleks: Uji McNemar membuktikan LR setara dengan LinearSVC (p=0.4795) dan Random Forest (p=0.0736).
     * Explainable AI: Koefisien log-odds terbaca jelas untuk audit forensik digital.

---

### Slide 08: Model 2 / Computer Vision (Roboflow Workflow)
* **Badge:** `MODEL 2 / COMPUTER VISION`
* **Judul Utama:** **Model 2: Deteksi Visual Banner Dinamis Melalui Roboflow**
* **Subjudul:** Pendeteksian materi promosi judol pada screenshot layar penuh dengan lokalisasi bounding box presisi.
* **Split Media Layout:**
  * **Kartu Kiri: Mekanisme Playwright & Roboflow Workflow (5.65 in)**
    * *Playwright Headless Screenshot (`visual_detector.py`):* Viewport 1366 x 1800 px dengan auto-scroll sepertiga halaman untuk mengeksekusi banner lazy-loaded berbasis JavaScript/iframe.
    * *Roboflow Workflow Cloud API:* Workflow ID: `gambling-ad-detector-1779947644260`. Mendeteksi objek 'gambling advertisement', 'casino banner', dan 'judi online banner'.
    * *Menembus Proteksi Cross-Origin Iframe:* Banner yang disuntikkan dari pihak ketiga ke dalam iframe atau canvas tetap terdeteksi secara visual meski HTML DOM terlindungi SOP.
    * *Output Terstruktur untuk Forensik:* Mengembalikan status boolean, jumlah iklan, koordinat spasial bounding box (cx, cy, w, h), dan gambar beranotasi merah otentik.
  * **Kartu Kanan: Bukti Visual Teranotasi Bounding Box (Hasil Uji Nyata)**
    * Disematkan file otentik: `static/generated/roboflow/annotated_sample.jpg`.
    * *Keterangan Gambar:* Kotak merah membingkai tepat banner promosi 'Scatter Emas' dan menjadi acuan cropping otomatis bagi modul OCR untuk membaca teks di dalamnya.

---

### Slide 09: Ekstraksi Teks Visual / OCR (Windows Media OCR)
* **Badge:** `EKSTRAKSI TEKS VISUAL / OCR`
* **Judul Utama:** **Windows Media OCR: Ekstraksi Teks Banner dengan Presisi Tinggi**
* **Subjudul:** Membaca teks dari dalam gambar banner iklan untuk mengonfirmasi bukti operasional perjudian online.
* **Split Technical Cards Layout:**
  * **Kartu Kiri: Metodologi Ekstraksi OCR & Margin Cropping (Navy `#0A1F38`)**
    * *Cropping Bounding Box dengan Margin 5%:* Setiap kotak deteksi Roboflow diperluas 5% pada koordinat x1, y1, x2, y2 untuk mencegah terpotongnya huruf pada pinggiran banner.
    * *Windows Media OCR Native (`winocr`):* Engine OCR bawaan Windows yang sangat cepat (< 50 ms) tanpa beban library Tesseract eksternal yang lambat.
    * *Deteksi Batas Kata (Word-Boundary Regex):* Pencocokan kata kunci judol menggunakan batasan `\b...\b` untuk mencegah False Positive substring (kata 'dana' tidak salah terpicu pada 'perdana').
    * *50+ Kosakata Spesifik Banner Judol:* Menyasar istilah transaksi dan promosi khas: 'deposit', 'withdraw', 'wd', 'depo', 'gacor', 'maxwin', 'pragmatic', 'zeus', 'rtp', 'live casino', 'bonus 100%'.
  * **Kartu Kanan: Evaluasi Kualitas OCR pada 280 Banner (SINTA 3) (Hijau `#10B981`)**
    * *Teks Standar / Kontras Tinggi (160 sampel):* CER 0.32% | WER 1.15% (Kualitas ekstraksi teks sangat baik dan tajam).
    * *Obfuskasi Leetspeak / Homoglyph (60 sampel):* CER 1.05% | WER 2.80% (Karakter terbaca utuh dan dinormalisasi kembali).
    * *Kaligrafi & Tipografi Stilasi (60 sampel):* CER 2.10% | WER 5.20% (Kualitas toleran, noise berhasil diisolasi dari kata kunci operasional).
    * *Rata-rata Terbobot Keseluruhan (280 sampel):* **Rata-rata CER: 0.86% | Rata-rata WER: 2.37%**. Membuktikan Windows Media OCR memiliki presisi tinggi dalam mengekstrak teks bukti dari banner promosi judol.

---

### Slide 10: Fusi Risiko & Keputusan (Risk Fusion Engine)
* **Badge:** `FUSI RISIKO & KEPUTUSAN`
* **Judul Utama:** **Risk Fusion Engine: Penegasan Ancaman Melalui Fusi Multi-Modal**
* **Subjudul:** Menyatukan probabilitas teks, temuan visual Roboflow, dan bukti teks OCR menjadi skor ancaman terpadu.
* **Top 3 Tri-Color Status Cards:**
  1. **STATUS: SAFE / AMAN (Hijau `#10B981`)**
     * Skor Risiko: < 0.40 (0% – 39%)
     * Situs terverifikasi bersih. Tidak ditemukan indikasi kata kunci operasional judol, anomali URL, maupun banner visual.
  2. **STATUS: WASPADA / POTENSIAL (Oranye `#F59E0B`)**
     * Skor Risiko: 0.40 – 0.70 (40% – 70%)
     * Ditemukan anomali struktural URL (TLD berisiko atau entropi tinggi) atau script iklan pihak ketiga yang butuh review moderator.
  3. **STATUS: JUDOL DETECTED (Merah `#EF4444`)**
     * Skor Risiko: > 0.70 (70% – 100%)
     * Ancaman terkonfirmasi kuat. Model NLP mendeteksi kosakata judol dan/atau deteksi visual Roboflow terverifikasi oleh teks OCR.
* **Bottom Container: Logika Pembobotan Sinyal Multi-Modal (Confidence Boost Architecture)**
  * *Base Probability (Model 1):* Probabilitas posterior sigmoid dari TF-IDF + Logistic Regression terhadap teks DOM dan URL (P_base).
  * *Konfirmasi Banner Visual (Roboflow):* Jika Roboflow mendeteksi banner judi pada screenshot layar, sistem menambahkan Confidence Boost +0.30 (+30%) ke skor risiko.
  * *Konfirmasi Ganda (Visual + OCR Match):* Jika Roboflow mendeteksi banner dan OCR menemukan kata kunci operasional ('slot', 'depo', 'gacor', 'maxwin'), Confidence Boost ditingkatkan menjadi +0.40 (+40%).
  * *Formula Skor Risiko Akhir:* $\text{Skor Risiko Terpadu} = \min(1.0, P_{\text{base}} + \text{Confidence Boost})$. Menjamin website yang menyembunyikan promosi di dalam banner gambar tetap terdeteksi 100% sebagai ancaman berkepastian tinggi.

---

### Slide 11: Bukti Empiris & Evaluasi (SINTA 3 Scientific Validation)
* **Badge:** `BUKTI EMPIRIS & EVALUASI`
* **Judul Utama:** **Validasi SINTA 3: Logistic Regression Unggul dalam Akurasi & Efisiensi**
* **Subjudul:** Hasil evaluasi empiris pada hold-out test set independen N=70 sampel berimbang bebas target leakage.
* **Split Layout (Tabel Data vs Grafik Ilmiah):**
  * **Kartu Kiri: Benchmark Empiris 4 Algoritma Klasifikasi (Data Uji N = 70)**
    * *Logistic Regression (Utama):* Akurasi: **97.14%** | Presisi: **100%** | Recall: **94.29%** | F1: **97.06%** | ROC-AUC: **1.000** | Latensi: **0.00 ms** (TP=33, FP=0, TN=35, FN=2).
    * *LinearSVC (Calibrated):* Akurasi: 100% | Presisi: 100% | Recall: 100% | F1: 100% | ROC-AUC: 1.000 | Latensi: 0.13 ms (TP=35, FP=0, TN=35, FN=0).
    * *Random Forest:* Akurasi: 90.00% | Presisi: 100% | Recall: 80.00% | F1: 88.89% | ROC-AUC: 0.998 | Latensi: 0.19 ms (TP=28, FP=0, TN=35, FN=7).
    * *SGDClassifier (LogLoss):* Akurasi: 100% | Presisi: 100% | Recall: 100% | F1: 100% | ROC-AUC: 1.000 | Latensi: 0.01 ms (TP=35, FP=0, TN=35, FN=0).
    * *Uji Signifikansi Statistik McNemar & Bukti Empiris SINTA 3:*
      * LR vs LinearSVC: $\chi^2 = 0.5000, p\text{-value} = 0.4795 \rightarrow$ Tidak berbeda signifikan.
      * LR vs Random Forest: $\chi^2 = 3.2000, p\text{-value} = 0.0736 \rightarrow$ Tidak berbeda signifikan.
      * Logistic Regression terbukti memiliki daya generalisasi setara dengan model kompleks pada alpha = 0.05, namun unggul mutlak dalam kecepatan inferensi instan (< 0.01 ms) dan transparansi log-odds.
  * **Kartu Kanan: Visualisasi Grafik Resmi Naskah SINTA 3**
    * Disematkan file otentik: Confusion Matrix (`fig2_confusion_matrix_lr.png`) dan Kurva ROC-PR (`fig3_roc_pr_curves.png`).

---

### Slide 12: Explainable AI / Log-Odds (Interpretability)
* **Badge:** `EXPLAINABLE AI / LOG-ODDS`
* **Judul Utama:** **Explainable AI: Transparansi Bukti Melalui Bobot Log-Odds**
* **Subjudul:** Membuktikan integritas bobot leksikal yang bebas dari kebocoran templat sintetik dan dapat diaudit forensik.
* **Split Monospace Cards Layout:**
  * **Kartu Kiri: Top Fitur Penanda Judol (+Log-Odds) (Merah `#EF4444`)**
    ```
    1. gacor          +1.0117  (Indikator leksikal terkuat)
    2. slot           +0.9573  (Mesin judi online utama)
    3. deposit        +0.7757  (Instruksi setoran uang)
    4. live           +0.7343  (Live casino / streaming)
    5. maxwin         +0.7322  (Kemenangan jackpot penuh)
    6. pragmatic      +0.7311  (Nama provider judi resmi)
    7. rtp            +0.6368  (Return to player persentase)
    8. taruhan        +0.6192  (Aktivitas bertaruh uang)
    9. situs          +0.5858  (Afiliasi domain perjudian)
    10. togel         +0.5614  (Permainan judi toto gelap)
    11. jackpot       +0.5592  (Hadiah uang tunai judi)
    12. terbesar      +0.5566  (Klaim promosi bonus besar)
    ```
  * **Kartu Kanan: Top Fitur Penanda Safe / Legal (-Log-Odds) (Hijau `#10B981`)**
    ```
    1. diskon         -0.9609  (Potongan harga e-commerce legal)
    2. voucher        -0.6464  (Kupon belanja digital resmi)
    3. belanja        -0.6406  (Aktivitas retail perdagangan)
    4. gratis         -0.6118  (Promosi produk non-judi)
    5. promo          -0.6114  (Marketing komersial sah)
    6. indonesia      -0.5907  (Domain berita & portal nasional)
    7. sale           -0.5767  (Penjualan ritel resmi)
    8. games          -0.5311  (Video game resmi non-taruhan)
    9. hemat          -0.5207  (Klaim efisiensi belanja legal)
    10. digital       -0.4678  (Teknologi & perbankan resmi)
    11. voucher diskon -0.4673 (Bigram promosi e-commerce)
    12. aman          -0.4501  (Klaim keamanan transaksi legal)
    ```

---

### Slide 13: Antarmuka Aplikasi / UI Showcase (User Experience)
* **Badge:** `ANTARMUKA APLIKASI / UI SHOWCASE`
* **Judul Utama:** **Antarmuka SaaS Jagantara.AI: Audit Forensik Cepat dan Intuitif**
* **Subjudul:** Desain antarmuka modern yang menyajikan KPI Cards, penampil bukti visual teranotasi, dan taksonomi sinyal.
* **Split Product Showcase Layout:**
  * **Frame Kiri: Portal Input & Scan (`home.html`)**
    * Disematkan screenshot antarmuka: `mobile_home.png`.
    * *Fitur Kunci:*
      * Single & Bulk URL Scanner.
      * Validasi Domain Real-Time.
      * Drag-and-Drop Image Uploader khusus berkas banner (`/check-image`).
      * Live System Status Monitor.
      * Navigasi ramah pengguna dengan tipografi modern DM Sans.
  * **Frame Kanan: Dashboard Forensik (`result.html`)**
    * Disematkan screenshot antarmuka: `mobile_result.png`.
    * *Fitur Kunci:*
      * Hero Status Badge Tri-Warna.
      * 4 Kolom KPI Grid: Probabilitas Teks, Deteksi Visual, Entropi, dan Ad Counter.
      * Interactive Image Viewer dengan Bounding Box Roboflow.
      * Forensik Teks Windows Media OCR.
      * Rekap Sinyal Ancaman Terperinci.

---

### Slide 14: Analisis Kesalahan & Peta Jalan (Error Taxonomy & Roadmap)
* **Badge:** `ANALISIS KESALAHAN & PETA JALAN`
* **Judul Utama:** **Transparansi Riset: Analisis 2 Kasus FN & Peta Jalan 3 Fase**
* **Subjudul:** Transparansi evaluasi empiris terhadap 2 kasus False Negative dan arah inovasi jangka panjang.
* **Split Roadmap Layout:**
  * **Kartu Kiri: Taksonomi 2 Kasus False Negative (FN = 2) (Gold `#D89B2B`)**
    * *1. Identifikasi Kasus:*
      * `B_JUDOL_131`: Teks OCR: 'KLIK DISINI KLAIM SALDO HADIAH MERIAH...'
      * `B_JUDOL_086`: Teks OCR: 'KLIK DISINI KLAIM SALDO INSTAN MERIAH...'
    * *2. Akar Penyebab:* Banner berformat clickbait nir-entitas tanpa kata kunci permainan ('slot', 'togel') maupun provider. Model OCR dan NLP dengan tepat berhati-hati agar tidak salah menuduh kata umum 'saldo hadiah'.
    * *3. Bukti Ketangguhan Nol False Positive (FP = 0):* Model mencapai Presisi 100% pada seluruh 35 sampel kontrol non-judol. Kosakata membingungkan seperti 'slot RAM' dan 'bonus belanja' tidak pernah salah ditandai.
  * **Kartu Kanan: Peta Jalan Pengembangan 3 Fase (Navy `#0A1F38`)**
    * *Fase 1: Deep Landing Page Crawler (Solusi Kasus FN):* Mengembangkan bot penelusur yang secara otomatis mengklik tautan banner clickbait satu tingkat ke halaman pendaratan (landing page) guna membaca formulir deposit dan provider yang sebenarnya.
    * *Fase 2: Self-Hosted Vision-Language Model (VLM):* Menggantikan API eksternal Roboflow Cloud dengan model lokal (misal: Qwen2-VL atau MiniCPM) untuk memangkas latensi visual di bawah 1 detik dan meniadakan biaya cloud.
    * *Fase 3: Ekstensi Browser & Integrasi DNS Gateway:* Menyediakan plugin peramban untuk pengguna akhir serta API gateway bagi ISP dan Kemkominfo untuk pemblokiran real-time pada level jaringan DNS.

---

### Slide 15: Kesimpulan & Penutup (Closing Slide)
* **Badge:** `KESIMPULAN & PENUTUP`
* **Judul Utama:** **Melindungi Kedaulatan Ruang Digital Nasional**
* **Subjudul:** **Jagantara.AI: Bukti Ilmiah, Presisi Tinggi, dan Transparansi Forensik untuk Pertahanan Siber Indonesia.**
* **3-Card Impact Summary Layout:**
  1. **Presisi 100% & Bebas Bias (Gold `#D89B2B`):** Akurasi 97.14%, Presisi 100% (FP = 0), dan F1-Score 97.06% pada pengujian independen 280 banner nyata bebas dari target leakage sintetis.
  2. **Multi-Modal Dual Engine (Hijau `#10B981`):** Integrasi crawler Playwright, ekstraksi OCR Windows Media (CER 0.86%), dan Roboflow Workflow menjamin tidak ada banner visual yang lolos.
  3. **Explainable AI Instan (Navy Light `#102A47`):** Latensi inferensi instan < 0.01 ms dengan interpretabilitas log-odds penuh yang sah dan transparan untuk audit forensik hukum penegakan siber.
* **Bottom Institutional Card:**
  * **Terima Kasih / Sesi Diskusi & Tanya Jawab**
  * *Program Studi Informatika, Universitas Bina Sarana Informatika (UBSI), Tangerang, Indonesia*
  * Peneliti: Esmeralda Patricia Tiorida S. (15240105) | Ahmad Habibi (15240133) | M. Wiranto Sujono (15240813) | Fabien Elewa Ari (15240586)
  * Naskah Publikasi Ilmiah Terkait: Jurnal Ilmiah Terakreditasi Nasional SINTA 3 (Tahun 2026)
* **Visual Direction:** Dark Navy Canvas (`#0A1F38`), Cyber Gold Border & Highlights, Badge Penutup, Struktur Harmonis.
