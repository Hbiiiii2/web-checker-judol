# OPEN DESIGN INTEGRATION AUDIT & CREATIVE PRESENTATION WORKFLOW
**Project:** `web-checker-judol`  
**Date:** 15 November 2026  
**Status:** Highly Ready (Audit Completed)  

---

## 1. Executive Summary

Audit ini dilakukan untuk mengevaluasi kesiapan integrasi **Open Design MCP** ke dalam proyek ini guna mewujudkan **Creative Presentation Workflow** yang profesional, konsisten, dan dapat digunakan untuk seluruh kebutuhan presentasi (marketing, teknis, edukasi, maupun executive pitching).

### Hasil Utama Audit:
1. **Koneksi MCP & Akun:** Daemon Open Design lokal (`http://127.0.0.1:51584`) aktif dan terhubung. Akun pengguna terotentikasi penuh (`15240133 AHMAD HABIBI`).
2. **Ketersediaan Template & Skill:** Seluruh komponen yang dipersyaratkan (`guizang-ppt`, `html-ppt`, `critique`, serta skill pelengkap `pptx-html-fidelity-audit`) **sudah tersedia secara built-in**. Tidak diperlukan instalasi ulang atau penambahan repositori eksternal.
3. **Kesiapan Engine PPTX:** `python-pptx` versi `1.0.2` dan runtime `Node.js` v26 sudah terpasang di lingkungan proyek lokal. Generator eksisting (`generate_presentation.py`) telah mendemonstrasikan penyusunan elemen native PowerPoint.
4. **Strategi Editable Elements:** Ditetapkan standar arsitektur **Hybrid Compilation** yang memprioritaskan elemen teks dan bentuk asli PowerPoint (bukan screenshot raster gambar), sehingga slide dapat disunting penuh di PowerPoint, Keynote, maupun Google Slides.

---

## 2. Pemeriksaan Koneksi Open Design MCP

| Komponen | Status | Detail / Temuan |
|---|---|---|
| **Daemon Endpoint** | ✅ **Aktif** | Berjalan di `http://127.0.0.1:51584` |
| **Autentikasi Cloud (Vela)** | ✅ **Tervalidasi** | User ID: `huwga8nnbm740b9k2f2y739z`<br>Nama: `15240133 AHMAD HABIBI`<br>Email: `15240133@bsi.ac.id`<br>Session: `authenticated` |
| **Tool: `get_active_context`** | ✅ **Responsif** | Mengembalikan status aktif (saat ini idle, menunggu tab proyek dibuka di GUI desktop) |
| **Tool: `list_agents`** | ✅ **Responsif** | Terdeteksi agent `amr` (44 varian model: DeepSeek v4.1/Pro, Claude Fable/Opus, dsb.) dan `byok-opencode` |
| **Tool: `list_skills`** | ✅ **Responsif** | Terdeteksi seluruh repositori skill desain (5.600+ baris registri) |
| **Tool: `list_plugins`** | ✅ **Responsif** | Terdeteksi katalog plugin resmi Open Design |
| **Tool: `list_projects`** | ⚠️ **Conditional (503)** | Mengembalikan status `WORKSPACE_AUTHORITY_UNAVAILABLE` saat sinkronisasi workspace cloud sedang jeda atau aplikasi GUI belum membuka proyek tertentu. Hal ini tidak menghambat alur kerja karena pemanggilan alat dapat mem-bypass parameter via `project="<id-or-name>"` atau dengan mengaktifkan tab proyek di desktop. |

---

## 3. Pemeriksaan Ketersediaan Skill & Template

Semua skill dan template yang diminta telah diaudit langsung dari repositori internal Open Design (`C:\Users\bos\AppData\Local\Programs\Open Design\resources\open-design\`):

### A. Primary Creative Deck: `guizang-ppt`
* **Status:** ✅ **Tersedia (Built-in Official Plugin & Skill)**
* **Identitas:**
  * Skill ID: `deck-guizang-editorial` (*Guizang Editorial E-Ink Deck*)
  * Plugin ID: `example-guizang-ppt` (`magazine-web-ppt`)
  * Upstream Reference: `op7418/guizang-ppt-skill`
* **Karakteristik Desain:**
  * Estetika hybrid *Electronic Magazine* meets *Electronic Ink* (terinspirasi visual majalah *Monocle*).
  * **5 Palet Warna Terkunci:**
    1. *Monocle Ink Classic* (`#0a0a0b` / `#f1efea`)
    2. *Indigo Porcelain* (`#0a1f3d` / `#f1f3f5`)
    3. *Forest Ink* (`#1a2e1f` / `#f5f1e8`)
    4. *Kraft Paper* (`#2a1e13` / `#eedfc7`)
    5. *Dune* (`#1f1a14` / `#f0e6d2`)
  * **10 Modular Layout Tape:** Hero Cover, Act Divider, Big Numbers Grid (3x2), Quote + Image (16:10), Image Grid, Pipeline/Process Flow (№X), Hero Question, Big Serif Quote, Before/After split (1:1), Mixed Media (8:4).
  * Aset lengkap: `assets/template.html`, `references/layouts.md`, `references/components.md`, `references/styles.md`, `references/themes.md`, `references/checklist.md`.

### B. Alternative Layout & Theme Library: `html-ppt`
* **Status:** ✅ **Tersedia (Built-in Official Plugin & Template Hub)**
* **Identitas:**
  * Plugin ID: `example-html-ppt` (`html-ppt`)
  * Varian Tema Terdaftar: 20+ varian tema modular (misal: `example-html-ppt-zhangzara-*`, `html-ppt-retro-quarterly-review`, dsb.)
  * Upstream Reference: `lewislulu/html-ppt-skill`
* **Karakteristik Desain & Kemampuan:**
  * **36 Tema Desain CSS:** Minimal-white, editorial-serif, neo-brutalism, swiss-grid, catppuccin, bauhaus, cyberpunk, academic-paper, dsb.
  * **31 Single-page Layouts:** Mencakup kartu analisis, diagram matrix, arsitektur, tabel perbandingan, dsb.
  * **15 Full-Deck Scaffolds:** Pitch-deck, product launch, tech-sharing, quarterly review, dll.
  * **Interactive Presenter Mode (`S`):** Magnetic teleprompter popup yang menampilkan *Current Slide*, *Next Slide*, *Speaker Script (逐字稿)*, dan *Timer*.

### C. Visual Quality Reviewer: `critique`
* **Status:** ✅ **Tersedia (Built-in Official Plugin & UI Panel)**
* **Identitas:**
  * Plugin ID: `example-critique`
  * Panel UI: `critique-theater` (menghasilkan sinyal `critique.score`)
  * Upstream Reference: `alchaincyf/huashu-design`
* **Mekanisme Review (5-Dimension Audit):**
  1. **Philosophy:** Kejelasan pesan inti, diferensiasi, koherensi nilai.
  2. **Visual Hierarchy:** Dominasi fokal, kontras proporsi, ritme navigasi mata.
  3. **Detail:** Kerataan grid, micro-typography, konsistensi token/jarak.
  4. **Functionality:** Kejelasan data/informasi, keterbacaan label, alur logika.
  5. **Innovation:** Keberanian artistik, keunikan layout, freshness visual.
* **Output:** Skor 0–10 per dimensi, inline SVG radar chart, serta tabel rekomendasi aksi: *Keep* (pertahankan), *Fix* (perbaiki), dan *Quick-wins* (perbaikan instan).

### D. Ekstra Skill Penunjang: `pptx-html-fidelity-audit`
* **Status:** ✅ **Tersedia (Built-in)**
* **Fungsi:** Menyediakan skrip verifikasi layout (`scripts/extract_pptx.py`, `scripts/verify_layout.py`) serta aturan layout disiplin (`references/layout-discipline.md`, `references/font-discipline.md`) untuk memastikan ekspor python-pptx tidak mengalami drift dari layout HTML.

---

## 4. Analisis Kemampuan Ekspor PPTX & Prinsip "Editable Elements"

### Bahaya Pendekatan Naive (Screenshot / Raster PPTX)
Banyak alur konversi otomatis mengekspor HTML menjadi PPTX dengan cara mengambil tangkapan layar (screenshot PNG) setiap slide lalu menempelkannya ke PowerPoint. Pendekatan ini **DILARANG** untuk alur kerja ini karena:
* Teks menjadi gambar statis (tidak dapat diedit, dicopy, atau dikoreksi oleh audiens/klien).
* Resolusi blur saat dipresentasikan di layar beresolusi tinggi (4K/Retina) atau dicetak.
* Ukuran file `.pptx` menjadi sangat besar (puluhan megabyte).
* Merusak profesionalitas saat file diserahkan kepada pihak eksternal.

### Prinsip Utama: Native Editable PowerPoint Elements
Workflow wajib menghasilkan dokumen OpenXML murni (`.pptx`) yang tersusun atas objek-objek vektor dan teks asli:

```
┌────────────────────────────────────────────────────────┐
│ SLIDE CANVAS (16:9 - 13.333" x 7.5")                   │
│                                                        │
│  [ Category Pill Shape ] -> MSO_SHAPE.ROUNDED_RECTANGLE│
│  [ Title TextFrame ]    -> Native Font + Bold/Color    │
│  [ Subtitle TextFrame ] -> Native Secondary Typography │
│                                                        │
│  ┌──────────────────┐  ┌──────────────────┐           │
│  │ Metric Card 1    │  │ Metric Card 2    │           │
│  │ Native Rectangle │  │ Native Rectangle │           │
│  │ Editable Number  │  │ Editable Number  │           │
│  │ Editable Label   │  │ Editable Label   │           │
│  └──────────────────┘  └──────────────────┘           │
│                                                        │
│  ────────────────────────────────────────── Hairline   │
│  [ Footer / Metadata ] -> Pinned Footer Rail           │
└────────────────────────────────────────────────────────┘
```

1. **Heading & Body:** Dibuat menggunakan objek `TextFrame` PowerPoint dengan styling font, ukuran (Pt), alignment, dan warna hex (`RGBColor`).
2. **Cards, Badges, & Dividers:** Dibuat menggunakan `MSO_SHAPE.RECTANGLE` atau `MSO_SHAPE.ROUNDED_RECTANGLE` dengan fill warna solid dan garis tepi native.
3. **Charts & Tables:** Dibuat menggunakan native PowerPoint Table (`slide.shapes.add_table`) dan Shape Blocks terukur.
4. **Data Numbers:** Nilai angka besar (misal "98.7%", "1,200+") disimpan sebagai teks independen berukuran display (36-60pt).

---

## 5. Keterbatasan Ekspor HTML ke PPTX (Fidelity Drift) & Mitigasinya

Konversi dari bahasa web (HTML/CSS) ke format slide presentasi (PPTX) memiliki perbedaan paradigma mendasar:

| Aspek | HTML / Web Slide | PowerPoint (PPTX) | Keterbatasan & Solusi Mitigasi |
|---|---|---|---|
| **Paradigma Layout** | *Fluid Flow:* Ukuran elemen fleksibel menyesuaikan isi (auto-height, flexbox, CSS grid). | *Fixed Absolute Canvas:* Koordinat statis `(left, top, width, height)`. | **Keterbatasan:** Teks panjang di HTML dapat meluber (overflow) menabrak footer PPTX.<br>**Mitigasi:** Terapkan *Footer-Rail & Cursor-Flow Discipline* (menggunakan kelas `Cursor` dengan batas batas keras `CONTENT_MAX_Y = 6.70"`). |
| **Tipografi & Webfonts** | Webfont diunduh langsung via browser (`@font-face` / Google Fonts CDN). | Mengandalkan font yang terpasang di sistem operasi komputer pembuka file. | **Keterbatasan:** Font seperti *Playfair Display* akan diganti paksa oleh Office menjadi *Calibri* jika tidak terpasang di Windows/Mac.<br>**Mitigasi:** Gunakan font web yang umum atau sertakan deklarasi font fallback di metadata export, serta sediakan instruksi instalasi font lokal. |
| **Format Miring (Italic)** | Tag `<em>` atau `font-style: italic` langsung dirender browser. | Membutuhkan set eksplisit `run.font.italic = True` pada potongan teks bersangkutan. | **Keterbatasan:** Silent italic loss pada ekspor script sederhana.<br>**Mitigasi:** Parsing token HTML `<p>`/`<span>` ke dalam urutan `run` terpisah saat memetakan ke PowerPoint. |
| **Efek Visual Kompleks (Shader / Glassmorphism)** | WebGL contour shader, CSS `backdrop-filter: blur()`, animasi keyframe. | Objek PPTX tidak mendukung WebGL shader dinamis atau CSS blur filter. | **Keterbatasan:** Latar belakang shader dinamis tidak dapat diubah jadi shape native PPTX.<br>**Mitigasi:** **Hybrid Separation Strategy** — Ekspor visual latar belakang kompleks sebagai background image beresolusi tinggi (3840x2160 PNG), lalu letakkan seluruh teks, card, dan diagram di atasnya sebagai elemen native yang bisa diedit. |

---

## 6. Rekomendasi Creative Presentation Workflow

Untuk menggabungkan keunggulan eksplorasi kreatif Open Design dan kepraktisan dokumen PowerPoint bisnis, direkomendasikan alur kerja 5-tahap berikut:

```mermaid
flowchart TD
    A["1. Conception & Content Briefing"] --> B["2. Creative Design Generation (Open Design)"]
    B -->|Primary: Editorial E-Ink| B1["guizang-ppt (deck-guizang-editorial)"]
    B -->|Secondary: Consulting/Theme| B2["html-ppt (36 Themes / Presenter Mode)"]
    B1 --> C["3. Quality Review Gate (critique)"]
    B2 --> C
    C -->|5-Dimension Score & Feedback| D{Score >= 8.0?}
    D -- No / Needs Fix --> B
    D -- Yes / Approved --> E["4. High-Fidelity PPTX Compiler (python-pptx)"]
    E --> F["5. Layout & Fidelity Audit (verify_layout.py)"]
    F --> G["Deliverable: Native Editable PPTX Deck"]
```

### Penjelasan Tahapan:

#### Tahap 1: Content & Brief Structuring
* Tentukan audiens, tujuan keputusan, dan poin data kunci.
* Siapkan struktur slide (Cover, Dividers, Metrics, Architecture, Problem-Solution, Roadmap).

#### Tahap 2: Open Design Creative Generation
* **Pilihan A (Brand, Narasi, Thought Leadership):** Gunakan `guizang-ppt` untuk tampilan editorial monokrom / e-ink bereputasi tinggi.
* **Pilihan B (Laporan Teknis, Consulting, Pitching):** Gunakan `html-ppt` untuk variasi tema modern (misal *swiss-grid*, *neo-brutalism*, atau *tech-sharing*).
* Dapatkan preview interaktif HTML instan beserta *Speaker Notes* (逐字稿).

#### Tahap 3: Automated Quality Gate (`critique`)
* Evaluasi rancangan slide menggunakan model kritik 5 dimensi.
* Pastikan tidak ada pelanggaran hierarki visual, kontras warna yang buruk, atau teks yang terlalu padat sebelum dikompilasi ke PPTX.

#### Tahap 4: Native PPTX Compilation (`generate_presentation.py`)
* Kompilasi struktur data slide ke dalam engine `python-pptx` (mengadopsi arsitektur yang sudah ada di file `generate_presentation.py` proyek ini).
* Terapkan arsitektur **Cursor + Footer Rail** dari skill `pptx-html-fidelity-audit`:
  ```python
  CANVAS_W      = Inches(13.333)
  CANVAS_H      = Inches(7.5)
  MARGIN_X      = Inches(0.8)
  CONTENT_TOP   = Inches(1.2)
  CONTENT_MAX_Y = Inches(6.70)
  FOOTER_TOP    = Inches(6.85)
  ```
* Seluruh teks dimasukkan ke dalam `TextFrame` native; card diletakkan sebagai `MSO_SHAPE.ROUNDED_RECTANGLE`.

#### Tahap 5: Verification & Layout Audit
* Jalankan `verify_layout.py` untuk menginspeksi file `.pptx` hasil generate.
* Pastikan tidak ada shape yang saling tumpang tindih (*overlap*) atau memotong batas footer rail.

---

## 7. Status Kesiapan Lingkungan Proyek

| Komponen Proyek | Kondisi Saat Ini | Catatan Aksi |
|---|---|---|
| Lingkungan Python | Python 3 aktif | Tidak perlu instalasi baru |
| Paket `python-pptx` | Terpasang (`v1.0.2`) | Siap digunakan untuk kompilasi |
| Modul Eksisting | `generate_presentation.py` & folder `presentation/` | Menjadi fondasi template produksi |
| Kode Sumber Proyek | Bersih & tidak disentuh selama audit | Aturan task dipatuhi secara ketat |

---

## 8. Kesimpulan & Rekomendasi Implementasi Segera

1. **Tidak Ada Dependensi Tambahan:** Proyek ini dan lingkungan Open Design telah memiliki 100% dependensi yang dibutuhkan. Jangan install ulang package apa pun.
2. **Template Terpilih:**
   * Jadikan `deck-guizang-editorial` sebagai template default untuk deck naratif dan presentasi strategis.
   * Jadikan `html-ppt` sebagai perpustakaan layout alternatif saat membutuhkan variasi warna, tema korporat, atau struktur konsultasi.
   * Jadikan `critique` sebagai checklist review kualitas wajib sebelum membagikan hasil presentasi.
3. **Langkah Berikutnya:**
   * Jika pengguna siap memproduksi slide, kita dapat langsung menyusun draft presentasi menggunakan gaya `guizang-ppt` dan mengekspornya ke format editable `.pptx` melalui pipeline `generate_presentation.py` yang sudah distandardisasi.
