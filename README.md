# Web Checker Premium

Deskripsi
-	Web Checker Premium adalah aplikasi berbasis Flask untuk memeriksa dan menampilkan hasil pemeriksaan (checker) terhadap konten atau layanan tertentu. Proyek ini tampak menyertakan modul ML untuk analisis, halaman web untuk otentikasi dan pembayaran, serta penyimpanan sesi Flask.

Fitur
- Aplikasi web berbasis Flask
- Halaman otentikasi: login, register, profile
- Halaman pembayaran dan verifikasi: payment, auth-payment, success
- Halaman hasil pemeriksaan: result
- Integrasi folder `ML/` dan `training.py` untuk kebutuhan machine learning
- Screenshot otomatis halaman yang terindikasi judol lalu dikirim ke Roboflow untuk deteksi area iklan/bannner judi

Persyaratan
- Python 3.8+ (direkomendasikan)
- Dependensi tercantum di `requirements.txt`
- Playwright Chromium untuk screenshot backend: `python -m playwright install chromium`

Environment variables tambahan untuk fitur Roboflow
- `ROBOFLOW_API_KEY`
- `ROBOFLOW_WORKSPACE`
- `ROBOFLOW_WORKFLOW_ID`
- Opsional: `ROBOFLOW_API_URL` jika memakai endpoint khusus

Instalasi (Windows / PowerShell)
```powershell
# Buat virtual environment
python -m venv venv
# Aktifkan venv
venv\Scripts\Activate.ps1
# Pasang dependensi
pip install -r requirements.txt
```

Menjalankan aplikasi (development)
```powershell
# Dari root proyek
python app.py
# atau jika app.py menggunakan FLASK_APP
# set FLASK_APP=app.py
# flask run
```

Setup database
- File `database.sql` berisi schema atau data contoh. Import ke SQLite/MySQL/Postgres sesuai kebutuhan (sesuaikan konfigurasi di `app.py` atau file konfigurasi lain jika ada).

Struktur Proyek (inti)
- app.py (Aplikasi web Flask dan controller utama)
- train.py (Pipeline training model Machine Learning)
- run_tests.py (Automated test runner untuk ML & Web App)
- dataset-maker/ (Generator dataset sintetis & kalkulator fitur)
  - main.py
- tests/ (Unit tests suite)
  - test_model.py
  - test_app.py
  - test_dataset.py
- ML/ (Artefak model ML: model.pkl, tfidf.pkl, scaler.pkl)
- requirements.txt
- database.sql
- static/
  - css/style.css
  - img/
- templates/
  - home.html
  - result.html

Menjalankan Automated Tests
```powershell
python run_tests.py
# atau menggunakan unittest langsung:
python -m unittest discover tests
```

Menjalankan Machine Learning Pipeline
```powershell
# 1. Generate data sintetis baru (offline/seed mode)
python dataset-maker/main.py --seed -n 100

# 2. Atau generate via OpenRouter LLM
python dataset-maker/main.py -n 40

# 3. Jalankan training ulang model
python train.py
```

Penggunaan singkat
1. Akses halaman utama untuk memasukkan URL yang ingin diperiksa.
2. Hasil pemeriksaan ditampilkan pada `result.html` lengkap dengan analisis risiko dan indikator ancaman.
3. Jika URL terindikasi judol atau berisiko tinggi, aplikasi otomatis membuat screenshot dan mengirimnya ke workflow Roboflow untuk menandai area iklan/banner yang mencurigakan.

Catatan development
- Model Machine Learning dievaluasi dengan train-test split 80:20 (stratified).
- Folder `ML/` berisi model terlatih yang langsung dimuat oleh `app.py`.


Kontribusi
- Buka issue atau fork repo lalu kirim pull request untuk kontribusi.

Lisensi
- Tambahkan lisensi sesuai kebutuhan (mis. MIT) — file lisensi belum disertakan.

Kontak
- Untuk pertanyaan atau bantuan: tambahkan detail kontak atau buat issue di repositori.

---

Terima kasih telah menggunakan Web Checker Premium!
