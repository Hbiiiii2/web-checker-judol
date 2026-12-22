#!/usr/bin/env bash
# ==============================================================================
# Web Checker Judol — Native Deployment Script (Server: 192.168.1.100)
# ==============================================================================
# Jalankan skrip ini DI SERVER ( Ubuntu/Debian ) sebagai user non-root dengan sudo.
# Contoh: ssh abi@192.168.1.100  ->  bash deploy-server.sh
# ==============================================================================
set -euo pipefail

PROJECT_NAME="web-checker-judol"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -f "$SCRIPT_DIR/app.py" ]; then
  PROJECT_DIR="${PROJECT_DIR:-$SCRIPT_DIR}"
else
  PROJECT_DIR="${PROJECT_DIR:-$HOME/$PROJECT_NAME}"
fi
PORT="${PORT:-8080}"
GUNICORN_WORKERS="${GUNICORN_WORKERS:-2}"
GUNICORN_THREADS="${GUNICORN_THREADS:-4}"
ENABLE_DNS_GUARD="${ENABLE_DNS_GUARD:-true}"
DNS_BIND_IP="${DNS_BIND_IP:-192.168.1.100}"
DNS_PORT="${DNS_PORT:-53}"

echo "============================================================"
echo "  Web Checker Judol — Native Server Deployment"
echo "  Target: $HOSTNAME ($PORT)"
echo "============================================================"

# ------------------------------------------------------------------------------
# 0. Pastikan running sebagai user biasa (bukan root), tapi punya sudo
# ------------------------------------------------------------------------------
if [ "$(id -u)" -eq 0 ]; then
  echo "[!] Jangan jalankan sebagai root langsung. Gunakan user biasa dengan sudo."
  exit 1
fi

if ! sudo -n true 2>/dev/null; then
  echo "[i] Meminta akses sudo untuk instalasi & DNS port 53..."
  sudo -v || { echo "[!] Gagal mendapatkan akses sudo."; exit 1; }
fi

# ------------------------------------------------------------------------------
# 1. Install sistem dependencies
# ------------------------------------------------------------------------------
echo "[1/7] Memperbarui paket sistem dan menginstall dependencies..."
sudo apt-get update -y
sudo apt-get install -y \
  python3 \
  python3-venv \
  python3-pip \
  python3-dev \
  build-essential \
  curl \
  git \
  tesseract-ocr \
  tesseract-ocr-ind \
  tesseract-ocr-eng \
  libtesseract-dev

# ------------------------------------------------------------------------------
# 2. Ambil source code (clone kalau belum ada, pull kalau sudah ada)
# ------------------------------------------------------------------------------
echo "[2/7] Menyiapkan source code di $PROJECT_DIR ..."

if [ ! -d "$PROJECT_DIR" ]; then
  GIT_URL="${GIT_URL:-https://github.com/Hbiiiii2/web-checker-judol.git}"
  echo "[i] Repository belum ada, clone dari $GIT_URL ..."
  git clone "$GIT_URL" "$PROJECT_DIR"
else
  echo "[i] Repository sudah ada, melakukan git pull..."
  cd "$PROJECT_DIR"
  git pull origin main || true
fi

cd "$PROJECT_DIR"

# ------------------------------------------------------------------------------
# 3. Buat virtual environment & install Python dependencies
# ------------------------------------------------------------------------------
echo "[3/7] Membuat virtual environment dan install dependencies Python..."
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

# Aktifkan venv
# shellcheck source=/dev/null
source .venv/bin/activate

pip install --upgrade pip
pip install -r requirements.txt

# Install Playwright Chromium (perlu untuk screenshot backend)
playwright install --with-deps chromium || true

# ------------------------------------------------------------------------------
# 4. Buat file .env dari contoh / sesuaikan
# ------------------------------------------------------------------------------
echo "[4/7] Menyiapkan file .env ..."

if [ ! -f ".env" ]; then
  if [ -f ".env.example" ]; then
    cp .env.example .env
  else
    cat > .env <<EOF
SECRET_KEY=$(openssl rand -hex 32)
DB_HOST=localhost
DB_USER=root
DB_PASSWORD=
DB_NAME="machinelearning"
MIDTRANS_SERVER_KEY=""
MIDTRANS_CLIENT_KEY=""
ROBOFLOW_API_KEY=""
ROBOFLOW_WORKSPACE=""
ROBOFLOW_WORKFLOW_ID=""
ROBOFLOW_API_URL="https://serverless.roboflow.com"
EOF
  fi
  echo "[!] File .env telah dibuat. SILAKAN EDIT .env dan isi kredensial yang benar!"
  echo "[i] Lanjutkan setelah mengedit .env, atau tekan Enter untuk tetap melanjutkan dengan nilai default."
  read -r
else
  echo "[i] File .env sudah ada, melewati pembuatan baru."
fi

# ------------------------------------------------------------------------------
# 5. Buat direktori yang dibutuhkan
# ------------------------------------------------------------------------------
echo "[5/7] Membuat direktori pendukung..."
mkdir -p static/generated/roboflow static/generated/dossier output/dossiers logs

# ------------------------------------------------------------------------------
# 6. Jalankan Gunicorn di background (production)
# ------------------------------------------------------------------------------
echo "[6/7] Menghentikan proses Gunicorn lama (jika ada) dan menjalankan baru..."

# Stop gunicorn lama jika masih jalan
pkill -f "gunicorn.*app:app" 2>/dev/null || true
sleep 1

export PORT="$PORT"
export FLASK_DEBUG="false"

nohup gunicorn \
  --bind 0.0.0.0:"$PORT" \
  --workers "$GUNICORN_WORKERS" \
  --threads "$GUNICORN_THREADS" \
  --timeout 120 \
  --access-logfile logs/access.log \
  --error-logfile logs/error.log \
  --pid logs/gunicorn.pid \
  --daemon \
  app:app

sleep 3

# ------------------------------------------------------------------------------
# 6b. Jalankan Jagantara Autonomous DNS Guard (port 53 di LAN)
# ------------------------------------------------------------------------------
if [ "$ENABLE_DNS_GUARD" = "true" ]; then
  echo "[6b/7] Menyiapkan Jagantara Autonomous DNS Guard ($DNS_BIND_IP:$DNS_PORT) ..."

  # Hentikan proses dns_guard lama jika masih berjalan
  sudo pkill -f "dns_guard\.service" 2>/dev/null || true
  sleep 1

  # Catatan Ubuntu: jika DNS_BIND_IP = 0.0.0.0, systemd-resolved pada 127.0.0.53:53
  # bisa bentrok. Bind ke IP LAN spesifik (mis. 192.168.1.100) menghindari bentrok
  # dan menjaga /etc/resolv.conf server sendiri tetap bebas anti-loop!
  sudo nohup "$PROJECT_DIR/.venv/bin/python" -m dns_guard.service \
    --host "$DNS_BIND_IP" \
    --port "$DNS_PORT" \
    --sinkhole-ip "$DNS_BIND_IP" \
    >> "$PROJECT_DIR/logs/dns_guard.log" 2>&1 &

  sleep 2
  if pgrep -f "dns_guard\.service" >/dev/null 2>&1; then
    echo "[✓] Jagantara DNS Guard aktif di $DNS_BIND_IP:$DNS_PORT (UDP+TCP)"
    echo "    Arahkan DNS perangkat / DHCP router ke: $DNS_BIND_IP"
  else
    echo "[!] DNS Guard gagal start. Cek log: $PROJECT_DIR/logs/dns_guard.log"
  fi
fi

# ------------------------------------------------------------------------------
# 7. Verifikasi apakah aplikasi sudah running (cek /health)
# ------------------------------------------------------------------------------
echo "[7/7] Memverifikasi aplikasi sudah running..."

if command -v curl >/dev/null 2>&1; then
  for i in $(seq 1 10); do
    HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$PORT/health" || true)
    if [ "$HTTP_CODE" = "200" ]; then
      echo "[✓] Aplikasi berjalan di http://0.0.0.0:$PORT"
      echo "[✓] Health check: http://127.0.0.1:$PORT/health"
      echo ""
      echo "  Akses dari jaringan lain: http://192.168.1.100:$PORT"
      break
    fi
    echo "[i] Menunggu aplikasi siap... ($i/10)"
    sleep 2
  done
else
  echo "[i] curl tidak tersedia, cek secara manual di browser."
fi

echo ""
echo "============================================================"
echo "  Deployment selesai!"
echo "  Lokasi project: $PROJECT_DIR"
echo "  Port: $PORT"
echo "  Logs: $PROJECT_DIR/logs/"
echo "  Dashboard: http://192.168.1.100:$PORT/dns-guard"
echo "  DNS Guard: $DNS_BIND_IP:$DNS_PORT (log: $PROJECT_DIR/logs/dns_guard.log)"
echo "  Stop:      pkill -f 'gunicorn.*app:app'; sudo pkill -f 'dns_guard.service'"
echo "  Restart:   bash deploy-server.sh"
echo "============================================================"