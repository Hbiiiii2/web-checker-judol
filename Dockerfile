FROM python:3.10-slim

# Prevent Python from writing pyc files and enable unbuffered output for live logs
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PORT=8080

WORKDIR /app

# Install system dependencies (including Tesseract OCR for Linux banner text extraction)
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    tesseract-ocr \
    tesseract-ocr-ind \
    tesseract-ocr-eng \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Install Playwright browser and OS dependencies for screenshot support
RUN playwright install --with-deps chromium

# Install iptables for Jagantara DDNS host firewall sync (kept after Playwright to preserve build cache)
RUN apt-get update && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*

# Copy application source code
COPY . .

# Ensure upload/generated directories exist
RUN mkdir -p static/generated/roboflow static/generated/dossier output/dossiers

# Expose default port
EXPOSE 8080

# Run production server with Gunicorn bound to 0.0.0.0 and dynamic $PORT with stdout/stderr logging
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-8080} --workers 2 --threads 4 --timeout 120 --access-logfile - --error-logfile - app:app"]

