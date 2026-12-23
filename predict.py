#!/usr/bin/env python3
"""
PREDICT / TEST URL — Web Checker Judol
CLI tool untuk mengetes model ML dengan URL pilihan Anda.
Mendukung input satu per satu (interaktif), argumen CLI, atau auto-scrape metadata.
"""

import os
import re
import math
import argparse
import threading
import warnings
import joblib
import requests
from requests.adapters import HTTPAdapter
import pandas as pd
from bs4 import BeautifulSoup
from scipy.sparse import hstack
from urllib.parse import urlparse

from text_preprocessor import clean_text_general, normalize_leetspeak

_visual_import_error = ""
try:
    import visual_detector
except ImportError as exc:
    visual_detector = None
    _visual_import_error = str(exc)

def open_annotated_image(image_path: str):
    """Membuka gambar anotasi Roboflow secara otomatis di default image viewer OS."""
    if not image_path or not os.path.exists(image_path):
        return
    try:
        import platform
        import subprocess
        abs_path = os.path.abspath(image_path)
        system_name = platform.system()
        if system_name == "Windows":
            os.startfile(abs_path)
        elif system_name == "Darwin":
            subprocess.Popen(["open", abs_path])
        else:
            subprocess.Popen(["xdg-open", abs_path])
        print("   * [AUTO-OPEN] Gambar anotasi Roboflow otomatis dibuka di viewer!")
    except Exception as exc:
        print(f"   * [AUTO-OPEN] Gagal membuka gambar otomatis: {exc}")

# ============================================
# CONFIGURATION
# ============================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ML_DIR = os.path.join(BASE_DIR, "ML")
MODEL_PATH = os.path.join(ML_DIR, "model.pkl") if os.path.exists(os.path.join(ML_DIR, "model.pkl")) else os.path.join(BASE_DIR, "model.pkl")
TFIDF_PATH = os.path.join(ML_DIR, "tfidf.pkl") if os.path.exists(os.path.join(ML_DIR, "tfidf.pkl")) else os.path.join(BASE_DIR, "tfidf.pkl")
SCALER_PATH = os.path.join(ML_DIR, "scaler.pkl") if os.path.exists(os.path.join(ML_DIR, "scaler.pkl")) else os.path.join(BASE_DIR, "scaler.pkl")

JUDOL_KEYWORDS = [
    "slot", "gacor", "maxwin", "jackpot", "togel", "toto",
    "poker", "casino", "betting", "taruhan", "judi", "rtp",
    "scatter", "pragmatic", "pg soft", "zeus", "mahjong",
    "olympus", "bonus", "deposit", "withdraw", "spin",
    "live casino", "sportsbook", "parlay", "mix parlay",
    "agen slot", "situs slot", "daftar slot", "login slot",
    "bocoran", "gampang menang", "jp", "hoki", "lucky",
    "77", "88", "99", "168", "777", "888",
]

SUSPICIOUS_SUBDOMAINS = [
    "slot", "gacor", "judol", "maxwin", "togel", "bet",
    "casino", "poker", "live", "jackpot", "bonus",
]

REDIRECT_INDICATORS = [
    "redirect", "redir", "go", "out", "click", "track",
    "ref", "aff", "affiliate", "link", "url", "visit",
]

SUSPICIOUS_TLDS = {
    "vip", "xyz", "top", "live", "club", "online", "site",
    "win", "bet", "casino", "poker", "link", "fun", "pro"
}

OPERATIONAL_JUDOL_KEYWORDS = [
    "slot", "gacor", "maxwin", "rtp", "scatter", "pragmatic", "zeus",
    "mahjong", "olympus", "deposit", "withdraw", "wd", "depo", "live casino",
    "sportsbook", "parlay", "agen slot", "situs slot", "daftar slot",
    "login slot", "link alternatif", "bocoran slot", "toto macau",
    "bandar togel", "free spin", "jackpot", "taruhan", "poker",
    # Ad network & Shadow carriers
    "profitablecpmrate", "vivodemisrentas", "namebrain", "vitting",
    "adsterra", "monetag", "exoclick", "propellerads", "popads",
    "raw_ip_host_shadow_site", "judol_ad_network_scripts", "idmuvi-footerbanner"
]

KNOWN_JUDOL_AD_NETWORKS = [
    "profitablecpmrate.com", "vivodemisrentas.net", "namebrain.org",
    "vitting.org", "adsterra.com", "monetag.com", "exoclick.com",
    "propellerads.com", "popads.net", "popcash.net", "clickadu.com",
    "hilltopads.com", "adtrue.com"
]

PIRACY_JUDOL_AFFILIATES = [
    "lk21", "layarkaca21", "indoxxi", "rebahin", "dunia21",
    "layartancap21", "lk21new", "nontonmovie", "cinemaindo", "bioskopkeren"
]

BANNER_CONTAINER_KEYWORDS = [
    "footerbanner", "idmuvi-footerbanner", "floating-banner", "floating-ad",
    "iklan-banner", "banner-judol", "ads-wrapper", "sponsor-banner"
]

def is_ip_host(netloc: str) -> bool:
    host = netloc.split(":")[0]
    parts = host.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)

REPORTING_KEYWORDS = [
    "berita", "news", "dinas", "pemkot", "pemkab", "polisi", "bareskrim",
    "polda", "polres", "satgas", "penertiban", "razia", "tersangka",
    "bansos", "kemenkomdigi", "kominfo", "korban", "kasus", "ancam",
    "cabut", "ditangkap", "sidang", "vonis", "penjara", "editorial",
    "wartawan", "jurnalis", "redaksi", "hukum", "pasal", "article",
    "detail", "opini", "majelis", "hakim", "pengadilan", "kejaksaan",
    "jaksa", "sipp", "kasasi", "banding", "dakwaan", "terdakwa",
    "hukuman", "deportasi", "dideportasi", "divonis", "penyidik", "tribunal",
    "kronologi", "pelaku", "sanksi", "barang bukti", "tindak pidana"
]

TRUSTED_NEWS_DOMAINS = [
    "detik.com", "kompas.com", "tempo.co", "cnnindonesia.com",
    "tribunnews.com", "antaranews.com", "kumparan.com", "tirto.id",
    "liputan6.com", "merdeka.com", "republika.co.id", "sindonews.com",
    "suara.com", "bisnis.com", "idntimes.com", "jawapos.com",
    "bbc.com", "cnbcindonesia.com", "viva.co.id", "jpnn.com"
]

SCRAPER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
}

# ============================================
# HELPER FUNCTIONS
# ============================================

def clean_text(text: str) -> str:
    return clean_text_general(text, apply_leetspeak=True)


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob if p > 0)


_SCRAPE_LOCAL = threading.local()


def _get_scrape_session() -> requests.Session:
    """Thread-local pooled requests.Session for fast TCP/TLS reuse."""
    sess = getattr(_SCRAPE_LOCAL, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = HTTPAdapter(pool_connections=32, pool_maxsize=32, max_retries=0)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        sess.headers.update(SCRAPER_HEADERS)
        _SCRAPE_LOCAL.session = sess
    return sess


def auto_scrape(url: str, timeout=6, verbose: bool = True, max_bytes: int = 262144) -> dict:
    """Otomatis mengambil Title, Meta Description, Ad Networks, dan Keywords dari URL.

    Menggunakan streaming HTTP dengan batas byte (default 256 KB) dan exit cepat
    untuk endpoint non-HTML (CSS/JS/gambar/JSON) agar tidak membuang bandwidth/waktu.
    """
    result = {
        "title": "",
        "meta_description": "",
        "triggered_signals": "",
        "final_url": url,
        "reachable": False,
        "status_code": 0,
        "text_length": 0,
        "content_type": "",
        "is_html": False,
    }
    signals = []

    parsed = urlparse(url)
    if is_ip_host(parsed.netloc):
        signals.append("raw_ip_host_shadow_site")

    try:
        if verbose:
            print(f"  [SCRAPE] Menghubungi web: {url} ...", flush=True)
        sess = _get_scrape_session()
        with sess.get(url, headers=SCRAPER_HEADERS, timeout=timeout, allow_redirects=True, stream=True) as resp:
            result["status_code"] = resp.status_code
            result["final_url"] = resp.url or url
            ctype = (resp.headers.get("Content-Type") or "").lower()
            result["content_type"] = ctype
            resp.raise_for_status()
            result["reachable"] = True
            is_html = (not ctype) or ("text/html" in ctype) or ("application/xhtml" in ctype)
            result["is_html"] = is_html
            if not is_html:
                result["triggered_signals"] = " ".join(signals).strip()
                return result

            # Read capped prefix of HTML (head/title/meta/top banners live in first 128-256KB)
            chunks = []
            read_so_far = 0
            cap = max(8192, int(max_bytes or 262144))
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    continue
                remaining = cap - read_so_far
                if remaining <= 0:
                    break
                if len(chunk) > remaining:
                    chunks.append(chunk[:remaining])
                    break
                chunks.append(chunk)
                read_so_far += len(chunk)

            raw_bytes = b"".join(chunks)
            encoding = resp.encoding or "utf-8"
            html_text = raw_bytes.decode(encoding, errors="replace")

        soup = BeautifulSoup(html_text, "html.parser")

        title_tag = soup.find("title")
        if title_tag:
            result["title"] = title_tag.get_text(strip=True)

        meta_desc = (
            soup.find("meta", attrs={"name": "description"}) or
            soup.find("meta", attrs={"property": "og:description"}) or
            soup.find("meta", attrs={"name": "twitter:description"})
        )
        if meta_desc:
            result["meta_description"] = meta_desc.get("content", "").strip()

        meta_kw = soup.find("meta", attrs={"name": "keywords"})
        if meta_kw:
            kw_content = meta_kw.get("content", "").strip()
            if kw_content:
                signals.append(f"meta_keywords: {kw_content}")

        # 1. Deteksi Script Ad-Networks (Popunder / Redirect Judol)
        script_srcs = [s.get("src", "") for s in soup.find_all("script") if s.get("src")]
        detected_ad_nets = set()
        for src in script_srcs:
            src_lower = src.lower()
            for ad_net in KNOWN_JUDOL_AD_NETWORKS:
                if ad_net in src_lower:
                    detected_ad_nets.add(ad_net)
        if detected_ad_nets:
            signals.append(f"judol_ad_network_scripts: {' '.join(detected_ad_nets)}")

        # 2. Deteksi Platform Streaming Bajakan Carrier Judol
        page_text = soup.get_text().lower()
        result["text_length"] = len(page_text.strip())
        detected_piracy = [p for p in PIRACY_JUDOL_AFFILIATES if p in page_text or p in url.lower()]
        if detected_piracy:
            signals.append(f"pirated_streaming_judol_carrier: {' '.join(set(detected_piracy))}")

        # 3. Deteksi Container Banner / Iklan
        detected_containers = set()
        for div in soup.find_all(["div", "section", "aside", "span"]):
            classes = " ".join(div.get("class", [])).lower()
            div_id = str(div.get("id", "")).lower()
            for bkw in BANNER_CONTAINER_KEYWORDS:
                if bkw in classes or bkw in div_id:
                    detected_containers.add(bkw)
        if detected_containers:
            signals.append(f"banner_ad_containers: {' '.join(detected_containers)}")

        # 4. Deteksi Kata Kunci Judol pada Gambar (Banners)
        detected_img_kws = set()
        for img in soup.find_all("img"):
            info = f"{img.get('src', '')} {img.get('alt', '')} {img.get('data-src', '')}".lower()
            for kw in OPERATIONAL_JUDOL_KEYWORDS:
                if kw in info:
                    detected_img_kws.add(kw)
        if detected_img_kws:
            signals.append(f"banner_img_matches: {' '.join(detected_img_kws)}")

        # 5. Deteksi Kata Kunci Judol pada Tautan (Links / Anchors)
        detected_link_kws = set()
        for a in soup.find_all("a"):
            href = a.get("href", "").lower()
            anchor_text = a.get_text(strip=True).lower()
            for kw in OPERATIONAL_JUDOL_KEYWORDS:
                if kw in href or kw in anchor_text:
                    detected_link_kws.add(kw)
        if detected_link_kws:
            signals.append(f"banner_link_matches: {' '.join(detected_link_kws)}")

    except requests.exceptions.Timeout:
        if verbose:
            print("  [SCRAPE] Timeout (server lambat/tidak merespon). Menggunakan analisa struktural URL.")
    except Exception as e:
        if verbose:
            print(f"  [SCRAPE] Web tidak dapat diakses langsung ({type(e).__name__}). Menggunakan analisa URL.")

    result["triggered_signals"] = " ".join(signals).strip()
    return result


def count_keyword_matches(keyword_list: list, text: str, word_tokens: set = None) -> int:
    """Hitung kemunculan kata kunci dengan batas kata (word boundary)."""
    if not text:
        return 0
    text_lower = text.lower()
    if word_tokens is None:
        word_tokens = set(re.findall(r'[a-zA-Z0-9]+', text_lower))
    
    count = 0
    for kw in keyword_list:
        kw_l = kw.lower()
        if " " in kw_l or "-" in kw_l or "_" in kw_l:
            if re.search(r'\b' + re.escape(kw_l) + r'\b', text_lower):
                count += 1
        else:
            if kw_l in word_tokens:
                count += 1
    return count


def build_features(url: str, title: str = "", meta_description: str = "", triggered_signals: str = "") -> dict:
    """Hitung 14 fitur numerik identik dengan pipeline training."""
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full_url = url.lower()
    combined = f"{url} {title} {meta_description} {triggered_signals}".lower()

    url_length = len(url)
    domain_length = len(domain)
    path_length = len(path)
    dot_count = full_url.count(".")
    dash_count = full_url.count("-")
    digit_count = sum(c.isdigit() for c in full_url)
    special_chars = sum(not c.isalnum() for c in full_url)
    is_https = 1 if url.startswith("https") else 0

    tld = domain.split(".")[-1] if "." in domain else ""
    is_suspicious_tld = 1 if tld in SUSPICIOUS_TLDS else 0
    domain_entropy = calculate_entropy(domain)

    # Sinyal Ad Networks, Shadow IP, dan Piracy Judol Carrier
    has_ad_networks = any(an in combined for an in KNOWN_JUDOL_AD_NETWORKS)
    has_piracy_affiliate = any(p in combined for p in PIRACY_JUDOL_AFFILIATES)
    has_banner_container = any(b in combined for b in BANNER_CONTAINER_KEYWORDS)
    raw_ip = 1 if (is_ip_host(domain) or "raw_ip_host" in combined) else 0

    shadow_signals = (
        (3 if has_ad_networks else 0) +
        (3 if (has_piracy_affiliate and (raw_ip or has_ad_networks or has_banner_container)) else 0) +
        (2 if raw_ip else 0)
    )

    # Tokenisasi kata yang akurat untuk URL & teks
    words = re.findall(r'[a-zA-Z0-9]+', combined)
    word_tokens = set(w.lower() for w in words)
    total_words = max(len(words), 1)

    # Keyword hits dengan word boundary
    judol_hits_text = count_keyword_matches(JUDOL_KEYWORDS, combined, word_tokens)
    judol_hits_domain = count_keyword_matches(JUDOL_KEYWORDS, f"{domain} {path}", word_tokens)

    reporting_hits = count_keyword_matches(REPORTING_KEYWORDS, combined, word_tokens)
    is_trusted_news = any(media in domain for media in TRUSTED_NEWS_DOMAINS)
    operational_hits = count_keyword_matches(OPERATIONAL_JUDOL_KEYWORDS, combined, word_tokens) + shadow_signals

    # Deteksi konteks berita / pelaporan jurnalistik
    if (is_trusted_news or reporting_hits >= 1) and operational_hits == 0 and not raw_ip:
        judol_hits_total = 0
    else:
        judol_hits_total = judol_hits_text + judol_hits_domain + shadow_signals

    keyword_density = judol_hits_total / total_words

    word_counts = {}
    for w in words:
        w_l = w.lower()
        word_counts[w_l] = word_counts.get(w_l, 0) + 1
    repeated_words_count = sum(1 for v in word_counts.values() if v > 1)

    symbol_ratio = special_chars / max(url_length, 1)

    subdomain_parts = domain.split(".")
    suspicious_sub = sum(1 for part in subdomain_parts if any(kw in part for kw in SUSPICIOUS_SUBDOMAINS))
    suspicious_subdomain_score = min(suspicious_sub / max(len(subdomain_parts), 1), 1.0)

    redirect_hits = sum(1 for kw in REDIRECT_INDICATORS if kw in path)
    redirect_indicator_score = min(redirect_hits / max(len(path.split("/")), 1), 1.0)

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "dot_count": dot_count,
        "dash_count": dash_count,
        "digit_count": digit_count,
        "special_char_count": special_chars,
        "https": is_https,
        "keyword_density": keyword_density,
        "repeated_words_count": repeated_words_count,
        "symbol_ratio": symbol_ratio,
        "domain_entropy": domain_entropy,
        "suspicious_subdomain_score": suspicious_subdomain_score,
        "redirect_indicator_score": redirect_indicator_score,
        "judol_hits_total": judol_hits_total,
        "is_suspicious_tld": is_suspicious_tld,
        "is_raw_ip": raw_ip,
        "ad_networks_found": [an for an in KNOWN_JUDOL_AD_NETWORKS if an in combined],
        "piracy_found": [p for p in PIRACY_JUDOL_AFFILIATES if p in combined],
    }


def load_models():
    if not (os.path.exists(MODEL_PATH) and os.path.exists(TFIDF_PATH) and os.path.exists(SCALER_PATH)):
        raise FileNotFoundError(
            f"File model tidak lengkap di '{ML_DIR}/'!\n"
            f"Silakan jalankan 'python train.py' terlebih dahulu."
        )
    model = joblib.load(MODEL_PATH)
    vectorizer = joblib.load(TFIDF_PATH)
    scaler = joblib.load(SCALER_PATH)
    return model, vectorizer, scaler

# ============================================
# PREDICTION ENGINE
# ============================================

def predict_single(
    url: str,
    title: str = "",
    meta_description: str = "",
    triggered_signals: str = "",
    model = None,
    vectorizer = None,
    scaler = None,
    auto_fetch: bool = True,
    auto_open: bool = True,
    visual_result: dict = None,
    enable_visual: bool = True,
    verbose: bool = True,
    scrape_timeout: int = 6,
) -> dict:
    """Prediksi satu URL atau gambar banner dan tampilkan hasilnya secara terstruktur."""
    if model is None or vectorizer is None or scaler is None:
        m, v, s = load_models()
        model = model or m
        vectorizer = vectorizer or v
        scaler = scaler or s

    is_image_file = os.path.exists(url) or any(url.lower().endswith(ext) for ext in ('.png', '.jpg', '.jpeg', '.webp'))

    vis_res = visual_result or {}
    ocr_text = ""
    roboflow_info = {}

    if enable_visual and visual_detector and visual_result is None:
        if is_image_file:
            if verbose:
                print(f"\n  [VISUAL] Memeriksa file gambar/banner: {url} ...", flush=True)
            vis_res = visual_detector.analyze_target_visual_and_ocr(image_path=url)
            title = title or f"Banner File: {os.path.basename(url)}"
            meta_description = meta_description or "Uji visual gambar banner menggunakan Roboflow dan OCR."
        else:
            if not url.startswith("http://") and not url.startswith("https://"):
                url = "https://" + url
            if verbose:
                print(f"\n  [VISUAL] Menangkap screenshot & menjalankan Roboflow Workflow: {url} ...", flush=True)
            vis_res = visual_detector.analyze_target_visual_and_ocr(url=url)

    if vis_res:
        ocr_text = vis_res.get("ocr", {}).get("ocr_combined_text", "")
        roboflow_info = vis_res.get("roboflow", {})
        if ocr_text and "banner_ocr" not in triggered_signals:
            triggered_signals = f"{triggered_signals} banner_ocr: {ocr_text}".strip()

    # Auto fetch jika metadata kosong dan target berupa URL web
    scraped = None
    if not is_image_file and auto_fetch and not title and not meta_description:
        scraped = auto_scrape(url, timeout=scrape_timeout, verbose=verbose)
        title = scraped["title"]
        meta_description = scraped["meta_description"]
        triggered_signals = f"{triggered_signals} {scraped['triggered_signals']}".strip()

    combined = clean_text(f"{url} {title} {meta_description} {triggered_signals} {ocr_text}")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        X_text = vectorizer.transform([combined])

    features = build_features(url, title, meta_description, triggered_signals)
    scaler_cols = list(scaler.feature_names_in_)
    num_df = pd.DataFrame(
        [[features.get(col, 0.0) for col in scaler_cols]],
        columns=scaler_cols
    )
    X_num = scaler.transform(num_df)

    X_final = hstack([X_text, X_num])
    pred_label = model.predict(X_final)[0]
    proba = model.predict_proba(X_final)[0]
    class_labels = model.classes_
    prob_dict = dict(zip(class_labels, proba))
    confidence = float(max(proba))

    # Fusi Multimodal: override jika Roboflow mendeteksi banner judi atau OCR menemukan kata kunci judol
    visual_flag = vis_res.get("visual_judol_flag", False)
    if visual_flag or roboflow_info.get("gambling_detected") or vis_res.get("ocr", {}).get("has_judol"):
        pred_label = "judol"
        confidence = max(confidence, 0.96)
        prob_dict = {
            "judol": confidence,
            "safe": round(1.0 - confidence, 4)
        }

    # Cetak hasil ke layar
    if verbose:
        print("\n" + "=" * 60)
        print("                HASIL ANALISIS MODEL ML                ")
        print("=" * 60)
        print(f" URL Target   : {url}")
        print(f" Page Title   : {title[:70] if title else '(Tidak terdeteksi / kosong)'}")
        print(f" Meta Desc    : {meta_description[:70] if meta_description else '(Tidak terdeteksi / kosong)'}")
        print("-" * 60)

        # Status visual
        if pred_label == "judol":
            status_tag = "[ ! ] JUDI ONLINE / MALICIOUS"
        else:
            status_tag = "[ V ] SAFE / AMAN"

        print(f" PREDIKSI     : {status_tag}")
        print(f" CONFIDENCE   : {confidence * 100:.2f}%\n")

        print(" Probabilitas Tiap Kelas:")
        for cls in class_labels:
            p = prob_dict.get(cls, 0.0)
            bar = "#" * int(p * 25)
            print(f"   - {cls.upper():<7} : {p * 100:6.2f}%  [{bar:<25}]")

        # Bagian Roboflow & OCR Banner
        print("-" * 60)
        print(" Deteksi Visual Roboflow & Ekstraksi OCR Banner:")
        if not visual_detector:
            print(f"   * Status Modul Visual : NONAKTIF [ ! ] (Import error: {_visual_import_error or 'modul tidak ditemukan'})")
            print("   * Petunjuk            : Jalankan menggunakan virtual environment (.venv) yang memiliki inference-sdk & playwright.")
        elif vis_res:
            rf = vis_res.get("roboflow", {})
            ocr = vis_res.get("ocr", {})
            scr = vis_res.get("screenshot", {})
            rf_enabled = rf.get("enabled", False)
            rf_error = rf.get("error", "")

            if scr and not scr.get("ok") and scr.get("error"):
                print(f"   * Status Screenshot   : GAGAL [ ! ] ({scr.get('error')})")
                print("   * Status Roboflow     : DILEWATI (Roboflow butuh gambar screenshot yang berhasil diambil)")
            elif not rf_enabled:
                print(f"   * Status Roboflow     : NONAKTIF / ERROR [ ! ] ({rf_error or 'kredensial API tidak valid'})")
            else:
                ad_count = rf.get("ad_count", 0)
                if rf.get("gambling_detected") or ad_count > 0:
                    print(f"   * Status Roboflow     : AKTIF & TERDETEKSI [ ! ] ({ad_count} banner promosi judi online)")
                else:
                    print(f"   * Status Roboflow     : AKTIF & BERSIH [ V ] (Tidak ditemukan banner judol)")

                if rf.get("predictions"):
                    pred_strs = [f"{p['class']} ({p['confidence']*100:.1f}%)" for p in rf['predictions'][:3]]
                    print(f"   * Klasifikasi Banner  : {', '.join(pred_strs)}")
                annotated_path = rf.get("annotated_image_path")
                if annotated_path:
                    print(f"   * Gambar Anotasi BBox : {annotated_path}")
                    if auto_open and os.path.exists(annotated_path):
                        open_annotated_image(annotated_path)

            ocr_kws = ocr.get("ocr_keywords_found", [])
            if ocr_kws:
                print(f"   * Keyword Judol OCR   : {', '.join(ocr_kws)}")
            if ocr.get("ocr_combined_text"):
                sample_text = ocr['ocr_combined_text'][:80].replace('\n', ' ')
                print(f"   * Teks Banner Terbaca : \"{sample_text}\"")

        print("-" * 60)
        print(" Indikator & Heuristik Utama:")
        print(f"   * Keyword Judol Hits  : {features['judol_hits_total']} kata terdeteksi")
        print(f"   * Keyword Density     : {features['keyword_density']:.4f}")
        print(f"   * Domain Entropy      : {features['domain_entropy']:.4f}")
        print(f"   * Suspicious TLD      : {'YA' if features['is_suspicious_tld'] else 'TIDAK'}")
        print(f"   * Suspicious Subdomain: {features['suspicious_subdomain_score']:.2f}")
        if features.get("is_raw_ip"):
            print(f"   * Shadow Raw IP Host  : YA (Infrastruktur shadow mirror)")
        if features.get("ad_networks_found"):
            print(f"   * Judol Ad Networks   : {', '.join(features['ad_networks_found'])}")
        if features.get("piracy_found"):
            print(f"   * Piracy Ad Carrier   : {', '.join(features['piracy_found'])}")
        print("=" * 60 + "\n")

    return {
        "url": url,
        "final_url": (scraped or {}).get("final_url", url),
        "reachable": (scraped or {}).get("reachable", False),
        "title": title,
        "meta_description": meta_description,
        "label": pred_label,
        "confidence": confidence,
        "probabilities": prob_dict,
        "features": features,
        "visual_result": vis_res
    }

# ============================================
# INTERACTIVE MODE
# ============================================

def interactive_loop(model, vectorizer, scaler, auto_open: bool = True):
    print("\n" + "=" * 60)
    print("         MODE TEST INTERAKTIF (MASUKKAN URL / GAMBAR)       ")
    print("=" * 60)
    print("Ketik URL atau path file gambar banner untuk dicek langsung.")
    print("Ketik 'exit' atau 'q' untuk keluar.\n")

    while True:
        try:
            url_input = input(">> Masukkan URL / Path Banner: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nKeluar. Sampai jumpa!")
            break

        if not url_input:
            continue
        if url_input.lower() in ("exit", "q", "quit"):
            print("Keluar. Sampai jumpa!")
            break

        predict_single(
            url=url_input,
            model=model,
            vectorizer=vectorizer,
            scaler=scaler,
            auto_fetch=True,
            auto_open=auto_open
        )

# ============================================
# MAIN
# ============================================

def main():
    parser = argparse.ArgumentParser(description="Test Judol URL / Banner dengan Model ML & Roboflow")
    parser.add_argument("--url", "-u", type=str, default=None, help="URL yang ingin langsung dites")
    parser.add_argument("--image", "-i", type=str, default=None, help="File gambar banner yang ingin dites langsung")
    parser.add_argument("--title", "-t", type=str, default="", help="Page title manual (opsional)")
    parser.add_argument("--meta", "-m", type=str, default="", help="Meta description manual (opsional)")
    parser.add_argument("--signals", "-s", type=str, default="", help="Keywords sinyal manual (opsional)")
    parser.add_argument("--no-scrape", action="store_true", help="Jangan auto-fetch ke internet")
    parser.add_argument("--no-open", action="store_true", help="Jangan otomatis membuka gambar anotasi Roboflow")
    args = parser.parse_args()

    model, vectorizer, scaler = load_models()
    auto_open = not args.no_open

    if args.image:
        predict_single(
            url=args.image,
            title="Banner Image Test",
            model=model,
            vectorizer=vectorizer,
            scaler=scaler,
            auto_fetch=False,
            auto_open=auto_open
        )
    elif args.url:
        predict_single(
            url=args.url,
            title=args.title,
            meta_description=args.meta,
            triggered_signals=args.signals,
            model=model,
            vectorizer=vectorizer,
            scaler=scaler,
            auto_fetch=not args.no_scrape,
            auto_open=auto_open
        )
    else:
        interactive_loop(model, vectorizer, scaler, auto_open=auto_open)


if __name__ == "__main__":
    main()
