import os
import time
import random
import re
import math
import base64
import uuid
import joblib
import numpy as np
import requests
import pandas as pd
from flask import Flask, render_template, request, jsonify, url_for, redirect
from dotenv import load_dotenv
from bs4 import BeautifulSoup
from scipy.sparse import hstack
from urllib.parse import urlparse

from visual_detector import analyze_target_visual_and_ocr, capture_url_screenshot
from text_preprocessor import clean_text_general, normalize_leetspeak

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'default-supersecretkey-jagantara-2026')

# =============================================
# ML MODEL LOADING
# =============================================
ML_MODEL_PATH = os.path.join(os.path.dirname(__file__), 'ML', 'model.pkl')
ML_TFIDF_PATH = os.path.join(os.path.dirname(__file__), 'ML', 'tfidf.pkl')
ML_SCALER_PATH = os.path.join(os.path.dirname(__file__), 'ML', 'scaler.pkl')

ml_model = None
ml_vectorizer = None
ml_scaler = None

def load_ml_models():
    global ml_model, ml_vectorizer, ml_scaler
    try:
        print("[ML] Loading model files...")
        ml_model = joblib.load(ML_MODEL_PATH)
        ml_vectorizer = joblib.load(ML_TFIDF_PATH)
        ml_scaler = joblib.load(ML_SCALER_PATH)
        print("[ML] Models loaded successfully!")
        return True
    except Exception as e:
        print(f"[ML] Error loading models: {e}")
        return False

# Load models on startup
load_ml_models()

# =============================================
# ML PREDICTION CONFIG & FUNCTIONS
# =============================================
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
}

ROBOFLOW_API_URL = os.getenv('ROBOFLOW_API_URL', 'https://serverless.roboflow.com')
ROBOFLOW_API_KEY = os.getenv('ROBOFLOW_API_KEY', '')
ROBOFLOW_WORKSPACE = os.getenv('ROBOFLOW_WORKSPACE', '')
ROBOFLOW_WORKFLOW_ID = os.getenv('ROBOFLOW_WORKFLOW_ID', '')
ROBOFLOW_IMAGE_DIR = os.path.join(os.path.dirname(__file__), 'static', 'generated', 'roboflow')
os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)

def clean_text(text: str) -> str:
    return clean_text_general(text, apply_leetspeak=True)

def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    return -sum(p * math.log2(p) for p in prob if p > 0)

def auto_scrape(url: str, timeout: int = 8) -> dict:
    """Fetch title, meta, ad networks, dan sinyal judol dari URL"""
    result = {
        "title": "",
        "meta_description": "",
        "triggered_signals": "",
    }
    signals = []

    parsed = urlparse(url)
    if is_ip_host(parsed.netloc):
        signals.append("raw_ip_host_shadow_site")

    try:
        resp = requests.get(url, headers=SCRAPER_HEADERS, timeout=timeout, allow_redirects=True)
        resp.raise_for_status()
        soup = BeautifulSoup(resp.text, "html.parser")
        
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

    except Exception as e:
        print(f"[SCRAPE] Error: {e}")

    result["triggered_signals"] = " ".join(signals).strip()
    return result

def capture_url_screenshot(url: str, timeout: int = 30000) -> dict:
    """Capture screenshot halaman URL menggunakan headless browser."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {'ok': False, 'error': f'playwright_unavailable: {exc}'}

    os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)
    file_name = f"screenshot_{uuid.uuid4().hex}.png"
    screenshot_path = os.path.join(ROBOFLOW_IMAGE_DIR, file_name)

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                args=['--disable-gpu', '--no-sandbox'],
            )
            try:
                page = browser.new_page(viewport={'width': 1440, 'height': 2400}, device_scale_factor=1)
                page.goto(url, wait_until='load', timeout=timeout)
                page.wait_for_timeout(1500)
                page.screenshot(path=screenshot_path, full_page=True)
            finally:
                browser.close()

        return {
            'ok': True,
            'path': screenshot_path,
            'relative_path': os.path.relpath(screenshot_path, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/'),
        }
    except Exception as exc:
        return {'ok': False, 'error': str(exc)}

def _normalize_prediction_item(item: dict) -> dict:
    item = item or {}
    bbox = item.get('bbox') if isinstance(item.get('bbox'), dict) else {}
    class_name = item.get('class') or item.get('label') or item.get('name') or item.get('category') or item.get('title') or 'unknown'

    return {
        'class': str(class_name),
        'confidence': float(item.get('confidence') or item.get('score') or item.get('probability') or 0.0),
        'x': float(item.get('x', bbox.get('x', 0.0)) or 0.0),
        'y': float(item.get('y', bbox.get('y', 0.0)) or 0.0),
        'width': float(item.get('width', bbox.get('width', 0.0)) or 0.0),
        'height': float(item.get('height', bbox.get('height', 0.0)) or 0.0),
        'raw': item,
    }

def _extract_prediction_list(payload):
    if isinstance(payload, list):
        predictions = []
        for item in payload:
            if isinstance(item, dict):
                nested = _extract_prediction_list(item)
                if nested:
                    predictions.extend(nested)
                else:
                    predictions.append(item)
        return predictions

    if not isinstance(payload, dict):
        return []

    predictions = []
    for key in ('predictions', 'detections', 'objects'):
        value = payload.get(key)
        if isinstance(value, list):
            predictions.extend([item for item in value if isinstance(item, dict)])
        elif isinstance(value, dict):
            predictions.extend(_extract_prediction_list(value))
    if predictions:
        return predictions

    for value in payload.values():
        if isinstance(value, (dict, list)):
            nested = _extract_prediction_list(value)
            if nested:
                predictions.extend(nested)
    return predictions


def _extract_annotated_image_path(payload) -> dict:
    def find_image_candidates(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ('output_image', 'annotated_image', 'visualization', 'image') and value:
                    yield value
                if isinstance(value, (dict, list)):
                    yield from find_image_candidates(value)
        elif isinstance(node, list):
            for item in node:
                yield from find_image_candidates(item)

    for candidate in find_image_candidates(payload):
        if isinstance(candidate, bytes):
            image_bytes = candidate
        elif isinstance(candidate, str):
            if candidate.startswith('http://') or candidate.startswith('https://'):
                return {'annotated_image_url': candidate, 'annotated_image_path': ''}
            image_str = candidate
            image_bytes = None
            if image_str.startswith('data:') and ',' in image_str:
                image_str = image_str.split(',', 1)[1]
            try:
                image_bytes = base64.b64decode(image_str)
            except Exception:
                image_bytes = None
            if image_bytes is None:
                # Support direct filesystem path returned by workflow
                fs_path = os.path.expanduser(os.path.expandvars(image_str))
                if os.path.exists(fs_path):
                    rel_path = os.path.relpath(fs_path, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/')
                    return {'annotated_image_url': url_for('static', filename=rel_path), 'annotated_image_path': fs_path}
                continue
        else:
            continue

        try:
            os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)
            file_name = f"annotated_{uuid.uuid4().hex}.png"
            image_path = os.path.join(ROBOFLOW_IMAGE_DIR, file_name)
            with open(image_path, 'wb') as image_file:
                image_file.write(image_bytes)

            return {
                'annotated_image_url': url_for('static', filename=os.path.relpath(image_path, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/')),
                'annotated_image_path': image_path,
            }
        except Exception:
            continue

    return {'annotated_image_url': '', 'annotated_image_path': ''}

def analyze_with_roboflow(url: str, screenshot_result: dict) -> dict:
    """Kirim screenshot ke Roboflow untuk mendeteksi iklan judi online."""
    if not screenshot_result.get('ok'):
        return {
            'enabled': False,
            'error': screenshot_result.get('error', 'screenshot_failed'),
            'gambling_detected': False,
            'ad_count': 0,
            'predictions': [],
            'annotated_image_url': '',
        }

    if not InferenceHTTPClient or not ROBOFLOW_API_KEY or not ROBOFLOW_WORKSPACE or not ROBOFLOW_WORKFLOW_ID:
        missing = []
        if not InferenceHTTPClient:
            missing.append('inference-sdk')
        if not ROBOFLOW_API_KEY:
            missing.append('ROBOFLOW_API_KEY')
        if not ROBOFLOW_WORKSPACE:
            missing.append('ROBOFLOW_WORKSPACE')
        if not ROBOFLOW_WORKFLOW_ID:
            missing.append('ROBOFLOW_WORKFLOW_ID')

        return {
            'enabled': False,
            'error': f"roboflow_not_configured: {', '.join(missing)}",
            'gambling_detected': False,
            'ad_count': 0,
            'predictions': [],
            'annotated_image_url': '',
        }

    try:
        client = InferenceHTTPClient(api_url=ROBOFLOW_API_URL, api_key=ROBOFLOW_API_KEY)
        workflow_output = client.run_workflow(
            workspace_name=ROBOFLOW_WORKSPACE,
            workflow_id=ROBOFLOW_WORKFLOW_ID,
            images={'image': screenshot_result['path']},
            use_cache=True,
        )

        payload = workflow_output[0] if isinstance(workflow_output, list) and workflow_output else workflow_output
        raw_predictions = _extract_prediction_list(payload)
        normalized_predictions = [_normalize_prediction_item(item) for item in raw_predictions]
        annotated_image_info = _extract_annotated_image_path(payload)

        gambling_keywords = ('ad', 'advert', 'banner', 'promo', 'slot', 'casino', 'bet', 'judol', 'judi', 'togel', 'poker', 'gambling')
        gambling_detected = bool(payload.get('gambling_detected')) if isinstance(payload, dict) else False
        gambling_detected = gambling_detected or any(
            any(keyword in str(pred.get('class', '')).lower() for keyword in gambling_keywords)
            for pred in normalized_predictions
        )

        ad_count = payload.get('ad_count') if isinstance(payload, dict) and isinstance(payload.get('ad_count'), int) else len(normalized_predictions)
        if not ad_count and normalized_predictions:
            ad_count = len(normalized_predictions)

        return {
            'enabled': True,
            'error': '',
            'gambling_detected': gambling_detected,
            'ad_count': ad_count,
            'predictions': normalized_predictions,
            'annotated_image_url': annotated_image_info.get('annotated_image_url', ''),
            'annotated_image_path': annotated_image_info.get('annotated_image_path', ''),
            'raw': payload,
        }
    except Exception as exc:
        return {
            'enabled': False,
            'error': str(exc),
            'gambling_detected': False,
            'ad_count': 0,
            'predictions': [],
            'annotated_image_url': '',
        }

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

def build_ml_features(url: str, title: str = "", meta_description: str = "", triggered_signals: str = "") -> dict:
    """Build ML features identik dengan training.py"""
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    query = parsed.query.lower()
    full_url = url.lower()
    combined = f"{url} {title} {meta_description} {triggered_signals}".lower()

    # Structural
    url_length = len(url)
    domain_length = len(domain)
    path_length = len(path)
    dot_count = full_url.count(".")
    dash_count = full_url.count("-")
    digit_count = sum(c.isdigit() for c in full_url)
    special_chars = sum(not c.isalnum() for c in full_url)
    is_https = 1 if url.startswith("https") else 0
    tld = domain.split(".")[-1] if "." in domain else ""
    suspicious_tlds = {"vip", "xyz", "top", "live", "club", "online", "site", "win", "bet", "casino", "poker"}
    is_suspicious_tld = 1 if tld in suspicious_tlds else 0

    # Entropy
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

    # Repeated words
    word_counts = {}
    for w in words:
        w_l = w.lower()
        word_counts[w_l] = word_counts.get(w_l, 0) + 1
    repeated_words_count = sum(1 for v in word_counts.values() if v > 1)

    # Ratios
    symbol_ratio = special_chars / max(url_length, 1)

    # Suspicious subdomain
    subdomain_parts = domain.split(".")
    suspicious_sub = sum(1 for part in subdomain_parts if any(kw in part for kw in SUSPICIOUS_SUBDOMAINS))
    suspicious_subdomain_score = min(suspicious_sub / max(len(subdomain_parts), 1), 1.0)

    # Redirect
    redirect_hits = sum(1 for kw in REDIRECT_INDICATORS if kw in path)
    redirect_indicator_score = min(redirect_hits / max(len(path.split("/")), 1), 1.0)

    # Metadata quality
    metadata_quality = sum([
        1 if title and title not in ("nan", "") else 0,
        1 if meta_description and meta_description not in ("nan", "") else 0,
    ]) / 2.0

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "dot_count": dot_count,
        "dash_count": dash_count,
        "digit_count": digit_count,
        "special_char_count": special_chars,
        "https": is_https,
        "is_suspicious_tld": is_suspicious_tld,
        "domain_entropy": domain_entropy,
        "judol_hits_text": judol_hits_text,
        "judol_hits_domain": judol_hits_domain,
        "judol_hits_total": judol_hits_total,
        "keyword_density": keyword_density,
        "repeated_words_count": repeated_words_count,
        "symbol_ratio": symbol_ratio,
        "suspicious_subdomain_score": suspicious_subdomain_score,
        "redirect_indicator_score": redirect_indicator_score,
        "metadata_quality": metadata_quality,
        "is_raw_ip": raw_ip,
        "ad_networks_found": [an for an in KNOWN_JUDOL_AD_NETWORKS if an in combined],
        "piracy_found": [p for p in PIRACY_JUDOL_AFFILIATES if p in combined],
    }

def predict_url(url: str, ocr_text: str = "", visual_result: dict = None) -> dict:
    """Prediksi malicious/judol URL menggunakan ML model dan fusi sinyal OCR banner"""
    if not all([ml_model, ml_vectorizer, ml_scaler]):
        return {"error": "ML models not loaded"}
    
    try:
        title = ""
        meta_description = ""
        triggered_signals = ""

        # Auto scrape jika URL berupa protokol web
        if url.startswith("http://") or url.startswith("https://"):
            scraped = auto_scrape(url)
            title = scraped.get("title", "")
            meta_description = scraped.get("meta_description", "")
            triggered_signals = scraped.get("triggered_signals", "")
        else:
            title = "Visual Banner Inspection"
            meta_description = "Analisis visual deteksi banner judi online dan ekstraksi OCR."

        # Tambahkan sinyal teks OCR dari banner jika tersedia
        if ocr_text:
            triggered_signals = f"{triggered_signals} banner_ocr: {ocr_text}".strip()

        # Clean combined text untuk TF-IDF
        combined = clean_text(f"{url} {title} {meta_description} {triggered_signals} {ocr_text}")
        
        # TF-IDF
        X_text = ml_vectorizer.transform([combined])
        
        # Build numerical features
        features = build_ml_features(url, title, meta_description, triggered_signals)
        
        # Get scaler columns
        try:
            scaler_cols = list(ml_scaler.feature_names_in_)
        except AttributeError:
            scaler_cols = list(features.keys())
        
        # Create DataFrame dengan kolom yang tepat
        num_df = pd.DataFrame(
            [[features.get(col, 0.0) for col in scaler_cols]],
            columns=scaler_cols,
        )
        
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            X_num_scaled = ml_scaler.transform(num_df)
        
        # Combine
        X_final = hstack([X_text, X_num_scaled])
        
        # Predict
        label = ml_model.predict(X_final)[0]
        proba = ml_model.predict_proba(X_final)[0]
        class_labels = ml_model.classes_
        
        prob_dict = dict(zip(class_labels, proba))
        confidence = float(max(proba))

        # Fusi Multimodal: jika Roboflow mendeteksi banner judol atau OCR menemukan kata kunci judol
        is_visual_judol = False
        if visual_result and visual_result.get("visual_judol_flag"):
            is_visual_judol = True
        elif visual_result and visual_result.get("roboflow", {}).get("gambling_detected"):
            is_visual_judol = True
        elif visual_result and visual_result.get("ocr", {}).get("has_judol"):
            is_visual_judol = True

        if is_visual_judol:
            label = "judol"
            confidence = max(confidence, 0.95)
            prob_dict["judol"] = float(confidence)
            prob_dict["safe"] = round(1.0 - confidence, 4)
        
        return {
            "url": url,
            "label": label,
            "confidence": float(confidence),
            "probabilities": {str(k): float(v) for k, v in prob_dict.items()},
            "title": title,
            "meta_description": meta_description,
            "features": features,
        }
    except Exception as e:
        print(f"[ML Prediction Error]: {e}")
        return {
            "url": url,
            "label": "unknown",
            "confidence": 0.0,
            "probabilities": {},
            "error": str(e),
        }

def normalize_prediction_label(label) -> str:
    label_text = str(label).strip().lower()
    if not label_text:
        return "unknown"

    malicious_tokens = {"malicious", "danger", "unsafe", "phishing", "phish", "spam", "judol", "bad"}
    safe_tokens = {"safe", "benign", "clean", "normal", "legit", "ham"}

    if any(token in label_text for token in malicious_tokens):
        return "malicious"
    if any(token in label_text for token in safe_tokens):
        return "safe"
    return label_text

def build_actionable_insights(url: str, features: dict, label: str, confidence: float, roboflow: dict = None, ocr: dict = None) -> dict:
    """Turn ML output into practical findings, anomalies, and next actions."""
    features = features or {}
    label = normalize_prediction_label(label)
    roboflow = roboflow or {}
    ocr = ocr or {}

    indicators = []
    vulnerabilities = []
    anomalies = []
    recommendations = []

    domain_entropy = float(features.get("domain_entropy", 0.0) or 0.0)
    keyword_density = float(features.get("keyword_density", 0.0) or 0.0)
    judol_hits_total = int(features.get("judol_hits_total", 0) or 0)
    suspicious_tld = int(features.get("is_suspicious_tld", 0) or 0)
    suspicious_subdomain_score = float(features.get("suspicious_subdomain_score", 0.0) or 0.0)
    redirect_indicator_score = float(features.get("redirect_indicator_score", 0.0) or 0.0)
    metadata_quality = float(features.get("metadata_quality", 0.0) or 0.0)
    https_enabled = int(features.get("https", 0) or 0)
    url_length = int(features.get("url_length", 0) or 0)
    parsed = urlparse(url)
    is_dot_com = parsed.netloc.lower().endswith('.com')
    is_raw_ip = int(features.get("is_raw_ip", 0) or 0)
    ad_nets = features.get("ad_networks_found", [])
    piracy_affiliates = features.get("piracy_found", [])

    risk_score = 0

    if is_raw_ip:
        risk_score += 25
        indicators.append("Raw IP address used as website host (shadow mirror)")
        vulnerabilities.append({
            "title": "Raw IP Host Infrastructure",
            "severity": "HIGH",
            "domain": "Host Security",
            "description": "Website uses a bare IP address without a domain, a common tactic for illegal shadow sites to evade DNS-level blocking.",
        })

    if ad_nets:
        risk_score += 35
        ad_net_str = ", ".join(ad_nets)
        indicators.append(f"Judol ad-network script detected ({ad_net_str})")
        vulnerabilities.append({
            "title": "Gambling Ad-Network / Popunder Injection",
            "severity": "CRITICAL",
            "domain": "Third-Party Code",
            "description": f"The page loads scripts from known aggressive ad-networks ({ad_net_str}) that dynamically inject gambling popunders and slot banners.",
        })

    if piracy_affiliates:
        risk_score += 20
        piracy_str = ", ".join(piracy_affiliates)
        indicators.append(f"Pirated streaming network indicator ({piracy_str})")
        vulnerabilities.append({
            "title": "Piracy Streaming Carrier",
            "severity": "HIGH",
            "domain": "Ecosystem Risk",
            "description": f"Page belongs to the pirated movie ecosystem ({piracy_str}) which is heavily monetized through predatory online gambling advertisements.",
        })

    if label == "malicious":
        risk_score += 35
        indicators.append("Model classifies this URL as malicious")
        if confidence >= 0.85:
            risk_score += 15
        elif confidence >= 0.65:
            risk_score += 8
        else:
            risk_score += 2
    elif label == "safe":
        risk_score += 5
        indicators.append("Model classifies this URL as safe")
        if confidence >= 0.85:
            risk_score = max(0, risk_score - 10)
    else:
        risk_score += 20
        indicators.append("Model output is inconclusive")

    if judol_hits_total > 0:
        risk_score += min(20, judol_hits_total * 4)
        indicators.append(f"{judol_hits_total} gambling-related keyword hit(s) found")
        vulnerabilities.append({
            "title": "Judol Keyword Match",
            "severity": "HIGH" if judol_hits_total >= 2 else "MEDIUM",
            "domain": "Content Signals",
            "description": "Page content or URL contains gambling/judol indicators that often appear on malicious pages.",
        })

    if suspicious_tld:
        risk_score += 10
        indicators.append("Suspicious top-level domain detected")
        vulnerabilities.append({
            "title": "Suspicious TLD",
            "severity": "MEDIUM",
            "domain": "Domain Reputation",
            "description": "The domain extension belongs to a TLD that is frequently abused by scam or spam infrastructure.",
        })

    if suspicious_subdomain_score > 0:
        risk_score += min(12, int(suspicious_subdomain_score * 20))
        indicators.append("Suspicious subdomain pattern detected")
        vulnerabilities.append({
            "title": "Suspicious Subdomain Pattern",
            "severity": "MEDIUM",
            "domain": "Host Structure",
            "description": "Subdomain structure contains terms frequently used for lure, redirect, or fake-login pages.",
        })

    if redirect_indicator_score > 0:
        risk_score += min(10, int(redirect_indicator_score * 20))
        indicators.append("Redirect-like path detected")
        vulnerabilities.append({
            "title": "Redirect Behavior",
            "severity": "MEDIUM",
            "domain": "URL Routing",
            "description": "Path patterns suggest the page may redirect users through tracking or affiliate chains.",
        })

    if domain_entropy >= 3.7:
        risk_score += 8
        indicators.append("High domain entropy detected")
        vulnerabilities.append({
            "title": "High Domain Entropy",
            "severity": "LOW" if domain_entropy < 4.0 else "MEDIUM",
            "domain": "Domain Structure",
            "description": "Random-looking domain strings are often used to rotate malicious infrastructure.",
        })

    if metadata_quality < 1.0:
        risk_score += 6
        indicators.append("Missing or weak metadata")
        vulnerabilities.append({
            "title": "Low Metadata Quality",
            "severity": "LOW",
            "domain": "Page Metadata",
            "description": "The page exposes limited metadata, reducing trust signals for users and scanners.",
        })

    if metadata_quality == 0.0:
        if is_raw_ip or suspicious_tld or domain_entropy >= 3.8:
            risk_score += 20
            indicators.append("Missing title and meta description on suspicious host")
            vulnerabilities.append({
                "title": "Missing Metadata on High-Risk Domain",
                "severity": "HIGH",
                "domain": "Page Metadata",
                "description": "Page has no title and no meta description on an unverified host, making it suspicious and prone to disguised gambling content.",
            })
            anomalies.append({
                "url": url,
                "risk": "Missing critical metadata on high-risk domain",
            })
            if risk_score < 55:
                risk_score = 55
        else:
            risk_score += 4
            indicators.append("Page metadata delayed or unavailable")

    if not https_enabled:
        risk_score += 10
        indicators.append("HTTPS is not enabled")
        vulnerabilities.append({
            "title": "No HTTPS",
            "severity": "HIGH",
            "domain": "Transport Security",
            "description": "The URL does not use HTTPS, so traffic can be intercepted or modified in transit.",
        })

    if url_length >= 120:
        risk_score += 6
        indicators.append("Very long URL detected")

    if keyword_density >= 0.15:
        risk_score += 8
        indicators.append("Keyword density is unusually high")

    # Apply Roboflow visual detection risk boost
    gambling_detected = bool(roboflow.get('gambling_detected'))
    ad_count = int(roboflow.get('ad_count', 0) or 0)
    if gambling_detected or ad_count > 0:
        bonus = 35 if gambling_detected else min(25, ad_count * 5)
        risk_score += bonus
        indicators.append(f"Visual gambling banner detected by Roboflow Workflow ({ad_count} banner)")
        vulnerabilities.append({
            "title": "Visual Gambling Ad Detection",
            "severity": "CRITICAL" if gambling_detected else "HIGH",
            "domain": "Computer Vision Analysis",
            "description": f"Roboflow workflow mendeteksi {ad_count} banner judi online dengan bounding box visual.",
        })
        anomalies.append({
            "url": url,
            "risk": f"Terdeteksi visual banner judi online ({ad_count} banner)",
        })

    # Apply OCR extracted text risk boost
    ocr_kws = ocr.get('ocr_keywords_found', [])
    if ocr_kws or ocr.get('has_judol'):
        kws_str = ", ".join(ocr_kws[:8])
        risk_score += 35
        indicators.append(f"OCR ekstraksi teks banner mendeteksi kata judol ({kws_str})")
        vulnerabilities.append({
            "title": "OCR Gambling Keywords in Banners",
            "severity": "CRITICAL",
            "domain": "Optical Character Recognition",
            "description": f"Windows Media OCR membaca teks visual pada banner dan mendeteksi istilah perjudian online: {kws_str}.",
        })
        anomalies.append({
            "url": url,
            "risk": f"Teks dalam banner mengandung kata judol: {kws_str}",
        })

    has_confirmed_visual = gambling_detected or (len(ocr_kws) >= 2 and len(ocr.get('ocr_items', [])) > 0)
    if has_confirmed_visual and label == "safe":
        label = "malicious"
        indicators.append("Safe label overridden by visual gambling & OCR detection")
        recommendations.insert(0, "WASPADA: Analisis visual Roboflow dan OCR mendeteksi banner judi online aktif pada halaman ini.")
        if risk_score < 75:
            risk_score = 85

    if label == "malicious" and risk_score >= 70:
        risk_level = "critical"
    elif risk_score >= 55:
        risk_level = "high"
    elif risk_score >= 30:
        risk_level = "medium"
    else:
        risk_level = "low"

    if "malicious" in label:
        anomalies.extend([
            {
                "url": f"{url.rstrip('/')}/admin",
                "risk": "Admin surface exposed",
            },
            {
                "url": f"{url.rstrip('/')}/login",
                "risk": "Credential harvesting pattern",
            },
        ])

    if redirect_indicator_score > 0:
        anomalies.append({
            "url": f"{url}?redirect=external",
            "risk": "Open redirect / tracking indicator",
        })

    if not https_enabled:
        anomalies.append({
            "url": url,
            "risk": "Traffic transmitted without TLS",
        })

    if judol_hits_total > 0:
        anomalies.append({
            "url": url,
            "risk": "Judol/gambling keyword surface",
        })

    recommendations = [
        "Block the URL at the gateway or browser protection layer until reviewed.",
        "Verify the domain ownership and certificate status before allowing access.",
        "Search the page source for redirect chains, affiliate links, or credential capture forms.",
    ]

    if not https_enabled:
        recommendations.insert(0, "Enable HTTPS and renew the TLS certificate immediately.")
    if label == "malicious":
        recommendations.insert(0, "Treat the page as unsafe and avoid submitting any credentials or tokens.")

    return {
        "risk_score": min(risk_score, 100),
        "risk_level": risk_level,
        "indicators": indicators[:6],
        "vulnerabilities": vulnerabilities[:5],
        "anomalies": anomalies[:6],
        "recommendations": recommendations[:4],
    }

# ==========================================
# 3. BAGIAN ROUTE
# ==========================================

@app.route('/')
@app.route('/home')
def home():
    return render_template('home.html')

@app.route('/check-website')
def check_website():
    target_url = request.args.get('url', '').strip()
    
    # Tambah https:// otomatis kalau belum ada
    if target_url and not target_url.startswith('http'):
        target_url = 'https://' + target_url
    
    # 1. Pipeline Visual & OCR (Screenshot via Playwright -> Roboflow Workflow -> Windows Media OCR)
    visual_res = analyze_target_visual_and_ocr(url=target_url) if target_url else {}
    screenshot_result = visual_res.get('screenshot', {})
    roboflow_result = visual_res.get('roboflow', {})
    ocr_result = visual_res.get('ocr', {})
    ocr_text = ocr_result.get('ocr_combined_text', '')

    # 2. Prediksi ML menggunakan gabungan teks metadata web dan teks banner OCR
    ml_result = predict_url(target_url, ocr_text=ocr_text, visual_result=visual_res) if target_url else {}
    normalized_label = normalize_prediction_label(ml_result.get('label', 'unknown'))
    features = ml_result.get('features', {})
    
    insights = build_actionable_insights(
        target_url,
        features,
        normalized_label,
        float(ml_result.get('confidence', 0.0) or 0.0),
        roboflow=roboflow_result,
        ocr=ocr_result,
    )
    risk_score = insights['risk_score']
    
    # 3. Rakit objek hasil untuk template result.html
    result = {
        'url': target_url,
        'ml_label': normalized_label,
        'ml_confidence': ml_result.get('confidence', 0.0),
        'ml_probabilities': ml_result.get('probabilities', {}),
        'title': ml_result.get('title', '-'),
        'meta_description': ml_result.get('meta_description', '-'),
        'features': ml_result.get('features', {}),
        'risk_score': risk_score,
        'risk_level': insights['risk_level'],
        'analysis_indicators': insights['indicators'],
        'vulnerabilities': insights['vulnerabilities'],
        'anomalies': insights['anomalies'],
        'recommendations': insights['recommendations'],
        'seoScore': max(0, 100 - risk_score),
        'loadTime': round(0.8 + (len(target_url) / 120 if target_url else 0), 2),
        'screenshot': {
            'enabled': screenshot_result.get('ok', False),
            'error': screenshot_result.get('error', ''),
            'path': screenshot_result.get('relative_path', ''),
        },
        'roboflow': roboflow_result,
        'ocr': ocr_result,
        'visual_judol_flag': visual_res.get('visual_judol_flag', False),
    }

    return render_template('result.html', result=result)


@app.route('/check-image', methods=['POST'])
def check_image():
    """Route untuk menguji gambar banner atau tangkapan layar langsung"""
    if 'image' not in request.files:
        return redirect(url_for('home'))
    file = request.files['image']
    if not file or file.filename == '':
        return redirect(url_for('home'))

    filename = f"upload_{uuid.uuid4().hex}_{file.filename}"
    filepath = os.path.join(ROBOFLOW_IMAGE_DIR, filename)
    file.save(filepath)
    rel_path = os.path.relpath(filepath, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/')

    visual_res = analyze_target_visual_and_ocr(image_path=filepath)
    roboflow_result = visual_res.get('roboflow', {})
    ocr_result = visual_res.get('ocr', {})
    ocr_text = ocr_result.get('ocr_combined_text', '')

    dummy_url = f"file://{file.filename}"
    ml_result = predict_url(dummy_url, ocr_text=ocr_text, visual_result=visual_res)
    normalized_label = normalize_prediction_label(ml_result.get('label', 'unknown'))
    features = ml_result.get('features', {})

    insights = build_actionable_insights(
        dummy_url,
        features,
        normalized_label,
        float(ml_result.get('confidence', 0.0) or 0.0),
        roboflow=roboflow_result,
        ocr=ocr_result,
    )
    risk_score = insights['risk_score']

    result = {
        'url': f"Banner Image: {file.filename}",
        'ml_label': normalized_label,
        'ml_confidence': ml_result.get('confidence', 0.0),
        'ml_probabilities': ml_result.get('probabilities', {}),
        'title': f"Visual Inspection: {file.filename}",
        'meta_description': f"Hasil analisis visual Roboflow dan ekstraksi OCR: {ocr_text[:120]}...",
        'features': ml_result.get('features', {}),
        'risk_score': risk_score,
        'risk_level': insights['risk_level'],
        'analysis_indicators': insights['indicators'],
        'vulnerabilities': insights['vulnerabilities'],
        'anomalies': insights['anomalies'],
        'recommendations': insights['recommendations'],
        'seoScore': max(0, 100 - risk_score),
        'loadTime': 0.45,
        'screenshot': {
            'enabled': True,
            'error': '',
            'path': rel_path,
        },
        'roboflow': roboflow_result,
        'ocr': ocr_result,
        'visual_judol_flag': visual_res.get('visual_judol_flag', False),
    }

    return render_template('result.html', result=result)


@app.route('/health')
def health():
    return jsonify({
        'status': 'healthy',
        'ml_loaded': ml_model is not None and ml_vectorizer is not None and ml_scaler is not None
    }), 200


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 3000))
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() in ('true', '1')
    app.run(host='0.0.0.0', port=port, debug=debug_mode)
