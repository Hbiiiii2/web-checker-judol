import os
import json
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
from flask import Flask, render_template, request, jsonify, url_for, redirect, send_from_directory
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
from bs4 import BeautifulSoup
from scipy.sparse import hstack
from urllib.parse import urlparse

from visual_detector import analyze_target_visual_and_ocr, capture_url_screenshot
from text_preprocessor import clean_text_general, normalize_leetspeak
from dossier_osint import (
    decode_qr_image_bytes,
    parse_qris_emvco,
    run_full_osint_scan,
)
from ocr_utils import extract_gambling_keywords_from_image
from dossier_builder import (
    build_dossier_artifacts,
    compute_claims_and_scores,
    generate_abuse_report_drafts,
    list_saved_dossiers,
    load_saved_dossier,
    render_dossier_html,
    sanitize_submission_id,
    validate_dossier_preflight,
)

import predict
from predict import (
    predict_single,
    build_features,
    auto_scrape as predict_auto_scrape,
    clean_text as predict_clean_text,
    calculate_entropy as predict_calculate_entropy,
    count_keyword_matches as predict_count_keyword_matches,
    SUSPICIOUS_TLDS,
    SUSPICIOUS_SUBDOMAINS,
    REDIRECT_INDICATORS,
    JUDOL_KEYWORDS,
    OPERATIONAL_JUDOL_KEYWORDS,
    KNOWN_JUDOL_AD_NETWORKS,
    PIRACY_JUDOL_AFFILIATES,
    BANNER_CONTAINER_KEYWORDS,
    REPORTING_KEYWORDS,
    TRUSTED_NEWS_DOMAINS,
    is_ip_host,
)

import ddns_blocker
from dns_guard.config import load_config as load_dns_guard_config
from dns_guard.storage import DNSGuardStorage
from dns_guard.inspector import DomainInspector
from dns_guard.allowlist import normalize_domain as dns_normalize_domain

load_dotenv()

app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'default-supersecretkey-jagantara-2026')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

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
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8",
}

ROBOFLOW_API_URL = os.getenv('ROBOFLOW_API_URL', 'https://serverless.roboflow.com')
ROBOFLOW_API_KEY = os.getenv('ROBOFLOW_API_KEY', '')
ROBOFLOW_WORKSPACE = os.getenv('ROBOFLOW_WORKSPACE', '')
ROBOFLOW_WORKFLOW_ID = os.getenv('ROBOFLOW_WORKFLOW_ID', '')
ROBOFLOW_IMAGE_DIR = os.path.join(os.path.dirname(__file__), 'static', 'generated', 'roboflow')
os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)
DOSSIER_OUTPUT_DIR = os.path.join(os.path.dirname(__file__), 'output', 'dossiers')
os.makedirs(DOSSIER_OUTPUT_DIR, exist_ok=True)
DOSSIER_UPLOAD_DIR = os.path.join(os.path.dirname(__file__), 'static', 'generated', 'dossier')
os.makedirs(DOSSIER_UPLOAD_DIR, exist_ok=True)

dns_guard_config = load_dns_guard_config()
dns_guard_storage = DNSGuardStorage(
    db_path=dns_guard_config.db_path,
    max_traffic_logs=dns_guard_config.max_traffic_logs,
)
_dns_guard_inspector = None


def get_dns_guard_inspector() -> DomainInspector:
    """Lazy-init inspector sharing app's already-loaded ML models for manual dashboard scans."""
    global _dns_guard_inspector
    if _dns_guard_inspector is None:
        inspector = DomainInspector(
            config=dns_guard_config,
            storage=dns_guard_storage,
            load_models_now=False,
        )
        inspector._model = ml_model
        inspector._vectorizer = ml_vectorizer
        inspector._scaler = ml_scaler
        _dns_guard_inspector = inspector
    return _dns_guard_inspector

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
                args=['--disable-gpu', '--no-sandbox', '--disable-dev-shm-usage'],
            )
            try:
                page = browser.new_page(viewport={'width': 1440, 'height': 900}, device_scale_factor=1)
                page.goto(url, wait_until='load', timeout=timeout)
                page.wait_for_timeout(1500)
                page.screenshot(path=screenshot_path, full_page=False)
            finally:
                browser.close()

        # Extract OCR text from the screenshot for gambling‑keyword detection
        ocr_keywords = extract_gambling_keywords_from_image(screenshot_path)
        ocr_combined = " ".join(ocr_keywords)

        return {
            'ok': True,
            'path': screenshot_path,
            'relative_path': os.path.relpath(screenshot_path, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/'),
            'ocr_text': ocr_combined,
            'ocr_keywords': ocr_keywords,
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
    """Build ML features identik dengan predict.py dan pipeline training."""
    return build_features(url, title, meta_description, triggered_signals)

def predict_url(url: str, ocr_text: str = "", visual_result: dict = None, title: str = "", meta_description: str = "", triggered_signals: str = "") -> dict:
    """Prediksi malicious/judol URL menggunakan pipeline ML identik dengan predict.py."""
    if not all([ml_model, ml_vectorizer, ml_scaler]):
        return {"error": "ML models not loaded"}
    
    try:
        if ocr_text and "banner_ocr" not in triggered_signals:
            triggered_signals = f"{triggered_signals} banner_ocr: {ocr_text}".strip()
            
        res = predict_single(
            url=url,
            title=title,
            meta_description=meta_description,
            triggered_signals=triggered_signals,
            model=ml_model,
            vectorizer=ml_vectorizer,
            scaler=ml_scaler,
            auto_fetch=True,
            auto_open=False,
            visual_result=visual_result
        )
        return res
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
    https_enabled = int(features.get("https", 0) or 0)
    is_raw_ip = int(features.get("is_raw_ip", 0) or 0)
    ad_nets = features.get("ad_networks_found", [])
    piracy_affiliates = features.get("piracy_found", [])

    gambling_detected = bool(roboflow.get('gambling_detected'))
    ad_count = int(roboflow.get('ad_count', 0) or 0)
    ocr_kws = ocr.get('ocr_keywords_found', [])
    has_visual_judol = gambling_detected or bool(ocr.get('has_judol', False))

    # Risk score calculation strictly aligned with ML confidence & label
    if label == "malicious" or has_visual_judol:
        risk_score = max(75, int(confidence * 100))
        risk_level = "critical" if risk_score >= 85 else "high"
        indicators.append("Model ML mengklasifikasikan target ini sebagai JUDI ONLINE / MALICIOUS")
    elif label == "safe":
        risk_score = min(20, max(1, int((1.0 - confidence) * 100)))
        risk_level = "low"
        indicators.append("Model ML mengklasifikasikan target ini sebagai SAFE / AMAN")
    else:
        risk_score = 45
        risk_level = "medium"
        indicators.append("Hasil analisis model AI tidak konklusif")

    if judol_hits_total > 0:
        indicators.append(f"{judol_hits_total} kata kunci indikator judi online terdeteksi")
        vulnerabilities.append({
            "title": "Kata Kunci Judol Terdeteksi",
            "severity": "HIGH" if judol_hits_total >= 2 else "MEDIUM",
            "domain": "Content Signals",
            "description": f"Ditemukan {judol_hits_total} kemunculan istilah perjudian online pada konten atau struktur URL.",
        })

    if is_raw_ip:
        indicators.append("Shadow raw IP host digunakan tanpa domain terdaftar")
        vulnerabilities.append({
            "title": "Raw IP Host Infrastructure",
            "severity": "HIGH",
            "domain": "Host Security",
            "description": "Website menggunakan alamat IP langsung tanpa domain resmi, taktik umum shadow site untuk menghindari blokir DNS.",
        })

    if ad_nets:
        ad_net_str = ", ".join(ad_nets)
        indicators.append(f"Script ad-network popunder judol terdeteksi ({ad_net_str})")
        vulnerabilities.append({
            "title": "Gambling Ad-Network / Popunder Injection",
            "severity": "CRITICAL",
            "domain": "Third-Party Code",
            "description": f"Halaman memuat script dari jaringan iklan agresif ({ad_net_str}) penyebar banner dan popunder slot judi online.",
        })

    if piracy_affiliates:
        piracy_str = ", ".join(piracy_affiliates)
        indicators.append(f"Afiliasi platform streaming bajakan carrier judol ({piracy_str})")
        vulnerabilities.append({
            "title": "Piracy Streaming Carrier",
            "severity": "HIGH",
            "domain": "Ecosystem Risk",
            "description": f"Domain terafiliasi dengan ekosistem streaming bajakan ({piracy_str}) yang dimonetisasi melalui iklan judi online.",
        })

    if gambling_detected or ad_count > 0:
        indicators.append(f"Deteksi visual Roboflow: {ad_count} banner promosi judi online terdeteksi")
        vulnerabilities.append({
            "title": "Visual Gambling Ad Detection",
            "severity": "CRITICAL",
            "domain": "Computer Vision",
            "description": f"Roboflow workflow mendeteksi {ad_count} banner promosi judi online dengan bounding box visual.",
        })

    if ocr_kws:
        kws_str = ", ".join(ocr_kws[:8])
        indicators.append(f"Ekstraksi teks OCR banner menemukan kata kunci judol: {kws_str}")
        vulnerabilities.append({
            "title": "OCR Gambling Keywords",
            "severity": "CRITICAL",
            "domain": "Optical Character Recognition",
            "description": f"Windows Media OCR membaca teks visual pada gambar banner dan mendeteksi istilah perjudian: {kws_str}.",
        })

    if suspicious_tld:
        indicators.append("Top-Level Domain (TLD) berisiko tinggi terdeteksi")

    if not https_enabled:
        indicators.append("Protokol transfer tidak menggunakan enkripsi HTTPS")

    if label == "malicious" or has_visual_judol:
        recommendations = [
            "Segera blokir akses ke URL/domain ini di gateway jaringan atau browser protection layer.",
            "WASPADA: Hindari memasukkan data identitas, perbankan, atau transaksi pada situs ini.",
            "Lakukan pelaporan ke kanal aduan Kominfo/Komdigi terkait peredaran situs judi online.",
            "Periksa script pihak ketiga yang disusupkan pada server jika domain adalah milik instansi legal yang terkompromi.",
        ]
    else:
        recommendations = [
            "Website bersih dari indikator operasional judi online saat pengujian dilakukan.",
            "Pertahankan pembaruan sertifikat TLS/HTTPS dan sanitasi kode sumber secara berkala.",
            "Lakukan monitoring rutin terhadap potensi defacement dan penanaman backlink judol.",
        ]

    return {
        "risk_score": min(100, max(0, risk_score)),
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
    # If sinkhole mode redirects a blocked domain's HTTP traffic to this server,
    # serve the Jagantara AI Block Page automatically.
    req_host = dns_normalize_domain(request.host or '')
    if req_host and req_host not in ('localhost', '127.0.0.1'):
        rules = dns_guard_storage.load_rule_snapshot()
        blocked = rules.is_blocked(req_host)
        if blocked:
            verdict = dns_guard_storage.get_verdict(req_host)
            return render_template(
                'blocked_page.html',
                domain=req_host,
                rule_pattern=blocked[0],
                reason=blocked[1],
                verdict=verdict,
            ), 403
    return render_template('home.html')

@app.route('/check-website')
def check_website():
    target_url = request.args.get('url', '').strip()

    # Tambah https:// otomatis kalau belum ada
    if target_url and not target_url.startswith('http'):
        target_url = 'https://' + target_url

    # Prediksi menggunakan pipeline ML identik dengan predict.py
    ml_result = predict_single(
        url=target_url,
        model=ml_model,
        vectorizer=ml_vectorizer,
        scaler=ml_scaler,
        auto_fetch=True,
        auto_open=False,
        visual_result=None
    ) if target_url else {}

    visual_res = ml_result.get('visual_result', {})
    screenshot_result = visual_res.get('screenshot', {})
    roboflow_result = visual_res.get('roboflow', {})
    ocr_result = visual_res.get('ocr', {})
    features = ml_result.get('features', {})
    raw_label = ml_result.get('label', 'unknown')
    normalized_label = normalize_prediction_label(raw_label)
    confidence = float(ml_result.get('confidence', 0.0) or 0.0)

    # --- OCR keyword integration for Sinta 2 ---
    # Extract OCR-derived gambling keywords to feed into triggered_signals
    ocr_keywords = ocr_result.get('ocr_keywords_found', [])
    ocr_combined = ocr_result.get('ocr_combined_text', '')
    if ocr_keywords and "banner_ocr" not in features.get("triggered_signals", ""):
        # Append as a new signal segment
        features.setdefault("triggered_signals", "")
        features["triggered_signals"] = f"{features['triggered_signals']} banner_ocr: {' '.join(ocr_keywords)}".strip()
    # ------------------------------------------------

    insights = build_actionable_insights(
        target_url,
        features,
        normalized_label,
        confidence,
        roboflow=roboflow_result,
        ocr=ocr_result,
    )
    risk_score = insights['risk_score']

    result = {
        'url': target_url,
        'ml_label': normalized_label,
        'raw_label': raw_label,
        'ml_confidence': confidence,
        'ml_probabilities': ml_result.get('probabilities', {}),
        'title': ml_result.get('title', '-'),
        'meta_description': ml_result.get('meta_description', '-'),
        'features': features,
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
        # Sinta 2: expose OCR keywords for downstream auto-reporting
        'ocr_keywords': ocr_keywords,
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

    safe_name = secure_filename(file.filename) or "banner.png"
    filename = f"upload_{uuid.uuid4().hex}_{safe_name}"
    filepath = os.path.join(ROBOFLOW_IMAGE_DIR, filename)
    file.save(filepath)
    rel_path = os.path.relpath(filepath, os.path.join(os.path.dirname(__file__), 'static')).replace('\\', '/')

    # Prediksi menggunakan pipeline ML identik dengan predict.py (mode file banner)
    ml_result = predict_single(
        url=filepath,
        title=f"Banner File: {file.filename}",
        model=ml_model,
        vectorizer=ml_vectorizer,
        scaler=ml_scaler,
        auto_fetch=False,
        auto_open=False,
        visual_result=None
    )

    visual_res = ml_result.get('visual_result', {})
    screenshot_result = visual_res.get('screenshot', {})
    roboflow_result = visual_res.get('roboflow', {})
    ocr_result = visual_res.get('ocr', {})
    features = ml_result.get('features', {})
    raw_label = ml_result.get('label', 'unknown')
    normalized_label = normalize_prediction_label(raw_label)
    confidence = float(ml_result.get('confidence', 0.0) or 0.0)

    insights = build_actionable_insights(
        f"Banner: {file.filename}",
        features,
        normalized_label,
        confidence,
        roboflow=roboflow_result,
        ocr=ocr_result,
    )
    risk_score = insights['risk_score']

    result = {
        'url': f"Banner Image: {file.filename}",
        'ml_label': normalized_label,
        'raw_label': raw_label,
        'ml_confidence': confidence,
        'ml_probabilities': ml_result.get('probabilities', {}),
        'title': f"Visual Inspection: {file.filename}",
        'meta_description': f"Hasil analisis visual Roboflow dan ekstraksi OCR: {ocr_result.get('ocr_combined_text', '')[:120]}...",
        'features': features,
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


@app.route('/dossier')
def dossier_builder_page():
    prefill_url = request.args.get('url', '').strip()
    if prefill_url.startswith('Banner Image:'):
        prefill_url = ''
    return render_template('dossier.html', prefill_url=prefill_url)


@app.route('/api/dossier/scan', methods=['POST'])
def api_dossier_scan():
    payload = request.get_json(silent=True) or {}
    target_url = str(payload.get('url') or '').strip()
    if not target_url:
        return jsonify({'ok': False, 'error': 'Target URL wajib diisi'}), 400

    try:
        dossier_data = run_full_osint_scan(
            target_url=target_url,
            capture_screenshots=bool(payload.get('capture_screenshots', True)),
            output_dir=DOSSIER_UPLOAD_DIR,
            team=str(payload.get('team') or 'Garuda Null').strip(),
            members=int(payload.get('members') or 3),
            contact=str(payload.get('contact') or 'ketua@example.com').strip(),
            submission_id=str(payload.get('submission_id') or '').strip() or None,
            cluster_id=str(payload.get('cluster_id') or '').strip() or None,
        )
        static_root = os.path.join(os.path.dirname(__file__), 'static')
        for slot, meta in (dossier_data.get('screenshots') or {}).items():
            if isinstance(meta, dict) and meta.get('path') and os.path.isfile(meta['path']):
                rel_path = os.path.relpath(meta['path'], static_root).replace('\\', '/')
                meta['preview_url'] = url_for('static', filename=rel_path)

        computed = compute_claims_and_scores(dossier_data)
        return jsonify({'ok': True, 'dossier': dossier_data, 'computed': computed}), 200
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500


@app.route('/api/dossier/upload-screenshot', methods=['POST'])
def api_dossier_upload_screenshot():
    if 'file' not in request.files:
        return jsonify({'ok': False, 'error': 'File tidak ditemukan'}), 400
    file = request.files['file']
    if not file or not file.filename:
        return jsonify({'ok': False, 'error': 'Nama file kosong'}), 400

    slot = str(request.form.get('slot') or 'main').strip().lower()
    allowed_slots = {'main', 'alt', 'deposit', 'ads', 'abuse', 'qris_decode'}
    if slot not in allowed_slots:
        return jsonify({'ok': False, 'error': 'Slot tidak valid'}), 400

    sub_id = sanitize_submission_id(str(request.form.get('submission_id') or ''))
    safe_name = secure_filename(file.filename) or 'evidence.png'
    filename = f"{sub_id}_{slot}_{uuid.uuid4().hex[:8]}_{safe_name}"
    os.makedirs(DOSSIER_UPLOAD_DIR, exist_ok=True)
    save_path = os.path.join(DOSSIER_UPLOAD_DIR, filename)

    raw_bytes = file.read()
    with open(save_path, 'wb') as f:
        f.write(raw_bytes)

    static_root = os.path.join(os.path.dirname(__file__), 'static')
    rel_path = os.path.relpath(save_path, static_root).replace('\\', '/')
    resp_data = {
        'ok': True,
        'slot': slot,
        'path': save_path,
        'preview_url': url_for('static', filename=rel_path),
    }

    if slot == 'qris_decode':
        decoded_text = decode_qr_image_bytes(raw_bytes)
        resp_data['qris'] = parse_qris_emvco(decoded_text) if decoded_text else {'nmid': '', 'merchant_name': ''}

    return jsonify(resp_data), 200


@app.route('/api/dossier/export', methods=['POST'])
def api_dossier_export():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'ok': False, 'error': 'Payload JSON tidak valid'}), 400

    try:
        artifacts = build_dossier_artifacts(payload, output_root=DOSSIER_OUTPUT_DIR)
        sub_id = artifacts['submission_id']
        return jsonify({
            'ok': True,
            'submission_id': sub_id,
            'page_count': artifacts['page_count'],
            'raw_total': artifacts['raw_total'],
            'capped_total': artifacts['capped_total'],
            'is_capped': artifacts['is_capped'],
            'claims_json': artifacts['claims_json'],
            'pdf_url': url_for('dossier_download', submission_id=sub_id, filename=artifacts['pdf_filename']),
            'claims_url': url_for('dossier_download', submission_id=sub_id, filename=artifacts['claims_filename']),
            'drafts_url': url_for('dossier_download', submission_id=sub_id, filename=artifacts['drafts_filename']),
            'zip_url': url_for('dossier_download', submission_id=sub_id, filename=artifacts['zip_filename']),
        }), 200
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500


@app.route('/api/dossier/abuse-drafts', methods=['POST'])
def api_dossier_abuse_drafts():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'ok': False, 'error': 'Payload JSON tidak valid'}), 400
    try:
        drafts = generate_abuse_report_drafts(payload)
        preflight = validate_dossier_preflight(payload)
        return jsonify({'ok': True, 'drafts': drafts, 'preflight': preflight}), 200
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500


@app.route('/api/dossier/preview', methods=['POST'])
def api_dossier_preview():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({'ok': False, 'error': 'Payload JSON tidak valid'}), 400
    try:
        rendered_html, _ = render_dossier_html(payload)
        return rendered_html, 200, {'Content-Type': 'text/html; charset=utf-8'}
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500


@app.route('/api/dossier/history')
def api_dossier_history():
    items = list_saved_dossiers(DOSSIER_OUTPUT_DIR)
    for item in items:
        sub_id = item['submission_id']
        if item.get('has_pdf'):
            item['pdf_url'] = url_for('dossier_download', submission_id=sub_id, filename=item['pdf_filename'])
        if item.get('has_zip'):
            item['zip_url'] = url_for('dossier_download', submission_id=sub_id, filename=item['zip_filename'])
    return jsonify({'ok': True, 'items': items}), 200


@app.route('/api/dossier/load/<submission_id>')
def api_dossier_load(submission_id: str):
    if not re.fullmatch(r'[A-Za-z0-9_-]+', submission_id or ''):
        return jsonify({'ok': False, 'error': 'Submission ID tidak valid'}), 400

    data = load_saved_dossier(DOSSIER_OUTPUT_DIR, submission_id)
    if data is None:
        return jsonify({'ok': False, 'error': 'Dossier tidak ditemukan'}), 404

    static_root = os.path.realpath(os.path.join(os.path.dirname(__file__), 'static'))
    for slot, meta in (data.get('screenshots') or {}).items():
        if isinstance(meta, dict) and meta.get('path'):
            real_shot = os.path.realpath(meta['path'])
            if real_shot.startswith(static_root + os.sep) and os.path.isfile(real_shot):
                rel_path = os.path.relpath(real_shot, static_root).replace('\\', '/')
                meta['preview_url'] = url_for('static', filename=rel_path)

    return jsonify({'ok': True, 'dossier': data}), 200


@app.route('/dossier/download/<submission_id>/<filename>')
def dossier_download(submission_id: str, filename: str):
    if not re.fullmatch(r'[A-Za-z0-9_-]+', submission_id or ''):
        return jsonify({'ok': False, 'error': 'Submission ID tidak valid'}), 400

    safe_file = secure_filename(filename or '')
    if not safe_file or safe_file != filename:
        return jsonify({'ok': False, 'error': 'Nama file tidak valid'}), 400

    base_dir = os.path.realpath(DOSSIER_OUTPUT_DIR)
    target_dir = os.path.realpath(os.path.join(base_dir, submission_id))
    target_file = os.path.realpath(os.path.join(target_dir, safe_file))

    if not target_dir.startswith(base_dir + os.sep) or not target_file.startswith(target_dir + os.sep):
        return jsonify({'ok': False, 'error': 'Akses path ditolak'}), 403
    if not os.path.isfile(target_file):
        return jsonify({'ok': False, 'error': 'File tidak ditemukan'}), 404

    return send_from_directory(target_dir, safe_file, as_attachment=True)


def _build_ddns_status_payload() -> dict:
    state = ddns_blocker.load_state()
    settings = dns_guard_storage.get_settings()

    # Fallback direct iptables read if running natively without jagantara-dns host snapshot
    iptables_available = bool(state.get('iptables_available', False))
    iptables_rules = list(state.get('iptables_rules') or [])
    iptables_error = str(state.get('iptables_error') or '')
    if not iptables_available and not state.get('last_run'):
        ok, direct_rules, err = ddns_blocker.read_iptables_drop_rules()
        if ok:
            iptables_available = True
            iptables_rules = direct_rules
            iptables_error = ''
        elif not iptables_error:
            iptables_error = err

    env_domains = [d.strip().lower() for d in os.getenv('DDNS_DOMAIN', '').split(',') if d.strip()]
    manual_domains = settings.get('ddns_manual_domains')
    if manual_domains is None:
        manual_domains = state.get('manual_domains') or env_domains
    sync_from_dns_guard = bool(settings.get('ddns_sync_from_dns_guard', state.get('sync_from_dns_guard', True)))
    dry_run = bool(settings.get('ddns_dry_run', state.get('dry_run', False)))
    skip_shared_cdn = bool(settings.get('ddns_skip_shared_cdn', state.get('skip_shared_cdn', True)))

    domains = list(state.get('domains') or [])
    if not domains:
        domains = list(manual_domains)
        if sync_from_dns_guard:
            for rule in dns_guard_storage.get_rules(rule_type='BLOCK', limit=100):
                pat = str(rule.get('pattern') or '').strip().lower()
                if pat and pat not in domains:
                    domains.append(pat)

    return {
        'domains': domains,
        'manual_domains': list(manual_domains),
        'domain': ', '.join(domains) if domains else '-',
        'previous_ips': state.get('previous_ips', []),
        'blocked_ips': state.get('blocked_ips', []),
        'ips_by_domain': state.get('ips_by_domain', {}),
        'last_run': state.get('last_run'),
        'last_run_str': state.get('last_run_str') or 'Belum pernah dijalankan',
        'iptables_available': iptables_available,
        'iptables_rules': iptables_rules,
        'iptables_error': iptables_error,
        'sync_from_dns_guard': sync_from_dns_guard,
        'dry_run': dry_run,
        'skip_shared_cdn': skip_shared_cdn,
        'state_file': ddns_blocker.get_state_file(),
    }


@app.route('/ddns/status')
def ddns_status():
    """Dashboard DDNS Blocker terintegrasi dengan host iptables & Jagantara DNS Guard."""
    data = _build_ddns_status_payload()
    return render_template('ddns_dashboard.html', **data)


@app.route('/api/ddns/status')
def api_ddns_status():
    return jsonify({'ok': True, 'data': _build_ddns_status_payload()}), 200


@app.route('/api/ddns/config', methods=['POST'])
def api_ddns_config():
    payload = request.get_json(silent=True) or {}
    updates = {}
    if 'sync_from_dns_guard' in payload:
        updates['ddns_sync_from_dns_guard'] = bool(payload['sync_from_dns_guard'])
    if 'dry_run' in payload:
        updates['ddns_dry_run'] = bool(payload['dry_run'])
    if 'skip_shared_cdn' in payload:
        updates['ddns_skip_shared_cdn'] = bool(payload['skip_shared_cdn'])

    settings = dns_guard_storage.get_settings()
    manual = list(settings.get('ddns_manual_domains') or [])
    if 'add_domain' in payload:
        dom = dns_normalize_domain(str(payload['add_domain'] or ''))
        if not dom:
            return jsonify({'ok': False, 'error': 'Domain tidak valid'}), 400
        if dom not in manual:
            manual.append(dom)
        updates['ddns_manual_domains'] = manual
    if 'remove_domain' in payload:
        dom = dns_normalize_domain(str(payload['remove_domain'] or ''))
        manual = [d for d in manual if d != dom]
        updates['ddns_manual_domains'] = manual

    updates['ddns_trigger_ts'] = time.time()
    dns_guard_storage.update_settings(updates)
    return jsonify({'ok': True, 'data': _build_ddns_status_payload()}), 200


@app.route('/api/ddns/sync', methods=['POST'])
def api_ddns_sync():
    dns_guard_storage.set_setting('ddns_trigger_ts', time.time())
    return jsonify({'ok': True, 'message': 'Sinkronisasi DDNS & iptables dijadwalkan (selesai dalam ~2-5 detik)'}), 200


@app.route('/api/ddns/remove-ip', methods=['POST'])
def api_ddns_remove_ip():
    payload = request.get_json(silent=True) or {}
    ip = str(payload.get('ip') or '').strip()
    if not ip:
        return jsonify({'ok': False, 'error': 'IP wajib diisi'}), 400
    settings = dns_guard_storage.get_settings()
    pending = list(settings.get('ddns_remove_ips') or [])
    if ip not in pending:
        pending.append(ip)
    dns_guard_storage.update_settings({
        'ddns_remove_ips': pending,
        'ddns_trigger_ts': time.time(),
    })
    return jsonify({'ok': True, 'ip': ip}), 200


@app.route('/dns-guard')
def dns_guard_page():
    """Live DNS Traffic Monitor (Wireshark-style) & Autonomous Domain Blocker Dashboard."""
    settings = dns_guard_storage.get_settings({
        'mode': dns_guard_config.mode,
        'block_action': dns_guard_config.block_action,
        'sinkhole_ip': dns_guard_config.sinkhole_ip,
        'ml_block_threshold': dns_guard_config.ml_block_threshold,
        'ml_escalate_low': dns_guard_config.ml_escalate_low,
        'enable_visual_escalation': dns_guard_config.enable_visual_escalation,
        'strict_lexical_block': dns_guard_config.strict_lexical_block,
        'block_doh_canary': dns_guard_config.block_doh_canary,
        'block_doh_resolvers': dns_guard_config.block_doh_resolvers,
        'inline_inspect_timeout': dns_guard_config.inline_inspect_timeout,
        'unknown_ttl': dns_guard_config.unknown_ttl,
    })
    return render_template(
        'dns_guard.html',
        settings=settings,
        listen_port=dns_guard_config.listen_port,
        sinkhole_ip=settings.get('sinkhole_ip', dns_guard_config.sinkhole_ip),
    )


@app.route('/blocked')
def blocked_page():
    """Halaman informasi blokir (Sinkhole Page) Jagantara DNS Guard."""
    domain = dns_normalize_domain(request.args.get('domain', '') or request.host or '')
    rules = dns_guard_storage.load_rule_snapshot()
    blocked = rules.is_blocked(domain) if domain else None
    verdict = dns_guard_storage.get_verdict(domain) if domain else None
    return render_template(
        'blocked_page.html',
        domain=domain or 'domain-terblokir',
        rule_pattern=blocked[0] if blocked else domain,
        reason=blocked[1] if blocked else 'Terdeteksi sebagai domain judi online oleh Jagantara AI.',
        verdict=verdict,
    ), 403


@app.route('/api/dns/stats')
def api_dns_stats():
    stats = dns_guard_storage.get_stats()
    settings = dns_guard_storage.get_settings({
        'mode': dns_guard_config.mode,
        'block_action': dns_guard_config.block_action,
        'sinkhole_ip': dns_guard_config.sinkhole_ip,
        'ml_block_threshold': dns_guard_config.ml_block_threshold,
        'ml_escalate_low': dns_guard_config.ml_escalate_low,
        'enable_visual_escalation': dns_guard_config.enable_visual_escalation,
        'strict_lexical_block': dns_guard_config.strict_lexical_block,
        'block_doh_canary': dns_guard_config.block_doh_canary,
        'block_doh_resolvers': dns_guard_config.block_doh_resolvers,
        'inline_inspect_timeout': dns_guard_config.inline_inspect_timeout,
        'unknown_ttl': dns_guard_config.unknown_ttl,
    })
    return jsonify({'ok': True, 'stats': stats, 'settings': settings}), 200


@app.route('/api/dns/traffic')
def api_dns_traffic():
    try:
        limit = int(request.args.get('limit', 120))
    except ValueError:
        limit = 120
    try:
        since_id = int(request.args.get('since_id', 0))
    except ValueError:
        since_id = 0

    items = dns_guard_storage.get_recent_traffic(
        limit=limit,
        action=request.args.get('action', '').strip(),
        search=request.args.get('search', '').strip(),
        client_ip=request.args.get('client_ip', '').strip(),
        since_id=since_id,
    )
    return jsonify({'ok': True, 'items': items}), 200


@app.route('/api/dns/verdicts')
def api_dns_verdicts():
    try:
        limit = int(request.args.get('limit', 120))
    except ValueError:
        limit = 120
    items = dns_guard_storage.get_verdicts(
        status=request.args.get('status', '').strip(),
        search=request.args.get('search', '').strip(),
        limit=limit,
    )
    return jsonify({'ok': True, 'items': items}), 200


@app.route('/api/dns/rules')
def api_dns_rules():
    try:
        limit = int(request.args.get('limit', 200))
    except ValueError:
        limit = 200
    items = dns_guard_storage.get_rules(
        rule_type=request.args.get('rule_type', '').strip(),
        search=request.args.get('search', '').strip(),
        limit=limit,
    )
    return jsonify({'ok': True, 'items': items}), 200


@app.route('/api/dns/block', methods=['POST'])
def api_dns_block():
    payload = request.get_json(silent=True) or {}
    domain = dns_normalize_domain(str(payload.get('domain') or ''))
    if not domain:
        return jsonify({'ok': False, 'error': 'Domain wajib diisi'}), 400
    reason = str(payload.get('reason') or 'Manual block dari dashboard').strip()
    exact_only = bool(payload.get('exact_only', False))
    pattern, include_sub = dns_guard_storage.block_domain(
        domain=domain,
        source='MANUAL',
        reason=reason,
        confidence=1.0,
        exact_only=exact_only,
    )
    dns_guard_storage.save_verdict(
        domain=domain,
        status='BLOCKED',
        ml_label='judol',
        confidence=1.0,
        risk_score=100,
        stage_used='MANUAL',
        indicators=[reason],
        ttl_seconds=0,
        notes=reason,
    )
    return jsonify({
        'ok': True,
        'domain': domain,
        'pattern': pattern,
        'include_subdomains': include_sub,
    }), 200


@app.route('/api/dns/unblock', methods=['POST'])
def api_dns_unblock():
    payload = request.get_json(silent=True) or {}
    domain = dns_normalize_domain(str(payload.get('domain') or ''))
    if not domain:
        return jsonify({'ok': False, 'error': 'Domain wajib diisi'}), 400
    add_allow = bool(payload.get('allowlist', False))
    reason = str(payload.get('reason') or 'Manual unblock dari dashboard').strip()
    res = dns_guard_storage.unblock_domain(
        domain=domain,
        add_to_allowlist=add_allow,
        reason=reason,
    )
    return jsonify(res), 200


@app.route('/api/dns/allowlist', methods=['POST'])
def api_dns_allowlist():
    payload = request.get_json(silent=True) or {}
    domain = dns_normalize_domain(str(payload.get('domain') or ''))
    if not domain:
        return jsonify({'ok': False, 'error': 'Domain wajib diisi'}), 400
    reason = str(payload.get('reason') or 'Manual allowlist dari dashboard').strip()
    include_sub = bool(payload.get('include_subdomains', True))
    dns_guard_storage.unblock_domain(domain=domain, add_to_allowlist=False, reason=reason)
    pat = dns_guard_storage.add_rule(
        pattern=domain,
        rule_type='ALLOW',
        include_subdomains=include_sub,
        source='MANUAL',
        reason=reason,
        confidence=1.0,
    )
    return jsonify({'ok': True, 'pattern': pat, 'include_subdomains': include_sub}), 200


@app.route('/api/dns/rules/<path:pattern>', methods=['DELETE'])
def api_dns_delete_rule(pattern: str):
    pat = dns_normalize_domain(pattern)
    if not pat:
        return jsonify({'ok': False, 'error': 'Pattern tidak valid'}), 400
    removed = dns_guard_storage.remove_rule(pat)
    return jsonify({'ok': True, 'pattern': pat, 'removed': removed}), 200


@app.route('/api/dns/settings', methods=['POST'])
def api_dns_settings():
    payload = request.get_json(silent=True) or {}
    updates = {}
    if 'mode' in payload and str(payload['mode']).lower() in ('autonomous', 'monitor'):
        updates['mode'] = str(payload['mode']).lower()
    if 'block_action' in payload and str(payload['block_action']).lower() in ('nxdomain', 'zero_ip', 'sinkhole'):
        updates['block_action'] = str(payload['block_action']).lower()
    if 'sinkhole_ip' in payload and str(payload['sinkhole_ip']).strip():
        updates['sinkhole_ip'] = str(payload['sinkhole_ip']).strip()
    if 'enable_visual_escalation' in payload:
        updates['enable_visual_escalation'] = bool(payload['enable_visual_escalation'])
    if 'strict_lexical_block' in payload:
        updates['strict_lexical_block'] = bool(payload['strict_lexical_block'])
    if 'block_doh_canary' in payload:
        updates['block_doh_canary'] = bool(payload['block_doh_canary'])
    if 'block_doh_resolvers' in payload:
        updates['block_doh_resolvers'] = bool(payload['block_doh_resolvers'])
    if 'inline_inspect_timeout' in payload:
        try:
            updates['inline_inspect_timeout'] = max(0.0, min(8.0, float(payload['inline_inspect_timeout'])))
        except (TypeError, ValueError):
            pass
    if 'ml_block_threshold' in payload:
        try:
            thr = float(payload['ml_block_threshold'])
            updates['ml_block_threshold'] = min(0.99, max(0.5, thr))
        except (TypeError, ValueError):
            pass
    if 'unknown_ttl' in payload:
        try:
            updates['unknown_ttl'] = max(1, min(300, int(payload['unknown_ttl'])))
        except (TypeError, ValueError):
            pass

    if not updates:
        return jsonify({'ok': False, 'error': 'Tidak ada pengaturan valid untuk diperbarui'}), 400

    saved = dns_guard_storage.update_settings(updates)
    return jsonify({'ok': True, 'settings': saved}), 200


@app.route('/api/dns/scan', methods=['POST'])
def api_dns_scan():
    payload = request.get_json(silent=True) or {}
    domain = dns_normalize_domain(str(payload.get('domain') or ''))
    if not domain:
        return jsonify({'ok': False, 'error': 'Domain wajib diisi'}), 400
    force_visual = bool(payload.get('force_visual', False))
    try:
        inspector = get_dns_guard_inspector()
        result = inspector.inspect_domain(
            domain=domain,
            client_ip=request.remote_addr or 'dashboard',
            force_visual=force_visual,
        )
        return jsonify({'ok': True, 'result': result}), 200
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 500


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
