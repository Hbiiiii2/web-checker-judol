"""
VISUAL & OCR DETECTOR — Roboflow Workflow & Windows OCR Integration
Modul untuk mendeteksi banner judi online secara visual menggunakan Roboflow Workflow API
dan mengekstrak teks berbahasa Indonesia dari banner menggunakan Windows Media OCR (winocr).
"""

import os
import re
import uuid
import base64
import asyncio
import warnings
import concurrent.futures
from urllib.parse import urlparse
from typing import Optional, Dict, Any, List
from dotenv import load_dotenv
from PIL import Image

# Load environment variables
load_dotenv()

# Roboflow config from .env
ROBOFLOW_API_KEY = os.getenv("ROBOFLOW_API_KEY", "").strip()
ROBOFLOW_WORKSPACE = os.getenv("ROBOFLOW_WORKSPACE", "").strip()
ROBOFLOW_WORKFLOW_ID = os.getenv("ROBOFLOW_WORKFLOW_ID", "").strip()
ROBOFLOW_API_URL = os.getenv("ROBOFLOW_API_URL", "https://serverless.roboflow.com").strip()

# Base directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
ROBOFLOW_IMAGE_DIR = os.path.join(STATIC_DIR, "generated", "roboflow")
os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)

# Indonesian Gambling Keywords for OCR verification
JUDOL_KEYWORDS_OCR = [
    "slot", "gacor", "maxwin", "scatter", "jackpot", "togel", "toto",
    "poker", "casino", "betting", "taruhan", "judi", "rtp", "pragmatic",
    "pg soft", "pgsoft", "zeus", "mahjong", "olympus", "bonus", "deposit",
    "withdraw", "wd", "depo", "spin", "freespin", "free spin", "live casino",
    "sportsbook", "parlay", "agen slot", "situs slot", "daftar slot",
    "login slot", "bocoran", "gampang menang", "jp", "hoki", "lucky",
    "habanero", "spadegaming", "microgaming", "joker123", "cuan", "sensasional",
    "emas", "status bank", "bank", "dana", "gopay", "ovo", "pulsa",
    "77", "88", "99", "168", "777", "888", "303", "vip"
]

def run_async_safe(coroutine):
    """Menjalankan coroutine async secara aman di lingkungan synchronous."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                return pool.submit(asyncio.run, coroutine).result()
        else:
            return loop.run_until_complete(coroutine)
    except RuntimeError:
        return asyncio.run(coroutine)


def capture_url_screenshot(url: str, timeout: int = 30000) -> Dict[str, Any]:
    """
    Capture screenshot halaman web menggunakan Playwright headless Chromium.
    Menjalankan scroll otomatis untuk memicu rendering banner iklan dinamis.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as e:
        return {
            "ok": False,
            "error": f"playwright_not_installed: {e}",
            "path": "",
            "relative_path": ""
        }

    os.makedirs(ROBOFLOW_IMAGE_DIR, exist_ok=True)
    filename = f"screenshot_{uuid.uuid4().hex}.png"
    filepath = os.path.join(ROBOFLOW_IMAGE_DIR, filename)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--disable-gpu",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                ],
            )
            context = browser.new_context(
                viewport={"width": 1366, "height": 1800},
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                ),
                locale="id-ID",
            )
            page = context.new_page()

            # Navigate to target
            page.goto(url, wait_until="load", timeout=timeout)
            page.wait_for_timeout(1500)

            # Scroll ke bawah untuk trigger lazy banner & ad script
            try:
                page.evaluate("window.scrollTo(0, document.body.scrollHeight / 3)")
                page.wait_for_timeout(1000)
                page.evaluate("window.scrollTo(0, 0)")
                page.wait_for_timeout(1000)
            except Exception:
                pass

            page.screenshot(path=filepath, full_page=False)
            context.close()
            browser.close()

        rel_path = os.path.relpath(filepath, STATIC_DIR).replace("\\", "/")
        return {
            "ok": True,
            "path": filepath,
            "relative_path": rel_path,
            "filename": filename,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "path": "",
            "relative_path": "",
        }


def run_roboflow_workflow(image_path: str) -> Dict[str, Any]:
    """
    Kirim gambar (screenshot atau file banner) ke Roboflow Workflow API
    menggunakan konfigurasi dari .env.
    """
    if not os.path.exists(image_path):
        return {
            "enabled": False,
            "error": f"file_not_found: {image_path}",
            "gambling_detected": False,
            "ad_count": 0,
            "predictions": [],
            "annotated_image_url": "",
            "annotated_image_path": "",
        }

    if not ROBOFLOW_API_KEY or not ROBOFLOW_WORKSPACE or not ROBOFLOW_WORKFLOW_ID:
        missing = []
        if not ROBOFLOW_API_KEY: missing.append("ROBOFLOW_API_KEY")
        if not ROBOFLOW_WORKSPACE: missing.append("ROBOFLOW_WORKSPACE")
        if not ROBOFLOW_WORKFLOW_ID: missing.append("ROBOFLOW_WORKFLOW_ID")
        return {
            "enabled": False,
            "error": f"roboflow_credentials_missing: {', '.join(missing)}",
            "gambling_detected": False,
            "ad_count": 0,
            "predictions": [],
            "annotated_image_url": "",
            "annotated_image_path": "",
        }

    try:
        from inference_sdk import InferenceHTTPClient
        client = InferenceHTTPClient(api_url=ROBOFLOW_API_URL, api_key=ROBOFLOW_API_KEY)

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            workflow_output = client.run_workflow(
                workspace_name=ROBOFLOW_WORKSPACE,
                workflow_id=ROBOFLOW_WORKFLOW_ID,
                images={"image": image_path},
                use_cache=True,
            )

        payload = workflow_output[0] if isinstance(workflow_output, list) and workflow_output else workflow_output

        # Extract predictions list
        preds = []
        raw_preds = payload.get("predictions") if isinstance(payload, dict) else None
        if isinstance(raw_preds, dict):
            preds = raw_preds.get("predictions", [])
        elif isinstance(raw_preds, list):
            preds = raw_preds

        # Normalize prediction items
        normalized_predictions = []
        for p in preds:
            if not isinstance(p, dict):
                continue
            cls_name = p.get("class") or p.get("label") or p.get("category") or "judi online banner"
            conf = float(p.get("confidence") or p.get("score") or 0.0)
            cx = float(p.get("x", 0.0))
            cy = float(p.get("y", 0.0))
            w = float(p.get("width", 0.0))
            h = float(p.get("height", 0.0))
            normalized_predictions.append({
                "class": str(cls_name),
                "confidence": conf,
                "x": cx,
                "y": cy,
                "width": w,
                "height": h,
                "raw": p,
            })

        # Save annotated image from base64
        annotated_image_path = ""
        annotated_image_url = ""
        output_image_b64 = payload.get("output_image") if isinstance(payload, dict) else None
        if output_image_b64 and isinstance(output_image_b64, str):
            if output_image_b64.startswith("data:") and "," in output_image_b64:
                output_image_b64 = output_image_b64.split(",", 1)[1]
            try:
                img_bytes = base64.b64decode(output_image_b64)
                annotated_filename = f"annotated_{uuid.uuid4().hex}.jpg"
                annotated_image_path = os.path.join(ROBOFLOW_IMAGE_DIR, annotated_filename)
                with open(annotated_image_path, "wb") as f:
                    f.write(img_bytes)
                rel_annotated = os.path.relpath(annotated_image_path, STATIC_DIR).replace("\\", "/")
                annotated_image_url = f"/static/{rel_annotated}"
            except Exception as e:
                print(f"[Roboflow] Error decoding output_image: {e}")

        # Check gambling flag
        gambling_detected = bool(payload.get("gambling_detected", False)) if isinstance(payload, dict) else False
        if not gambling_detected and normalized_predictions:
            gambling_detected = any(
                any(kw in pred["class"].lower() for kw in ("judi", "gambling", "slot", "ad", "banner"))
                for pred in normalized_predictions
            )

        ad_count = payload.get("ad_count", len(normalized_predictions)) if isinstance(payload, dict) else len(normalized_predictions)
        if not ad_count and normalized_predictions:
            ad_count = len(normalized_predictions)

        return {
            "enabled": True,
            "error": "",
            "gambling_detected": gambling_detected,
            "ad_count": ad_count,
            "predictions": normalized_predictions,
            "annotated_image_path": annotated_image_path,
            "annotated_image_url": annotated_image_url,
            "raw": payload,
        }
    except Exception as exc:
        return {
            "enabled": False,
            "error": str(exc),
            "gambling_detected": False,
            "ad_count": 0,
            "predictions": [],
            "annotated_image_path": "",
            "annotated_image_url": "",
        }


def find_ocr_judol_keywords(text: str) -> List[str]:
    """Cari kata kunci judol dengan word boundary untuk menghindari false positive substring."""
    if not text:
        return []
    text_lower = text.lower()
    tokens = set(re.findall(r'[a-zA-Z0-9]+', text_lower))
    found = []
    for kw in JUDOL_KEYWORDS_OCR:
        kw_l = kw.lower()
        if " " in kw_l or "-" in kw_l:
            if re.search(r'\b' + re.escape(kw_l) + r'\b', text_lower):
                found.append(kw)
        else:
            if kw_l in tokens:
                found.append(kw)
    return found


def _detect_ocr_engine() -> Optional[str]:
    """Return available OCR backend: 'winocr' (Windows) or 'pytesseract' (Linux/cross-platform)."""
    try:
        import winocr  # noqa: F401
        return "winocr"
    except ImportError:
        pass
    try:
        import shutil
        import pytesseract  # noqa: F401
        if shutil.which("tesseract"):
            return "pytesseract"
    except ImportError:
        pass
    return None


async def _recognize_pil_text(img: Image.Image, engine: str) -> str:
    """Extract text from a PIL image using the selected OCR backend."""
    if engine == "winocr":
        import winocr
        res = await winocr.recognize_pil(img, "en")
        return res.text.strip()
    if engine == "pytesseract":
        import pytesseract
        rgb_img = img.convert("RGB") if img.mode not in ("RGB", "L") else img
        try:
            return pytesseract.image_to_string(rgb_img, lang="ind+eng").strip()
        except Exception:
            return pytesseract.image_to_string(rgb_img).strip()
    return ""


async def _ocr_image_coroutine(image_path: str, predictions: List[Dict[str, Any]], is_direct_upload: bool = False) -> Dict[str, Any]:
    """
    Ekstrak teks dari crop bounding box menggunakan Windows OCR (winocr) atau Tesseract (Linux fallback).
    Hanya mengekstrak full image jika merupakan upload gambar banner langsung.
    """
    engine = _detect_ocr_engine()
    if not engine:
        return {
            "ocr_items": [],
            "ocr_combined_text": "",
            "ocr_keywords_found": [],
            "has_judol": False,
            "error": "ocr_engine_not_installed"
        }

    if not os.path.exists(image_path):
        return {
            "ocr_items": [],
            "ocr_combined_text": "",
            "ocr_keywords_found": [],
            "has_judol": False,
            "error": "image_not_found"
        }

    orig_img = Image.open(image_path)
    W, H = orig_img.size

    ocr_items = []
    all_extracted_texts = []

    # 1. OCR pada tiap crop bounding box yang dideteksi Roboflow
    if predictions:
        for idx, pred in enumerate(predictions):
            cx, cy = pred.get("x", 0), pred.get("y", 0)
            w, h = pred.get("width", 0), pred.get("height", 0)
            # Hitung bounding box dengan margin 5%
            margin_x = int(w * 0.05)
            margin_y = int(h * 0.05)
            x1 = max(0, int(cx - w / 2) - margin_x)
            y1 = max(0, int(cy - h / 2) - margin_y)
            x2 = min(W, int(cx + w / 2) + margin_x)
            y2 = min(H, int(cy + h / 2) + margin_y)

            crop = orig_img.crop((x1, y1, x2, y2))
            try:
                extracted_text = await _recognize_pil_text(crop, engine)
            except Exception:
                extracted_text = ""

            found_kws = find_ocr_judol_keywords(extracted_text)
            ocr_items.append({
                "banner_index": idx + 1,
                "class": pred.get("class", "banner"),
                "confidence": pred.get("confidence", 0.0),
                "box": {"x": cx, "y": cy, "w": w, "h": h},
                "text": extracted_text,
                "keywords": found_kws,
            })
            if extracted_text:
                all_extracted_texts.append(extracted_text)

    # 2. Jika tidak ada bounding box, HANYA lakukan full-image OCR jika user mengunggah file gambar banner langsung (/check-image)
    elif is_direct_upload:
        try:
            full_text = await _recognize_pil_text(orig_img, engine)
            if full_text:
                all_extracted_texts.append(full_text)
                found_kws = find_ocr_judol_keywords(full_text)
                ocr_items.append({
                    "banner_index": 1,
                    "class": "uploaded_banner",
                    "confidence": 1.0,
                    "box": {"x": W/2, "y": H/2, "w": W, "h": H},
                    "text": full_text,
                    "keywords": found_kws,
                })
        except Exception:
            pass

    combined_text = " ".join(all_extracted_texts)
    all_kws = list(set(find_ocr_judol_keywords(combined_text)))

    return {
        "ocr_items": ocr_items,
        "ocr_combined_text": combined_text,
        "ocr_keywords_found": all_kws,
        "has_judol": len(all_kws) > 0,
        "error": None,
    }


def extract_ocr_from_banners(image_path: str, predictions: List[Dict[str, Any]], is_direct_upload: bool = False) -> Dict[str, Any]:
    """Ekstrak teks OCR secara synchronous dan aman."""
    return run_async_safe(_ocr_image_coroutine(image_path, predictions, is_direct_upload=is_direct_upload))


def analyze_target_visual_and_ocr(
    url: Optional[str] = None,
    image_path: Optional[str] = None
) -> Dict[str, Any]:
    """
    Pipeline lengkap End-to-End:
    1. Screenshot via Playwright (jika URL diberikan)
    2. Visual Detection & Marking via Roboflow Workflow API
    3. Ekstraksi teks banner via Windows OCR (winocr)
    4. Penggabungan sinyal untuk model ML
    """
    result = {
        "url": url or "",
        "input_image_path": image_path or "",
        "screenshot": {"ok": False, "path": "", "relative_path": "", "error": ""},
        "roboflow": {
            "enabled": False,
            "error": "",
            "gambling_detected": False,
            "ad_count": 0,
            "predictions": [],
            "annotated_image_path": "",
            "annotated_image_url": "",
        },
        "ocr": {
            "ocr_items": [],
            "ocr_combined_text": "",
            "ocr_keywords_found": [],
            "has_judol": False,
            "error": None,
        },
        "visual_judol_flag": False,
        "confidence_boost": 0.0,
    }

    target_image = image_path

    # Step 1: Capture screenshot jika URL diberikan dan image_path belum ada
    if url and not target_image:
        screenshot_res = capture_url_screenshot(url)
        result["screenshot"] = screenshot_res
        if screenshot_res.get("ok"):
            target_image = screenshot_res.get("path")
        else:
            result["roboflow"]["error"] = f"screenshot_failed: {screenshot_res.get('error')}"
            return result

    if not target_image or not os.path.exists(target_image):
        result["roboflow"]["error"] = "no_image_to_analyze"
        return result

    result["target_image_path"] = target_image

    # Step 2: Kirim ke Roboflow Workflow
    rf_res = run_roboflow_workflow(target_image)
    result["roboflow"] = rf_res

    # Step 3: Ekstraksi OCR dari bounding box & banner
    is_direct_upload = bool(not url and image_path)
    preds = rf_res.get("predictions", [])
    ocr_res = extract_ocr_from_banners(target_image, preds, is_direct_upload=is_direct_upload)
    result["ocr"] = ocr_res

    # Step 4: Sintesis Flag Judol Visual
    rf_flag = bool(rf_res.get("gambling_detected")) or (int(rf_res.get("ad_count", 0)) > 0)
    ocr_flag = bool(ocr_res.get("has_judol"))

    # Untuk website (URL), visual judol flag aktif jika Roboflow mendeteksi banner judol.
    # OCR bertindak sebagai verifikasi/penguat keyakinan isi banner tersebut.
    if url:
        result["visual_judol_flag"] = rf_flag or (ocr_flag and len(preds) > 0)
    else:
        result["visual_judol_flag"] = rf_flag or ocr_flag

    if rf_flag and ocr_flag:
        result["confidence_boost"] = 0.40
    elif rf_flag:
        result["confidence_boost"] = 0.30
    elif ocr_flag and is_direct_upload:
        result["confidence_boost"] = 0.25

    return result
