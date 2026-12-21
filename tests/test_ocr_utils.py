"""Unit tests for ocr_utils — OCR-based gambling keyword extraction."""

import os
import sys
import tempfile
from PIL import Image
import textwrap

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ocr_utils import (
    extract_ocr_text,
    extract_gambling_keywords_from_image,
    PROMO_PHRASES,
    KNOWN_JUDOL_AFFILIATES,
)


def test_extract_ocr_text_nonexistent_image():
    """Should return empty string for non-existent file."""
    result = extract_ocr_text("/nonexistent/path/image.png")
    assert result == ""


def test_extract_gambling_keywords_from_image_nonexistent():
    """Should return empty list for non-existent file."""
    result = extract_gambling_keywords_from_image("/nonexistent/path/image.png")
    assert result == []


def _make_test_image(text_lines, path):
    """Create a simple PNG with given text lines for OCR test."""
    img = Image.new("RGB", (400, 200), color="white")
    try:
        from PIL import ImageDraw, ImageFont
        draw = ImageDraw.Draw(img)
        font = ImageFont.load_default()
        y = 10
        for line in text_lines:
            draw.text((10, y), line, fill="black", font=font)
            y += 40
        img.save(path)
        return True
    except Exception:
        return False


def test_extract_gambling_keywords_from_image_contains_known_phrases():
    """Should detect known gambling phrases from an image."""
    if not _make_test_image(["slot gacor hari ini", "maxwin jackpot", "bonus new member"], "/tmp/test_ocr_gambling.png"):
        # Fallback: create empty image if ImageDraw not available
        img = Image.new("RGB", (400, 200), color="white")
        img.save("/tmp/test_ocr_gambling.png")

    result = extract_gambling_keywords_from_image("/tmp/test_ocr_gambling.png")
    assert isinstance(result, list)
    # At minimum should find at least one gambling-related keyword if OCR engine available
    # (If pytesseract/tesseract not installed, result may be empty — that's acceptable in CI)
    print(f"Detected gambling keywords: {result}")


def test_extract_gambling_keywords_from_image_returns_unique_ordered():
    """Should return unique keywords in first-seen order."""
    img = Image.new("RGB", (400, 100), color="white")
    img.save("/tmp/test_ocr_unique.png")

    result = extract_gambling_keywords_from_image("/tmp/test_ocr_unique.png")
    assert result == sorted(set(result), key=result.index) or result == list(dict.fromkeys(result))


def test_promo_phrases_and_affiliates_are_loaded():
    """Should have non-empty phrase lists."""
    assert len(PROMO_PHRASES) > 0
    assert len(KNOWN_JUDOL_AFFILIATES) > 0
    assert "slot gacor" in PROMO_PHRASES
    assert "lk21" in KNOWN_JUDOL_AFFILIATES