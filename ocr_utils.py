"""Utility functions for OCR‑based gambling‑keyword extraction.

Uses pytesseract (Tesseract OCR) which is already bundled in the Dockerfile
(apt-get install tesseract‑ocr).  Designed to be imported from the same
directory as :file:`app.py`.
"""

from __future__ import annotations

import os
from typing import List

from PIL import Image
import pytesseract


# -------------------------------------------------
# Phrase lists (shared with dossier_osint.py) –
# keep them in sync; here we only expose the matching helper.
# -------------------------------------------------

PROMO_PHRASES = [
    "slot gacor",
    "gacor hari ini",
    "wd cepat",
    "withdraw cepat",
    "bonus new member",
    "garansi kekalahan",
    "maxwin",
    "rtp live",
    "rtp slot",
    "scatter hitam",
    "anti rungkad",
    "jackpot",
    "deposit pulsa",
    "slot88",
    "togel online",
]

KNOWN_JUDOL_AFFILIATES = [
    "lk21",
    "layarkaca21",
    "indoxxi",
    "rebahin",
    "dunia21",
    "layartancap21",
    "lk21new",
    "nontonmovie",
    "cinemaindo",
    "bioskopkeren",
]


def extract_ocr_text(image_path: str) -> str:
    """Extract raw text from an image file using Tesseract.

    Returns the text stripped of leading/trailing whitespace; empty string
    on any error.
    """
    try:
        img = Image.open(image_path)
        text = pytesseract.image_to_string(img, lang="ind+eng")
        return text.strip()
    except Exception:
        return ""


def extract_gambling_keywords_from_image(image_path: str) -> List[str]:
    """Return a deduplicated list of gambling‑related phrases found in *image*.

    The function runs Tesseract OCR, lower‑cases the result, and then checks
    against the bundled ``PROMO_PHRASES`` and ``KNOWN_JUDOL_AFFILIATES`` lists.
    Only phrases that appear *as substrings* are returned.

    Returns
    -------
    list[str]
        Unique phrases that were detected, in the order they were first found.
    """
    if not os.path.isfile(image_path):
        return []

    text = extract_ocr_text(image_path).lower()
    found: List[str] = []

    # Check promo phrases
    for phrase in PROMO_PHRASES:
        if phrase.lower() in text and phrase not in found:
            found.append(phrase)

    # Check known judol affiliates
    for affiliate in KNOWN_JUDOL_AFFILIATES:
        if affiliate.lower() in text and affiliate not in found:
            found.append(affiliate)

    # Preserve first‑seen order while deduplicating
    seen = set()
    ordered: List[str] = []
    for tag in found:
        if tag not in seen:
            seen.add(tag)
            ordered.append(tag)

    return ordered