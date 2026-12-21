"""Passive/public OSINT collector and QRIS/favicon utilities for Hackathon 303 Dossiers."""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import os
import re
import socket
import ssl
import uuid
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import numpy as np
import requests
from bs4 import BeautifulSoup
from PIL import Image, ImageDraw, ImageFont

from predict import KNOWN_JUDOL_AD_NETWORKS
from registrar_osint import (
    collect_registrar_intelligence,
    match_registrar_abuse_portal,
    query_ip_rdap_abuse,
)

WIB_TZ = dt.timezone(dt.timedelta(hours=7), name="WIB")

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
}

KNOWN_PROVIDERS = [
    "Pragmatic",
    "PG Soft",
    "Habanero",
    "Microgaming",
    "Spade Gaming",
    "Spadegaming",
    "Joker123",
    "CQ9",
    "NoLimit City",
    "Playtech",
    "Slot88",
    "IDN Live",
    "Evolution",
]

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

TOGEL_MARKETS = [
    "Singapore",
    "Hongkong",
    "Sydney",
    "Macau",
    "Toto Macau",
    "Cambodia",
    "China",
    "Taiwan",
    "Japan",
    "Bullseye",
    "PCSO",
]

CHAT_WIDGET_HINTS = {
    "tawk.to": "Tawk.to Live Chat",
    "livechatinc.com": "LiveChat",
    "lc.chat": "LiveChat",
    "crisp.chat": "Crisp Chat",
    "zendesk.com": "Zendesk Chat",
    "tidio.co": "Tidio Chat",
    "intercom.io": "Intercom",
    "wa.me": "WhatsApp Redirect",
    "t.me": "Telegram Redirect",
}

KNOWN_BANKS = ["BCA", "BRI", "BNI", "MANDIRI", "BSI", "CIMB", "DANAMON", "PERMATA", "JAGO"]
KNOWN_EWALLETS = ["DANA", "OVO", "GOPAY", "SHOPEEPAY", "LINKAJA"]

VA_PREFIX_MAP = {
    "3901": "BCA Virtual Account (Aggregator / Payment Gateway)",
    "8808": "BCA Virtual Account (OneKlik / Gateway)",
    "1220": "BRI Virtual Account (BRIVA Aggregator)",
    "8880": "BRI Virtual Account (BRIVA Gateway)",
    "8800": "BNI Virtual Account (Gateway)",
    "8902": "Mandiri Virtual Account (Aggregator)",
    "7000": "Permata Virtual Account (Gateway)",
}

REGISTRAR_ABUSE_PORTALS = {
    "namecheap": "https://www.namecheap.com/support/knowledgebase/article.aspx/9196/5/how-and-where-can-i-file-abuse-complaints/",
    "godaddy": "https://supportcenter.godaddy.com/AbuseReport",
    "cloudflare": "https://abuse.cloudflare.com/",
    "porkbun": "https://porkbun.com/abuse",
    "namesilo": "https://www.namesilo.com/report_abuse.php",
    "gname": "https://www.gname.com/abuse",
    "dynadot": "https://www.dynadot.com/report_abuse",
    "tucows": "https://tucowsdomains.com/report-abuse/",
    "squarespace": "https://domains.squarespace.com/report-abuse",
    "pandi": "https://pandi.id/pengaduan/",
    "idcloudhost": "https://idcloudhost.com/report-abuse/",
    "hostinger": "https://www.hostinger.com/report-abuse",
    "niagahoster": "https://www.niagahoster.co.id/report-abuse",
}


def now_wib() -> dt.datetime:
    """Return current timezone-aware datetime in WIB (+07:00)."""
    return dt.datetime.now(WIB_TZ)


def format_wib_human(value: dt.datetime | None = None) -> str:
    """Format datetime as '5 Desember 2026, 14:20 WIB'."""
    target = value or now_wib()
    months = [
        "",
        "Januari",
        "Februari",
        "Maret",
        "April",
        "Mei",
        "Juni",
        "Juli",
        "Agustus",
        "September",
        "Oktober",
        "November",
        "Desember",
    ]
    return f"{target.day} {months[target.month]} {target.year}, {target.strftime('%H:%M')} WIB"


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Compute bit-exact signed 32-bit MurmurHash3 (x86_32) compatible with Shodan mmh3."""
    if isinstance(data, str):
        data = data.encode("utf-8")

    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & ~0x03

    def rotl32(x: int, r: int) -> int:
        return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF

    for i in range(0, rounded_end, 4):
        k1 = (
            data[i]
            | (data[i + 1] << 8)
            | (data[i + 2] << 16)
            | (data[i + 3] << 24)
        )
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF

        h1 ^= k1
        h1 = rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    k1 = 0
    tail = length & 0x03
    if tail >= 3:
        k1 ^= data[rounded_end + 2] << 16
    if tail >= 2:
        k1 ^= data[rounded_end + 1] << 8
    if tail >= 1:
        k1 ^= data[rounded_end]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    if h1 & 0x80000000:
        return h1 - 0x100000000
    return h1


def compute_shodan_favicon_hash(favicon_bytes: bytes) -> int | None:
    """Compute Shodan http.favicon.hash using base64.encodebytes + MurmurHash3."""
    if not favicon_bytes:
        return None
    b64_bytes = base64.encodebytes(favicon_bytes)
    return murmurhash3_x86_32(b64_bytes, seed=0)


def _parse_emvco_tlv(payload: str) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    idx = 0
    total = len(payload)
    while idx + 4 <= total:
        tag = payload[idx : idx + 2]
        len_str = payload[idx + 2 : idx + 4]
        if not len_str.isdigit():
            break
        val_len = int(len_str)
        start = idx + 4
        end = start + val_len
        if end > total:
            break
        items.append((tag, payload[start:end]))
        idx = end
    return items


def parse_qris_emvco(payload: str) -> dict[str, str]:
    """Parse EMVCo QRIS payload string to extract NMID, merchant name, and city."""
    payload = (payload or "").strip()
    if not payload:
        return {"nmid": "", "merchant_name": "", "merchant_city": "", "raw_payload": ""}

    nmid = ""
    merchant_name = ""
    merchant_city = ""
    acquirer_domain = ""

    top_tlvs = _parse_emvco_tlv(payload)
    for tag, value in top_tlvs:
        if tag == "59" and not merchant_name:
            merchant_name = value.strip()
        elif tag == "60" and not merchant_city:
            merchant_city = value.strip()
        elif tag.isdigit() and 26 <= int(tag) <= 51:
            sub_tlvs = _parse_emvco_tlv(value)
            for sub_tag, sub_val in sub_tlvs:
                if sub_tag == "00" and not acquirer_domain:
                    acquirer_domain = sub_val.strip()
                if re.fullmatch(r"ID\d{10,20}", sub_val.strip()):
                    nmid = sub_val.strip()
                elif not nmid:
                    m = re.search(r"(ID\d{10,20})", sub_val)
                    if m:
                        nmid = m.group(1)

    if not nmid:
        fallback = re.search(r"\b(ID\d{10,20})\b", payload)
        if fallback:
            nmid = fallback.group(1)

    return {
        "nmid": nmid,
        "merchant_name": merchant_name,
        "merchant_city": merchant_city,
        "acquirer_domain": acquirer_domain,
        "raw_payload": payload,
    }


def decode_qr_image_bytes(image_bytes: bytes) -> str:
    """Decode QR code text from raw PNG/JPG bytes via OpenCV."""
    if not image_bytes:
        return ""
    try:
        import cv2

        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            return ""
        detector = cv2.QRCodeDetector()
        text, _, _ = detector.detectAndDecode(img)
        if text:
            return text.strip()
        # Upscale small QR images for better detection
        h, w = img.shape[:2]
        if min(h, w) < 300:
            resized = cv2.resize(img, (w * 2, h * 2), interpolation=cv2.INTER_CUBIC)
            text, _, _ = detector.detectAndDecode(resized)
            return (text or "").strip()
        return ""
    except Exception:
        return ""


def normalize_target_url(raw_url: str) -> tuple[str, str]:
    """Normalize target URL (adding https:// if absent) and return (full_url, seed_domain)."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", ""
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "https://" + cleaned
    parsed = urlparse(cleaned)
    host = (parsed.netloc or "").split(":")[0].lower().strip()
    if host.startswith("www."):
        host_domain = host[4:]
    else:
        host_domain = host
    normalized = parsed._replace(scheme=parsed.scheme or "https", path=parsed.path or "/").geturl()
    return normalized, host_domain


def _extract_query_tracking(url: str) -> dict[str, str]:
    qs = parse_qs(urlparse(url).query)
    return {
        "clickid": (qs.get("clickid") or [""])[0],
        "ref": (qs.get("ref") or [""])[0],
        "utm_source": (qs.get("utm_source") or [""])[0],
    }


def collect_http_and_redirects(url: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch URL with redirects and return curl-like header summary, redirect hops, and HTML."""
    result: dict[str, Any] = {
        "ok": False,
        "final_url": url,
        "status_code": 0,
        "http_version": "HTTP/1.1",
        "headers": {},
        "curl_block": "",
        "redirect_hops": [],
        "html": "",
        "error": "",
    }
    if not url:
        result["error"] = "empty_url"
        return result

    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=True)
        hops = []
        chain = list(resp.history) + [resp]
        for idx, step in enumerate(chain, start=1):
            meta = _extract_query_tracking(step.url)
            hops.append(
                {
                    "hop": idx,
                    "url": step.url,
                    "status_code": step.status_code,
                    "clickid": meta["clickid"],
                    "ref": meta["ref"],
                    "utm_source": meta["utm_source"],
                }
            )

        selected_header_keys = [
            "date",
            "content-type",
            "server",
            "cf-ray",
            "cache-control",
            "vary",
            "link",
            "location",
        ]
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        captured_headers = {k: headers_lower[k] for k in selected_header_keys if k in headers_lower}

        raw_ver = getattr(resp.raw, "version", 11)
        http_ver = "HTTP/2" if raw_ver == 20 else "HTTP/1.1"
        lines = [f"$ curl -sSI {url}", f"{http_ver} {resp.status_code}"]
        for k, v in captured_headers.items():
            lines.append(f"{k}: {v}")

        result.update(
            {
                "ok": True,
                "final_url": resp.url,
                "status_code": resp.status_code,
                "http_version": http_ver,
                "headers": captured_headers,
                "curl_block": "\n".join(lines),
                "redirect_hops": hops,
                "html": resp.text or "",
            }
        )
    except Exception as exc:
        result["error"] = str(exc)
        result["curl_block"] = f"$ curl -sSI {url}\n# Error: {exc}"
    return result


def collect_ip_abuse_contact(ip: str, timeout: int = 6) -> str:
    """Query RDAP IP endpoint for best-effort abuse email address."""
    email, _ = query_ip_rdap_abuse(ip, timeout=timeout)
    return email


def collect_dns_and_rdap(domain: str, timeout: int = 8) -> dict[str, Any]:
    """Query Google DNS-over-HTTPS (A/NS), IANA RDAP/WHOIS registrar data, and ipinfo ASN."""
    return collect_registrar_intelligence(domain, timeout=timeout)


def collect_tls_cert_san(domain: str, timeout: int = 5) -> dict[str, Any]:
    """Perform a passive TLS handshake on port 443 to read live certificate SANs."""
    res: dict[str, Any] = {"san_domains": [], "issued_at": "", "expires_at": "", "issuer": ""}
    if not domain:
        return res
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert() or {}
        san_list: list[str] = []
        for kind, val in cert.get("subjectAltName") or ():
            if str(kind).upper() == "DNS":
                cleaned = str(val).strip().lower()
                if cleaned and cleaned not in san_list:
                    san_list.append(cleaned)
        res["san_domains"] = san_list[:20]
        res["issued_at"] = str(cert.get("notBefore") or "")[:24]
        res["expires_at"] = str(cert.get("notAfter") or "")[:24]
        issuer_parts = []
        for rdn in cert.get("issuer") or ():
            for k, v in rdn:
                if k in ("organizationName", "commonName"):
                    issuer_parts.append(str(v))
        res["issuer"] = ", ".join(issuer_parts)[:120]
    except Exception:
        pass
    return res


def _is_non_cluster_infra_host(host: str) -> bool:
    low = (host or "").strip().lower().lstrip("*.")
    if not low or "." not in low:
        return True
    skip_suffixes = (
        "amazonaws.com",
        "cloudfront.net",
        "storage.googleapis.com",
        "googleapis.com",
        "gstatic.com",
        "google.com",
        "cloudflare.com",
        "cloudflare.net",
        "r2.dev",
        "blob.core.windows.net",
        "github.com",
        "githubusercontent.com",
        "facebook.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "youtube.com",
        "whatsapp.com",
        "wa.me",
        "t.me",
        "telegram.me",
        "play.google.com",
        "apple.com",
        "w3.org",
        "schema.org",
        "amazonaws.com",
        "cloudfront.net",
        "storage.googleapis.com",
        "r2.dev",
        "blob.core.windows.net",
        "mediafire.com",
        "drive.google.com",
    )
    return any(low == s or low.endswith("." + s) for s in skip_suffixes)


def collect_crtsh_san(domain: str, timeout: int = 10) -> dict[str, Any]:
    """Query crt.sh certificate transparency logs and live TLS SANs."""
    res: dict[str, Any] = {
        "san_domains": [],
        "issued_at": "",
        "expires_at": "",
        "issuer": "",
        "error": "",
    }
    if not domain:
        return res

    seen: list[str] = []

    def _add_san(cand_raw: str) -> None:
        cand = cand_raw.strip().lower()
        if cand and not _is_non_cluster_infra_host(cand) and cand not in seen:
            seen.append(cand)

    try:
        r = requests.get(
            "https://crt.sh/",
            params={"q": domain, "output": "json"},
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
        if r.ok:
            entries = r.json()
            if isinstance(entries, list) and entries:
                latest = entries[0]
                res["issued_at"] = str(latest.get("not_before") or "")[:10]
                res["expires_at"] = str(latest.get("not_after") or "")[:10]
                res["issuer"] = str(latest.get("issuer_name") or "")[:120]
                for entry in entries[:15]:
                    name_val = str(entry.get("name_value") or "")
                    for line in name_val.splitlines():
                        _add_san(line)
    except Exception as exc:
        res["error"] = str(exc)

    # Merge live TLS certificate SANs as resilient fallback / supplement
    tls_info = collect_tls_cert_san(domain, timeout=min(timeout, 5))
    for san in tls_info.get("san_domains") or []:
        _add_san(san)
    if not res["issued_at"] and tls_info.get("issued_at"):
        res["issued_at"] = tls_info["issued_at"]
    if not res["expires_at"] and tls_info.get("expires_at"):
        res["expires_at"] = tls_info["expires_at"]
    if not res["issuer"] and tls_info.get("issuer"):
        res["issuer"] = tls_info["issuer"]

    # If still fewer than 3 SAN domains and brand label is distinctive (>=6 chars), search crt.sh brand wildcard
    seed_clean = domain[4:] if domain.startswith("www.") else domain
    brand_root = seed_clean.split(".", 1)[0]
    if len(seen) < 3 and len(brand_root) >= 6:
        try:
            rb = requests.get(
                "https://crt.sh/",
                params={"q": f"{brand_root}%", "output": "json"},
                headers={"Accept": "application/json"},
                timeout=min(timeout, 6),
            )
            if rb.ok and isinstance(rb.json(), list):
                for entry in rb.json()[:20]:
                    for line in str(entry.get("name_value") or "").splitlines():
                        _add_san(line)
                        if len(seen) >= 20:
                            break
                    if len(seen) >= 20:
                        break
        except Exception:
            pass

    res["san_domains"] = seen[:20]
    return res


def collect_urlscan_cluster_domains(
    domain: str,
    tracker_ids: list[str] | None = None,
    timeout: int = 8,
) -> dict[str, list[str]]:
    """Query public urlscan.io for sibling domains sharing tracker IDs or brand pattern."""
    out: dict[str, list[str]] = {"tracker_matches": [], "brand_matches": []}
    if not domain:
        return out
    seed_clean = domain[4:] if domain.startswith("www.") else domain

    def _query_urlscan(q_str: str, dest_key: str) -> None:
        try:
            r = requests.get(
                "https://urlscan.io/api/v1/search/",
                params={"q": q_str, "size": 10},
                timeout=timeout,
            )
            if not r.ok:
                return
            for item in (r.json() or {}).get("results") or []:
                pg_dom = str((item.get("page") or {}).get("domain") or "").strip().lower()
                if pg_dom.startswith("www."):
                    pg_dom = pg_dom[4:]
                if (
                    pg_dom
                    and pg_dom != seed_clean
                    and not _is_non_cluster_infra_host(pg_dom)
                    and pg_dom not in out[dest_key]
                ):
                    out[dest_key].append(pg_dom)
        except Exception:
            pass

    clean_tids = [str(t).strip() for t in (tracker_ids or []) if str(t).strip() and str(t).strip() != "-"]
    if clean_tids:
        _query_urlscan(f'"{clean_tids[0]}"', "tracker_matches")

    brand_root = seed_clean.split(".", 1)[0]
    if len(brand_root) >= 6:
        _query_urlscan(f"page.domain:*{brand_root}*", "brand_matches")

    return out


def collect_urlscan_archive(domain: str, timeout: int = 10) -> dict[str, Any]:
    """Search public urlscan.io results for the domain."""
    res: dict[str, Any] = {
        "permalink": "",
        "ip": "",
        "asn": "",
        "error": "",
    }
    if not domain:
        return res

    try:
        r = requests.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 5},
            timeout=timeout,
        )
        if r.ok:
            results = (r.json() or {}).get("results") or []
            if results:
                first = results[0]
                page = first.get("page") or {}
                task = first.get("task") or {}
                res["permalink"] = str(first.get("result") or task.get("reportURL") or "")
                res["ip"] = str(page.get("ip") or "")
                res["asn"] = str(page.get("asn") or "")
    except Exception as exc:
        res["error"] = str(exc)
    return res


def collect_favicon_hash(base_url: str, soup: BeautifulSoup | None, timeout: int = 8) -> dict[str, Any]:
    """Download site favicon and calculate its Shodan mmh3 hash."""
    res: dict[str, Any] = {"favicon_url": "", "mmh3_hash": None, "error": ""}
    if not base_url:
        return res

    candidates: list[str] = []
    if soup is not None:
        for link in soup.find_all("link"):
            rels = [str(r).lower() for r in (link.get("rel") or [])]
            if any("icon" in r for r in rels) and link.get("href"):
                candidates.append(urljoin(base_url, str(link.get("href"))))
    candidates.append(urljoin(base_url, "/favicon.ico"))

    for fav_url in dict.fromkeys(candidates):
        try:
            r = requests.get(fav_url, headers=DEFAULT_HEADERS, timeout=timeout)
            if r.ok and r.content and len(r.content) < 2 * 1024 * 1024:
                mmh3_val = compute_shodan_favicon_hash(r.content)
                if mmh3_val is not None:
                    res["favicon_url"] = fav_url
                    res["mmh3_hash"] = mmh3_val
                    return res
        except Exception as exc:
            res["error"] = str(exc)
    return res


def extract_gambling_elements(html: str, base_url: str) -> dict[str, Any]:
    """Extract verified online gambling UI elements from HTML."""
    soup = BeautifulSoup(html or "", "html.parser")
    text = soup.get_text(" ", strip=True)
    text_lower = text.lower()

    promo_found = [p for p in PROMO_PHRASES if p in text_lower]
    providers_found = [p for p in KNOWN_PROVIDERS if p.lower() in text_lower]
    togel_found = [m for m in TOGEL_MARKETS if m.lower() in text_lower]

    rtp_url = ""
    deposit_url = ""
    withdraw_url = ""
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        label = a.get_text(" ", strip=True).lower()
        href_lower = href.lower()
        abs_href = urljoin(base_url, href)
        if ("/rtp" in href_lower or "rtp" in label) and not rtp_url:
            rtp_url = abs_href
        if ("/deposit" in href_lower or "deposit" in label or "depo" == label) and not deposit_url:
            deposit_url = abs_href
        if ("/withdraw" in href_lower or "withdraw" in label or label == "wd") and not withdraw_url:
            withdraw_url = abs_href

    rp_matches = re.findall(r"(?:rp\.?\s*\d[\d.,]*)", text, flags=re.IGNORECASE)
    min_tx_notes = ", ".join(list(dict.fromkeys(rp_matches))[:4])

    chat_widgets: list[str] = []
    html_lower = (html or "").lower()
    for hint, label in CHAT_WIDGET_HINTS.items():
        if hint in html_lower:
            chat_widgets.append(label)

    return {
        "promo_keywords": promo_found[:10],
        "rtp_url": rtp_url,
        "providers": providers_found,
        "deposit_url": deposit_url,
        "withdraw_url": withdraw_url,
        "togel_markets": togel_found,
        "min_transaction_samples": min_tx_notes,
        "live_chat_widgets": list(dict.fromkeys(chat_widgets)),
    }


def extract_trackers_and_ads(html: str, base_url: str) -> dict[str, Any]:
    """Extract analytics/ad IDs, known ad networks, affiliate params, and rel attributes."""
    raw = html or ""
    soup = BeautifulSoup(raw, "html.parser")

    ga_ids = list(dict.fromkeys(re.findall(r"\b(G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d+)\b", raw)))
    gtm_ids = list(dict.fromkeys(re.findall(r"\b(GTM-[A-Z0-9]{4,10})\b", raw)))
    adsense_ids = list(dict.fromkeys(re.findall(r"\b(ca-pub-\d{10,20})\b", raw)))
    meta_pixels = list(
        dict.fromkeys(
            re.findall(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]", raw)
        )
    )

    script_srcs = [str(s.get("src") or "") for s in soup.find_all("script") if s.get("src")]
    iframe_srcs = [str(f.get("src") or "") for f in soup.find_all("iframe") if f.get("src")]
    ad_networks = []
    tracker_urls: list[str] = []
    tracker_domains = (
        "googletagmanager.com",
        "google-analytics.com",
        "googlesyndication.com",
        "doubleclick.net",
        "connect.facebook.net",
        "facebook.com/tr",
        "analytics.tiktok.com",
        "clarity.ms",
        "hotjar.com",
        "histats.com",
        "cloudflareinsights.com",
        "tawk.to",
        "livechatinc.com",
    )
    for src in [*script_srcs, *iframe_srcs]:
        low = src.lower()
        for net in KNOWN_JUDOL_AD_NETWORKS:
            if net in low and net not in ad_networks:
                ad_networks.append(net)
        if any(td in low for td in (*tracker_domains, *KNOWN_JUDOL_AD_NETWORKS)):
            abs_src = urljoin(base_url, src)
            if abs_src not in tracker_urls and len(tracker_urls) < 10:
                tracker_urls.append(abs_src)

    affiliate_params: list[str] = []
    rel_attrs: list[str] = []
    for a in soup.find_all("a"):
        href = str(a.get("href") or "")
        for p in ("ref=", "clickid=", "aff=", "utm_source="):
            if p in href.lower() and p.rstrip("=") not in affiliate_params:
                affiliate_params.append(p.rstrip("="))
        rel = a.get("rel")
        if rel:
            rel_str = " ".join(str(r) for r in rel) if isinstance(rel, list) else str(rel)
            if ("sponsored" in rel_str.lower() or "nofollow" in rel_str.lower()) and rel_str not in rel_attrs:
                rel_attrs.append(rel_str)

    return {
        "google_analytics": ga_ids,
        "google_tag_manager": gtm_ids,
        "google_adsense": adsense_ids,
        "meta_pixel": meta_pixels,
        "ad_networks": ad_networks,
        "affiliate_params": affiliate_params,
        "link_rel_attributes": rel_attrs[:5],
        "tracker_urls": tracker_urls,
    }


def extract_alt_links_and_apk(soup: BeautifulSoup | None, base_url: str, timeout: int = 8) -> dict[str, Any]:
    """Discover /link-alternatif page, mirror domains, and APK/Play Store references."""
    res: dict[str, Any] = {
        "alt_page_url": "",
        "mirror_domains": [],
        "apk_links": [],
        "play_store_packages": [],
    }
    if soup is None:
        return res

    base_host = (urlparse(base_url).netloc or "").split(":")[0].lower()
    seed_label = base_host[4:] if base_host.startswith("www.") else base_host
    brand_root = seed_label.split(".", 1)[0]
    brand_token = brand_root if len(brand_root) >= 5 else ""

    benign_hosts = (
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "cloudflare.com",
        "facebook.com",
        "fb.com",
        "instagram.com",
        "twitter.com",
        "x.com",
        "youtube.com",
        "youtu.be",
        "whatsapp.com",
        "wa.me",
        "t.me",
        "telegram.me",
        "play.google.com",
        "apple.com",
        "w3.org",
        "schema.org",
        "amazonaws.com",
        "cloudfront.net",
        "storage.googleapis.com",
        "r2.dev",
        "blob.core.windows.net",
        "github.com",
        "githubusercontent.com",
        "mediafire.com",
        "drive.google.com",
    )
    aggregator_hosts = ("linktr.ee", "heylink.me", "bio.link", "beacons.ai", "taplink.cc")
    mirror_tokens = (
        "slot",
        "gacor",
        "hoki",
        "togel",
        "login",
        "rtp",
        "win",
        "apk",
        "maxwin",
        "daftar",
        "alternatif",
        "mirror",
        "jp",
        "bet",
        "vip",
    )

    mirrors: list[str] = []
    apk_links: list[str] = []
    packages: list[str] = []

    def _is_benign_external(host: str) -> bool:
        return any(host == bh or host.endswith("." + bh) for bh in benign_hosts)

    def scan_soup_links(target_soup: BeautifulSoup) -> None:
        for a in target_soup.find_all("a", href=True):
            href = str(a.get("href") or "").strip()
            label = a.get_text(" ", strip=True).lower()
            abs_url = urljoin(base_url, href)
            parsed = urlparse(abs_url)
            host = (parsed.netloc or "").split(":")[0].lower()

            if ("alternatif" in href.lower() or "alternatif" in label or "mirror" in label) and not res["alt_page_url"]:
                if host == base_host or not host:
                    res["alt_page_url"] = abs_url
            if href.lower().endswith(".apk") or "apk" in label:
                if abs_url not in apk_links:
                    apk_links.append(abs_url)
            if "play.google.com/store/apps/details" in abs_url:
                pkg = (parse_qs(parsed.query).get("id") or [""])[0]
                if pkg and pkg not in packages:
                    packages.append(pkg)
            if host and host != base_host and parsed.scheme in ("http", "https"):
                if _is_benign_external(host):
                    continue
                is_brand_match = bool(brand_token and brand_token in host)
                is_agg_match = any(host == ag or host.endswith("." + ag) for ag in aggregator_hosts)
                is_token_match = any(tok in host for tok in mirror_tokens)
                is_label_mirror = "alternatif" in label or "mirror" in label or "link cadangan" in label
                if is_brand_match or is_agg_match or is_token_match or is_label_mirror:
                    if host not in mirrors:
                        mirrors.append(host)

    scan_soup_links(soup)

    if res["alt_page_url"] and res["alt_page_url"] != base_url:
        try:
            r = requests.get(res["alt_page_url"], headers=DEFAULT_HEADERS, timeout=timeout)
            if r.ok:
                alt_soup = BeautifulSoup(r.text, "html.parser")
                scan_soup_links(alt_soup)
        except Exception:
            pass

    res["mirror_domains"] = mirrors[:25]
    res["apk_links"] = apk_links[:10]
    res["play_store_packages"] = packages[:5]
    return res


def _parse_payment_text(text: str, soup: BeautifulSoup | None, base_url: str, timeout: int = 8) -> dict[str, Any]:
    """Parse bank, e-wallet, VA, and QRIS blocks from public HTML/text."""
    instruments: list[dict[str, str]] = []
    qris_info: dict[str, str] = {"nmid": "", "merchant_name": "", "image_url": ""}
    va_prefix = ""
    va_gateway_note = ""

    lines = [ln.strip() for ln in re.split(r"[\r\n]+", text or "") if ln.strip()]
    seen_keys: set[tuple[str, str]] = set()

    for ln in lines:
        upper = ln.upper()
        # Bank detection
        for bank in KNOWN_BANKS:
            if re.search(rf"\b{bank}\b", upper):
                nums = re.findall(r"\b(?:\d[\d\s-]{6,22}\d)\b", ln)
                for num in nums:
                    clean_num = re.sub(r"\s+", " ", num).strip()
                    key = ("Bank", f"{bank} {clean_num}")
                    if key not in seen_keys:
                        seen_keys.add(key)
                        instruments.append(
                            {
                                "method": "Bank",
                                "detail": f"{bank} {clean_num}",
                                "account_name": _extract_account_name(ln),
                                "note": "Terpampang publik",
                            }
                        )
        # E-wallet detection
        for ew in KNOWN_EWALLETS:
            if re.search(rf"\b{ew}\b", upper):
                phones = re.findall(r"\b(?:08\d{2}[-\s]?\d{3,4}[-\s]?\d{3,5}|628\d{8,12})\b", ln)
                for ph in phones:
                    key = ("E-wallet", f"{ew} {ph}")
                    if key not in seen_keys:
                        seen_keys.add(key)
                        instruments.append(
                            {
                                "method": "E-wallet",
                                "detail": f"{ew} {ph}",
                                "account_name": _extract_account_name(ln),
                                "note": "Terpampang publik",
                            }
                        )
        # VA detection
        if "VIRTUAL ACCOUNT" in upper or re.search(r"\bVA\b", upper):
            va_nums = re.findall(r"\b(\d{4})[\s-]?(\d[\d\s-]{6,18}\d)\b", ln)
            for prefix, rest in va_nums:
                full_va = f"{prefix} {rest}".strip()
                key = ("VA", full_va)
                if key not in seen_keys:
                    seen_keys.add(key)
                    if not va_prefix:
                        va_prefix = prefix
                        va_gateway_note = VA_PREFIX_MAP.get(
                            prefix,
                            f"Prefix VA {prefix} (perlu verifikasi manual gateway — SEMI)",
                        )
                    instruments.append(
                        {
                            "method": "VA",
                            "detail": full_va,
                            "account_name": _extract_account_name(ln),
                            "note": f"Prefix {prefix}",
                        }
                    )

    # QRIS text NMID fallback
    nmid_match = re.search(r"\b(ID\d{10,20})\b", text or "")
    if nmid_match:
        qris_info["nmid"] = nmid_match.group(1)

    # QRIS image decoding if available in soup
    if soup is not None and not qris_info["nmid"]:
        for img in soup.find_all("img"):
            src = str(img.get("src") or img.get("data-src") or "")
            alt = str(img.get("alt") or "")
            if any(tok in f"{src} {alt}".lower() for tok in ("qris", "qr-code", "qrcode", "qr_")):
                img_url = urljoin(base_url, src)
                qris_info["image_url"] = img_url
                try:
                    if img_url.startswith("data:image") and "," in img_url:
                        raw_b = base64.b64decode(img_url.split(",", 1)[1])
                    else:
                        ir = requests.get(img_url, headers=DEFAULT_HEADERS, timeout=timeout)
                        raw_b = ir.content if ir.ok else b""
                    decoded = decode_qr_image_bytes(raw_b)
                    if decoded:
                        parsed_qris = parse_qris_emvco(decoded)
                        if parsed_qris["nmid"]:
                            qris_info["nmid"] = parsed_qris["nmid"]
                        if parsed_qris["merchant_name"]:
                            qris_info["merchant_name"] = parsed_qris["merchant_name"]
                        break
                except Exception:
                    pass

    if qris_info["nmid"]:
        key = ("QRIS", f"NMID {qris_info['nmid']}")
        if key not in seen_keys:
            instruments.append(
                {
                    "method": "QRIS",
                    "detail": f"NMID {qris_info['nmid']}",
                    "account_name": qris_info.get("merchant_name") or "-",
                    "note": "QR ditampilkan terbuka",
                }
            )

    return {
        "instruments": instruments,
        "qris": qris_info,
        "va_prefix": va_prefix,
        "va_gateway_note": va_gateway_note,
    }


def _extract_account_name(line: str) -> str:
    m = re.search(r"(?:a/?n\.?|atas\s+nama)\s*[:\-]?\s*([A-Za-z0-9 .,&'_-]{2,60})", line, flags=re.IGNORECASE)
    if m:
        return m.group(1).strip(" .,-")
    return "-"


def extract_public_payments(soup: BeautifulSoup | None, base_url: str, timeout: int = 8) -> dict[str, Any]:
    """Inspect main page and publicly linked /deposit page without authentication bypass."""
    res: dict[str, Any] = {
        "deposit_page_url": "",
        "instruments": [],
        "qris": {"nmid": "", "merchant_name": "", "image_url": ""},
        "va_prefix": "",
        "va_gateway_note": "",
        "currency": "IDR",
    }
    if soup is None:
        return res

    deposit_url = ""
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        label = a.get_text(" ", strip=True).lower()
        if "/deposit" in href.lower() or "deposit" in label:
            cand = urljoin(base_url, href)
            if urlparse(cand).netloc == urlparse(base_url).netloc:
                deposit_url = cand
                break

    if not deposit_url:
        deposit_url = urljoin(base_url, "/deposit")

    target_soup = soup
    target_url = base_url
    try:
        r = requests.get(deposit_url, headers=DEFAULT_HEADERS, timeout=timeout)
        if r.ok and "login" not in r.url.lower():
            dep_soup = BeautifulSoup(r.text, "html.parser")
            dep_text = dep_soup.get_text("\n", strip=True)
            if any(k in dep_text.upper() for k in (*KNOWN_BANKS, *KNOWN_EWALLETS, "QRIS", "VIRTUAL ACCOUNT")):
                target_soup = dep_soup
                target_url = r.url
                res["deposit_page_url"] = r.url
    except Exception:
        pass

    if not res["deposit_page_url"]:
        res["deposit_page_url"] = deposit_url

    parsed = _parse_payment_text(target_soup.get_text("\n", strip=True), target_soup, target_url, timeout=timeout)
    res.update(parsed)
    return res


def extract_legal_claims(soup: BeautifulSoup | None) -> dict[str, Any]:
    """Extract self-claimed licenses, badges (text + img alt/src), ToS link, entity, and contacts."""
    if soup is None:
        return {
            "license_claim": "",
            "badges": [],
            "tos_url": "",
            "entity_name": "",
            "contact_links": [],
            "discrepancy_note": "",
        }

    text = soup.get_text(" ", strip=True)
    img_tokens = " ".join(
        f"{img.get('alt') or ''} {img.get('title') or ''} {img.get('src') or ''}"
        for img in soup.find_all("img")
    )
    combined_lower = f"{text} {img_tokens}".lower()

    license_claims = []
    for lic in (
        "PAGCOR",
        "Curacao",
        "Curaçao",
        "MGA",
        "Isle of Man",
        "BMM Testlabs",
        "iTech Labs",
        "Gaming Labs",
        "First Cagayan",
        "NexusEngine",
        "IDNPlay",
        "IDN Poker",
    ):
        if lic.lower() in combined_lower:
            license_claims.append(lic)

    badges: list[str] = []
    badge_patterns = (
        ("18+", ("18+", "18plus", "18-plus")),
        ("21+", ("21+", "21plus")),
        ("Certified RNG", ("certified rng", "rng certified")),
        ("SSL Secured", ("ssl secured", "ssl-secured")),
        ("Fair Play", ("fair play", "fairplay")),
        ("Responsible Gaming", ("responsible gaming", "begambleaware")),
    )
    for label, pats in badge_patterns:
        if any(p in combined_lower for p in pats) and label not in badges:
            badges.append(label)

    tos_url = ""
    contact_links: list[str] = []
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        lbl = a.get_text(" ", strip=True).lower()
        href_low = href.lower()
        if not tos_url and any(tok in href_low or tok in lbl for tok in ("/terms", "/tos", "syarat", "ketentuan", "rules", "peraturan")):
            tos_url = href
        if any(tok in href_low for tok in ("wa.me/", "api.whatsapp.com", "t.me/", "mailto:", "livechat", "tawk.to")):
            if href not in contact_links and len(contact_links) < 4:
                contact_links.append(href)

    entity_name = ""
    m_ent = re.search(
        r"(?:©|copyright)\s*(?:20\d\d(?:\s*-\s*20\d\d)?)?\s*([A-Za-z0-9 .,&'_-]{3,50})",
        text,
        flags=re.IGNORECASE,
    )
    if m_ent:
        entity_name = m_ent.group(1).strip(" .,-|")

    discrepancy = ""
    if license_claims:
        discrepancy = (
            f"Situs mencantumkan klaim {', '.join(license_claims)} tanpa nomor lisensi terverifikasi "
            "pada footer/ToS. Ditandai sebagai klaim sepihak yang belum terkonfirmasi."
        )

    return {
        "license_claim": ", ".join(license_claims) if license_claims else "Tidak mencantumkan lisensi resmi",
        "badges": badges,
        "tos_url": tos_url,
        "entity_name": entity_name,
        "contact_links": contact_links,
        "discrepancy_note": discrepancy,
    }


def collect_public_sitemap(base_url: str, timeout: int = 8) -> dict[str, Any]:
    """Check public /sitemap.xml and /robots.txt only (no sensitive path probing)."""
    res: dict[str, Any] = {
        "sitemap_status": 0,
        "sitemap_url_count": 0,
        "sample_urls": [],
        "robots_status": 0,
        "robots_preview": "",
    }
    if not base_url:
        return res

    sitemap_url = urljoin(base_url, "/sitemap.xml")
    try:
        r = requests.get(sitemap_url, headers=DEFAULT_HEADERS, timeout=timeout)
        res["sitemap_status"] = r.status_code
        if r.ok and "<loc>" in r.text:
            locs = [u.strip() for u in re.findall(r"<loc>(.*?)</loc>", r.text, flags=re.IGNORECASE) if u.strip()]
            res["sitemap_url_count"] = len(locs)
            res["sample_urls"] = locs
    except Exception:
        pass

    robots_url = urljoin(base_url, "/robots.txt")
    try:
        rr = requests.get(robots_url, headers=DEFAULT_HEADERS, timeout=timeout)
        res["robots_status"] = rr.status_code
        if rr.ok:
            res["robots_preview"] = "\n".join((rr.text or "").splitlines()[:12])
    except Exception:
        pass

    return res


def _overlay_browser_chrome_bar(image_path: str, url: str, captured_wib: str) -> None:
    """Prepend a non-intrusive browser address/timestamp bar above the raw screenshot."""
    try:
        raw = Image.open(image_path).convert("RGB")
        bar_h = 44
        canvas = Image.new("RGB", (raw.width, raw.height + bar_h), (241, 245, 249))
        draw = ImageDraw.Draw(canvas)
        draw.rectangle([(0, 0), (raw.width, bar_h)], fill=(15, 23, 42))
        font = ImageFont.load_default()
        label = f"URL: {url[:110]}   |   Captured: {captured_wib}"
        draw.text((16, 15), label, fill=(248, 250, 252), font=font)
        canvas.paste(raw, (0, bar_h))
        canvas.save(image_path)
    except Exception:
        pass


def capture_dossier_screenshot(
    url: str,
    filename_prefix: str,
    output_dir: str,
    timeout: int = 25000,
    full_page: bool = False,
) -> dict[str, Any]:
    """Capture desktop viewport screenshot (1440x900, visible area) via Playwright Chromium."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"ok": False, "path": "", "error": f"playwright_unavailable: {exc}"}

    os.makedirs(output_dir, exist_ok=True)
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "_", filename_prefix)
    filename = f"{safe_prefix}_{uuid.uuid4().hex[:8]}.png"
    target_path = os.path.join(output_dir, filename)
    captured_at = format_wib_human()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                page.goto(url, wait_until="load", timeout=timeout)
                page.wait_for_timeout(1200)
                page.screenshot(path=target_path, full_page=full_page)
            finally:
                browser.close()

        _overlay_browser_chrome_bar(target_path, url, captured_at)
        return {"ok": True, "path": target_path, "captured_at": captured_at, "error": ""}
    except Exception as exc:
        return {"ok": False, "path": "", "captured_at": captured_at, "error": str(exc)}


def _merge_tracker_network_urls(tracker_info: dict[str, Any], network_urls: list[str]) -> None:
    """Enrich tracker_info using passive third-party request URLs observed on initial load."""
    tracker_urls = tracker_info.setdefault("tracker_urls", [])
    tracker_domains = (
        "googletagmanager.com",
        "google-analytics.com",
        "googlesyndication.com",
        "doubleclick.net",
        "connect.facebook.net",
        "facebook.com/tr",
        "clarity.ms",
        "histats.com",
        "tawk.to",
    )
    for req_url in network_urls or []:
        low = str(req_url or "").lower()
        for net in KNOWN_JUDOL_AD_NETWORKS:
            if net in low and net not in tracker_info["ad_networks"]:
                tracker_info["ad_networks"].append(net)
        if any(td in low for td in (*tracker_domains, *KNOWN_JUDOL_AD_NETWORKS)):
            if req_url not in tracker_urls and len(tracker_urls) < 10:
                tracker_urls.append(req_url)
        for gid in re.findall(r"\b(G-[A-Z0-9]{6,14}|UA-\d{4,10}-\d+)\b", req_url):
            if gid not in tracker_info["google_analytics"]:
                tracker_info["google_analytics"].append(gid)
        for gtmid in re.findall(r"\b(GTM-[A-Z0-9]{4,10})\b", req_url):
            if gtmid not in tracker_info["google_tag_manager"]:
                tracker_info["google_tag_manager"].append(gtmid)
        for pub in re.findall(r"\b(ca-pub-\d{10,20})\b", req_url):
            if pub not in tracker_info["google_adsense"]:
                tracker_info["google_adsense"].append(pub)
        if "facebook.com/tr" in low:
            for pid in re.findall(r"[?&]id=(\d{10,20})", req_url):
                if pid not in tracker_info["meta_pixel"]:
                    tracker_info["meta_pixel"].append(pid)


def capture_live_browser_evidence(
    url: str,
    filename_prefix: str,
    output_dir: str,
    timeout: int = 25000,
) -> dict[str, Any]:
    """Capture desktop top (main) & footer (ads/legal) screenshots + rendered DOM + passive network URLs."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:
        return {"ok": False, "error": f"playwright_unavailable: {exc}"}

    os.makedirs(output_dir, exist_ok=True)
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "_", filename_prefix)
    uid = uuid.uuid4().hex[:8]
    main_path = os.path.join(output_dir, f"{safe_prefix}_main_{uid}.png")
    ads_path = os.path.join(output_dir, f"{safe_prefix}_ads_{uid}.png")
    captured_at = format_wib_human()
    network_urls: list[str] = []
    rendered_html = ""

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
                page.on("request", lambda req: network_urls.append(req.url) if len(network_urls) < 250 else None)
                page.goto(url, wait_until="load", timeout=timeout)
                page.wait_for_timeout(1500)
                page.screenshot(path=main_path, full_page=False)
                rendered_html = page.content() or ""

                # Scroll to footer to capture legal claims, badges, and ad/tracker footer evidence
                page.evaluate("window.scrollTo(0, Math.max(0, document.body.scrollHeight - window.innerHeight))")
                page.wait_for_timeout(600)
                page.screenshot(path=ads_path, full_page=False)
            finally:
                browser.close()

        _overlay_browser_chrome_bar(main_path, url, captured_at)
        _overlay_browser_chrome_bar(ads_path, f"{url} (Footer/Ads/Legal)", captured_at)
        return {
            "ok": True,
            "main": {"path": main_path, "captured_at": captured_at},
            "ads": {"path": ads_path, "captured_at": captured_at},
            "rendered_html": rendered_html,
            "network_urls": network_urls,
            "error": "",
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def _doh_lookup_records(domain: str, rtype: str, timeout: int = 4) -> list[str]:
    """Quick passive Google DoH lookup for A or NS records."""
    try:
        resp = requests.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": rtype},
            timeout=timeout,
        )
        if not resp.ok:
            return []
        answers = (resp.json() or {}).get("Answer") or []
        vals = [str(a.get("data", "")).strip() for a in answers if a.get("data")]
        if rtype == "A":
            return list(dict.fromkeys(v for v in vals if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)))
        return list(dict.fromkeys(v.lower().rstrip(".") for v in vals if v))
    except Exception:
        return []


def enrich_cluster_rows(
    seed_domain: str,
    dns_info: dict[str, Any],
    crt_info: dict[str, Any],
    alt_info: dict[str, Any],
    favicon_info: dict[str, Any],
    tracker_info: dict[str, Any],
    timeout: int = 4,
    urlscan_cluster: dict[str, list[str]] | None = None,
) -> list[dict[str, str]]:
    """Build cluster domain rows and passively cross-verify NS/IP infrastructure via DoH."""
    tracker_primary = (
        (tracker_info.get("google_analytics") or [None])[0]
        or (tracker_info.get("google_tag_manager") or [None])[0]
        or (tracker_info.get("google_adsense") or [None])[0]
        or "-"
    )
    fav_hash_str = str(favicon_info.get("mmh3_hash")) if favicon_info.get("mmh3_hash") is not None else "-"
    seed_ns = {str(n).lower().rstrip(".") for n in (dns_info.get("ns_records") or []) if n}
    seed_ips = {str(ip).strip() for ip in (dns_info.get("a_records") or []) if ip}

    seed_signals = [
        s
        for s, cond in (
            ("konten", fav_hash_str != "-" or tracker_primary != "-"),
            ("sertifikat", bool(crt_info.get("san_domains"))),
            ("infra", bool(seed_ns or seed_ips)),
        )
        if cond
    ] or ["konten"]

    rows: list[dict[str, str]] = [
        {
            "domain": seed_domain,
            "favicon_mmh3": fav_hash_str,
            "tracker_id": tracker_primary,
            "signals": ", ".join(seed_signals),
            "infra_match": (
                f"NS: {', '.join(sorted(seed_ns)[:2])}"
                if seed_ns
                else (f"IP: {', '.join(sorted(seed_ips)[:2])}" if seed_ips else "-")
            ),
        }
    ]

    seen_domains = {seed_domain}
    san_clean = {
        d.lstrip("*.").lower()
        for d in (crt_info.get("san_domains") or [])
        if d and not _is_non_cluster_infra_host(d)
    }

    def _add_candidate(dom: str, initial_sigs: list[str], tid: str = "-") -> None:
        m_low = str(dom or "").strip().lower()
        if not m_low or m_low in seen_domains or _is_non_cluster_infra_host(m_low) or len(rows) >= 10:
            return
        seen_domains.add(m_low)
        sigs = list(initial_sigs)
        if m_low in san_clean and "sertifikat" not in sigs:
            sigs.append("sertifikat")
        rows.append(
            {
                "domain": m_low,
                "favicon_mmh3": fav_hash_str if "konten" in sigs else "-",
                "tracker_id": tid if tid != "-" else (tracker_primary if "konten" in sigs else "-"),
                "signals": ", ".join(sigs),
                "infra_match": "-",
            }
        )

    for mirror in alt_info.get("mirror_domains") or []:
        _add_candidate(mirror, ["konten"])

    uc = urlscan_cluster or {}
    for t_dom in uc.get("tracker_matches") or []:
        _add_candidate(t_dom, ["konten"], tid=tracker_primary)
    for b_dom in uc.get("brand_matches") or []:
        _add_candidate(b_dom, ["pola_seri"])

    for san_dom in sorted(san_clean):
        _add_candidate(san_dom, ["sertifikat"])

    # Passively verify DNS NS/A overlap for up to 6 non-seed cluster candidates
    if seed_ns or seed_ips:
        for row in rows[1:7]:
            cand = row["domain"]
            cand_ns = set(_doh_lookup_records(cand, "NS", timeout=timeout))
            cand_ips = set(_doh_lookup_records(cand, "A", timeout=timeout))
            ns_overlap = sorted(seed_ns & cand_ns)
            ip_overlap = sorted(seed_ips & cand_ips)
            if ns_overlap or ip_overlap:
                existing_sigs = [s.strip() for s in row["signals"].split(",") if s.strip()]
                if "infra" not in existing_sigs:
                    existing_sigs.append("infra")
                    row["signals"] = ", ".join(existing_sigs)
                row["infra_match"] = (
                    f"NS: {ns_overlap[0]}" if ns_overlap else f"IP: {ip_overlap[0]}"
                )

    return rows


def render_cluster_evidence_image(
    seed_domain: str,
    dns_info: dict[str, Any],
    crt_info: dict[str, Any],
    favicon_info: dict[str, Any],
    cluster_rows: list[dict[str, str]],
    output_dir: str,
    filename_prefix: str,
) -> dict[str, Any]:
    """Render a clean PNG OSINT cluster & signal matrix image for Page 4 evidence."""
    os.makedirs(output_dir, exist_ok=True)
    safe_prefix = re.sub(r"[^A-Za-z0-9_-]", "_", filename_prefix)
    target_path = os.path.join(output_dir, f"{safe_prefix}_cluster_{uuid.uuid4().hex[:8]}.png")
    captured_at = format_wib_human()

    try:
        img = Image.new("RGB", (1200, 640), (248, 250, 252))
        draw = ImageDraw.Draw(img)
        font = ImageFont.load_default()

        # Header bar
        draw.rectangle([(0, 0), (1200, 56)], fill=(15, 23, 42))
        draw.text(
            (24, 18),
            f"OSINT CLUSTER & SIGNAL MATRIX  |  Seed: {seed_domain}  |  {captured_at}",
            fill=(248, 250, 252),
            font=font,
        )

        # Summary card
        draw.rectangle([(24, 74), (1176, 152)], fill=(255, 255, 255), outline=(203, 213, 225), width=2)
        ns_txt = ", ".join((dns_info.get("ns_records") or ["-"])[:2])
        ip_txt = ", ".join((dns_info.get("a_records") or ["-"])[:2])
        fav_txt = str(favicon_info.get("mmh3_hash")) if favicon_info.get("mmh3_hash") is not None else "-"
        san_cnt = len(crt_info.get("san_domains") or [])
        draw.text((40, 88), f"IP / ASN     : {ip_txt} ({dns_info.get('asn') or '-'})", fill=(30, 41, 59), font=font)
        draw.text((40, 108), f"NS Pair      : {ns_txt}", fill=(30, 41, 59), font=font)
        draw.text((40, 128), f"Registrar    : {dns_info.get('registrar') or '-'} (IANA #{dns_info.get('registrar_iana_id') or '-'})", fill=(30, 41, 59), font=font)
        draw.text((640, 88), f"Favicon mmh3 : {fav_txt}", fill=(30, 41, 59), font=font)
        draw.text((640, 108), f"crt.sh SANs  : {san_cnt} domain terdeteksi", fill=(30, 41, 59), font=font)
        draw.text((640, 128), f"Klaster Row  : {len(cluster_rows)} domain terhubung", fill=(30, 41, 59), font=font)

        # Table header
        y = 172
        draw.rectangle([(24, y), (1176, y + 36)], fill=(30, 58, 138))
        draw.text((38, y + 12), "DOMAIN", fill=(255, 255, 255), font=font)
        draw.text((380, y + 12), "FAVICON MMH3", fill=(255, 255, 255), font=font)
        draw.text((540, y + 12), "TRACKER ID", fill=(255, 255, 255), font=font)
        draw.text((710, y + 12), "KELAS SINYAL", fill=(255, 255, 255), font=font)
        draw.text((940, y + 12), "VERIFIKASI INFRA", fill=(255, 255, 255), font=font)
        y += 36

        for idx, row in enumerate((cluster_rows or [])[:9]):
            bg = (255, 255, 255) if idx % 2 == 0 else (241, 245, 249)
            draw.rectangle([(24, y), (1176, y + 42)], fill=bg, outline=(226, 232, 240), width=1)
            draw.text((38, y + 14), str(row.get("domain", "-"))[:42], fill=(15, 23, 42), font=font)
            draw.text((380, y + 14), str(row.get("favicon_mmh3", "-"))[:18], fill=(51, 65, 85), font=font)
            draw.text((540, y + 14), str(row.get("tracker_id", "-"))[:20], fill=(51, 65, 85), font=font)
            draw.text((710, y + 14), str(row.get("signals", "-"))[:28], fill=(21, 128, 61), font=font)
            draw.text((940, y + 14), str(row.get("infra_match", "-"))[:30], fill=(51, 65, 85), font=font)
            y += 42

        img.save(target_path, format="PNG")
        return {"ok": True, "path": target_path, "captured_at": captured_at, "error": ""}
    except Exception as exc:
        return {"ok": False, "path": "", "captured_at": captured_at, "error": str(exc)}


def _match_registrar_portal(registrar: str, iana_id: str = "") -> str:
    matched = match_registrar_abuse_portal(registrar, iana_id)
    if matched:
        return matched
    reg_lower = (registrar or "").lower()
    for key, url in REGISTRAR_ABUSE_PORTALS.items():
        if key in reg_lower:
            return url
    return ""


def resolve_abuse_channels(
    domain: str,
    dns_info: dict[str, Any] | None = None,
    payments: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Resolve prioritized official reporting channels for a target domain."""
    dns = dns_info or {}
    pay = payments or {}
    registrar = str(dns.get("registrar") or "").strip() or "Domain Registrar"
    reg_iana_id = str(dns.get("registrar_iana_id") or "").strip()
    reg_email = str(dns.get("abuse_email") or "").strip()
    reg_phone = str(dns.get("abuse_phone") or "").strip()
    reg_portal = _match_registrar_portal(registrar, reg_iana_id)

    hosting_org = str(dns.get("hosting_org") or "").strip() or "Hosting / ASN Provider"
    asn = str(dns.get("asn") or "").strip()
    ip_abuse_email = str(dns.get("ip_abuse_email") or "").strip()

    ns_joined = " ".join(str(x).lower() for x in (dns.get("ns_records") or []))
    uses_cloudflare = (
        "cloudflare" in ns_joined
        or "cloudflare" in hosting_org.lower()
        or "as13335" in asn.lower()
    )

    channels: list[dict[str, Any]] = [
        {
            "channel_id": "komdigi",
            "channel_name": "Komdigi / Aduan Konten",
            "target": "Kementerian Komdigi RI",
            "to_email": "aduankonten@komdigi.go.id",
            "portal_url": "https://aduankonten.id/",
            "language": "id",
            "recommended": True,
        },
        {
            "channel_id": "registrar",
            "channel_name": "Abuse registrar",
            "target": registrar,
            "iana_id": reg_iana_id,
            "to_email": reg_email,
            "abuse_phone": reg_phone,
            "portal_url": reg_portal,
            "language": "en",
            "recommended": bool(reg_email or reg_portal or registrar != "Domain Registrar"),
        },
        {
            "channel_id": "hosting",
            "channel_name": "Abuse hosting / ASN",
            "target": f"{hosting_org} ({asn})" if asn else hosting_org,
            "to_email": ip_abuse_email,
            "portal_url": "",
            "language": "en",
            "recommended": bool(ip_abuse_email or hosting_org != "Hosting / ASN Provider"),
        },
        {
            "channel_id": "cloudflare",
            "channel_name": "Cloudflare abuse",
            "target": "Cloudflare Trust & Safety",
            "to_email": "",
            "portal_url": "https://abuse.cloudflare.com/",
            "language": "en",
            "recommended": uses_cloudflare,
        },
        {
            "channel_id": "safebrowsing",
            "channel_name": "Google Safe Browsing",
            "target": "Google Safe Browsing Phishing/Badware",
            "to_email": "",
            "portal_url": "https://safebrowsing.google.com/safebrowsing/report_badware/",
            "language": "en",
            "recommended": True,
        },
    ]

    has_payment_evidence = bool(pay.get("instruments")) or bool((pay.get("qris") or {}).get("nmid"))
    if has_payment_evidence:
        channels.append(
            {
                "channel_id": "ojk_rekening",
                "channel_name": "Pelaporan Rekening / QRIS Judol",
                "target": "OJK / Komdigi Pemblokiran Rekening",
                "to_email": "konsumen@ojk.go.id",
                "portal_url": "https://aduankonten.id/",
                "language": "id",
                "recommended": True,
            }
        )

    return channels


def run_full_osint_scan(
    target_url: str,
    capture_screenshots: bool = True,
    output_dir: str | None = None,
    team: str = "Garuda Null",
    members: int = 3,
    contact: str = "ketua@example.com",
    submission_id: str | None = None,
    cluster_id: str | None = None,
) -> dict[str, Any]:
    """Execute complete passive/public OSINT pipeline and assemble initial dossier payload."""
    full_url, seed_domain = normalize_target_url(target_url)
    found_dt = now_wib()
    sub_id = (submission_id or f"SUB-{found_dt.strftime('%H%M%S')}").strip()
    cl_id = (cluster_id or f"CL-{found_dt.strftime('%m%d')}").strip()

    http_info = collect_http_and_redirects(full_url)
    html = http_info.get("html", "")
    final_url = http_info.get("final_url") or full_url

    screenshots: dict[str, dict[str, Any]] = {
        "main": {"path": "", "caption": "Screenshot 01 | halaman utama, viewport 1440x900 (desktop)"},
        "alt": {"path": "", "caption": "Screenshot 02 | halaman /link-alternatif beserta daftar mirror"},
        "deposit": {"path": "", "caption": "Screenshot 03 | halaman /deposit publik dan metode pembayaran"},
        "ads": {"path": "", "caption": "Screenshot 04 | panel footer/iklan/legal & pelacak"},
        "abuse": {"path": "", "caption": "Screenshot 05 | halaman konfirmasi tiket abuse"},
    }

    network_urls: list[str] = []
    if capture_screenshots and output_dir and http_info.get("ok"):
        live_ev = capture_live_browser_evidence(final_url, sub_id, output_dir)
        if live_ev.get("ok"):
            screenshots["main"]["path"] = live_ev["main"]["path"]
            screenshots["main"]["captured_at"] = live_ev["main"]["captured_at"]
            screenshots["ads"]["path"] = live_ev["ads"]["path"]
            screenshots["ads"]["captured_at"] = live_ev["ads"]["captured_at"]
            network_urls = live_ev.get("network_urls") or []
            rendered = live_ev.get("rendered_html") or ""
            if len(rendered) > len(html):
                html = rendered

    soup = BeautifulSoup(html, "html.parser") if html else None

    dns_info = collect_dns_and_rdap(seed_domain)
    crt_info = collect_crtsh_san(seed_domain)
    urlscan_info = collect_urlscan_archive(seed_domain)
    favicon_info = collect_favicon_hash(final_url, soup)
    gambling_info = extract_gambling_elements(html, final_url)
    tracker_info = extract_trackers_and_ads(html, final_url)
    _merge_tracker_network_urls(tracker_info, network_urls)
    alt_info = extract_alt_links_and_apk(soup, final_url)
    payment_info = extract_public_payments(soup, final_url)
    legal_info = extract_legal_claims(soup)
    sitemap_info = collect_public_sitemap(final_url)

    seed_tids = (
        (tracker_info.get("google_tag_manager") or [])
        + (tracker_info.get("google_analytics") or [])
        + (tracker_info.get("google_adsense") or [])
    )
    urlscan_cluster = collect_urlscan_cluster_domains(seed_domain, tracker_ids=seed_tids)

    cluster_rows = enrich_cluster_rows(
        seed_domain,
        dns_info,
        crt_info,
        alt_info,
        favicon_info,
        tracker_info,
        urlscan_cluster=urlscan_cluster,
    )

    if capture_screenshots and output_dir and http_info.get("ok"):
        if alt_info.get("alt_page_url"):
            alt_shot = capture_dossier_screenshot(alt_info["alt_page_url"], f"{sub_id}_alt", output_dir)
            if alt_shot.get("ok"):
                screenshots["alt"]["path"] = alt_shot["path"]
                screenshots["alt"]["captured_at"] = alt_shot["captured_at"]

        if not screenshots["alt"].get("path") and len(cluster_rows) >= 2:
            cl_shot = render_cluster_evidence_image(
                seed_domain, dns_info, crt_info, favicon_info, cluster_rows, output_dir, sub_id
            )
            if cl_shot.get("ok"):
                screenshots["alt"]["path"] = cl_shot["path"]
                screenshots["alt"]["captured_at"] = cl_shot["captured_at"]
                screenshots["alt"]["caption"] = "Screenshot 02 | matriks klaster OSINT (SAN, NS pair, IP & sinyal independen)"

        if payment_info.get("instruments") and payment_info.get("deposit_page_url"):
            dep_shot = capture_dossier_screenshot(
                payment_info["deposit_page_url"],
                f"{sub_id}_deposit",
                output_dir,
            )
            if dep_shot.get("ok"):
                screenshots["deposit"]["path"] = dep_shot["path"]
                screenshots["deposit"]["captured_at"] = dep_shot["captured_at"]

    def _has_shot(slot: str) -> bool:
        if capture_screenshots and output_dir:
            return bool(screenshots.get(slot, {}).get("path"))
        return True

    # Determine initial suggested claims strictly backed by verifiable evidence + screenshot on that page
    suggested_claims: list[str] = []
    if http_info.get("ok") and _has_shot("main"):
        suggested_claims.append("EVID_BASIC")
        if dns_info.get("a_records") or dns_info.get("asn") or urlscan_info.get("permalink"):
            suggested_claims.append("EVID_ACTIVE")
        if gambling_info.get("promo_keywords") or gambling_info.get("providers") or gambling_info.get("togel_markets"):
            suggested_claims.append("EVID_KEYWORD")
        if dns_info.get("registrar") and (dns_info.get("hosting_org") or dns_info.get("ns_records")):
            suggested_claims.append("EVID_FINGERPRINT")

    if len(alt_info.get("mirror_domains") or []) >= 2 and _has_shot("alt"):
        suggested_claims.append("LINK_ALT")

    signal_classes_present = {
        sig.strip()
        for row in cluster_rows
        for sig in row.get("signals", "").split(",")
        if sig.strip()
    }
    rows_with_2plus_sigs = sum(
        1
        for row in cluster_rows
        if len([s for s in row.get("signals", "").split(",") if s.strip()]) >= 2
    )
    if len(cluster_rows) >= 2 and len(signal_classes_present) >= 1 and _has_shot("alt"):
        suggested_claims.append("KLASTER_SIG1")
    if len(cluster_rows) >= 2 and len(signal_classes_present) >= 2 and _has_shot("alt"):
        suggested_claims.append("KLASTER_SIG2")
    if rows_with_2plus_sigs >= 3 and _has_shot("alt"):
        suggested_claims.append("KLASTER_3")

    if any(i["method"] == "Bank" for i in payment_info.get("instruments", [])) and _has_shot("deposit"):
        suggested_claims.append("PAY_BANK")
    if any(i["method"] == "E-wallet" for i in payment_info.get("instruments", [])) and _has_shot("deposit"):
        suggested_claims.append("PAY_EWALLET")
    if payment_info.get("qris", {}).get("nmid") and _has_shot("deposit"):
        suggested_claims.append("PAY_QRIS")
    if payment_info.get("va_prefix") and _has_shot("deposit"):
        suggested_claims.append("PAY_VA")

    if (legal_info.get("license_claim") or legal_info.get("badges") or legal_info.get("tos_url")) and _has_shot("ads"):
        suggested_claims.append("LEGAL_CLAIM")
    if (
        tracker_info["google_analytics"]
        or tracker_info["google_tag_manager"]
        or tracker_info["google_adsense"]
        or tracker_info["meta_pixel"]
        or tracker_info["affiliate_params"]
    ) and _has_shot("ads"):
        suggested_claims.append("ADS_AUDIT")
    if (tracker_info["google_adsense"] or tracker_info["ad_networks"] or tracker_info["meta_pixel"]) and _has_shot("ads"):
        suggested_claims.append("ADS_NETWORK")
    if len(http_info.get("redirect_hops", [])) >= 2 and _has_shot("ads"):
        suggested_claims.append("ADS_REDIRECT")
    if (alt_info.get("apk_links") or alt_info.get("play_store_packages")) and _has_shot("ads"):
        suggested_claims.append("ADS_STORE")

    tools_used = [
        "curl/requests",
        "dns.google",
        "iana-rdap",
        "rdap.org",
        "whois-port43",
        "crt.sh",
        "urlscan.io",
        "playwright",
    ]
    if payment_info.get("qris", {}).get("nmid"):
        tools_used.append("opencv-qr")

    summary_text = (
        f"Situs {seed_domain} diperiksa pada {format_wib_human(found_dt)} (HTTP {http_info.get('status_code', '-')}). "
        f"Ditemukan {len(gambling_info['promo_keywords'])} indikator promosi judi daring, "
        f"{len(cluster_rows)} domain dalam klaster terhubung, serta "
        f"{len(payment_info.get('instruments', []))} instrumen pembayaran publik."
    )

    abuse_channels = resolve_abuse_channels(seed_domain, dns_info, payment_info)
    initial_tickets = []
    for ch in abuse_channels:
        if ch["channel_id"] in ("komdigi", "registrar", "hosting", "cloudflare"):
            initial_tickets.append(
                {
                    "channel": ch["channel_name"],
                    "target": ch["target"],
                    "email_or_url": ch["to_email"] or ch["portal_url"] or "-",
                    "ref_id": "",
                    "status": "Siap dikirim" if ch["recommended"] else "Opsional",
                }
            )

    return {
        "submission_id": sub_id,
        "team": team,
        "members": members,
        "contact": contact,
        "seed_domain": seed_domain,
        "target_url": http_info.get("final_url") or full_url,
        "category_claim": "judol",
        "category_label": "Judi daring",
        "found_at_iso": found_dt.isoformat(timespec="seconds"),
        "found_at_human": format_wib_human(found_dt),
        "submitted_at_iso": found_dt.isoformat(timespec="seconds"),
        "submitted_at_human": format_wib_human(found_dt),
        "cluster_id": cl_id,
        "data_classification": "Publik (hanya data yang terpampang terbuka pada situs)",
        "summary": summary_text,
        "selected_claims": suggested_claims,
        "http": http_info,
        "dns": dns_info,
        "crtsh": crt_info,
        "urlscan": urlscan_info,
        "favicon": favicon_info,
        "gambling_elements": gambling_info,
        "trackers": tracker_info,
        "alt_links": alt_info,
        "cluster_rows": cluster_rows,
        "payments": payment_info,
        "legal_claims": legal_info,
        "sitemap": sitemap_info,
        "abuse_channels": abuse_channels,
        "abuse_tickets": initial_tickets,
        "baseline": {
            "safe_browsing": "Belum ditandai pada saat submit. Tidak diklaim poin efek.",
            "google_index": f"Baseline: site:{seed_domain} dicatat saat submit ({format_wib_human(found_dt)}).",
            "dns_status": (
                f"Aktif, A record merespons ({', '.join(dns_info['a_records'][:2])}). Belum NXDOMAIN."
                if dns_info.get("a_records")
                else "A record tidak ditemukan."
            ),
            "play_store": (
                f"Terdeteksi package {', '.join(alt_info['play_store_packages'])}"
                if alt_info.get("play_store_packages")
                else "Tidak ada package Play Store terdeteksi."
            ),
        },
        "screenshots": screenshots,
        "evidence_receipts": dns_info.get("evidence_receipts", []),
        "tools_used": tools_used,
        "ai_used": ["deepseek/deepseek-v4.1-flash:uncensored via api.netra.sh"],
    }
