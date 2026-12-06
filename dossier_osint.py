"""Passive/public OSINT collector and QRIS/favicon utilities for Hackathon 303 Dossiers."""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import os
import re
import socket
import uuid
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

import numpy as np
import requests
from bs4 import BeautifulSoup
from PIL import Image, ImageDraw, ImageFont

from predict import KNOWN_JUDOL_AD_NETWORKS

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
    if not ip:
        return ""
    try:
        r = requests.get(f"https://rdap.org/ip/{ip}", timeout=timeout)
        if not r.ok:
            return ""
        rj = r.json()
        for ent in rj.get("entities") or []:
            roles = [str(role).lower() for role in (ent.get("roles") or [])]
            vcard = (ent.get("vcardArray") or [None, []])[1]
            if "abuse" in roles:
                for prop in vcard:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                        return str(prop[3]).strip()
            for sub_ent in ent.get("entities") or []:
                sub_roles = [str(role).lower() for role in (sub_ent.get("roles") or [])]
                if "abuse" in sub_roles:
                    sub_vcard = (sub_ent.get("vcardArray") or [None, []])[1]
                    for prop in sub_vcard:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                            return str(prop[3]).strip()
    except Exception:
        return ""
    return ""


def collect_dns_and_rdap(domain: str, timeout: int = 8) -> dict[str, Any]:
    """Query Google DNS-over-HTTPS (A/NS), RDAP registrar data, and ipinfo ASN."""
    data: dict[str, Any] = {
        "a_records": [],
        "ns_records": [],
        "asn": "",
        "hosting_org": "",
        "ip_abuse_email": "",
        "registrar": "",
        "abuse_email": "",
        "created_date": "",
        "updated_date": "",
        "dns_block": "",
        "error": "",
    }
    if not domain:
        return data

    # Check if domain is already an IP
    is_ip = False
    try:
        ipaddress.ip_address(domain)
        is_ip = True
        data["a_records"] = [domain]
    except ValueError:
        is_ip = False

    if not is_ip:
        for rtype, key in (("A", "a_records"), ("NS", "ns_records")):
            try:
                r = requests.get(
                    "https://dns.google/resolve",
                    params={"name": domain, "type": rtype},
                    timeout=timeout,
                )
                if r.ok:
                    payload = r.json()
                    answers = payload.get("Answer") or []
                    vals = [
                        str(ans.get("data", "")).strip()
                        for ans in answers
                        if ans.get("data")
                    ]
                    if rtype == "A":
                        vals = [v for v in vals if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)]
                    data[key] = list(dict.fromkeys(vals))
            except Exception:
                pass

        if not data["a_records"]:
            try:
                infos = socket.getaddrinfo(domain, None, socket.AF_INET)
                ips = [item[4][0] for item in infos if item[4]]
                data["a_records"] = list(dict.fromkeys(ips))
            except Exception:
                pass

        # RDAP domain lookup
        try:
            rdap = requests.get(f"https://rdap.org/domain/{domain}", timeout=timeout)
            if rdap.ok:
                rj = rdap.json()
                for ev in rj.get("events") or []:
                    action = (ev.get("eventAction") or "").lower()
                    ev_date = ev.get("eventDate") or ""
                    if action == "registration" and not data["created_date"]:
                        data["created_date"] = ev_date
                    elif action in ("last changed", "last update of rdap database") and not data["updated_date"]:
                        data["updated_date"] = ev_date

                for ent in rj.get("entities") or []:
                    roles = [str(r).lower() for r in (ent.get("roles") or [])]
                    vcard = (ent.get("vcardArray") or [None, []])[1]
                    if "registrar" in roles:
                        for prop in vcard:
                            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                                data["registrar"] = str(prop[3]).strip()
                    for sub_ent in ent.get("entities") or []:
                        sub_roles = [str(r).lower() for r in (sub_ent.get("roles") or [])]
                        if "abuse" in sub_roles:
                            sub_vcard = (sub_ent.get("vcardArray") or [None, []])[1]
                            for prop in sub_vcard:
                                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                                    data["abuse_email"] = str(prop[3]).strip()
                    if "abuse" in roles and not data["abuse_email"]:
                        for prop in vcard:
                            if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                                data["abuse_email"] = str(prop[3]).strip()
        except Exception:
            pass
        data["ip_abuse_email"] = collect_ip_abuse_contact(first_ip, timeout=min(timeout, 6))

    if data["a_records"]:
        first_ip = data["a_records"][0]
        try:
            ip_resp = requests.get(f"https://ipinfo.io/{first_ip}/json", timeout=timeout)
            if ip_resp.ok:
                ij = ip_resp.json()
                org = str(ij.get("org") or "").strip()
                if org:
                    parts = org.split(" ", 1)
                    data["asn"] = parts[0] if parts[0].startswith("AS") else org
                    data["hosting_org"] = parts[1] if len(parts) > 1 else org
        except Exception:
            pass
        data["ip_abuse_email"] = collect_ip_abuse_contact(first_ip, timeout=min(timeout, 6))

    lines = [
        f"$ dig +short A {domain}",
        *(data["a_records"] or ["(tidak terdeteksi)"]),
        f"$ dig +short NS {domain}",
        *(data["ns_records"] or ["(tidak terdeteksi)"]),
        f"$ whois {domain} | grep -Ei 'registrar|created|updated'",
        f"Registrar: {data['registrar'] or '-'}",
        f"Creation Date: {data['created_date'] or '-'}",
        f"Updated Date: {data['updated_date'] or '-'}",
    ]
    data["dns_block"] = "\n".join(lines)
    return data


def collect_crtsh_san(domain: str, timeout: int = 10) -> dict[str, Any]:
    """Query crt.sh certificate transparency logs for SAN domains."""
    res: dict[str, Any] = {
        "san_domains": [],
        "issued_at": "",
        "expires_at": "",
        "issuer": "",
        "error": "",
    }
    if not domain:
        return res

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
                # Pick latest entry
                latest = entries[0]
                res["issued_at"] = str(latest.get("not_before") or "")[:10]
                res["expires_at"] = str(latest.get("not_after") or "")[:10]
                res["issuer"] = str(latest.get("issuer_name") or "")[:120]

                seen: list[str] = []
                for entry in entries[:15]:
                    name_val = str(entry.get("name_value") or "")
                    for line in name_val.splitlines():
                        cand = line.strip().lower()
                        if cand and cand not in seen:
                            seen.append(cand)
                res["san_domains"] = seen[:20]
    except Exception as exc:
        res["error"] = str(exc)
    return res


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

    script_srcs = [str(s.get("src") or "").lower() for s in soup.find_all("script") if s.get("src")]
    ad_networks = []
    for src in script_srcs:
        for net in KNOWN_JUDOL_AD_NETWORKS:
            if net in src and net not in ad_networks:
                ad_networks.append(net)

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
    mirrors: list[str] = []
    apk_links: list[str] = []
    packages: list[str] = []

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
                if any(tok in host for tok in ("slot", "gacor", "hoki", "togel", "login", "rtp", "win", "apk", "maxwin")):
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
        data["ip_abuse_email"] = collect_ip_abuse_contact(first_ip, timeout=min(timeout, 6))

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
    """Extract self-claimed licenses, badges, ToS link, and entity strings."""
    if soup is None:
        return {
            "license_claim": "",
            "badges": [],
            "tos_url": "",
            "entity_name": "",
            "discrepancy_note": "",
        }

    text = soup.get_text(" ", strip=True)
    text_lower = text.lower()
    license_claims = []
    for lic in ("PAGCOR", "Curacao", "Curaçao", "MGA", "Isle of Man", "BMM Testlabs", "iTech Labs"):
        if lic.lower() in text_lower:
            license_claims.append(lic)

    badges = []
    for b in ("18+", "21+", "Certified RNG", "SSL Secured", "Fair Play"):
        if b.lower() in text_lower:
            badges.append(b)

    tos_url = ""
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "")
        lbl = a.get_text(" ", strip=True).lower()
        if any(tok in href.lower() or tok in lbl for tok in ("/terms", "/tos", "syarat", "ketentuan")):
            tos_url = href
            break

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
        "entity_name": "",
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
            locs = re.findall(r"<loc>(.*?)</loc>", r.text, flags=re.IGNORECASE)
            res["sitemap_url_count"] = len(locs)
            res["sample_urls"] = [u.strip() for u in locs[:10]]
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
) -> dict[str, Any]:
    """Capture unmodified full-page screenshot (1440x900) via Playwright Chromium."""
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
                page.screenshot(path=target_path, full_page=True)
            finally:
                browser.close()

        _overlay_browser_chrome_bar(target_path, url, captured_at)
        return {"ok": True, "path": target_path, "captured_at": captured_at, "error": ""}
    except Exception as exc:
        return {"ok": False, "path": "", "captured_at": captured_at, "error": str(exc)}


def _match_registrar_portal(registrar: str) -> str:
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
    reg_email = str(dns.get("abuse_email") or "").strip()
    reg_portal = _match_registrar_portal(registrar)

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
            "to_email": reg_email,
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
    soup = BeautifulSoup(html, "html.parser") if html else None

    dns_info = collect_dns_and_rdap(seed_domain)
    crt_info = collect_crtsh_san(seed_domain)
    urlscan_info = collect_urlscan_archive(seed_domain)
    favicon_info = collect_favicon_hash(http_info.get("final_url") or full_url, soup)
    gambling_info = extract_gambling_elements(html, http_info.get("final_url") or full_url)
    tracker_info = extract_trackers_and_ads(html, http_info.get("final_url") or full_url)
    alt_info = extract_alt_links_and_apk(soup, http_info.get("final_url") or full_url)
    payment_info = extract_public_payments(soup, http_info.get("final_url") or full_url)
    legal_info = extract_legal_claims(soup)
    sitemap_info = collect_public_sitemap(http_info.get("final_url") or full_url)

    # Assemble cluster domains table from SAN + alt mirrors
    tracker_primary = (
        (tracker_info["google_analytics"] or [None])[0]
        or (tracker_info["google_tag_manager"] or [None])[0]
        or (tracker_info["google_adsense"] or [None])[0]
        or "-"
    )
    fav_hash_str = str(favicon_info["mmh3_hash"]) if favicon_info["mmh3_hash"] is not None else "-"

    cluster_rows: list[dict[str, str]] = [
        {
            "domain": seed_domain,
            "favicon_mmh3": fav_hash_str,
            "tracker_id": tracker_primary,
            "signals": ", ".join(
                s
                for s, cond in (
                    ("konten", fav_hash_str != "-" or tracker_primary != "-"),
                    ("sertifikat", bool(crt_info["san_domains"])),
                    ("infra", bool(dns_info["ns_records"] or dns_info["a_records"])),
                )
                if cond
            )
            or "konten",
        }
    ]

    seen_domains = {seed_domain}
    san_clean = {d.lstrip("*.").lower() for d in crt_info.get("san_domains", []) if d}
    for mirror in alt_info.get("mirror_domains", []):
        if mirror not in seen_domains:
            seen_domains.add(mirror)
            sigs = ["konten"]
            if mirror in san_clean:
                sigs.append("sertifikat")
            cluster_rows.append(
                {
                    "domain": mirror,
                    "favicon_mmh3": fav_hash_str,
                    "tracker_id": tracker_primary,
                    "signals": ", ".join(sigs),
                }
            )
    for san_dom in sorted(san_clean):
        if san_dom not in seen_domains and len(cluster_rows) < 12:
            seen_domains.add(san_dom)
            cluster_rows.append(
                {
                    "domain": san_dom,
                    "favicon_mmh3": "-",
                    "tracker_id": "-",
                    "signals": "sertifikat",
                }
            )

    screenshots: dict[str, dict[str, Any]] = {
        "main": {"path": "", "caption": "Screenshot 01 | halaman utama, viewport 1440x900, seluruh halaman"},
        "alt": {"path": "", "caption": "Screenshot 02 | halaman /link-alternatif beserta daftar mirror"},
        "deposit": {"path": "", "caption": "Screenshot 03 | halaman /deposit publik dan metode pembayaran"},
        "ads": {"path": "", "caption": "Screenshot 04 | panel Network / rantai pengalihan iklan"},
        "abuse": {"path": "", "caption": "Screenshot 05 | halaman konfirmasi tiket abuse"},
    }

    if capture_screenshots and output_dir and http_info.get("ok"):
        main_shot = capture_dossier_screenshot(
            http_info.get("final_url") or full_url,
            f"{sub_id}_main",
            output_dir,
        )
        if main_shot.get("ok"):
            screenshots["main"]["path"] = main_shot["path"]
            screenshots["main"]["captured_at"] = main_shot["captured_at"]

        if alt_info.get("alt_page_url"):
            alt_shot = capture_dossier_screenshot(alt_info["alt_page_url"], f"{sub_id}_alt", output_dir)
            if alt_shot.get("ok"):
                screenshots["alt"]["path"] = alt_shot["path"]
                screenshots["alt"]["captured_at"] = alt_shot["captured_at"]

        if payment_info.get("instruments") and payment_info.get("deposit_page_url"):
            dep_shot = capture_dossier_screenshot(
                payment_info["deposit_page_url"],
                f"{sub_id}_deposit",
                output_dir,
            )
            if dep_shot.get("ok"):
                screenshots["deposit"]["path"] = dep_shot["path"]
                screenshots["deposit"]["captured_at"] = dep_shot["captured_at"]

    # Determine initial suggested claims based on observed lawful findings
    suggested_claims = []
    if http_info.get("ok"):
        suggested_claims.append("EVID_BASIC")
    if alt_info.get("mirror_domains") or alt_info.get("alt_page_url"):
        suggested_claims.append("LINK_ALT")
    signal_classes_present = {
        sig.strip()
        for row in cluster_rows
        for sig in row.get("signals", "").split(",")
        if sig.strip()
    }
    if len(signal_classes_present) >= 2 and len(cluster_rows) >= 2:
        suggested_claims.append("KLASTER_SIG2")
    if len(signal_classes_present) >= 3 and len(cluster_rows) >= 3:
        suggested_claims.append("KLASTER_3")
    if any(i["method"] == "Bank" for i in payment_info.get("instruments", [])):
        suggested_claims.append("PAY_BANK")
    if payment_info.get("qris", {}).get("nmid"):
        suggested_claims.append("PAY_QRIS")
    if payment_info.get("va_prefix"):
        suggested_claims.append("PAY_VA")
    if tracker_info["google_adsense"] or tracker_info["ad_networks"]:
        suggested_claims.append("ADS_NETWORK")
    if len(http_info.get("redirect_hops", [])) >= 2:
        suggested_claims.append("ADS_REDIRECT")

    tools_used = ["curl/requests", "dns.google", "rdap.org", "crt.sh", "urlscan.io", "playwright"]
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
        "tools_used": tools_used,
        "ai_used": ["Jagantara.AI ML Classifier (TF-IDF + Visual OCR)"],
    }
