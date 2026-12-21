"""Passive/public Registrar OSINT & Evidence-Backed Receipts module for Hackathon 303.

Strictly uses passive public infrastructure lookups only:
- Google DNS-over-HTTPS (A / NS / status rcode)
- IANA RDAP DNS bootstrap (https://data.iana.org/rdap/dns.json)
- Authoritative RDAP & rdap.org fallback
- Passive TCP port-43 WHOIS fallback
- IP RDAP & ipinfo.io ASN metadata
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import uuid
from typing import Any
from urllib.parse import urlparse

import requests

WIB_TZ = dt.timezone(dt.timedelta(hours=7), name="WIB")
IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

DEFAULT_HEADERS = {
    "User-Agent": "Hackathon303-PassiveOSINT/1.0 (+https://imphnen.dev)",
    "Accept": "application/rdap+json, application/json;q=0.9, text/plain;q=0.8",
}

TLD_WHOIS_SERVERS: dict[str, str] = {
    "id": "whois.id",
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "xyz": "whois.nic.xyz",
    "info": "whois.nic.info",
    "online": "whois.nic.online",
    "site": "whois.nic.site",
    "store": "whois.nic.store",
    "vip": "whois.nic.vip",
    "club": "whois.nic.club",
    "io": "whois.nic.io",
    "co": "whois.registry.co",
    "me": "whois.nic.me",
    "biz": "whois.nic.biz",
    "top": "whois.nic.top",
    "pro": "whois.nic.pro",
    "live": "whois.nic.live",
}

IANA_REGISTRAR_ABUSE_PORTALS: dict[str, str] = {
    "1910": "https://abuse.cloudflare.com/",
    "1068": "https://www.namecheap.com/support/knowledgebase/article.aspx/9196/5/how-and-where-can-i-file-abuse-complaints/",
    "146": "https://supportcenter.godaddy.com/AbuseReport",
    "1861": "https://porkbun.com/abuse",
    "1923": "https://www.gname.com/abuse",
    "1636": "https://www.hostinger.com/report-abuse",
    "472": "https://www.dynadot.com/report-abuse",
    "420": "https://report.alibabacloud.com/",
    "1599": "https://report.alibabacloud.com/",
    "1479": "https://www.namesilo.com/report_abuse.php",
    "3765": "https://www.nicenic.net/support/abuse.php",
    "69": "https://tucowsdomains.com/report-abuse/",
    "895": "https://domains.squarespace.com/report-abuse",
    "48": "https://www.enom.com/abuse/",
    "49": "https://www.onamae.com/form/abuse/",
    "625": "https://www.name.com/abuse",
    "1441": "https://www.namebright.com/Abuse",
    "1462": "https://www.one.com/en/abuse",
    "1387": "https://www.1api.net/abuse",
}

REGISTRAR_NAME_ABUSE_PORTALS: dict[str, str] = {
    "pandi": "https://pandi.id/pengaduan/",
    "rumahweb": "https://www.rumahweb.com/report-abuse/",
    "niagahoster": "https://www.niagahoster.co.id/report-abuse",
    "idcloudhost": "https://idcloudhost.com/report-abuse/",
    "domainesia": "https://www.domainesia.com/report-abuse/",
    "cloudflare": "https://abuse.cloudflare.com/",
    "namecheap": IANA_REGISTRAR_ABUSE_PORTALS["1068"],
    "godaddy": IANA_REGISTRAR_ABUSE_PORTALS["146"],
    "porkbun": IANA_REGISTRAR_ABUSE_PORTALS["1861"],
    "gname": IANA_REGISTRAR_ABUSE_PORTALS["1923"],
    "hostinger": IANA_REGISTRAR_ABUSE_PORTALS["1636"],
    "dynadot": IANA_REGISTRAR_ABUSE_PORTALS["472"],
    "alibaba": IANA_REGISTRAR_ABUSE_PORTALS["420"],
    "hichina": IANA_REGISTRAR_ABUSE_PORTALS["420"],
    "namesilo": IANA_REGISTRAR_ABUSE_PORTALS["1479"],
    "nicenic": IANA_REGISTRAR_ABUSE_PORTALS["3765"],
    "tucows": IANA_REGISTRAR_ABUSE_PORTALS["69"],
    "squarespace": IANA_REGISTRAR_ABUSE_PORTALS["895"],
}

_IANA_RDAP_CACHE: dict[str, str] = {}


def now_wib_iso() -> str:
    """Return current timezone-aware ISO 8601 timestamp in WIB (+07:00)."""
    return dt.datetime.now(WIB_TZ).isoformat(timespec="seconds")


def clean_domain_name(target: str) -> str:
    """Normalize a URL or hostname into a lowercase bare domain/IP."""
    raw = str(target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
    else:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if ":" in host and not _is_ip_literal(host):
            host = host.split(":", 1)[0]
    host = host.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def build_receipt(
    source_type: str,
    target: str,
    source_url: str,
    ok: bool,
    raw_payload: Any,
    http_status: int | None = None,
    claims_supported: list[str] | None = None,
    error: str = "",
) -> dict[str, Any]:
    """Build an auditable, SHA-256 hashed passive OSINT evidence receipt."""
    if isinstance(raw_payload, (dict, list)):
        raw_str = json.dumps(raw_payload, ensure_ascii=False, sort_keys=True)
    else:
        raw_str = str(raw_payload or "")

    digest = hashlib.sha256(raw_str.encode("utf-8", errors="replace")).hexdigest()
    excerpt = raw_str[:4000]

    return {
        "receipt_id": f"rcpt_{source_type}_{uuid.uuid4().hex[:8]}",
        "source_type": source_type,
        "target": target,
        "source_url": source_url,
        "collected_at_wib": now_wib_iso(),
        "ok": bool(ok),
        "http_status": http_status,
        "sha256": digest,
        "raw_excerpt": excerpt,
        "claims_supported": list(claims_supported or []),
        "error": str(error or ""),
    }


def match_registrar_abuse_portal(registrar: str, iana_id: str = "") -> str:
    """Resolve official registrar abuse report portal by IANA ID first, then name."""
    iana_clean = str(iana_id or "").strip()
    if iana_clean and iana_clean in IANA_REGISTRAR_ABUSE_PORTALS:
        return IANA_REGISTRAR_ABUSE_PORTALS[iana_clean]

    reg_lower = (registrar or "").strip().lower()
    if reg_lower:
        for key, portal in REGISTRAR_NAME_ABUSE_PORTALS.items():
            if key in reg_lower:
                return portal
    return ""


def resolve_iana_rdap_server(domain: str, timeout: int = 6) -> tuple[str, dict[str, Any] | None]:
    """Resolve the authoritative RDAP base URL for a domain's TLD via IANA bootstrap."""
    cleaned = clean_domain_name(domain)
    if not cleaned or "." not in cleaned or _is_ip_literal(cleaned):
        return "", None

    tld = cleaned.rsplit(".", 1)[-1].lower()
    if tld in _IANA_RDAP_CACHE:
        return _IANA_RDAP_CACHE[tld], None

    try:
        resp = requests.get(IANA_RDAP_BOOTSTRAP_URL, headers=DEFAULT_HEADERS, timeout=timeout)
        if not resp.ok:
            receipt = build_receipt(
                source_type="iana_rdap_bootstrap",
                target=tld,
                source_url=IANA_RDAP_BOOTSTRAP_URL,
                ok=False,
                raw_payload=resp.text,
                http_status=resp.status_code,
                claims_supported=["EVID_ACTIVE"],
                error=f"HTTP {resp.status_code}",
            )
            return "", receipt

        payload = resp.json()
        for service in payload.get("services") or []:
            if not isinstance(service, list) or len(service) < 2:
                continue
            tlds, urls = service[0], service[1]
            if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                continue
            base_url = str(urls[0]).strip().rstrip("/")
            for item_tld in tlds:
                _IANA_RDAP_CACHE[str(item_tld).strip().lower()] = base_url

        resolved = _IANA_RDAP_CACHE.get(tld, "")
        receipt = build_receipt(
            source_type="iana_rdap_bootstrap",
            target=tld,
            source_url=IANA_RDAP_BOOTSTRAP_URL,
            ok=bool(resolved),
            raw_payload={"tld": tld, "rdap_base_url": resolved, "publication": payload.get("publication", "")},
            http_status=resp.status_code,
            claims_supported=["EVID_ACTIVE", "EVID_FINGERPRINT"],
            error="" if resolved else f"TLD '{tld}' not listed in IANA RDAP bootstrap",
        )
        return resolved, receipt
    except Exception as exc:
        receipt = build_receipt(
            source_type="iana_rdap_bootstrap",
            target=tld,
            source_url=IANA_RDAP_BOOTSTRAP_URL,
            ok=False,
            raw_payload="",
            http_status=None,
            claims_supported=["EVID_ACTIVE"],
            error=str(exc),
        )
        return "", receipt


def _clean_vcard_value(prop_name: str, val: Any) -> str:
    text = str(val or "").strip()
    if prop_name == "email" and text.lower().startswith("mailto:"):
        text = text[7:].strip()
    elif prop_name == "tel" and text.lower().startswith("tel:"):
        text = text[4:].strip()
    return text


def _extract_vcard_fields(entity: dict[str, Any]) -> dict[str, str]:
    out = {"fn": "", "email": "", "tel": "", "url": ""}
    vcard_arr = entity.get("vcardArray")
    if not isinstance(vcard_arr, list) or len(vcard_arr) < 2 or not isinstance(vcard_arr[1], list):
        return out
    for prop in vcard_arr[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        pname = str(prop[0] or "").strip().lower()
        if pname in out and not out[pname]:
            out[pname] = _clean_vcard_value(pname, prop[3])
    return out


def _walk_rdap_entities(entities: list[dict[str, Any]], parsed: dict[str, Any]) -> None:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).strip().lower() for r in (ent.get("roles") or [])]
        fields = _extract_vcard_fields(ent)

        if "registrar" in roles:
            if fields["fn"] and not parsed["registrar"]:
                parsed["registrar"] = fields["fn"]
            if not parsed["registrar_iana_id"]:
                for pid in ent.get("publicIds") or []:
                    if isinstance(pid, dict) and "iana" in str(pid.get("type") or "").lower():
                        ident = str(pid.get("identifier") or "").strip()
                        if ident:
                            parsed["registrar_iana_id"] = ident
                            break
            if not parsed["registrar_url"]:
                if fields["url"]:
                    parsed["registrar_url"] = fields["url"]
                else:
                    for lnk in ent.get("links") or []:
                        if isinstance(lnk, dict) and lnk.get("href") and lnk.get("rel") != "self":
                            parsed["registrar_url"] = str(lnk["href"]).strip()
                            break

        if "abuse" in roles:
            if fields["email"] and not parsed["abuse_email"]:
                parsed["abuse_email"] = fields["email"]
            if fields["tel"] and not parsed["abuse_phone"]:
                parsed["abuse_phone"] = fields["tel"]

        sub_entities = ent.get("entities") or []
        if sub_entities:
            _walk_rdap_entities(sub_entities, parsed)


def parse_rdap_domain_json(rj: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized registrar, dates, EPP status, DNSSEC, and NS from RDAP JSON."""
    parsed: dict[str, Any] = {
        "registrar": "",
        "registrar_iana_id": "",
        "registrar_url": "",
        "abuse_email": "",
        "abuse_phone": "",
        "created_date": "",
        "updated_date": "",
        "expiration_date": "",
        "domain_status": [],
        "dnssec": False,
        "rdap_nameservers": [],
        "related_rdap_url": "",
    }
    if not isinstance(rj, dict):
        return parsed

    for ev in rj.get("events") or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").strip().lower()
        ev_date = str(ev.get("eventDate") or "").strip()
        if not ev_date:
            continue
        if action == "registration" and not parsed["created_date"]:
            parsed["created_date"] = ev_date
        elif action in ("last changed", "last update of rdap database") and not parsed["updated_date"]:
            parsed["updated_date"] = ev_date
        elif action == "expiration" and not parsed["expiration_date"]:
            parsed["expiration_date"] = ev_date

    _walk_rdap_entities(rj.get("entities") or [], parsed)

    statuses: list[str] = []
    for st in rj.get("status") or []:
        st_str = str(st or "").strip()
        if st_str and st_str not in statuses:
            statuses.append(st_str)
    parsed["domain_status"] = statuses

    secure_dns = rj.get("secureDNS")
    if isinstance(secure_dns, dict):
        parsed["dnssec"] = bool(secure_dns.get("delegationSigned"))

    ns_list: list[str] = []
    for ns in rj.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            ns_name = str(ns["ldhName"]).strip().lower().rstrip(".")
            if ns_name and ns_name not in ns_list:
                ns_list.append(ns_name)
    parsed["rdap_nameservers"] = ns_list

    for lnk in rj.get("links") or []:
        if not isinstance(lnk, dict):
            continue
        rel = str(lnk.get("rel") or "").strip().lower()
        href = str(lnk.get("href") or "").strip()
        ltype = str(lnk.get("type") or "").strip().lower()
        if (
            rel == "related"
            and (href.startswith("https://") or href.startswith("http://"))
            and ("rdap" in ltype or "/domain/" in href.lower())
        ):
            parsed["related_rdap_url"] = href
            break

    return parsed


def _merge_rdap_enrichment(base: dict[str, Any], extra: dict[str, Any]) -> None:
    """Merge missing scalar fields and union lists from secondary registrar RDAP data."""
    for field in (
        "registrar",
        "registrar_iana_id",
        "registrar_url",
        "abuse_email",
        "abuse_phone",
        "created_date",
        "updated_date",
        "expiration_date",
    ):
        if not base.get(field) and extra.get(field):
            base[field] = extra[field]

    for list_field in ("domain_status", "rdap_nameservers"):
        existing = base.get(list_field) or []
        for item in extra.get(list_field) or []:
            if item not in existing:
                existing.append(item)
        base[list_field] = existing

    base["dnssec"] = bool(base.get("dnssec") or extra.get("dnssec"))


def query_rdap_domain(domain: str, timeout: int = 8) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Query authoritative IANA RDAP server first, falling back to rdap.org."""
    cleaned = clean_domain_name(domain)
    receipts: list[dict[str, Any]] = []
    parsed: dict[str, Any] = {
        "registrar": "",
        "registrar_iana_id": "",
        "registrar_url": "",
        "abuse_email": "",
        "abuse_phone": "",
        "created_date": "",
        "updated_date": "",
        "expiration_date": "",
        "domain_status": [],
        "dnssec": False,
        "rdap_nameservers": [],
        "rdap_source_url": "",
        "registrar_rdap_url": "",
        "lookup_method": "",
    }
    if not cleaned or _is_ip_literal(cleaned):
        return parsed, receipts

    auth_base, boot_receipt = resolve_iana_rdap_server(cleaned, timeout=min(timeout, 6))
    if boot_receipt:
        receipts.append(boot_receipt)

    candidates: list[tuple[str, str]] = []
    if auth_base:
        candidates.append((f"{auth_base.rstrip('/')}/domain/{cleaned}", "iana_rdap"))
    rdap_org_url = f"https://rdap.org/domain/{cleaned}"
    if not candidates or candidates[0][0] != rdap_org_url:
        candidates.append((rdap_org_url, "rdap_org"))

    for url, method in candidates:
        try:
            resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout)
            if resp.ok:
                rj = resp.json()
                extracted = parse_rdap_domain_json(rj)
                receipts.append(
                    build_receipt(
                        source_type="rdap_domain",
                        target=cleaned,
                        source_url=resp.url or url,
                        ok=True,
                        raw_payload=rj,
                        http_status=resp.status_code,
                        claims_supported=["EVID_ACTIVE", "EVID_FINGERPRINT", "ACT_TICKET"],
                    )
                )
                parsed.update(extracted)
                parsed["rdap_source_url"] = resp.url or url
                parsed["lookup_method"] = method

                related_url = extracted.get("related_rdap_url", "")
                if related_url and related_url.rstrip("/") != parsed["rdap_source_url"].rstrip("/"):
                    try:
                        rel_resp = requests.get(related_url, headers=DEFAULT_HEADERS, timeout=min(timeout, 6))
                        if rel_resp.ok:
                            rel_rj = rel_resp.json()
                            rel_extracted = parse_rdap_domain_json(rel_rj)
                            receipts.append(
                                build_receipt(
                                    source_type="rdap_registrar",
                                    target=cleaned,
                                    source_url=rel_resp.url or related_url,
                                    ok=True,
                                    raw_payload=rel_rj,
                                    http_status=rel_resp.status_code,
                                    claims_supported=["EVID_ACTIVE", "EVID_FINGERPRINT", "ACT_TICKET"],
                                )
                            )
                            parsed["registrar_rdap_url"] = rel_resp.url or related_url
                            _merge_rdap_enrichment(parsed, rel_extracted)
                            parsed["lookup_method"] = f"{parsed['lookup_method']}+rdap_registrar"
                        else:
                            receipts.append(
                                build_receipt(
                                    source_type="rdap_registrar",
                                    target=cleaned,
                                    source_url=related_url,
                                    ok=False,
                                    raw_payload=rel_resp.text,
                                    http_status=rel_resp.status_code,
                                    claims_supported=["EVID_ACTIVE"],
                                    error=f"HTTP {rel_resp.status_code}",
                                )
                            )
                    except Exception as rel_exc:
                        receipts.append(
                            build_receipt(
                                source_type="rdap_registrar",
                                target=cleaned,
                                source_url=related_url,
                                ok=False,
                                raw_payload="",
                                http_status=None,
                                claims_supported=["EVID_ACTIVE"],
                                error=str(rel_exc),
                            )
                        )

                if parsed["registrar"] or parsed["domain_status"] or parsed["created_date"]:
                    return parsed, receipts
            else:
                receipts.append(
                    build_receipt(
                        source_type="rdap_domain",
                        target=cleaned,
                        source_url=url,
                        ok=False,
                        raw_payload=resp.text,
                        http_status=resp.status_code,
                        claims_supported=["EVID_ACTIVE"],
                        error=f"HTTP {resp.status_code}",
                    )
                )
        except Exception as exc:
            receipts.append(
                build_receipt(
                    source_type="rdap_domain",
                    target=cleaned,
                    source_url=url,
                    ok=False,
                    raw_payload="",
                    http_status=None,
                    claims_supported=["EVID_ACTIVE"],
                    error=str(exc),
                )
            )

    return parsed, receipts


def parse_whois_text(raw_text: str) -> dict[str, Any]:
    """Parse key registrar, dates, EPP status, NS, and DNSSEC fields from WHOIS text."""
    result: dict[str, Any] = {
        "registrar": "",
        "registrar_iana_id": "",
        "registrar_url": "",
        "abuse_email": "",
        "abuse_phone": "",
        "created_date": "",
        "updated_date": "",
        "expiration_date": "",
        "domain_status": [],
        "nameservers": [],
        "dnssec": False,
        "whois_server": "",
    }
    if not raw_text:
        return result

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("%", "#", ">>>")):
            continue
        if ":" not in line:
            continue
        key_part, val_part = line.split(":", 1)
        key = key_part.strip().lower()
        val = val_part.strip()
        if not val:
            continue

        if key in ("registrar", "sponsoring registrar organization", "sponsoring registrar") and not result["registrar"]:
            result["registrar"] = val
        elif key in ("registrar iana id", "sponsoring registrar iana id") and not result["registrar_iana_id"]:
            result["registrar_iana_id"] = val
        elif key == "registrar url" and not result["registrar_url"]:
            result["registrar_url"] = val
        elif key in ("registrar abuse contact email", "abuse contact email") and not result["abuse_email"]:
            result["abuse_email"] = val
        elif key in ("registrar abuse contact phone", "abuse contact phone") and not result["abuse_phone"]:
            result["abuse_phone"] = val
        elif key in ("creation date", "created on") and not result["created_date"]:
            result["created_date"] = val
        elif key in ("updated date", "last updated on") and not result["updated_date"]:
            result["updated_date"] = val
        elif key in (
            "registry expiry date",
            "registrar registration expiration date",
            "expiration date",
        ) and not result["expiration_date"]:
            result["expiration_date"] = val
        elif key in ("domain status", "status"):
            epp_code = val.split()[0].strip()
            if epp_code and epp_code not in result["domain_status"]:
                result["domain_status"].append(epp_code)
        elif key == "name server":
            ns_clean = val.split()[0].strip().lower().rstrip(".")
            if ns_clean and ns_clean not in result["nameservers"]:
                result["nameservers"].append(ns_clean)
        elif key == "dnssec":
            if val.lower().startswith("signed"):
                result["dnssec"] = True
        elif key == "registrar whois server" and not result["whois_server"]:
            result["whois_server"] = val.lower()

    return result


def _whois_tcp_query(server: str, query: str, timeout: int = 6) -> str:
    """Execute a single passive TCP port-43 WHOIS query using stdlib socket."""
    chunks: list[bytes] = []
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(f"{query}\r\n".encode("utf-8"))
        while True:
            buf = sock.recv(4096)
            if not buf:
                break
            chunks.append(buf)
    return b"".join(chunks).decode("utf-8", errors="replace")


def query_whois_passive(domain: str, timeout: int = 6) -> tuple[dict[str, Any], dict[str, Any]]:
    """Query passive WHOIS over TCP port 43 with TLD lookup & referral support."""
    cleaned = clean_domain_name(domain)
    if not cleaned or "." not in cleaned or _is_ip_literal(cleaned):
        receipt = build_receipt(
            source_type="whois_domain",
            target=cleaned or domain,
            source_url="whois://",
            ok=False,
            raw_payload="",
            claims_supported=["EVID_ACTIVE"],
            error="Invalid domain for WHOIS lookup",
        )
        return parse_whois_text(""), receipt

    tld = cleaned.rsplit(".", 1)[-1].lower()
    whois_server = TLD_WHOIS_SERVERS.get(tld, "")

    try:
        if not whois_server:
            iana_raw = _whois_tcp_query("whois.iana.org", cleaned, timeout=timeout)
            m = re.search(r"(?im)^refer:\s*(\S+)", iana_raw)
            if m:
                whois_server = m.group(1).strip().lower()

        if not whois_server:
            receipt = build_receipt(
                source_type="whois_domain",
                target=cleaned,
                source_url="whois://whois.iana.org",
                ok=False,
                raw_payload="",
                claims_supported=["EVID_ACTIVE"],
                error=f"No WHOIS server resolved for TLD .{tld}",
            )
            return parse_whois_text(""), receipt

        raw_whois = _whois_tcp_query(whois_server, cleaned, timeout=timeout)
        parsed = parse_whois_text(raw_whois)
        active_server = whois_server

        # Follow Registrar WHOIS Server referral once if abuse/registrar info is still thin
        ref_server = parsed.get("whois_server", "")
        if ref_server and ref_server != whois_server and not parsed.get("abuse_email"):
            try:
                ref_raw = _whois_tcp_query(ref_server, cleaned, timeout=timeout)
                ref_parsed = parse_whois_text(ref_raw)
                for k, v in ref_parsed.items():
                    if k in ("domain_status", "nameservers"):
                        existing = parsed.get(k) or []
                        for item in v or []:
                            if item not in existing:
                                existing.append(item)
                        parsed[k] = existing
                    elif k == "dnssec":
                        parsed[k] = bool(parsed.get(k) or v)
                    elif v and not parsed.get(k):
                        parsed[k] = v
                raw_whois = f"# Registry ({whois_server})\n{raw_whois}\n# Registrar ({ref_server})\n{ref_raw}"
                active_server = ref_server
            except Exception:
                pass

        receipt = build_receipt(
            source_type="whois_domain",
            target=cleaned,
            source_url=f"whois://{active_server}:43/{cleaned}",
            ok=bool(raw_whois.strip()),
            raw_payload=raw_whois,
            claims_supported=["EVID_ACTIVE", "EVID_FINGERPRINT", "ACT_TICKET"],
        )
        return parsed, receipt
    except Exception as exc:
        receipt = build_receipt(
            source_type="whois_domain",
            target=cleaned,
            source_url=f"whois://{whois_server or 'whois.iana.org'}:43/{cleaned}",
            ok=False,
            raw_payload="",
            claims_supported=["EVID_ACTIVE"],
            error=str(exc),
        )
        return parse_whois_text(""), receipt


def query_ip_rdap_abuse(ip: str, timeout: int = 6) -> tuple[str, dict[str, Any]]:
    """Query RDAP IP endpoint for best-effort abuse email and build an evidence receipt."""
    ip_clean = str(ip or "").strip()
    url = f"https://rdap.org/ip/{ip_clean}"
    if not ip_clean:
        return "", build_receipt("rdap_ip", "", url, False, "", error="Empty IP")

    def _find_abuse_email(entities: list[dict[str, Any]]) -> str:
        for ent in entities or []:
            if not isinstance(ent, dict):
                continue
            roles = [str(role).lower() for role in (ent.get("roles") or [])]
            fields = _extract_vcard_fields(ent)
            if "abuse" in roles and fields["email"]:
                return fields["email"]
            nested = _find_abuse_email(ent.get("entities") or [])
            if nested:
                return nested
        return ""

    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout)
        if not resp.ok:
            return "", build_receipt(
                source_type="rdap_ip",
                target=ip_clean,
                source_url=url,
                ok=False,
                raw_payload=resp.text,
                http_status=resp.status_code,
                claims_supported=["EVID_ACTIVE"],
                error=f"HTTP {resp.status_code}",
            )
        rj = resp.json()
        abuse_email = _find_abuse_email(rj.get("entities") or [])
        receipt = build_receipt(
            source_type="rdap_ip",
            target=ip_clean,
            source_url=resp.url or url,
            ok=True,
            raw_payload=rj,
            http_status=resp.status_code,
            claims_supported=["EVID_ACTIVE", "ACT_TICKET"],
        )
        return abuse_email, receipt
    except Exception as exc:
        return "", build_receipt(
            source_type="rdap_ip",
            target=ip_clean,
            source_url=url,
            ok=False,
            raw_payload="",
            claims_supported=["EVID_ACTIVE"],
            error=str(exc),
        )


def analyze_takedown_signals(
    a_records: list[str],
    domain_status: list[str],
    doh_rcode: int | None,
) -> dict[str, Any]:
    """Evaluate passive takedown indicators (NXDOMAIN / EPP holds) for ACT_NXDOMAIN."""
    nxdomain = doh_rcode == 3
    hold_keywords = ("clienthold", "serverhold", "redemptionperiod", "pendingdelete")
    hold_statuses = [
        st for st in (domain_status or []) if any(kw in st.lower() for kw in hold_keywords)
    ]
    epp_hold = bool(hold_statuses)
    is_likely_taken_down = nxdomain or epp_hold
    return {
        "nxdomain": nxdomain,
        "epp_hold": epp_hold,
        "hold_statuses": hold_statuses,
        "has_a_records": bool(a_records),
        "doh_rcode": doh_rcode,
        "is_likely_taken_down": is_likely_taken_down,
        "suggested_claim": "ACT_NXDOMAIN" if is_likely_taken_down else "",
    }


def collect_registrar_intelligence(domain: str, timeout: int = 8) -> dict[str, Any]:
    """Execute complete passive DNS + RDAP/WHOIS + ASN OSINT with auditable receipts."""
    cleaned = clean_domain_name(domain)
    collected_at = now_wib_iso()
    receipts: list[dict[str, Any]] = []

    data: dict[str, Any] = {
        "domain": cleaned,
        "a_records": [],
        "ns_records": [],
        "asn": "",
        "hosting_org": "",
        "ip_abuse_email": "",
        "registrar": "",
        "registrar_iana_id": "",
        "registrar_url": "",
        "registrar_abuse_portal": "",
        "abuse_email": "",
        "abuse_phone": "",
        "created_date": "",
        "updated_date": "",
        "expiration_date": "",
        "domain_status": [],
        "dnssec": False,
        "lookup_method": "",
        "rdap_source_url": "",
        "registrar_rdap_url": "",
        "doh_rcode": None,
        "takedown_signals": {},
        "evidence_receipts": receipts,
        "collected_at_wib": collected_at,
        "dns_block": "",
        "error": "",
    }
    if not cleaned:
        data["error"] = "Empty domain"
        return data

    is_ip = _is_ip_literal(cleaned)
    if is_ip:
        data["a_records"] = [cleaned]
    else:
        for rtype, key, r_source in (
            ("A", "a_records", "dns_doh_a"),
            ("NS", "ns_records", "dns_doh_ns"),
        ):
            doh_url = f"https://dns.google/resolve?name={cleaned}&type={rtype}"
            try:
                resp = requests.get(
                    "https://dns.google/resolve",
                    params={"name": cleaned, "type": rtype},
                    timeout=timeout,
                )
                if resp.ok:
                    payload = resp.json()
                    if rtype == "A" and isinstance(payload.get("Status"), int):
                        data["doh_rcode"] = payload["Status"]
                    answers = payload.get("Answer") or []
                    vals = [
                        str(ans.get("data", "")).strip()
                        for ans in answers
                        if ans.get("data")
                    ]
                    if rtype == "A":
                        vals = [v for v in vals if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", v)]
                    else:
                        vals = [v.lower().rstrip(".") for v in vals if v]
                    data[key] = list(dict.fromkeys(vals))
                    receipts.append(
                        build_receipt(
                            source_type=r_source,
                            target=cleaned,
                            source_url=resp.url or doh_url,
                            ok=True,
                            raw_payload=payload,
                            http_status=resp.status_code,
                            claims_supported=["EVID_ACTIVE", "ACT_NXDOMAIN"] if rtype == "A" else ["EVID_ACTIVE", "EVID_FINGERPRINT"],
                        )
                    )
                else:
                    receipts.append(
                        build_receipt(
                            source_type=r_source,
                            target=cleaned,
                            source_url=doh_url,
                            ok=False,
                            raw_payload=resp.text,
                            http_status=resp.status_code,
                            claims_supported=["EVID_ACTIVE"],
                            error=f"HTTP {resp.status_code}",
                        )
                    )
            except Exception as exc:
                receipts.append(
                    build_receipt(
                        source_type=r_source,
                        target=cleaned,
                        source_url=doh_url,
                        ok=False,
                        raw_payload="",
                        claims_supported=["EVID_ACTIVE"],
                        error=str(exc),
                    )
                )

        if not data["a_records"] and data["doh_rcode"] != 3:
            try:
                infos = socket.getaddrinfo(cleaned, None, socket.AF_INET)
                ips = [item[4][0] for item in infos if item[4]]
                data["a_records"] = list(dict.fromkeys(ips))
            except Exception:
                pass

        rdap_data, rdap_receipts = query_rdap_domain(cleaned, timeout=timeout)
        receipts.extend(rdap_receipts)

        for field in (
            "registrar",
            "registrar_iana_id",
            "registrar_url",
            "abuse_email",
            "abuse_phone",
            "created_date",
            "updated_date",
            "expiration_date",
            "domain_status",
            "dnssec",
            "rdap_source_url",
            "registrar_rdap_url",
            "lookup_method",
        ):
            data[field] = rdap_data[field]

        if not data["ns_records"] and rdap_data.get("rdap_nameservers"):
            data["ns_records"] = list(rdap_data["rdap_nameservers"])

        if not data["registrar"] or not data["abuse_email"]:
            whois_data, whois_receipt = query_whois_passive(cleaned, timeout=min(timeout, 6))
            receipts.append(whois_receipt)
            if whois_receipt.get("ok"):
                for field in (
                    "registrar",
                    "registrar_iana_id",
                    "registrar_url",
                    "abuse_email",
                    "abuse_phone",
                    "created_date",
                    "updated_date",
                    "expiration_date",
                ):
                    if not data[field] and whois_data.get(field):
                        data[field] = whois_data[field]
                if not data["domain_status"] and whois_data.get("domain_status"):
                    data["domain_status"] = list(whois_data["domain_status"])
                if not data["dnssec"] and whois_data.get("dnssec"):
                    data["dnssec"] = True
                if not data["ns_records"] and whois_data.get("nameservers"):
                    data["ns_records"] = list(whois_data["nameservers"])
                data["lookup_method"] = (
                    f"{data['lookup_method']}+whois_port43"
                    if data["lookup_method"]
                    else "whois_port43"
                )

    if data["a_records"]:
        first_ip = data["a_records"][0]
        ipinfo_url = f"https://ipinfo.io/{first_ip}/json"
        try:
            ip_resp = requests.get(ipinfo_url, headers=DEFAULT_HEADERS, timeout=timeout)
            if ip_resp.ok:
                ij = ip_resp.json()
                org = str(ij.get("org") or "").strip()
                if org:
                    parts = org.split(" ", 1)
                    data["asn"] = parts[0] if parts[0].startswith("AS") else org
                    data["hosting_org"] = parts[1] if len(parts) > 1 else org
                receipts.append(
                    build_receipt(
                        source_type="ipinfo",
                        target=first_ip,
                        source_url=ip_resp.url or ipinfo_url,
                        ok=True,
                        raw_payload=ij,
                        http_status=ip_resp.status_code,
                        claims_supported=["EVID_ACTIVE", "EVID_FINGERPRINT"],
                    )
                )
            else:
                receipts.append(
                    build_receipt(
                        source_type="ipinfo",
                        target=first_ip,
                        source_url=ipinfo_url,
                        ok=False,
                        raw_payload=ip_resp.text,
                        http_status=ip_resp.status_code,
                        claims_supported=["EVID_ACTIVE"],
                        error=f"HTTP {ip_resp.status_code}",
                    )
                )
        except Exception as exc:
            receipts.append(
                build_receipt(
                    source_type="ipinfo",
                    target=first_ip,
                    source_url=ipinfo_url,
                    ok=False,
                    raw_payload="",
                    claims_supported=["EVID_ACTIVE"],
                    error=str(exc),
                )
            )

        ip_abuse_email, ip_rdap_receipt = query_ip_rdap_abuse(first_ip, timeout=min(timeout, 6))
        data["ip_abuse_email"] = ip_abuse_email
        receipts.append(ip_rdap_receipt)

    data["registrar_abuse_portal"] = match_registrar_abuse_portal(
        data["registrar"], data["registrar_iana_id"]
    )
    data["takedown_signals"] = analyze_takedown_signals(
        data["a_records"], data["domain_status"], data["doh_rcode"]
    )

    lines = [
        f"$ dig +short A {cleaned}",
        *(data["a_records"] or ["(tidak terdeteksi)"]),
        f"$ dig +short NS {cleaned}",
        *(data["ns_records"] or ["(tidak terdeteksi)"]),
        f"$ whois {cleaned} | grep -Ei 'registrar|iana|abuse|status|created|updated|expiry|dnssec'",
        f"Registrar: {data['registrar'] or '-'}",
        f"Registrar IANA ID: {data['registrar_iana_id'] or '-'}",
        f"Abuse Email: {data['abuse_email'] or '-'}",
        f"Abuse Phone: {data['abuse_phone'] or '-'}",
        f"Domain Status: {', '.join(data['domain_status']) or '-'}",
        f"Creation Date: {data['created_date'] or '-'}",
        f"Updated Date: {data['updated_date'] or '-'}",
        f"Expiry Date: {data['expiration_date'] or '-'}",
        f"DNSSEC: {'signedDelegation' if data['dnssec'] else 'unsigned'}",
        f"Lookup Method: {data['lookup_method'] or '-'}",
    ]
    data["dns_block"] = "\n".join(lines)
    return data


def export_receipts_bundle(result: dict[str, Any], out_dir: str) -> dict[str, str]:
    """Export evidence_receipts.json and registrar_dossier_snippet.md into out_dir."""
    os.makedirs(out_dir, exist_ok=True)
    receipts_path = os.path.join(out_dir, "evidence_receipts.json")
    snippet_path = os.path.join(out_dir, "registrar_dossier_snippet.md")

    receipts = result.get("evidence_receipts") or []
    bundle_payload = {
        "domain": result.get("domain", ""),
        "collected_at_wib": result.get("collected_at_wib", now_wib_iso()),
        "lookup_method": result.get("lookup_method", ""),
        "rdap_source_url": result.get("rdap_source_url", ""),
        "registrar_rdap_url": result.get("registrar_rdap_url", ""),
        "registrar": result.get("registrar", ""),
        "registrar_iana_id": result.get("registrar_iana_id", ""),
        "registrar_abuse_portal": result.get("registrar_abuse_portal", ""),
        "takedown_signals": result.get("takedown_signals", {}),
        "receipt_count": len(receipts),
        "evidence_receipts": receipts,
    }
    with open(receipts_path, "w", encoding="utf-8") as fh:
        json.dump(bundle_payload, fh, ensure_ascii=False, indent=2)

    tk = result.get("takedown_signals") or {}
    md_lines = [
        f"# Registrar OSINT & Evidence Receipts: `{result.get('domain', '-')}`",
        "",
        f"- **Waktu Pengambilan (WIB):** {result.get('collected_at_wib', '-')}",
        f"- **Lookup Method:** `{result.get('lookup_method') or '-'}`",
        f"- **RDAP Source:** {result.get('rdap_source_url') or '-'}",
        *(
            [f"- **Registrar RDAP (related):** {result.get('registrar_rdap_url')}"]
            if result.get("registrar_rdap_url")
            else []
        ),
        "",
        "## Ringkasan Bukti Aktif & Registrar (Dossier Hal. 3)",
        "",
        "| Field | Nilai |",
        "|---|---|",
        f"| A Records | {', '.join(result.get('a_records') or []) or '-'} |",
        f"| NS Records | {', '.join(result.get('ns_records') or []) or '-'} |",
        f"| ASN / Hosting | {result.get('asn') or '-'} / {result.get('hosting_org') or '-'} |",
        f"| Registrar | {result.get('registrar') or '-'} |",
        f"| Registrar IANA ID | {result.get('registrar_iana_id') or '-'} |",
        f"| Abuse Email (Registrar) | {result.get('abuse_email') or '-'} |",
        f"| Abuse Phone | {result.get('abuse_phone') or '-'} |",
        f"| Abuse Portal | {result.get('registrar_abuse_portal') or '-'} |",
        f"| IP Abuse Email | {result.get('ip_abuse_email') or '-'} |",
        f"| Domain Status (EPP) | {', '.join(result.get('domain_status') or []) or '-'} |",
        f"| Created / Updated / Expiry | {result.get('created_date') or '-'} / {result.get('updated_date') or '-'} / {result.get('expiration_date') or '-'} |",
        f"| DNSSEC | {'signedDelegation' if result.get('dnssec') else 'unsigned'} |",
        "",
        "## Status Takedown & Jalur Abuse (Dossier Hal. 8)",
        "",
        f"- **NXDOMAIN (DoH rcode 3):** {'Ya' if tk.get('nxdomain') else 'Tidak'}",
        f"- **EPP Hold (`clientHold`/`serverHold`):** {', '.join(tk.get('hold_statuses') or []) or 'Tidak'}",
        f"- **Klaim Efek Disarankan:** `{tk.get('suggested_claim') or 'Belum takedown (ACT_TICKET)'}`",
        "",
        "## Audit Trail Evidence Receipts (SHA-256)",
        "",
        "| Receipt ID | Source Type | OK | HTTP | SHA-256 (16 hex) | Klaim |",
        "|---|---|---|---|---|---|",
    ]
    for rcpt in receipts:
        claims = ", ".join(rcpt.get("claims_supported") or []) or "-"
        sha_short = str(rcpt.get("sha256") or "")[:16]
        http_code = rcpt.get("http_status") if rcpt.get("http_status") is not None else "-"
        md_lines.append(
            f"| `{rcpt.get('receipt_id', '-')}` | `{rcpt.get('source_type', '-')}` | "
            f"{'OK' if rcpt.get('ok') else 'FAIL'} | {http_code} | `{sha_short}` | {claims} |"
        )

    with open(snippet_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(md_lines) + "\n")

    return {"receipts_json": receipts_path, "dossier_snippet_md": snippet_path}


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: python registrar_osint.py <domain> [--out-dir <dir>] [--json]."""
    parser = argparse.ArgumentParser(
        description="Passive Registrar OSINT & Evidence-Backed Receipts collector (Hackathon 303)."
    )
    parser.add_argument("domain", help="Target domain or URL to inspect passively")
    parser.add_argument("--out-dir", default="", help="Optional directory to export evidence_receipts.json & snippet")
    parser.add_argument("--timeout", type=int, default=8, help="Network timeout in seconds (default: 8)")
    parser.add_argument("--json", action="store_true", help="Print full JSON result to stdout")
    args = parser.parse_args(argv)

    result = collect_registrar_intelligence(args.domain, timeout=args.timeout)
    if args.out_dir:
        exported = export_receipts_bundle(result, args.out_dir)
        result["exported_files"] = exported

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(result.get("dns_block", ""))
        if args.out_dir:
            print(f"\nExported: {result.get('exported_files')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
