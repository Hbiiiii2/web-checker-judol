"""Build Hackathon 303 claims.json, PDF dossier via Playwright Chromium, and ZIP bundle."""

from __future__ import annotations

import base64
import copy
import datetime as dt
import html as html_lib
import json
import mimetypes
import os
import re
import zipfile
from typing import Any
from urllib.parse import quote

from jinja2 import Environment, FileSystemLoader, select_autoescape

from dossier_osint import WIB_TZ, format_wib_human, now_wib, resolve_abuse_channels

MAX_POINTS_PER_CLUSTER = 20

SECTION_PAGE_MAP = {
    "cover": 1,
    "claims": 2,
    "evid_basic": 3,
    "cluster": 4,
    "payment": 5,
    "ads": 6,
    "public_deep": 7,
    "abuse": 8,
}

ITEM_CATALOG: dict[str, dict[str, Any]] = {
    "EVID_BASIC": {
        "code": "EVID_BASIC",
        "points": 1,
        "section": "evid_basic",
        "default_basis": "Domain aktif + screenshot + ringkasan",
    },
    "LINK_ALT": {
        "code": "LINK_ALT",
        "points": 2,
        "section": "cluster",
        "default_basis": "Halaman link alternatif / domain mirror terverifikasi",
    },
    "KLASTER_SIG2": {
        "code": "KLASTER_SIG2",
        "points": 2,
        "section": "cluster",
        "default_basis": "Favicon + tracker + SAN saling menguatkan",
    },
    "KLASTER_3": {
        "code": "KLASTER_3",
        "points": 3,
        "section": "cluster",
        "default_basis": "Klaster multi-domain dengan 3 kelas sinyal independen",
    },
    "PAY_BANK": {
        "code": "PAY_BANK",
        "points": 4,
        "section": "payment",
        "default_basis": "Rekening bank publik pada halaman deposit",
    },
    "PAY_QRIS": {
        "code": "PAY_QRIS",
        "points": 4,
        "section": "payment",
        "default_basis": "NMID QRIS terdaftar dari halaman deposit",
    },
    "PAY_VA": {
        "code": "PAY_VA",
        "points": 4,
        "section": "payment",
        "default_basis": "Prefix Virtual Account / gateway teridentifikasi",
    },
    "ADS_NETWORK": {
        "code": "ADS_NETWORK",
        "points": 3,
        "section": "ads",
        "default_basis": "ID AdSense / ad-network popunder terdeteksi",
    },
    "ADS_REDIRECT": {
        "code": "ADS_REDIRECT",
        "points": 3,
        "section": "ads",
        "default_basis": "Rantai pengalihan iklan terdokumentasi",
    },
    "ACT_TICKET": {
        "code": "ACT_TICKET",
        "points": 3,
        "section": "abuse",
        "default_basis": "Tiket laporan abuse terkirim beserta Ref ID",
    },
}

ITEM_ORDER = list(ITEM_CATALOG.keys())


def sanitize_submission_id(raw_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (raw_id or "").strip())
    return cleaned or f"SUB-{now_wib().strftime('%H%M%S')}"


def _derive_item_basis(code: str, dossier_data: dict[str, Any]) -> str:
    custom = (dossier_data.get("claim_bases") or {}).get(code)
    if custom:
        return str(custom)

    if code == "LINK_ALT":
        mirrors = (dossier_data.get("alt_links") or {}).get("mirror_domains") or []
        return f"Halaman link alternatif ({len(mirrors)} mirror)" if mirrors else ITEM_CATALOG[code]["default_basis"]
    if code == "KLASTER_3":
        rows = dossier_data.get("cluster_rows") or []
        return f"{len(rows)} domain, 3 kelas sinyal independen" if rows else ITEM_CATALOG[code]["default_basis"]
    if code == "PAY_BANK":
        for inst in (dossier_data.get("payments") or {}).get("instruments") or []:
            if inst.get("method") == "Bank":
                acct = inst.get("account_name") or "-"
                return f"{inst.get('detail', 'Rekening bank')} a/n {acct}"
    if code == "PAY_QRIS":
        nmid = ((dossier_data.get("payments") or {}).get("qris") or {}).get("nmid")
        if nmid:
            return f"NMID QRIS {nmid}"
    if code == "PAY_VA":
        prefix = (dossier_data.get("payments") or {}).get("va_prefix")
        if prefix:
            return f"Prefix VA {prefix} (gateway teridentifikasi)"
    if code == "ADS_NETWORK":
        adsense = (dossier_data.get("trackers") or {}).get("google_adsense") or []
        ad_nets = (dossier_data.get("trackers") or {}).get("ad_networks") or []
        if adsense:
            return f"AdSense {adsense[0]}"
        if ad_nets:
            return f"Ad-network {', '.join(ad_nets[:2])}"
    if code == "ADS_REDIRECT":
        hops = (dossier_data.get("http") or {}).get("redirect_hops") or []
        if hops:
            return f"Rantai pengalihan {len(hops)} hop terdokumentasi"
    if code == "ACT_TICKET":
        ref_id = _first_abuse_ref_id(dossier_data)
        if ref_id:
            return f"Tiket abuse {ref_id}"
    return ITEM_CATALOG[code]["default_basis"]


def _first_abuse_ref_id(dossier_data: dict[str, Any]) -> str:
    for ticket in dossier_data.get("abuse_tickets") or []:
        ref = str(ticket.get("ref_id") or "").strip()
        if ref:
            return ref
    return ""


def compute_claims_and_scores(
    dossier_data: dict[str, Any],
    page_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compute item table rows, 20-point cluster cap, and exact claims.json structure."""
    effective_map = page_map or SECTION_PAGE_MAP
    selected_raw = dossier_data.get("selected_claims") or []
    selected_set = {str(code).strip() for code in selected_raw if str(code).strip() in ITEM_CATALOG}

    ordered_selected = [code for code in ITEM_ORDER if code in selected_set]
    claim_rows: list[dict[str, Any]] = []
    claims_json_entries: list[dict[str, Any]] = []

    raw_total = 0
    for code in ordered_selected:
        meta = ITEM_CATALOG[code]
        page_num = int(effective_map.get(meta["section"], 1))
        points = int(meta["points"])
        raw_total += points

        claim_rows.append(
            {
                "item_code": code,
                "basis": _derive_item_basis(code, dossier_data),
                "points": points,
                "evidence_page": page_num,
            }
        )

        entry: dict[str, Any] = {"item_code": code, "evidence_page": page_num}
        if code == "ACT_TICKET":
            ref_id = _first_abuse_ref_id(dossier_data)
            if ref_id:
                entry["ref_id"] = ref_id
        claims_json_entries.append(entry)

    capped_total = min(raw_total, MAX_POINTS_PER_CLUSTER)

    seed_domain = str(dossier_data.get("seed_domain") or "").strip()
    cluster_domains = [
        str(row.get("domain") or "").strip()
        for row in (dossier_data.get("cluster_rows") or [])
        if str(row.get("domain") or "").strip() and str(row.get("domain") or "").strip() != seed_domain
    ]
    # Keep up to 5 representative cluster members in claims.json as in Hackathon 303 spec
    cluster_claim = cluster_domains[:5]

    claims_json = {
        "submission_id": sanitize_submission_id(dossier_data.get("submission_id", "")),
        "team": str(dossier_data.get("team") or "Garuda Null").strip(),
        "seed_domain": seed_domain,
        "category_claim": str(dossier_data.get("category_claim") or "judol").strip(),
        "found_at": str(dossier_data.get("found_at_iso") or now_wib().isoformat(timespec="seconds")),
        "claims": claims_json_entries,
        "cluster_claim": cluster_claim,
        "tools_used": list(dossier_data.get("tools_used") or ["curl/requests", "dns.google", "crt.sh", "urlscan.io", "playwright"]),
        "ai_used": list(dossier_data.get("ai_used") or ["Jagantara.AI ML Classifier"]),
        "contact": str(dossier_data.get("contact") or "ketua@example.com").strip(),
    }

    return {
        "claim_rows": claim_rows,
        "raw_total": raw_total,
        "capped_total": capped_total,
        "max_cap": MAX_POINTS_PER_CLUSTER,
        "is_capped": raw_total > MAX_POINTS_PER_CLUSTER,
        "claims_json": claims_json,
        "claims_json_pretty": json.dumps(claims_json, indent=2, ensure_ascii=False),
    }


def image_file_to_data_uri(path: str) -> str:
    """Convert a local image file into a base64 data URI for reliable Chromium PDF rendering."""
    if not path:
        return ""
    resolved = path
    if not os.path.isabs(resolved):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        candidate_static = os.path.join(base_dir, "static", resolved.lstrip("/\\"))
        if os.path.exists(candidate_static):
            resolved = candidate_static
        else:
            resolved = os.path.join(base_dir, resolved)
    if not os.path.isfile(resolved):
        return ""
    mime, _ = mimetypes.guess_type(resolved)
    mime = mime or "image/png"
    with open(resolved, "rb") as f:
        encoded = base64.b64encode(f.read()).decode("ascii")
    return f"data:{mime};base64,{encoded}"


def _prepare_render_context(dossier_data: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    ctx = copy.deepcopy(dossier_data)
    ctx["submission_id"] = sanitize_submission_id(ctx.get("submission_id", ""))
    if not ctx.get("submitted_at_iso"):
        sub_dt = now_wib()
        ctx["submitted_at_iso"] = sub_dt.isoformat(timespec="seconds")
        ctx["submitted_at_human"] = format_wib_human(sub_dt)
    if not ctx.get("found_at_human"):
        ctx["found_at_human"] = ctx.get("submitted_at_human") or format_wib_human()

    # Ensure screenshots carry data_uri for embedded rendering
    screenshots = ctx.get("screenshots") or {}
    for slot, meta in screenshots.items():
        if isinstance(meta, dict):
            path = meta.get("path") or ""
            if path and not meta.get("data_uri"):
                meta["data_uri"] = image_file_to_data_uri(path)

    computed = compute_claims_and_scores(ctx, page_map=SECTION_PAGE_MAP)
    ctx["computed"] = computed
    ctx["page_map"] = SECTION_PAGE_MAP
    return ctx, computed


def render_dossier_html(
    dossier_data: dict[str, Any],
    template_env: Environment | None = None,
) -> tuple[str, dict[str, Any]]:
    """Render templates/dossier_pdf.html and return (html_string, computed_scores_and_claims)."""
    if template_env is None:
        templates_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
        template_env = Environment(
            loader=FileSystemLoader(templates_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )
    ctx, computed = _prepare_render_context(dossier_data)
    template = template_env.get_template("dossier_pdf.html")
    rendered_html = template.render(d=ctx, c=computed)
    return rendered_html, computed


def count_pdf_pages(pdf_bytes: bytes) -> int:
    """Count pages in a generated PDF byte buffer."""
    matches = re.findall(rb"/Type\s*/Page\b(?!s)", pdf_bytes)
    return len(matches)


def build_dossier_artifacts(
    dossier_data: dict[str, Any],
    output_root: str,
    template_env: Environment | None = None,
) -> dict[str, Any]:
    """Generate PDF dossier, claims.json, dossier_data.json, and ZIP bundle."""
    from playwright.sync_api import sync_playwright

    sub_id = sanitize_submission_id(dossier_data.get("submission_id", ""))
    dossier_data = copy.deepcopy(dossier_data)
    dossier_data["submission_id"] = sub_id

    sub_dt = now_wib()
    if not dossier_data.get("submitted_at_iso"):
        dossier_data["submitted_at_iso"] = sub_dt.isoformat(timespec="seconds")
        dossier_data["submitted_at_human"] = format_wib_human(sub_dt)

    rendered_html, computed = render_dossier_html(dossier_data, template_env=template_env)

    out_dir = os.path.join(output_root, sub_id)
    os.makedirs(out_dir, exist_ok=True)

    pdf_filename = f"dossier_{sub_id}.pdf"
    pdf_path = os.path.join(out_dir, pdf_filename)
    claims_path = os.path.join(out_dir, "claims.json")
    data_path = os.path.join(out_dir, "dossier_data.json")
    drafts_filename = "abuse_drafts.txt"
    drafts_path = os.path.join(out_dir, drafts_filename)
    zip_filename = f"bundle_{sub_id}.zip"
    zip_path = os.path.join(out_dir, zip_filename)

    seed_escaped = html_lib.escape(str(dossier_data.get("seed_domain") or "-"))
    team_escaped = html_lib.escape(str(dossier_data.get("team") or "Tim"))
    sub_escaped = html_lib.escape(sub_id)

    header_template = f"""
    <div style="width:100%;font-family:Georgia,serif;font-size:8.5px;color:#334155;
                padding:0 16mm;display:flex;justify-content:space-between;align-items:center;
                border-bottom:0.5px solid #94a3b8;padding-bottom:3px;">
      <span>{sub_escaped} | {seed_escaped}</span>
      <span>Tim {team_escaped}</span>
    </div>
    """
    footer_template = """
    <div style="width:100%;font-family:Georgia,serif;font-size:8.5px;color:#475569;
                padding:0 16mm;display:flex;justify-content:space-between;align-items:center;
                border-top:0.5px solid #cbd5e1;padding-top:3px;">
      <span>Hackathon 303 | IMPHNEN | IMPHNEN 2026</span>
      <span>Halaman <span class="pageNumber"></span> / <span class="totalPages"></span></span>
    </div>
    """

    with sync_playwright() as p:
        browser = p.chromium.launch(
            headless=True,
            args=["--disable-gpu", "--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            page = browser.new_page()
            page.set_content(rendered_html, wait_until="load")
            pdf_bytes = page.pdf(
                format="A4",
                print_background=True,
                display_header_footer=True,
                header_template=header_template,
                footer_template=footer_template,
                margin={
                    "top": "18mm",
                    "bottom": "16mm",
                    "left": "15mm",
                    "right": "15mm",
                },
            )
        finally:
            browser.close()

    actual_pages = count_pdf_pages(pdf_bytes)

    with open(pdf_path, "wb") as f:
        f.write(pdf_bytes)

    with open(claims_path, "w", encoding="utf-8") as f:
        json.dump(computed["claims_json"], f, indent=2, ensure_ascii=False)

    with open(data_path, "w", encoding="utf-8") as f:
        json.dump(dossier_data, f, indent=2, ensure_ascii=False)

    drafts = generate_abuse_report_drafts(dossier_data)
    draft_blocks = []
    for dr in drafts:
        draft_blocks.append(
            f"=== {dr['channel_name']} ({dr['target']}) [{dr['language'].upper()}] ===\n"
            f"To: {dr['to_email'] or '-'}\n"
            f"Portal: {dr['portal_url'] or '-'}\n"
            f"Subject: {dr['subject']}\n\n"
            f"{dr['body']}\n"
        )
    with open(drafts_path, "w", encoding="utf-8") as f:
        f.write("\n".join(draft_blocks))

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(pdf_path, arcname=pdf_filename)
        zf.write(claims_path, arcname="claims.json")
        zf.write(drafts_path, arcname=drafts_filename)

    return {
        "ok": True,
        "submission_id": sub_id,
        "output_dir": out_dir,
        "pdf_filename": pdf_filename,
        "pdf_path": pdf_path,
        "claims_filename": "claims.json",
        "claims_path": claims_path,
        "drafts_filename": drafts_filename,
        "drafts_path": drafts_path,
        "zip_filename": zip_filename,
        "zip_path": zip_path,
        "page_count": actual_pages,
        "claims_json": computed["claims_json"],
        "raw_total": computed["raw_total"],
        "capped_total": computed["capped_total"],
        "is_capped": computed["is_capped"],
    }


def _build_mailto_url(to_email: str, subject: str, body: str) -> str:
    if not to_email:
        return ""
    # Cap mailto body safely for desktop/web mail clients while preserving full copy in UI
    short_body = body if len(body) <= 1500 else body[:1470] + "\n\n[Truncated - copy full report from UI]"
    return f"mailto:{quote(to_email)}?subject={quote(subject)}&body={quote(short_body)}"


def generate_abuse_report_drafts(dossier_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Generate evidence-backed EN/ID abuse report drafts and mailto URLs for all resolved channels."""
    seed_domain = str(dossier_data.get("seed_domain") or "-").strip()
    target_url = str(dossier_data.get("target_url") or f"https://{seed_domain}/").strip()
    team = str(dossier_data.get("team") or "Garuda Null").strip()
    contact = str(dossier_data.get("contact") or "ketua@example.com").strip()
    sub_id = sanitize_submission_id(dossier_data.get("submission_id", ""))
    found_iso = str(dossier_data.get("found_at_iso") or now_wib().isoformat(timespec="seconds"))

    http = dossier_data.get("http") or {}
    dns = dossier_data.get("dns") or {}
    urlscan = dossier_data.get("urlscan") or {}
    payments = dossier_data.get("payments") or {}
    gambling = dossier_data.get("gambling_elements") or {}
    alt_links = dossier_data.get("alt_links") or {}

    ips = ", ".join(dns.get("a_records") or []) or "-"
    asn = str(dns.get("asn") or "-")
    hosting_org = str(dns.get("hosting_org") or "-")
    http_status = http.get("status_code") or 200
    permalink = str(urlscan.get("permalink") or "-")
    mirrors = [str(m) for m in (alt_links.get("mirror_domains") or []) if m][:8]
    mirror_line = ", ".join(mirrors) if mirrors else "-"
    promo_kws = ", ".join((gambling.get("promo_keywords") or [])[:6]) or "-"

    pay_lines = []
    for inst in (payments.get("instruments") or []):
        pay_lines.append(
            f"- {inst.get('method', '-')}: {inst.get('detail', '-')} (a/n {inst.get('account_name', '-')})"
        )
    qris_nmid = (payments.get("qris") or {}).get("nmid")
    if qris_nmid and not any(qris_nmid in ln for ln in pay_lines):
        pay_lines.append(f"- QRIS NMID: {qris_nmid}")
    va_prefix = payments.get("va_prefix")
    if va_prefix:
        pay_lines.append(f"- Virtual Account Prefix: {va_prefix} ({payments.get('va_gateway_note') or 'SEMI'})")
    pay_block = "\n".join(pay_lines) if pay_lines else "- (Tidak ada instrumen pembayaran publik)"

    channels = dossier_data.get("abuse_channels") or resolve_abuse_channels(seed_domain, dns, payments)
    drafts: list[dict[str, Any]] = []

    for ch in channels:
        cid = ch.get("channel_id", "")
        lang = ch.get("language", "en")
        to_email = str(ch.get("to_email") or "").strip()
        portal_url = str(ch.get("portal_url") or "").strip()

        if lang == "id":
            if cid == "ojk_rekening":
                subject = f"[Laporan Rekening/QRIS Judi Online] {seed_domain} ({sub_id})"
                body = (
                    "Yth. Tim Pengaduan OJK / Satgas Pemberantasan Judi Online,\n\n"
                    f"Berikut laporan indikasi instrumen pembayaran yang dipublikasikan secara terbuka pada situs judi daring ilegal {seed_domain}:\n"
                    f"- Domain Utama: {seed_domain}\n"
                    f"- URL Target: {target_url}\n"
                    f"- Waktu Observasi (WIB): {found_iso}\n"
                    f"- Domain Mirror Terkait: {mirror_line}\n\n"
                    f"Instrumen Pembayaran Publik Terobservasi:\n{pay_block}\n\n"
                    f"Ringkasan Temuan:\n{dossier_data.get('summary') or '-'}\n\n"
                    f"Mohon tindak lanjut pemblokiran/penelusuran sesuai ketentuan yang berlaku.\n"
                    f"Pelapor: Tim {team} ({contact}) | Ref: {sub_id}"
                )
            else:
                subject = f"[Aduan Konten Judi Online] {seed_domain} ({sub_id})"
                body = (
                    "Yth. Tim Aduan Konten Kementerian Komunikasi dan Digital (Komdigi),\n\n"
                    f"Kami melaporkan situs yang memuat konten perjudian daring ilegal (slot/kasino/togel):\n"
                    f"- Domain Utama: {seed_domain}\n"
                    f"- URL Target: {target_url}\n"
                    f"- Status HTTP & IP: HTTP {http_status} | IP {ips} ({asn} / {hosting_org})\n"
                    f"- Waktu Temuan (WIB): {found_iso}\n"
                    f"- Indikator Konten: {promo_kws}\n"
                    f"- Domain Mirror / Klaster: {mirror_line}\n"
                    f"- Arsip Publik (urlscan.io): {permalink}\n\n"
                    f"Instrumen Pembayaran Publik:\n{pay_block}\n\n"
                    f"Ringkasan:\n{dossier_data.get('summary') or '-'}\n\n"
                    f"Mohon pemutusan akses (blokir) terhadap domain tersebut.\n"
                    f"Hormat kami,\nTim {team} ({contact}) | Submission: {sub_id}"
                )
        else:
            subject = f"Abuse Report: Illegal Online Gambling Site ({seed_domain}) [Ref: {sub_id}]"
            body = (
                f"Hello {ch.get('target') or 'Trust & Safety Team'},\n\n"
                f"We are reporting an active illegal online gambling website operating via {seed_domain} "
                f"(violating Indonesian law and standard acceptable-use policies against illegal gambling).\n\n"
                "Observed Technical Evidence:\n"
                f"- Seed Domain: {seed_domain}\n"
                f"- Target URL: {target_url}\n"
                f"- Observed At (WIB): {found_iso}\n"
                f"- HTTP Status: {http_status}\n"
                f"- Resolved IP(s): {ips}\n"
                f"- ASN / Hosting: {asn} ({hosting_org})\n"
                f"- Related Mirror Domains: {mirror_line}\n"
                f"- Public Archive (urlscan.io): {permalink}\n"
                f"- Gambling Indicators: {promo_kws}\n\n"
                "Please investigate and suspend the domain/service in accordance with your abuse policy.\n\n"
                f"Regards,\nTim {team}\nContact: {contact}\nSubmission ID: {sub_id}"
            )

        drafts.append(
            {
                "channel_id": cid,
                "channel_name": ch.get("channel_name", cid),
                "target": ch.get("target", "-"),
                "language": lang,
                "to_email": to_email,
                "portal_url": portal_url,
                "recommended": bool(ch.get("recommended", True)),
                "subject": subject,
                "body": body,
                "mailto_url": _build_mailto_url(to_email, subject, body),
            }
        )

    return drafts


def validate_dossier_preflight(dossier_data: dict[str, Any]) -> dict[str, Any]:
    """Run pre-flight audit checks before exporting PDF + claims.json."""
    errors: list[str] = []
    warnings: list[str] = []
    checks: list[dict[str, str]] = []

    seed_domain = str(dossier_data.get("seed_domain") or "").strip()
    sub_id = str(dossier_data.get("submission_id") or "").strip()
    team = str(dossier_data.get("team") or "").strip()
    contact = str(dossier_data.get("contact") or "").strip()
    selected = [str(c).strip() for c in (dossier_data.get("selected_claims") or []) if str(c).strip() in ITEM_CATALOG]

    def add_check(name: str, status: str, message: str) -> None:
        checks.append({"name": name, "status": status, "message": message})
        if status == "error":
            errors.append(message)
        elif status == "warning":
            warnings.append(message)

    add_check(
        "Seed Domain",
        "ok" if seed_domain else "error",
        f"Seed domain terisi ({seed_domain})." if seed_domain else "Seed domain wajib diisi.",
    )
    add_check(
        "Identitas Submission & Tim",
        "ok" if (sub_id and team and "@" in contact) else "error",
        "Submission ID, nama tim, dan email kontak valid."
        if (sub_id and team and "@" in contact)
        else "Submission ID, nama tim, dan email kontak (@) wajib lengkap.",
    )
    add_check(
        "Item Klaim",
        "ok" if selected else "error",
        f"{len(selected)} item klaim dipilih." if selected else "Pilih minimal 1 item klaim.",
    )

    summary = str(dossier_data.get("summary") or "").strip()
    add_check(
        "Ringkasan Temuan",
        "ok" if len(summary) >= 20 else "warning",
        "Ringkasan temuan cukup informatif." if len(summary) >= 20 else "Ringkasan temuan terlalu singkat (< 20 karakter).",
    )

    if "ACT_TICKET" in selected:
        has_ref = bool(_first_abuse_ref_id(dossier_data))
        add_check(
            "Ref ID Tiket Abuse (ACT_TICKET)",
            "ok" if has_ref else "warning",
            "Ref ID tiket abuse sudah tercatat." if has_ref else "ACT_TICKET dipilih tetapi belum ada Ref ID pada tabel tiket abuse.",
        )

    payments = dossier_data.get("payments") or {}
    if "PAY_QRIS" in selected:
        nmid = str((payments.get("qris") or {}).get("nmid") or "").strip()
        add_check(
            "NMID QRIS (PAY_QRIS)",
            "ok" if nmid else "warning",
            f"NMID QRIS terisi ({nmid})." if nmid else "PAY_QRIS dipilih tetapi NMID QRIS masih kosong.",
        )

    if "PAY_VA" in selected:
        va_prefix = str(payments.get("va_prefix") or "").strip()
        add_check(
            "Prefix VA (PAY_VA)",
            "ok" if va_prefix else "warning",
            f"Prefix VA terisi ({va_prefix})." if va_prefix else "PAY_VA dipilih tetapi Prefix VA masih kosong.",
        )

    found_iso = str(dossier_data.get("found_at_iso") or "").strip()
    sub_iso = str(dossier_data.get("submitted_at_iso") or "").strip()
    if found_iso and sub_iso:
        try:
            if dt.datetime.fromisoformat(sub_iso) < dt.datetime.fromisoformat(found_iso):
                add_check(
                    "Konsistensi Waktu WIB",
                    "warning",
                    "Waktu submit lebih awal dari waktu temuan.",
                )
            else:
                add_check("Konsistensi Waktu WIB", "ok", "Timestamp temuan & submit konsisten.")
        except Exception:
            pass

    shots = dossier_data.get("screenshots") or {}
    shot_count = sum(
        1
        for meta in shots.values()
        if isinstance(meta, dict) and (meta.get("path") or meta.get("data_uri"))
    )
    add_check(
        "Lampiran Screenshot",
        "ok" if shot_count >= 1 else "warning",
        f"{shot_count} screenshot bukti terlampir." if shot_count >= 1 else "Belum ada screenshot bukti terlampir (minimal 1 disarankan).",
    )

    return {
        "ready": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "checks": checks,
    }


def list_saved_dossiers(output_root: str) -> list[dict[str, Any]]:
    """List saved dossiers sorted newest first."""
    if not output_root or not os.path.isdir(output_root):
        return []

    records: list[tuple[float, dict[str, Any]]] = []
    for entry in os.listdir(output_root):
        if not re.fullmatch(r"[A-Za-z0-9_-]+", entry):
            continue
        subdir = os.path.join(output_root, entry)
        data_file = os.path.join(subdir, "dossier_data.json")
        if not os.path.isfile(data_file):
            continue
        try:
            with open(data_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            computed = compute_claims_and_scores(data)
            pdf_name = f"dossier_{entry}.pdf"
            zip_name = f"bundle_{entry}.zip"
            mtime = os.path.getmtime(data_file)
            records.append(
                (
                    mtime,
                    {
                        "submission_id": entry,
                        "seed_domain": data.get("seed_domain") or "-",
                        "team": data.get("team") or "-",
                        "submitted_at_human": data.get("submitted_at_human") or "-",
                        "capped_total": computed["capped_total"],
                        "raw_total": computed["raw_total"],
                        "has_pdf": os.path.isfile(os.path.join(subdir, pdf_name)),
                        "has_zip": os.path.isfile(os.path.join(subdir, zip_name)),
                        "pdf_filename": pdf_name,
                        "zip_filename": zip_name,
                    },
                )
            )
        except Exception:
            continue

    records.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in records]


def load_saved_dossier(output_root: str, submission_id: str) -> dict[str, Any] | None:
    """Safely load a saved dossier_data.json by validated submission_id."""
    if not output_root or not submission_id or not re.fullmatch(r"[A-Za-z0-9_-]+", submission_id):
        return None
    base_dir = os.path.realpath(output_root)
    target_dir = os.path.realpath(os.path.join(base_dir, submission_id))
    data_file = os.path.realpath(os.path.join(target_dir, "dossier_data.json"))
    if not target_dir.startswith(base_dir + os.sep) or not data_file.startswith(target_dir + os.sep):
        return None
    if not os.path.isfile(data_file):
        return None
    try:
        with open(data_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None
