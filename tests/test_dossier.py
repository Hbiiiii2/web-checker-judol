import io
import json
import os
import shutil
import tempfile
import unittest
import zipfile

from bs4 import BeautifulSoup
from PIL import Image

from app import app
from dossier_builder import (
    ITEM_CATALOG,
    SECTION_PAGE_MAP,
    build_dossier_artifacts,
    compute_claims_and_scores,
    generate_abuse_report_drafts,
    list_saved_dossiers,
    load_saved_dossier,
    validate_dossier_preflight,
)
from dossier_osint import (
    _parse_payment_text,
    compute_shodan_favicon_hash,
    extract_gambling_elements,
    extract_legal_claims,
    extract_trackers_and_ads,
    murmurhash3_x86_32,
    parse_qris_emvco,
    resolve_abuse_channels,
)


def _sample_dossier_payload() -> dict:
    return {
        "submission_id": "SUB-TEST01",
        "team": "Garuda Null",
        "members": 3,
        "contact": "ketua@example.com",
        "seed_domain": "contoh-slot123.xyz",
        "target_url": "https://contoh-slot123.xyz/",
        "category_claim": "judol",
        "category_label": "Judi daring",
        "found_at_iso": "2026-12-05T14:20:00+07:00",
        "found_at_human": "5 Desember 2026, 14:20 WIB",
        "submitted_at_iso": "2026-12-05T15:02:00+07:00",
        "submitted_at_human": "5 Desember 2026, 15:02 WIB",
        "cluster_id": "CL-00441",
        "data_classification": "Publik (tanpa data pribadi di luar tampilan publik situs)",
        "summary": "Situs contoh-slot123.xyz menjalankan slot, kasino, dan togel dengan deposit QRIS dan VA.",
        "selected_claims": list(ITEM_CATALOG.keys()),
        "http": {
            "curl_block": "$ curl -sSI https://contoh-slot123.xyz/\nHTTP/2 200\nserver: cloudflare",
            "redirect_hops": [
                {"hop": 1, "status_code": 302, "url": "https://l.facebook.com/l.php?u=https://go.link/abc", "clickid": ""},
                {"hop": 2, "status_code": 302, "url": "https://go.link/abc?clickid=7f31c8", "clickid": "7f31c8"},
                {"hop": 3, "status_code": 200, "url": "https://contoh-slot123.xyz/?clickid=7f31c8", "clickid": "7f31c8"},
            ],
        },
        "dns": {
            "a_records": ["104.21.44.18", "172.67.152.203"],
            "ns_records": ["dana.ns.cloudflare.com", "west.ns.cloudflare.com"],
            "asn": "AS13335",
            "hosting_org": "Cloudflare, Inc.",
            "registrar": "Namecheap, Inc.",
            "abuse_email": "abuse@namecheap.com",
            "dns_block": "$ dig +short A contoh-slot123.xyz\n104.21.44.18",
        },
        "crtsh": {
            "san_domains": ["*.contoh-slot123.xyz", "slot123-login.com", "hoki123-slot.com"],
            "issued_at": "2026-09-14",
        },
        "urlscan": {"permalink": "https://urlscan.io/result/8f3c21a4-be0d-2f11/"},
        "favicon": {"mmh3_hash": -1288473911},
        "gambling_elements": {
            "promo_keywords": ["slot gacor", "bonus new member"],
            "rtp_url": "https://contoh-slot123.xyz/rtp",
            "providers": ["Pragmatic", "PG Soft", "Habanero"],
            "deposit_url": "https://contoh-slot123.xyz/deposit",
            "withdraw_url": "https://contoh-slot123.xyz/withdraw",
            "togel_markets": ["Singapore", "Hongkong", "Sydney"],
            "min_transaction_samples": "Rp10.000, Rp50.000",
            "live_chat_widgets": ["Tawk.to Live Chat"],
        },
        "trackers": {
            "google_analytics": ["G-7XK9QW2LMP"],
            "google_tag_manager": ["GTM-5TQ8ZRD"],
            "google_adsense": ["ca-pub-4192837561029384"],
            "meta_pixel": ["112233445566778"],
            "ad_networks": ["adsterra.com"],
            "affiliate_params": ["ref", "clickid"],
        },
        "alt_links": {
            "alt_page_url": "https://contoh-slot123.xyz/link-alternatif",
            "mirror_domains": ["slot123-login.com", "slot123-rtp.net", "hoki123-slot.com"],
            "apk_links": ["https://contoh-slot123.xyz/app.apk"],
            "play_store_packages": ["com.slot123.app"],
        },
        "cluster_rows": [
            {"domain": "contoh-slot123.xyz", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signals": "konten, sertifikat, infra"},
            {"domain": "slot123-login.com", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signals": "konten, sertifikat"},
            {"domain": "slot123-rtp.net", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signals": "konten, infra"},
            {"domain": "hoki123-slot.com", "favicon_mmh3": "-1288473911", "tracker_id": "G-7XK9QW2LMP", "signals": "konten, sertifikat"},
        ],
        "payments": {
            "deposit_page_url": "https://contoh-slot123.xyz/deposit",
            "instruments": [
                {"method": "Bank", "detail": "BCA 7390118842", "account_name": "PT Sinar Kemenangan Digital", "note": "Rekening utama"},
                {"method": "E-wallet", "detail": "DANA 0812-8899-1122", "account_name": "SLOT123", "note": "Nomor bisnis"},
                {"method": "QRIS", "detail": "NMID ID2024339812001", "account_name": "PT Sinar Kemenangan Digital", "note": "QR terbuka"},
                {"method": "VA", "detail": "3901 0812 8899 1122", "account_name": "PT Sinar Kemenangan Digital", "note": "Prefix 3901"},
            ],
            "qris": {"nmid": "ID2024339812001", "merchant_name": "PT Sinar Kemenangan Digital"},
            "va_prefix": "3901",
            "va_gateway_note": "BCA Virtual Account Gateway (SEMI)",
            "currency": "IDR",
        },
        "legal_claims": {
            "license_claim": "PAGCOR",
            "badges": ["18+", "Certified RNG"],
            "tos_url": "/terms",
            "discrepancy_note": "Klaim PAGCOR tanpa nomor lisensi.",
        },
        "sitemap": {
            "sitemap_status": 200,
            "sitemap_url_count": 412,
            "sample_urls": ["https://contoh-slot123.xyz/promosi", "https://contoh-slot123.xyz/rtp"],
            "robots_preview": "User-agent: *\nAllow: /",
        },
        "abuse_tickets": [
            {"channel": "Abuse hosting", "target": "IDCloudHost", "ref_id": "HS-2291-XYZ", "status": "Terkirim 5 Des 16:02 WIB"},
            {"channel": "Abuse registrar", "target": "Namecheap", "ref_id": "NC-77120", "status": "Terkirim 5 Des 16:10 WIB"},
            {"channel": "Komdigi / Aduan Konten", "target": "Kementerian Komdigi RI", "ref_id": "KMD-2026-001", "status": "Terkirim 5 Des 16:15 WIB"},
        ],
        "baseline": {
            "safe_browsing": "Belum ditandai saat submit.",
            "google_index": "site:contoh-slot123.xyz mengembalikan 3 hasil.",
            "dns_status": "Aktif, A record merespons.",
            "play_store": "com.slot123.app aktif.",
        },
        "screenshots": {
            "main": {"path": "", "caption": "Screenshot 01 | halaman utama"},
            "alt": {"path": "", "caption": "Screenshot 02 | halaman /link-alternatif"},
            "deposit": {"path": "", "caption": "Screenshot 03 | halaman /deposit"},
            "ads": {"path": "", "caption": "Screenshot 04 | Network DevTools"},
            "abuse": {"path": "", "caption": "Screenshot 05 | tiket abuse"},
        },
        "tools_used": ["curl", "crt.sh", "urlscan.io", "playwright"],
        "ai_used": ["Jagantara.AI ML Classifier"],
    }


class TestDossierSystem(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp(prefix="dossier_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_murmurhash3_and_favicon_hash(self):
        self.assertEqual(murmurhash3_x86_32(b"", 0), 0)
        self.assertEqual(murmurhash3_x86_32(b"hello", 0), 613153351)
        self.assertEqual(murmurhash3_x86_32(b"hello world", 0), 1586663183)
        fav_hash = compute_shodan_favicon_hash(b"dummy-ico-bytes")
        self.assertIsInstance(fav_hash, int)
        self.assertGreaterEqual(fav_hash, -2147483648)
        self.assertLessEqual(fav_hash, 2147483647)

    def test_parse_qris_emvco(self):
        # Construct valid TLV sub-tag for tag 26 containing NMID, plus tag 59 merchant & tag 60 city
        sub = "0014ID.CO.QRIS.WWW0215ID2024339812001"
        merchant = "PT SINAR KEMENANGAN"
        city = "JAKARTA"
        payload = f"00020101021126{len(sub):02d}{sub}59{len(merchant):02d}{merchant}60{len(city):02d}{city}6304ABCD"
        parsed = parse_qris_emvco(payload)
        self.assertEqual(parsed["nmid"], "ID2024339812001")
        self.assertEqual(parsed["merchant_name"], "PT SINAR KEMENANGAN")
        self.assertEqual(parsed["merchant_city"], "JAKARTA")

    def test_html_extractors(self):
        html = """
        <html>
          <head>
            <script async src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>
            <script src="https://cdn.adsterra.com/pop.js"></script>
            <script>fbq('init', '112233445566778');</script>
          </head>
          <body>
            <h1>Slot Gacor Hari Ini - Bonus New Member 100%</h1>
            <a href="/rtp">RTP Live Pragmatic PG Soft</a>
            <a href="/deposit">Deposit Rp10.000</a>
            <a href="https://partner.example/?ref=abc&clickid=7f31c8" rel="sponsored nofollow">Main</a>
            <div>Pasaran Togel Singapore Hongkong Sydney</div>
            <footer>Berlisensi resmi PAGCOR | 18+ | Certified RNG | <a href="/terms">ToS</a></footer>
          </body>
        </html>
        """
        gambling = extract_gambling_elements(html, "https://contoh-slot123.xyz/")
        self.assertIn("slot gacor", gambling["promo_keywords"])
        self.assertIn("Pragmatic", gambling["providers"])
        self.assertIn("Singapore", gambling["togel_markets"])

        trackers = extract_trackers_and_ads(html, "https://contoh-slot123.xyz/")
        self.assertIn("G-7XK9QW2LMP", trackers["google_analytics"])
        self.assertIn("112233445566778", trackers["meta_pixel"])
        self.assertIn("adsterra.com", trackers["ad_networks"])
        self.assertIn("clickid", trackers["affiliate_params"])

        pay = _parse_payment_text(
            "Bank BCA 7390118842 a/n PT Sinar Kemenangan\nDANA 0812-8899-1122 a/n SLOT123\nVA 3901 0812 8899 1122\nQRIS NMID ID2024339812001",
            None,
            "https://contoh-slot123.xyz/",
        )
        methods = {i["method"] for i in pay["instruments"]}
        self.assertEqual(methods, {"Bank", "E-wallet", "VA", "QRIS"})
        self.assertEqual(pay["va_prefix"], "3901")
        self.assertEqual(pay["qris"]["nmid"], "ID2024339812001")

        legal = extract_legal_claims(BeautifulSoup(html, "html.parser"))
        self.assertIn("PAGCOR", legal["license_claim"])
        self.assertIn("18+", legal["badges"])
        self.assertEqual(legal["tos_url"], "/terms")

    def test_compute_claims_cap_and_ref_id(self):
        payload = _sample_dossier_payload()
        computed = compute_claims_and_scores(payload)
        self.assertEqual(computed["raw_total"], 48)
        self.assertEqual(computed["capped_total"], 20)
        self.assertTrue(computed["is_capped"])
        act_entry = [c for c in computed["claims_json"]["claims"] if c["item_code"] == "ACT_TICKET"][0]
        self.assertEqual(act_entry["ref_id"], "HS-2291-XYZ")
        self.assertEqual(act_entry["evidence_page"], SECTION_PAGE_MAP["abuse"])
        aduan_entry = [c for c in computed["claims_json"]["claims"] if c["item_code"] == "ACT_ADUAN"][0]
        self.assertEqual(aduan_entry["ref_id"], "KMD-2026-001")

    def test_build_dossier_artifacts_pdf_and_zip(self):
        payload = _sample_dossier_payload()
        # Attach a tiny real PNG screenshot so base64 data URI embedding is exercised
        img_path = os.path.join(self.tmp_dir, "shot_main.png")
        Image.new("RGB", (640, 360), color=(20, 40, 80)).save(img_path)
        payload["screenshots"]["main"]["path"] = img_path

        artifacts = build_dossier_artifacts(payload, output_root=self.tmp_dir)
        self.assertTrue(os.path.isfile(artifacts["pdf_path"]))
        self.assertTrue(os.path.isfile(artifacts["claims_path"]))
        self.assertTrue(os.path.isfile(artifacts["zip_path"]))
        self.assertEqual(artifacts["page_count"], 8)

        with open(artifacts["pdf_path"], "rb") as f:
            self.assertTrue(f.read(5).startswith(b"%PDF-"))

        with open(artifacts["claims_path"], "r", encoding="utf-8") as f:
            claims_obj = json.load(f)
        for claim in claims_obj["claims"]:
            self.assertLessEqual(claim["evidence_page"], artifacts["page_count"])

        with zipfile.ZipFile(artifacts["zip_path"], "r") as zf:
            names = set(zf.namelist())
            self.assertIn(artifacts["pdf_filename"], names)
            self.assertIn("claims.json", names)
            self.assertIn("abuse_drafts.txt", names)

    def test_auto_reporting_channels_drafts_preflight_and_history(self):
        payload = _sample_dossier_payload()
        channels = resolve_abuse_channels(payload["seed_domain"], payload["dns"], payload["payments"])
        channel_ids = {c["channel_id"] for c in channels}
        self.assertEqual(
            channel_ids,
            {"komdigi", "registrar", "hosting", "cloudflare", "safebrowsing", "ojk_rekening"},
        )
        cf = [c for c in channels if c["channel_id"] == "cloudflare"][0]
        self.assertTrue(cf["recommended"])
        reg = [c for c in channels if c["channel_id"] == "registrar"][0]
        self.assertIn("namecheap.com", reg["portal_url"])

        drafts = generate_abuse_report_drafts(payload)
        self.assertEqual(len(drafts), 6)
        komdigi_dr = [d for d in drafts if d["channel_id"] == "komdigi"][0]
        self.assertEqual(komdigi_dr["language"], "id")
        self.assertIn("ID2024339812001", komdigi_dr["body"])
        self.assertTrue(komdigi_dr["mailto_url"].startswith("mailto:aduankonten%40komdigi.go.id"))
        reg_dr = [d for d in drafts if d["channel_id"] == "registrar"][0]
        self.assertEqual(reg_dr["language"], "en")
        self.assertIn("contoh-slot123.xyz", reg_dr["body"])

        for slot in ("main", "alt", "deposit", "ads", "abuse"):
            payload["screenshots"][slot]["data_uri"] = "data:image/png;base64,iVBORw0KGgo="

        preflight_ok = validate_dossier_preflight(payload)
        self.assertTrue(preflight_ok["ready"])
        self.assertEqual(preflight_ok["errors"], [])

        bad_payload = {"submission_id": "", "team": "", "contact": "invalid", "selected_claims": [], "seed_domain": ""}
        preflight_bad = validate_dossier_preflight(bad_payload)
        self.assertFalse(preflight_bad["ready"])
        self.assertGreaterEqual(len(preflight_bad["errors"]), 3)

        # Save artifacts & test history/load + path traversal guard
        build_dossier_artifacts(payload, output_root=self.tmp_dir)
        items = list_saved_dossiers(self.tmp_dir)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["submission_id"], "SUB-TEST01")
        loaded = load_saved_dossier(self.tmp_dir, "SUB-TEST01")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["seed_domain"], "contoh-slot123.xyz")
        self.assertIsNone(load_saved_dossier(self.tmp_dir, "../SUB-TEST01"))

    def test_flask_dossier_routes_and_security(self):
        app.config["TESTING"] = True
        client = app.test_client()

        r_page = client.get("/dossier?url=https://contoh-slot123.xyz")
        self.assertEqual(r_page.status_code, 200)
        self.assertIn("Hackathon 303", r_page.get_data(as_text=True))

        # Test abuse drafts & HTML preview endpoints
        payload = _sample_dossier_payload()
        payload["submission_id"] = "SUB-FLASKTEST"
        for slot in ("main", "alt", "deposit", "ads", "abuse"):
            payload["screenshots"][slot]["data_uri"] = "data:image/png;base64,iVBORw0KGgo="

        r_drafts = client.post("/api/dossier/abuse-drafts", json=payload)
        self.assertEqual(r_drafts.status_code, 200)
        dr_json = r_drafts.get_json()
        self.assertTrue(dr_json["ok"])
        self.assertTrue(dr_json["preflight"]["ready"])
        self.assertGreaterEqual(len(dr_json["drafts"]), 5)

        r_prev = client.post("/api/dossier/preview", json=payload)
        self.assertEqual(r_prev.status_code, 200)
        self.assertIn("Dossier Temuan", r_prev.get_data(as_text=True))

        # Test upload endpoint
        buf = io.BytesIO()
        Image.new("RGB", (100, 100), color=(255, 255, 255)).save(buf, format="PNG")
        buf.seek(0)
        r_up = client.post(
            "/api/dossier/upload-screenshot",
            data={"file": (buf, "qris.png"), "slot": "qris_decode", "submission_id": "SUB-TESTUI"},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_up.status_code, 200)
        up_json = r_up.get_json()
        self.assertTrue(up_json["ok"])
        if up_json.get("path") and os.path.isfile(up_json["path"]):
            os.remove(up_json["path"])

        # Test export, history, load, download + path traversal check
        r_exp = client.post("/api/dossier/export", json=payload)
        self.assertEqual(r_exp.status_code, 200)
        exp_json = r_exp.get_json()
        self.assertTrue(exp_json["ok"])
        self.assertEqual(exp_json["page_count"], 8)

        r_hist = client.get("/api/dossier/history")
        self.assertEqual(r_hist.status_code, 200)
        hist_ids = {i["submission_id"] for i in r_hist.get_json()["items"]}
        self.assertIn("SUB-FLASKTEST", hist_ids)

        r_load = client.get("/api/dossier/load/SUB-FLASKTEST")
        self.assertEqual(r_load.status_code, 200)
        self.assertEqual(r_load.get_json()["dossier"]["seed_domain"], "contoh-slot123.xyz")

        r_load_bad = client.get("/api/dossier/load/..%2Fbad")
        self.assertIn(r_load_bad.status_code, (400, 404))

        r_dl = client.get(exp_json["claims_url"])
        self.assertEqual(r_dl.status_code, 200)
        self.assertEqual(json.loads(r_dl.get_data(as_text=True))["submission_id"], "SUB-FLASKTEST")
        r_dl.close()

        # Path traversal attempt must fail
        r_bad = client.get("/dossier/download/SUB-FLASKTEST/..%2Fclaims.json")
        self.assertIn(r_bad.status_code, (400, 403, 404))

        # Cleanup exported test directory
        out_subdir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "output", "dossiers", "SUB-FLASKTEST")
        shutil.rmtree(out_subdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
