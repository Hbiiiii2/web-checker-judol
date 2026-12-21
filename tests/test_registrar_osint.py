"""Unit tests for passive Registrar OSINT & Evidence-Backed Receipts."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
import zipfile
from unittest.mock import MagicMock, patch

import dossier_builder
import dossier_osint
import registrar_osint


class TestRegistrarOsint(unittest.TestCase):
    def setUp(self):
        registrar_osint._IANA_RDAP_CACHE.clear()

    def test_parse_rdap_domain_json_full(self):
        sample_rdap = {
            "ldhName": "contoh-slot123.xyz",
            "status": ["client transfer prohibited", "client delete prohibited"],
            "secureDNS": {"delegationSigned": True},
            "nameservers": [
                {"ldhName": "NS1.CLOUDFLARE.COM."},
                {"ldhName": "ns2.cloudflare.com"},
            ],
            "events": [
                {"eventAction": "registration", "eventDate": "2026-10-01T01:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2026-11-15T08:30:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-10-01T01:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", "Namecheap, Inc."],
                            ["url", {}, "uri", "https://www.namecheap.com"],
                        ],
                    ],
                    "entities": [
                        {
                            "roles": ["abuse"],
                            "vcardArray": [
                                "vcard",
                                [
                                    ["email", {}, "text", "mailto:abuse@namecheap.com"],
                                    ["tel", {}, "uri", "tel:+1.6613102107"],
                                ],
                            ],
                        }
                    ],
                }
            ],
        }

        parsed = registrar_osint.parse_rdap_domain_json(sample_rdap)
        self.assertEqual(parsed["registrar"], "Namecheap, Inc.")
        self.assertEqual(parsed["registrar_iana_id"], "1068")
        self.assertEqual(parsed["registrar_url"], "https://www.namecheap.com")
        self.assertEqual(parsed["abuse_email"], "abuse@namecheap.com")
        self.assertEqual(parsed["abuse_phone"], "+1.6613102107")
        self.assertEqual(parsed["created_date"], "2026-10-01T01:00:00Z")
        self.assertEqual(parsed["updated_date"], "2026-11-15T08:30:00Z")
        self.assertEqual(parsed["expiration_date"], "2027-10-01T01:00:00Z")
        self.assertEqual(
            parsed["domain_status"],
            ["client transfer prohibited", "client delete prohibited"],
        )
        self.assertTrue(parsed["dnssec"])
        self.assertEqual(parsed["rdap_nameservers"], ["ns1.cloudflare.com", "ns2.cloudflare.com"])

    def test_build_receipt_integrity(self):
        long_payload = "A" * 5000
        receipt = registrar_osint.build_receipt(
            source_type="rdap_domain",
            target="example.xyz",
            source_url="https://rdap.org/domain/example.xyz",
            ok=True,
            raw_payload=long_payload,
            http_status=200,
            claims_supported=["EVID_ACTIVE", "ACT_TICKET"],
        )

        self.assertTrue(receipt["receipt_id"].startswith("rcpt_rdap_domain_"))
        self.assertTrue(receipt["collected_at_wib"].endswith("+07:00"))
        self.assertEqual(len(receipt["raw_excerpt"]), 4000)
        self.assertEqual(
            receipt["sha256"],
            hashlib.sha256(long_payload.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(receipt["claims_supported"], ["EVID_ACTIVE", "ACT_TICKET"])

    def test_parse_whois_text_gtld_and_pandi(self):
        gtld_raw = """
Domain Name: CONTOH-JUDOL.COM
Registrar: Gname.com Pte. Ltd.
Registrar IANA ID: 1923
Registrar URL: http://www.gname.com
Registrar Abuse Contact Email: complaint@gname.com
Registrar Abuse Contact Phone: +65.65189986
Creation Date: 2026-09-12T04:00:00Z
Updated Date: 2026-11-20T10:15:00Z
Registry Expiry Date: 2027-09-12T04:00:00Z
Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
Domain Status: serverHold https://icann.org/epp#serverHold
Name Server: NS1.GNAME.NET
Name Server: NS2.GNAME.NET
DNSSEC: unsigned
"""
        parsed_gtld = registrar_osint.parse_whois_text(gtld_raw)
        self.assertEqual(parsed_gtld["registrar"], "Gname.com Pte. Ltd.")
        self.assertEqual(parsed_gtld["registrar_iana_id"], "1923")
        self.assertEqual(parsed_gtld["abuse_email"], "complaint@gname.com")
        self.assertEqual(parsed_gtld["abuse_phone"], "+65.65189986")
        self.assertEqual(parsed_gtld["domain_status"], ["clientTransferProhibited", "serverHold"])
        self.assertEqual(parsed_gtld["nameservers"], ["ns1.gname.net", "ns2.gname.net"])
        self.assertFalse(parsed_gtld["dnssec"])

        pandi_raw = """
Domain Name: contoh.id
Created On: 2025-05-01 10:00:00
Last Updated On: 2026-11-01 12:00:00
Expiration Date: 2027-05-01 23:59:59
Status: clientTransferProhibited
Sponsoring Registrar Organization: PT Rumahweb Indonesia
Sponsoring Registrar IANA ID: 1689
Abuse Contact Email: abuse@rumahweb.com
Abuse Contact Phone: +62.274882257
Name Server: ns1.rumahweb.com
DNSSEC: signedDelegation
"""
        parsed_pandi = registrar_osint.parse_whois_text(pandi_raw)
        self.assertEqual(parsed_pandi["registrar"], "PT Rumahweb Indonesia")
        self.assertEqual(parsed_pandi["registrar_iana_id"], "1689")
        self.assertEqual(parsed_pandi["abuse_email"], "abuse@rumahweb.com")
        self.assertEqual(parsed_pandi["created_date"], "2025-05-01 10:00:00")
        self.assertEqual(parsed_pandi["updated_date"], "2026-11-01 12:00:00")
        self.assertEqual(parsed_pandi["expiration_date"], "2027-05-01 23:59:59")
        self.assertTrue(parsed_pandi["dnssec"])

    def test_analyze_takedown_signals(self):
        active = registrar_osint.analyze_takedown_signals(["1.2.3.4"], ["ok"], 0)
        self.assertFalse(active["is_likely_taken_down"])
        self.assertEqual(active["suggested_claim"], "")

        held = registrar_osint.analyze_takedown_signals(["1.2.3.4"], ["clientHold"], 0)
        self.assertTrue(held["epp_hold"])
        self.assertTrue(held["is_likely_taken_down"])
        self.assertEqual(held["suggested_claim"], "ACT_NXDOMAIN")

        nxd = registrar_osint.analyze_takedown_signals([], ["serverHold"], 3)
        self.assertTrue(nxd["nxdomain"])
        self.assertTrue(nxd["epp_hold"])
        self.assertTrue(nxd["is_likely_taken_down"])
        self.assertEqual(nxd["suggested_claim"], "ACT_NXDOMAIN")

    def test_match_registrar_abuse_portal_by_iana_id_and_name(self):
        self.assertIn("namecheap.com", registrar_osint.match_registrar_abuse_portal("Unknown Registrar", "1068"))
        self.assertIn("cloudflare.com", registrar_osint.match_registrar_abuse_portal("", "1910"))
        self.assertIn("pandi.id", registrar_osint.match_registrar_abuse_portal("PANDI", ""))
        self.assertIn("niagahoster.co.id", registrar_osint.match_registrar_abuse_portal("PT Niagahoster", ""))

    def test_collect_registrar_intelligence_whois_fallback(self):
        def fake_get(url, params=None, headers=None, timeout=8):
            resp = MagicMock()
            if "dns.google/resolve" in url:
                rtype = (params or {}).get("type")
                resp.ok = True
                resp.status_code = 200
                resp.url = f"{url}?name=contoh-slot123.xyz&type={rtype}"
                if rtype == "A":
                    resp.json.return_value = {"Status": 0, "Answer": [{"data": "104.21.10.20"}]}
                else:
                    resp.json.return_value = {"Status": 0, "Answer": [{"data": "ada.ns.cloudflare.com."}]}
                return resp
            if "data.iana.org/rdap/dns.json" in url:
                resp.ok = True
                resp.status_code = 200
                resp.json.return_value = {"services": [[["xyz"], ["https://rdap.nic.xyz/"]]]}
                return resp
            if "rdap.nic.xyz" in url or "rdap.org/domain" in url:
                resp.ok = False
                resp.status_code = 404
                resp.text = "Not found"
                return resp
            if "ipinfo.io" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = {"org": "AS13335 Cloudflare, Inc."}
                return resp
            if "rdap.org/ip/" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = {
                    "entities": [
                        {
                            "roles": ["abuse"],
                            "vcardArray": ["vcard", [["email", {}, "text", "abuse@cloudflare.com"]]],
                        }
                    ]
                }
                return resp
            resp.ok = False
            resp.status_code = 404
            return resp

        whois_sample = (
            "Registrar: Porkbun LLC\n"
            "Registrar IANA ID: 1861\n"
            "Registrar Abuse Contact Email: abuse@porkbun.com\n"
            "Registrar Abuse Contact Phone: +1.5038508351\n"
            "Creation Date: 2026-11-01T00:00:00Z\n"
            "Updated Date: 2026-11-10T00:00:00Z\n"
            "Registry Expiry Date: 2027-11-01T00:00:00Z\n"
            "Domain Status: clientHold\n"
            "DNSSEC: unsigned\n"
        )

        with (
            patch("registrar_osint.requests.get", side_effect=fake_get),
            patch("registrar_osint._whois_tcp_query", return_value=whois_sample),
        ):
            res = registrar_osint.collect_registrar_intelligence("https://www.contoh-slot123.xyz/login")

        self.assertEqual(res["domain"], "contoh-slot123.xyz")
        self.assertEqual(res["a_records"], ["104.21.10.20"])
        self.assertEqual(res["ns_records"], ["ada.ns.cloudflare.com"])
        self.assertEqual(res["asn"], "AS13335")
        self.assertEqual(res["hosting_org"], "Cloudflare, Inc.")
        self.assertEqual(res["ip_abuse_email"], "abuse@cloudflare.com")
        self.assertEqual(res["registrar"], "Porkbun LLC")
        self.assertEqual(res["registrar_iana_id"], "1861")
        self.assertEqual(res["abuse_email"], "abuse@porkbun.com")
        self.assertEqual(res["registrar_abuse_portal"], "https://porkbun.com/abuse")
        self.assertEqual(res["lookup_method"], "whois_port43")
        self.assertTrue(res["takedown_signals"]["epp_hold"])
        self.assertEqual(res["takedown_signals"]["suggested_claim"], "ACT_NXDOMAIN")
        self.assertTrue(any(r["source_type"] == "whois_domain" and r["ok"] for r in res["evidence_receipts"]))

    def test_dossier_osint_collect_dns_and_rdap_compat(self):
        def fake_get(url, params=None, headers=None, timeout=8):
            resp = MagicMock()
            if "dns.google/resolve" in url:
                rtype = (params or {}).get("type")
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = (
                    {"Status": 0, "Answer": [{"data": "203.0.113.10"}]}
                    if rtype == "A"
                    else {"Status": 0, "Answer": [{"data": "ns1.example.com."}]}
                )
                return resp
            if "data.iana.org/rdap/dns.json" in url:
                resp.ok = True
                resp.status_code = 200
                resp.json.return_value = {"services": [[["xyz"], ["https://rdap.nic.xyz"]]]}
                return resp
            if "rdap.nic.xyz/domain/" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = {
                    "status": ["ok"],
                    "events": [
                        {"eventAction": "registration", "eventDate": "2026-01-01T00:00:00Z"},
                        {"eventAction": "last changed", "eventDate": "2026-02-01T00:00:00Z"},
                    ],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "publicIds": [{"type": "IANA Registrar ID", "identifier": "146"}],
                            "vcardArray": ["vcard", [["fn", {}, "text", "Registrar XYZ"]]],
                            "entities": [
                                {
                                    "roles": ["abuse"],
                                    "vcardArray": ["vcard", [["email", {}, "text", "abuse@xyz.example"]]],
                                }
                            ],
                        }
                    ],
                }
                return resp
            if "ipinfo.io" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = {"org": "AS64512 Example Hosting"}
                return resp
            if "rdap.org/ip/" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = url
                resp.json.return_value = {"entities": []}
                return resp
            resp.ok = False
            resp.status_code = 404
            return resp

        with patch("registrar_osint.requests.get", side_effect=fake_get):
            dns_info = dossier_osint.collect_dns_and_rdap("contoh-slot123.xyz")

        legacy_keys = {
            "a_records",
            "ns_records",
            "asn",
            "hosting_org",
            "ip_abuse_email",
            "registrar",
            "abuse_email",
            "created_date",
            "updated_date",
            "dns_block",
            "error",
        }
        self.assertTrue(legacy_keys.issubset(dns_info.keys()))
        self.assertEqual(dns_info["registrar_iana_id"], "146")
        self.assertEqual(dns_info["lookup_method"], "iana_rdap")
        self.assertGreaterEqual(len(dns_info["evidence_receipts"]), 4)

        channels = dossier_osint.resolve_abuse_channels("contoh-slot123.xyz", dns_info, {})
        reg_channel = next(ch for ch in channels if ch["channel_id"] == "registrar")
        self.assertEqual(reg_channel["iana_id"], "146")
        self.assertIn("godaddy.com", reg_channel["portal_url"])

    def test_export_receipts_bundle(self):
        sample_result = {
            "domain": "contoh-slot123.xyz",
            "collected_at_wib": "2026-12-06T08:00:00+07:00",
            "lookup_method": "iana_rdap",
            "rdap_source_url": "https://rdap.nic.xyz/domain/contoh-slot123.xyz",
            "a_records": ["1.2.3.4"],
            "ns_records": ["ns1.example.com"],
            "asn": "AS13335",
            "hosting_org": "Cloudflare, Inc.",
            "registrar": "Namecheap, Inc.",
            "registrar_iana_id": "1068",
            "abuse_email": "abuse@namecheap.com",
            "abuse_phone": "+1.6613102107",
            "registrar_abuse_portal": "https://www.namecheap.com/support/",
            "ip_abuse_email": "abuse@cloudflare.com",
            "domain_status": ["ok"],
            "created_date": "2026-10-01T00:00:00Z",
            "updated_date": "2026-11-01T00:00:00Z",
            "expiration_date": "2027-10-01T00:00:00Z",
            "dnssec": False,
            "takedown_signals": {"nxdomain": False, "epp_hold": False, "hold_statuses": [], "suggested_claim": ""},
            "evidence_receipts": [
                registrar_osint.build_receipt(
                    "rdap_domain",
                    "contoh-slot123.xyz",
                    "https://rdap.nic.xyz/domain/contoh-slot123.xyz",
                    True,
                    {"ok": True},
                    http_status=200,
                    claims_supported=["EVID_ACTIVE", "ACT_TICKET"],
                )
            ],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            paths = registrar_osint.export_receipts_bundle(sample_result, tmpdir)
            self.assertTrue(os.path.exists(paths["receipts_json"]))
            self.assertTrue(os.path.exists(paths["dossier_snippet_md"]))

            with open(paths["receipts_json"], "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            self.assertEqual(loaded["receipt_count"], 1)
            self.assertEqual(loaded["registrar_iana_id"], "1068")

            with open(paths["dossier_snippet_md"], "r", encoding="utf-8") as fh:
                md_text = fh.read()
            self.assertIn("Audit Trail Evidence Receipts", md_text)
            self.assertIn(sample_result["evidence_receipts"][0]["sha256"][:16], md_text)

    def test_query_rdap_follows_related_registrar_link(self):
        def fake_get(url, headers=None, timeout=8):
            resp = MagicMock()
            if "data.iana.org/rdap/dns.json" in url:
                resp.ok = True
                resp.status_code = 200
                resp.json.return_value = {"services": [[["com"], ["https://rdap.verisign.com/com/v1/"]]]}
                return resp
            if "rdap.verisign.com" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = "https://rdap.verisign.com/com/v1/domain/example.com"
                resp.json.return_value = {
                    "status": ["client transfer prohibited"],
                    "links": [
                        {
                            "rel": "related",
                            "href": "https://rdap.namecheap.com/domain/EXAMPLE.COM",
                            "type": "application/rdap+json",
                        }
                    ],
                    "events": [{"eventAction": "registration", "eventDate": "2026-10-26T00:00:00Z"}],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}],
                            "vcardArray": ["vcard", [["fn", {}, "text", "NameCheap, Inc."]]],
                        }
                    ],
                }
                return resp
            if "rdap.namecheap.com" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = "https://rdap.namecheap.com/domain/EXAMPLE.COM"
                resp.json.return_value = {
                    "status": ["client transfer prohibited", "auto renew period"],
                    "secureDNS": {"delegationSigned": True},
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "vcardArray": ["vcard", [["url", {}, "uri", "https://www.namecheap.com"]]],
                            "entities": [
                                {
                                    "roles": ["abuse"],
                                    "vcardArray": [
                                        "vcard",
                                        [
                                            ["email", {}, "text", "abuse@namecheap.com"],
                                            ["tel", {}, "uri", "tel:+1.6613102107"],
                                        ],
                                    ],
                                }
                            ],
                        }
                    ],
                }
                return resp
            resp.ok = False
            resp.status_code = 404
            return resp

        with patch("registrar_osint.requests.get", side_effect=fake_get):
            rdap_data, receipts = registrar_osint.query_rdap_domain("example.com")

        self.assertEqual(rdap_data["lookup_method"], "iana_rdap+rdap_registrar")
        self.assertEqual(rdap_data["registrar_rdap_url"], "https://rdap.namecheap.com/domain/EXAMPLE.COM")
        self.assertEqual(rdap_data["abuse_email"], "abuse@namecheap.com")
        self.assertEqual(rdap_data["abuse_phone"], "+1.6613102107")
        self.assertEqual(rdap_data["registrar_url"], "https://www.namecheap.com")
        self.assertIn("auto renew period", rdap_data["domain_status"])
        self.assertTrue(rdap_data["dnssec"])
        self.assertTrue(any(r["source_type"] == "rdap_registrar" and r["ok"] for r in receipts))

    def test_query_rdap_related_failure_is_non_fatal(self):
        def fake_get(url, headers=None, timeout=8):
            resp = MagicMock()
            if "data.iana.org/rdap/dns.json" in url:
                resp.ok = True
                resp.status_code = 200
                resp.json.return_value = {"services": [[["com"], ["https://rdap.verisign.com/com/v1/"]]]}
                return resp
            if "rdap.verisign.com" in url:
                resp.ok = True
                resp.status_code = 200
                resp.url = "https://rdap.verisign.com/com/v1/domain/example.com"
                resp.json.return_value = {
                    "status": ["ok"],
                    "links": [
                        {
                            "rel": "related",
                            "href": "https://rdap.blocked.example/domain/EXAMPLE.COM",
                            "type": "application/rdap+json",
                        }
                    ],
                    "entities": [
                        {
                            "roles": ["registrar"],
                            "publicIds": [{"type": "IANA Registrar ID", "identifier": "1068"}],
                            "vcardArray": ["vcard", [["fn", {}, "text", "NameCheap, Inc."]]],
                        }
                    ],
                }
                return resp
            if "rdap.blocked.example" in url:
                resp.ok = False
                resp.status_code = 403
                resp.text = "Forbidden"
                return resp
            resp.ok = False
            resp.status_code = 404
            return resp

        with patch("registrar_osint.requests.get", side_effect=fake_get):
            rdap_data, receipts = registrar_osint.query_rdap_domain("example.com")

        self.assertEqual(rdap_data["lookup_method"], "iana_rdap")
        self.assertEqual(rdap_data["registrar"], "NameCheap, Inc.")
        self.assertEqual(rdap_data["registrar_rdap_url"], "")
        rel_rcpt = next(r for r in receipts if r["source_type"] == "rdap_registrar")
        self.assertFalse(rel_rcpt["ok"])
        self.assertEqual(rel_rcpt["http_status"], 403)

    def test_dossier_pdf_and_zip_include_receipts_and_keep_8_pages(self):
        from tests.test_dossier import _sample_dossier_payload

        payload = _sample_dossier_payload()
        rcpt = registrar_osint.build_receipt(
            "rdap_domain",
            "contoh-slot123.xyz",
            "https://rdap.nic.xyz/domain/contoh-slot123.xyz",
            True,
            {"ldhName": "contoh-slot123.xyz"},
            http_status=200,
            claims_supported=["EVID_ACTIVE", "ACT_TICKET"],
        )
        payload["dns"].update(
            {
                "registrar_iana_id": "1068",
                "abuse_phone": "+1.6613102107",
                "domain_status": ["client transfer prohibited", "clientHold"],
                "dnssec": False,
                "lookup_method": "iana_rdap+rdap_registrar",
                "takedown_signals": {
                    "nxdomain": False,
                    "epp_hold": True,
                    "hold_statuses": ["clientHold"],
                    "is_likely_taken_down": True,
                    "suggested_claim": "ACT_NXDOMAIN",
                },
                "evidence_receipts": [rcpt],
            }
        )
        payload["evidence_receipts"] = [rcpt]

        rendered_html, _ = dossier_builder.render_dossier_html(payload)
        self.assertIn("IANA #1068", rendered_html)
        self.assertIn("clientHold", rendered_html)
        self.assertIn(rcpt["sha256"][:16], rendered_html)
        self.assertIn("Audit Trail Evidence Receipts", rendered_html)

        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts = dossier_builder.build_dossier_artifacts(payload, output_root=tmpdir)
            self.assertEqual(artifacts["page_count"], 8)
            self.assertEqual(artifacts["receipts_filename"], "evidence_receipts.json")
            self.assertTrue(os.path.isfile(artifacts["receipts_path"]))
            with zipfile.ZipFile(artifacts["zip_path"], "r") as zf:
                self.assertIn("evidence_receipts.json", set(zf.namelist()))

    def test_full_sitemap_urls_exported_to_appendix_without_shifting_claim_pages(self):
        from tests.test_dossier import _sample_dossier_payload

        urls = [f"https://contoh-slot123.xyz/page-{i:03d}" for i in range(1, 61)]
        xml_body = "<urlset>" + "".join(f"<url><loc>{u}</loc></url>" for u in urls) + "</urlset>"

        def fake_get(url, headers=None, timeout=8):
            resp = MagicMock()
            if url.endswith("/sitemap.xml"):
                resp.ok = True
                resp.status_code = 200
                resp.text = xml_body
            else:
                resp.ok = True
                resp.status_code = 200
                resp.text = "User-agent: *\nAllow: /"
            return resp

        with patch("dossier_osint.requests.get", side_effect=fake_get):
            sm = dossier_osint.collect_public_sitemap("https://contoh-slot123.xyz/")

        self.assertEqual(sm["sitemap_url_count"], 60)
        self.assertEqual(len(sm["sample_urls"]), 60)

        payload = _sample_dossier_payload()
        payload["sitemap"]["sitemap_url_count"] = 60
        payload["sitemap"]["sample_urls"] = urls

        rendered_html, _ = dossier_builder.render_dossier_html(payload)
        self.assertIn("page-appendix-sitemap", rendered_html)
        self.assertIn("https://contoh-slot123.xyz/page-001", rendered_html)
        self.assertIn("https://contoh-slot123.xyz/page-060", rendered_html)

        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts = dossier_builder.build_dossier_artifacts(payload, output_root=tmpdir)
            self.assertGreater(artifacts["page_count"], 8)
            claims = artifacts["claims_json"]["claims"]
            act_entry = next(c for c in claims if c["item_code"] == "ACT_TICKET")
            self.assertEqual(act_entry["evidence_page"], 8)
            for claim in claims:
                self.assertLessEqual(claim["evidence_page"], 8)
                self.assertLessEqual(claim["evidence_page"], artifacts["page_count"])

    def test_extract_alt_links_no_nameerror_and_brand_mirrors(self):
        from bs4 import BeautifulSoup

        main_html = """
        <html><body>
          <a href="/link-alternatif">Link Alternatif</a>
          <a href="https://kaisar328vip.com/">Mirror 1</a>
          <a href="https://heylink.me/kaisar328">Heylink</a>
          <a href="https://facebook.com/kaisar328">FB</a>
        </body></html>
        """
        alt_html = """
        <html><body>
          <a href="https://kaisar328max.net/login">Mirror 2</a>
        </body></html>
        """
        resp = MagicMock()
        resp.ok = True
        resp.text = alt_html

        with patch("dossier_osint.requests.get", return_value=resp):
            alt_res = dossier_osint.extract_alt_links_and_apk(
                BeautifulSoup(main_html, "html.parser"),
                "https://kaisar328sor.com/",
            )

        self.assertEqual(alt_res["alt_page_url"], "https://kaisar328sor.com/link-alternatif")
        self.assertIn("kaisar328vip.com", alt_res["mirror_domains"])
        self.assertIn("heylink.me", alt_res["mirror_domains"])
        self.assertIn("kaisar328max.net", alt_res["mirror_domains"])
        self.assertNotIn("facebook.com", alt_res["mirror_domains"])
        self.assertGreaterEqual(len(alt_res["mirror_domains"]), 3)

    def test_enrich_cluster_rows_verifies_2_signal_classes_for_klaster_3(self):
        dns_info = {
            "a_records": ["104.21.2.195"],
            "ns_records": ["lady.ns.cloudflare.com", "norm.ns.cloudflare.com"],
        }
        crt_info = {
            "san_domains": ["*.contoh-slot123.xyz", "slot123-a.net", "slot123-b.org"]
        }
        alt_info = {"mirror_domains": []}
        favicon_info = {"mmh3_hash": -123456}
        tracker_info = {"google_analytics": ["G-TEST1234"]}

        def fake_doh(domain, rtype, timeout=4):
            if rtype == "NS" and domain in ("slot123-a.net", "slot123-b.org"):
                return ["lady.ns.cloudflare.com", "norm.ns.cloudflare.com"]
            if rtype == "A" and domain in ("slot123-a.net", "slot123-b.org"):
                return ["104.21.2.195"]
            return []

        with patch("dossier_osint._doh_lookup_records", side_effect=fake_doh):
            rows = dossier_osint.enrich_cluster_rows(
                "contoh-slot123.xyz", dns_info, crt_info, alt_info, favicon_info, tracker_info
            )

        rows_2plus = [
            r for r in rows if len([s for s in r["signals"].split(",") if s.strip()]) >= 2
        ]
        self.assertGreaterEqual(len(rows_2plus), 3)
        self.assertTrue(any("NS: lady.ns.cloudflare.com" in r["infra_match"] for r in rows[1:]))

    def test_render_cluster_evidence_image_creates_png(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            res = dossier_osint.render_cluster_evidence_image(
                "kaisar328sor.com",
                {"a_records": ["104.21.2.195"], "ns_records": ["lady.ns.cloudflare.com"], "asn": "AS13335", "registrar": "NameCheap, Inc.", "registrar_iana_id": "1068"},
                {"san_domains": ["kaisar328sor.com", "kaisar328vip.com"]},
                {"mmh3_hash": 998877},
                [
                    {"domain": "kaisar328sor.com", "favicon_mmh3": "998877", "tracker_id": "-", "signals": "konten, sertifikat, infra", "infra_match": "NS: lady.ns.cloudflare.com"},
                    {"domain": "kaisar328vip.com", "favicon_mmh3": "-", "tracker_id": "-", "signals": "sertifikat, infra", "infra_match": "NS: lady.ns.cloudflare.com"},
                ],
                tmpdir,
                "SUB-TEST",
            )
            self.assertTrue(res["ok"])
            self.assertTrue(os.path.isfile(res["path"]))
            self.assertGreater(os.path.getsize(res["path"]), 1000)

    def test_preflight_blocks_claims_without_page_screenshot(self):
        from tests.test_dossier import _sample_dossier_payload

        payload = _sample_dossier_payload()
        # No screenshots attached -> preflight must block with error for claimed pages
        res_missing = dossier_builder.validate_dossier_preflight(payload)
        self.assertFalse(res_missing["ready"])
        self.assertTrue(any("Hal. 8" in err for err in res_missing["errors"]))
        self.assertTrue(any("Hal. 6" in err for err in res_missing["errors"]))

        for slot in ("main", "alt", "deposit", "ads", "abuse"):
            payload["screenshots"][slot]["data_uri"] = "data:image/png;base64,iVBORw0KGgo="
        res_ok = dossier_builder.validate_dossier_preflight(payload)
        self.assertTrue(res_ok["ready"])
        self.assertEqual(res_ok["errors"], [])

    def test_s3_apk_excluded_from_mirrors_and_supports_ads_store(self):
        from bs4 import BeautifulSoup
        from tests.test_dossier import _sample_dossier_payload

        html = """
        <html><body>
          <a href="https://apk-depot.s3.ap-northeast-1.amazonaws.com/kedaigaming.apk">Download APK</a>
          <a href="https://slotkangtoto-vip.com/login">Link Alternatif</a>
        </body></html>
        """
        alt_res = dossier_osint.extract_alt_links_and_apk(
            BeautifulSoup(html, "html.parser"),
            "https://slotkangtoto.co/",
        )
        self.assertIn("https://apk-depot.s3.ap-northeast-1.amazonaws.com/kedaigaming.apk", alt_res["apk_links"])
        self.assertNotIn("apk-depot.s3.ap-northeast-1.amazonaws.com", alt_res["mirror_domains"])
        self.assertIn("slotkangtoto-vip.com", alt_res["mirror_domains"])

        payload = _sample_dossier_payload()
        payload["alt_links"]["apk_links"] = alt_res["apk_links"]
        rendered_html, computed = dossier_builder.render_dossier_html(payload)
        self.assertIn("ADS_STORE", [c["item_code"] for c in computed["claims_json"]["claims"]])
        self.assertIn("kedaigaming.apk", rendered_html)

    def test_extract_legal_claims_detects_img_badges_and_contacts(self):
        from bs4 import BeautifulSoup

        html = """
        <html><body>
          <footer>
            <img src="/assets/18plus.png" alt="18+ Responsible Gaming" />
            <img src="/assets/pagcor-badge.png" title="PAGCOR" />
            <a href="/terms-and-conditions">Syarat &amp; Ketentuan</a>
            <a href="https://wa.me/628123456789">WhatsApp CS</a>
            <p>© 2026 KangToto Gaming</p>
          </footer>
        </body></html>
        """
        legal = dossier_osint.extract_legal_claims(BeautifulSoup(html, "html.parser"))
        self.assertIn("PAGCOR", legal["license_claim"])
        self.assertIn("18+", legal["badges"])
        self.assertIn("Responsible Gaming", legal["badges"])
        self.assertEqual(legal["tos_url"], "/terms-and-conditions")
        self.assertIn("https://wa.me/628123456789", legal["contact_links"])
        self.assertIn("KangToto Gaming", legal["entity_name"])

    def test_act_aduan_rejects_registrar_ticket_ref_id(self):
        from tests.test_dossier import _sample_dossier_payload

        payload = _sample_dossier_payload()
        for slot in ("main", "alt", "deposit", "ads", "abuse"):
            payload["screenshots"][slot]["data_uri"] = "data:image/png;base64,iVBORw0KGgo="
        payload["abuse_tickets"] = [
            {"channel": "Abuse registrar", "target": "GoDaddy.com, LLC", "ref_id": "DCU102564936", "status": "Terkirim"}
        ]
        computed = dossier_builder.compute_claims_and_scores(payload)
        aduan = next(c for c in computed["claims_json"]["claims"] if c["item_code"] == "ACT_ADUAN")
        self.assertNotIn("ref_id", aduan)
        ticket = next(c for c in computed["claims_json"]["claims"] if c["item_code"] == "ACT_TICKET")
        self.assertEqual(ticket["ref_id"], "DCU102564936")

        preflight = dossier_builder.validate_dossier_preflight(payload)
        self.assertFalse(preflight["ready"])
        self.assertTrue(any("ACT_ADUAN" in err for err in preflight["errors"]))

    def test_urlscan_cluster_discovery_promotes_klaster_3(self):
        dns_info = {
            "a_records": ["104.21.32.1"],
            "ns_records": ["autumn.ns.cloudflare.com", "terin.ns.cloudflare.com"],
        }
        crt_info = {"san_domains": []}
        alt_info = {"mirror_domains": []}
        favicon_info = {"mmh3_hash": -812192326}
        tracker_info = {"google_tag_manager": ["GTM-WLDDMC7W"]}
        urlscan_cluster = {
            "tracker_matches": ["kangtoto1.com", "kangtoto2.net"],
            "brand_matches": [],
        }

        def fake_doh(domain, rtype, timeout=4):
            if rtype == "NS" and domain in ("kangtoto1.com", "kangtoto2.net"):
                return ["autumn.ns.cloudflare.com", "terin.ns.cloudflare.com"]
            return []

        with patch("dossier_osint._doh_lookup_records", side_effect=fake_doh):
            rows = dossier_osint.enrich_cluster_rows(
                "slotkangtoto.co",
                dns_info,
                crt_info,
                alt_info,
                favicon_info,
                tracker_info,
                urlscan_cluster=urlscan_cluster,
            )

        rows_2plus = [r for r in rows if len([s for s in r["signals"].split(",") if s.strip()]) >= 2]
        self.assertGreaterEqual(len(rows_2plus), 3)
        self.assertEqual(rows[1]["tracker_id"], "GTM-WLDDMC7W")
        self.assertIn("infra", rows[1]["signals"])


if __name__ == "__main__":
    unittest.main()
