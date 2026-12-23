"""Unit and integration tests for Jagantara Autonomous DNS Guard."""

from __future__ import annotations

import os
import tempfile
import time
import unittest

from dnslib import A, CNAME, QTYPE, RCODE, RR, DNSRecord

from dns_guard.allowlist import (
    compute_block_scope,
    extract_registrable_domain,
    is_asset_or_infra_subdomain,
    is_builtin_safe,
    is_doh_canary,
    is_known_judol_ad_network,
    is_valid_public_domain,
    normalize_domain,
    should_inline_inspect,
)
from dns_guard.config import DNSGuardConfig
from dns_guard.dns_server import JagantaraDNSServer, _UpstreamForwarder
from dns_guard.inspector import DomainInspector
from dns_guard.storage import DNSGuardStorage


def _query_udp(host: str, port: int, domain: str, qtype: str = "A") -> DNSRecord:
    req = DNSRecord.question(domain, qtype)
    raw = req.send(host, port, tcp=False, timeout=3.0)
    return DNSRecord.parse(raw)


class TestAllowlistAndScoping(unittest.TestCase):
    def test_normalization_and_validation(self):
        self.assertEqual(normalize_domain("HTTPS://Promo.Slot88.XYZ./path?a=1"), "promo.slot88.xyz")
        self.assertTrue(is_valid_public_domain("promo.slot88.xyz"))
        self.assertFalse(is_valid_public_domain("localhost"))
        self.assertFalse(is_valid_public_domain("printer.local"))
        self.assertFalse(is_valid_public_domain("1.168.192.in-addr.arpa"))
        self.assertFalse(is_valid_public_domain("_dns-sd._udp.local"))
        self.assertFalse(is_valid_public_domain("192.168.1.100"))

    def test_block_scope_wildcard_vs_shared_hosting(self):
        # Dedicated gambling domain -> wildcard block apex domain
        self.assertEqual(compute_block_scope("login.slotgacor88.xyz"), ("slotgacor88.xyz", True))
        self.assertEqual(extract_registrable_domain("a.b.slotgacor.co.id"), "slotgacor.co.id")

        # Shared hosting subdomain -> block ONLY that tenant, never the platform root
        self.assertEqual(compute_block_scope("dewaslot.blogspot.com"), ("dewaslot.blogspot.com", True))
        self.assertEqual(compute_block_scope("promo.badtenant.pages.dev"), ("badtenant.pages.dev", True))
        self.assertEqual(
            compute_block_scope("clickbet88-promo-popup.lovable.app"),
            ("clickbet88-promo-popup.lovable.app", True),
        )
        self.assertEqual(compute_block_scope("pages.dev"), ("pages.dev", False))

    def test_builtin_safe_and_known_adnets(self):
        self.assertTrue(is_builtin_safe("www.google.com"))
        self.assertTrue(is_builtin_safe("news.detik.com"))
        self.assertTrue(is_builtin_safe("kemkes.go.id"))
        # Attacker-controlled shared hosting subdomains must NOT be auto-safe
        self.assertFalse(is_builtin_safe("slotgacor.blogspot.com"))
        self.assertFalse(is_builtin_safe("slotgacor.sites.google.com"))
        self.assertTrue(is_known_judol_ad_network("cdn.adsterra.com"))
        self.assertTrue(is_doh_canary("use-application-dns.net"))

    def test_rule_based_inline_prefilter_and_asset_protection(self):
        # Suspicious gambling domains trigger Tier A inline first-query ML blocking
        self.assertTrue(should_inline_inspect("cb88strong01.xyz"))
        self.assertTrue(should_inline_inspect("clickbet88-promo-popup.lovable.app"))
        self.assertTrue(should_inline_inspect("slotgacor-maxwin.com"))
        self.assertTrue(should_inline_inspect("promo.mystery-jackpot-demo.xyz"))

        # Productive news/work domains & CSS/image CDN subdomains NEVER stall inline
        self.assertTrue(is_asset_or_infra_subdomain("akcdn.news-daerah.id"))
        self.assertTrue(is_asset_or_infra_subdomain("static2.portal-berita.com"))
        self.assertFalse(should_inline_inspect("akcdn.news-daerah.id"))
        self.assertFalse(should_inline_inspect("static2.portal-berita.com"))
        self.assertFalse(should_inline_inspect("portal-berita-daerah.id"))
        self.assertTrue(is_builtin_safe("cdn.detik.net.id"))

        # Regression: CloudFront/S3/R2 hashes, Vercel/Netlify/Pages dev apps with digits,
        # normal English/Indonesian words (startpage, homedepot, crowdstrike, bandara, depok),
        # and mainstream commercial/gaming TLDs (.gg, .shop, .live, .site) must NEVER stall inline!
        for safe_non_inline in (
            "d3q8f9a1b2c3.cloudfront.net",
            "pub-9f2a3b4c5d.r2.dev",
            "s3-ap-southeast-1.amazonaws.com",
            "my-app-v2.vercel.app",
            "docs-2026.netlify.app",
            "pr-42.pages.dev",
            "app-01.web.app",
            "startpage.com",
            "pcpartpicker.com",
            "homedepot.com",
            "depop.com",
            "crowdstrike.com",
            "crowdin.com",
            "bandara.id",
            "infodepok.id",
            "op.gg",
            "tracker.gg",
            "jp1.cdn-example.com",
            "c88a.edge-example.net",
            "s99b.static-example.com",
            "mybrand.shop",
            "myportfolio.site",
            "streaming.live",
            "cdn.random-normal.xyz",
        ):
            self.assertFalse(
                should_inline_inspect(safe_non_inline),
                f"Normal domain should NOT trigger inline stall: {safe_non_inline}",
            )

        # Genuine gambling patterns MUST still trigger Tier A inline first-query ML blocking
        for gambling_inline in (
            "raja88.com",
            "dewa303.net",
            "hoki77.id",
            "cuan168.com",
            "sultan777.com",
            "bola88.live",
            "toto-macau.online",
            "rtp-live.site",
            "promo-bonus.pages.dev",
        ):
            self.assertTrue(
                should_inline_inspect(gambling_inline),
                f"Gambling domain MUST trigger Tier A inline: {gambling_inline}",
            )


class TestDNSGuardEndToEnd(unittest.TestCase):
    """Real UDP DNS server integration tests with SQLite WAL + real ML classifier."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "dns_guard_test.db")
        self.cfg = DNSGuardConfig(
            listen_host="127.0.0.1",
            listen_port=0,  # ephemeral port
            db_path=self.db_path,
            mode="autonomous",
            block_action="zero_ip",
            sinkhole_ip="192.168.1.100",
            inline_inspect_timeout=3.5,
            unknown_ttl=10,
            blocked_ttl=60,
            worker_threads=2,
            rules_reload_interval=0.1,
            enable_visual_escalation=True,
            block_doh_resolvers=True,
        )
        self.storage = DNSGuardStorage(self.db_path)

        # Controlled scrape mock (returns realistic gambling HTML vs clean HTML)
        self.scrape_map = {
            "https://promo.mystery-jackpot-demo.xyz": {
                "title": "Situs Slot Gacor Maxwin Pragmatic Zeus Hari Ini",
                "meta_description": "Daftar agen slot deposit dana wd cepat rtp live scatter jackpot",
                "triggered_signals": "judol_ad_network_scripts: adsterra.com banner_link_matches: slot gacor maxwin deposit withdraw",
                "final_url": "https://redirect-bandar-demo.vip/daftar",
                "reachable": True,
                "status_code": 200,
                "text_length": 1400,
            },
            "https://clean-hobby-blog.org": {
                "title": "Catatan Belajar Python dan Jaringan Komputer",
                "meta_description": "Tutorial membuat server DNS lokal dan otomasi jaringan kampus.",
                "triggered_signals": "",
                "final_url": "https://clean-hobby-blog.org/",
                "reachable": True,
                "status_code": 200,
                "text_length": 2200,
            },
            "https://grayzone-banner-demo.xyz": {
                "title": "Portal Hiburan",
                "meta_description": "Halaman promo menarik",
                "triggered_signals": "",
                "final_url": "https://grayzone-banner-demo.xyz/",
                "reachable": True,
                "status_code": 200,
                "text_length": 40,  # sparse SPA -> triggers Stage 2 escalation
            },
            "https://akcdn.unknown-news-portal.id": {
                "title": "",
                "meta_description": "",
                "triggered_signals": "",
                "final_url": "https://akcdn.unknown-news-portal.id/",
                "reachable": True,
                "is_html": True,
                "status_code": 200,
                "text_length": 0,  # empty CDN root that previously caused ML false positive
            },
            "https://static.unknown-news-portal.id": {
                "title": "",
                "meta_description": "",
                "triggered_signals": "",
                "final_url": "https://static.unknown-news-portal.id/",
                "reachable": True,
                "is_html": False,
                "content_type": "text/css; charset=utf-8",
                "status_code": 200,
                "text_length": 0,
            },
            "https://tracker.unknown-news-portal.id": {
                "title": "Enterprise Advertising Solutions",
                "meta_description": "Google Marketing Platform",
                "triggered_signals": "",
                "final_url": "https://marketingplatform.google.com/about/enterprise/",
                "reachable": True,
                "is_html": True,
                "status_code": 200,
                "text_length": 900,
            },
            "https://tokobunga-defaced.com": {
                "title": "Situs Slot Gacor Maxwin Zeus Deposit Dana",
                "meta_description": "Agen slot gacor pragmatic jackpot wd cepat",
                "triggered_signals": "banner_link_matches: slot gacor maxwin deposit withdraw",
                "final_url": "https://tokobunga-defaced.com/",
                "reachable": True,
                "is_html": True,
                "status_code": 200,
                "text_length": 1200,
            },
        }

        def fake_scrape(url: str, timeout: int = 6, verbose: bool = True):
            return self.scrape_map.get(
                url,
                {
                    "title": "",
                    "meta_description": "",
                    "triggered_signals": "",
                    "final_url": url,
                    "reachable": False,
                    "status_code": 0,
                    "text_length": 0,
                },
            )

        self.visual_calls = []

        def fake_visual(url: str = "", image_path: str = ""):
            self.visual_calls.append(url)
            if "grayzone-banner-demo.xyz" in url:
                return {
                    "visual_judol_flag": True,
                    "roboflow": {"enabled": True, "gambling_detected": True, "ad_count": 2},
                    "ocr": {
                        "ocr_combined_text": "SLOT GACOR MAXWIN DEPOSIT DANA",
                        "ocr_keywords_found": ["slot", "gacor", "maxwin", "deposit"],
                        "has_judol": True,
                    },
                }
            return {
                "visual_judol_flag": False,
                "roboflow": {"enabled": True, "gambling_detected": False, "ad_count": 0},
                "ocr": {"ocr_combined_text": "", "ocr_keywords_found": [], "has_judol": False},
            }

        def fake_upstream(request: DNSRecord, use_tcp: bool):
            qname = normalize_domain(str(request.q.qname))
            reply = request.reply()
            if qname == "cloaked-promo.example.net":
                reply.add_answer(
                    RR(request.q.qname, QTYPE.CNAME, rdata=CNAME("promo.adsterra.com."), ttl=300)
                )
                reply.add_answer(
                    RR("promo.adsterra.com.", QTYPE.A, rdata=A("203.0.113.55"), ttl=300)
                )
            else:
                reply.add_answer(RR(request.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=300))
            return reply

        self.inspector = DomainInspector(
            config=self.cfg,
            storage=self.storage,
            scrape_fn=fake_scrape,
            visual_fn=fake_visual,
            load_models_now=True,
        )
        self.server = JagantaraDNSServer(
            config=self.cfg,
            storage=self.storage,
            inspector=self.inspector,
            upstream_resolver=fake_upstream,
            enable_tcp=False,
        )
        self.server.start(start_inspector=True)

    def tearDown(self):
        self.server.stop()
        self.storage.close()
        self.tmpdir.cleanup()

    def _wait_verdict(self, domain: str, expected_statuses: set, timeout: float = 8.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            v = self.storage.get_verdict(domain)
            if v and v["status"] in expected_statuses:
                return v
            time.sleep(0.1)
        return self.storage.get_verdict(domain)

    def test_01_builtin_safe_and_doh_blocking(self):
        # Built-in safe domain resolves with full upstream TTL (300) and is logged as ALLOWLISTED
        resp = _query_udp("127.0.0.1", self.server.bound_port, "www.detik.com")
        self.assertEqual(resp.header.rcode, RCODE.NOERROR)
        self.assertEqual(resp.rr[0].ttl, 300)

        # DoH canary domain returns NXDOMAIN
        canary = _query_udp("127.0.0.1", self.server.bound_port, "use-application-dns.net")
        self.assertEqual(canary.header.rcode, RCODE.NXDOMAIN)

        # Public DoH resolver bootstrap domains return NXDOMAIN to prevent Chrome/Edge bypass
        doh_google = _query_udp("127.0.0.1", self.server.bound_port, "dns.google")
        self.assertEqual(doh_google.header.rcode, RCODE.NXDOMAIN)
        doh_cf = _query_udp("127.0.0.1", self.server.bound_port, "cloudflare-dns.com")
        self.assertEqual(doh_cf.header.rcode, RCODE.NXDOMAIN)

    def test_02_instant_fast_path_adnetwork_block(self):
        # Known gambling ad-network is blocked immediately on the VERY FIRST query (0.0.0.0)
        resp = _query_udp("127.0.0.1", self.server.bound_port, "cdn.adsterra.com")
        self.assertEqual(resp.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp.rr[0].rdata), "0.0.0.0")

        rules = self.storage.load_rule_snapshot()
        self.assertIsNotNone(rules.is_blocked("sub.adsterra.com"))

    def test_03_autonomous_first_query_inline_ml_block_and_wildcard(self):
        # Query #1: brand-new unseen gambling domain is inspected INLINE and BLOCKED ON QUERY #1!
        resp1 = _query_udp("127.0.0.1", self.server.bound_port, "promo.mystery-jackpot-demo.xyz")
        self.assertEqual(resp1.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp1.rr[0].rdata), "0.0.0.0")

        verdict = self._wait_verdict("promo.mystery-jackpot-demo.xyz", {"BLOCKED"})
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["status"], "BLOCKED")
        self.assertEqual(verdict["ml_label"], "judol")

        # Query #2: sibling subdomain on same apex is ALSO blocked automatically (wildcard)
        resp2 = _query_udp("127.0.0.1", self.server.bound_port, "login.mystery-jackpot-demo.xyz")
        self.assertEqual(str(resp2.rr[0].rdata), "0.0.0.0")

        # Query #3: redirect destination domain captured during scrape is ALSO blocked!
        resp3 = _query_udp("127.0.0.1", self.server.bound_port, "redirect-bandar-demo.vip")
        self.assertEqual(str(resp3.rr[0].rdata), "0.0.0.0")

        # Switch block_action to nxdomain -> returns NXDOMAIN
        self.storage.update_settings({"block_action": "nxdomain"})
        self.server.resolver.reload_rules()
        resp4 = _query_udp("127.0.0.1", self.server.bound_port, "promo.mystery-jackpot-demo.xyz")
        self.assertEqual(resp4.header.rcode, RCODE.NXDOMAIN)

        # Switch block_action to sinkhole -> returns configured sinkhole IP
        self.storage.update_settings({"block_action": "sinkhole"})
        self.server.resolver.reload_rules()
        resp5 = _query_udp("127.0.0.1", self.server.bound_port, "promo.mystery-jackpot-demo.xyz")
        self.assertEqual(resp5.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp5.rr[0].rdata), "192.168.1.100")

        # Switch mode to monitor -> does not block, logs MONITOR_WOULD_BLOCK
        self.storage.update_settings({"mode": "monitor"})
        self.server.resolver.reload_rules()
        resp6 = _query_udp("127.0.0.1", self.server.bound_port, "promo.mystery-jackpot-demo.xyz")
        self.assertEqual(resp6.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp6.rr[0].rdata), "93.184.216.34")
        recent = self.storage.get_recent_traffic(limit=1)
        self.assertEqual(recent[0]["action"], "MONITOR_WOULD_BLOCK")

        # Restore autonomous mode & manually unblock + whitelist -> immediately resolves again
        self.storage.update_settings({"mode": "autonomous", "block_action": "zero_ip"})
        self.storage.unblock_domain("promo.mystery-jackpot-demo.xyz", add_to_allowlist=True)
        self.server.resolver.reload_rules()
        resp7 = _query_udp("127.0.0.1", self.server.bound_port, "promo.mystery-jackpot-demo.xyz")
        self.assertEqual(resp7.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp7.rr[0].rdata), "93.184.216.34")

    def test_04_safe_domain_cached_and_not_blocked(self):
        resp1 = _query_udp("127.0.0.1", self.server.bound_port, "clean-hobby-blog.org")
        self.assertEqual(resp1.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp1.rr[0].rdata), "93.184.216.34")

        verdict = self._wait_verdict("clean-hobby-blog.org", {"SAFE"})
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["status"], "SAFE")

        # Subsequent query uses normal upstream TTL (cached safe)
        resp2 = _query_udp("127.0.0.1", self.server.bound_port, "clean-hobby-blog.org")
        self.assertEqual(resp2.header.rcode, RCODE.NOERROR)
        self.assertEqual(resp2.rr[0].ttl, 300)

    def test_05_stage2_visual_escalation_blocks_grayzone_banner_site(self):
        # Gray-zone site releases inline waiter quickly with short TTL while Stage 2 runs async
        resp1 = _query_udp("127.0.0.1", self.server.bound_port, "grayzone-banner-demo.xyz")
        self.assertEqual(resp1.header.rcode, RCODE.NOERROR)
        self.assertLessEqual(resp1.rr[0].ttl, 10)

        verdict = self._wait_verdict("grayzone-banner-demo.xyz", {"BLOCKED"})
        self.assertIsNotNone(verdict)
        self.assertEqual(verdict["status"], "BLOCKED")
        self.assertEqual(verdict["stage_used"], "STAGE2_VISUAL")
        self.assertTrue(verdict["visual_detected"])
        self.assertTrue(any("grayzone-banner-demo.xyz" in u for u in self.visual_calls))

        # Immediately blocked on next query (0.0.0.0)
        resp2 = _query_udp("127.0.0.1", self.server.bound_port, "grayzone-banner-demo.xyz")
        self.assertEqual(str(resp2.rr[0].rdata), "0.0.0.0")

    def test_06_cname_cloaking_blocked(self):
        resp = _query_udp("127.0.0.1", self.server.bound_port, "cloaked-promo.example.net")
        self.assertEqual(resp.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(resp.rr[0].rdata), "0.0.0.0")
        rules = self.storage.load_rule_snapshot()
        self.assertIsNotNone(rules.is_blocked("cloaked-promo.example.net"))

    def test_07_news_cdn_css_and_safe_redirect_never_false_positive_blocked(self):
        # 1. Empty CDN root (like akcdn.detik.net.id before allowlist) -> NON_WEB, NOT blocked!
        r1 = _query_udp("127.0.0.1", self.server.bound_port, "akcdn.unknown-news-portal.id")
        self.assertEqual(r1.header.rcode, RCODE.NOERROR)
        self.assertEqual(str(r1.rr[0].rdata), "93.184.216.34")
        v1 = self._wait_verdict("akcdn.unknown-news-portal.id", {"NON_WEB", "SAFE"})
        self.assertIsNotNone(v1)
        self.assertNotEqual(v1["status"], "BLOCKED")

        # 2. Non-HTML CSS asset host -> NON_WEB, NOT blocked!
        r2 = _query_udp("127.0.0.1", self.server.bound_port, "static.unknown-news-portal.id")
        self.assertEqual(str(r2.rr[0].rdata), "93.184.216.34")
        v2 = self._wait_verdict("static.unknown-news-portal.id", {"NON_WEB", "SAFE"})
        self.assertIsNotNone(v2)
        self.assertEqual(v2["status"], "NON_WEB")

        # 3. Redirect to built-in safe domain (marketingplatform.google.com) -> SAFE, NOT blocked!
        r3 = _query_udp("127.0.0.1", self.server.bound_port, "tracker.unknown-news-portal.id")
        self.assertEqual(str(r3.rr[0].rdata), "93.184.216.34")
        v3 = self._wait_verdict("tracker.unknown-news-portal.id", {"SAFE"})
        self.assertIsNotNone(v3)
        self.assertEqual(v3["status"], "SAFE")

        # Verify none of those created any BLOCK rules
        rules = self.storage.load_rule_snapshot()
        self.assertIsNone(rules.is_blocked("akcdn.unknown-news-portal.id"))
        self.assertIsNone(rules.is_blocked("static.unknown-news-portal.id"))
        self.assertIsNone(rules.is_blocked("tracker.unknown-news-portal.id"))

    def test_08_disguised_gambling_on_normal_domain_caught_autonomously_tier_b(self):
        # Normal-looking .com domain (Tier B) does not lag Query #1,
        # yet background ML still catches real gambling HTML and auto-blocks!
        r1 = _query_udp("127.0.0.1", self.server.bound_port, "tokobunga-defaced.com")
        self.assertEqual(r1.header.rcode, RCODE.NOERROR)
        self.assertLessEqual(r1.rr[0].ttl, 10)

        v = self._wait_verdict("tokobunga-defaced.com", {"BLOCKED"})
        self.assertIsNotNone(v)
        self.assertEqual(v["status"], "BLOCKED")

        # Next query is automatically blocked!
        r2 = _query_udp("127.0.0.1", self.server.bound_port, "tokobunga-defaced.com")
        self.assertEqual(str(r2.rr[0].rdata), "0.0.0.0")

    def test_09_dns_cache_hits_and_instant_block_invalidation(self):
        # First query populates RAM DNS cache; repeat queries must be served directly from cache
        hits_before = self.server.resolver._dns_cache.hits
        r1 = _query_udp("127.0.0.1", self.server.bound_port, "www.google.com")
        self.assertEqual(r1.header.rcode, RCODE.NOERROR)
        r2 = _query_udp("127.0.0.1", self.server.bound_port, "www.google.com")
        self.assertEqual(r2.header.rcode, RCODE.NOERROR)
        self.assertGreater(self.server.resolver._dns_cache.hits, hits_before)

        # Blocking a previously cached domain must take effect immediately (no stale cache leak)
        _query_udp("127.0.0.1", self.server.bound_port, "clean-hobby-blog.org")
        self._wait_verdict("clean-hobby-blog.org", {"SAFE"})
        _query_udp("127.0.0.1", self.server.bound_port, "clean-hobby-blog.org")
        self.storage.block_domain("clean-hobby-blog.org", source="MANUAL", reason="Test cache evict")
        self.server.resolver.reload_rules()
        r_blk = _query_udp("127.0.0.1", self.server.bound_port, "clean-hobby-blog.org")
        self.assertEqual(str(r_blk.rr[0].rdata), "0.0.0.0")

    def test_10_hedged_upstream_recovers_fast_when_primary_drops(self):
        import socket
        import threading

        # Primary UDP socket accepts packets and NEVER replies (simulates blackholed/dropped 1.1.1.1)
        dead_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead_sock.bind(("127.0.0.1", 0))
        dead_port = dead_sock.getsockname()[1]

        # Secondary UDP socket responds immediately with 203.0.113.77
        live_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        live_sock.bind(("127.0.0.1", 0))
        live_port = live_sock.getsockname()[1]
        live_sock.settimeout(3.0)

        stop_flag = threading.Event()

        def _serve_live():
            while not stop_flag.is_set():
                try:
                    data, addr = live_sock.recvfrom(4096)
                    req = DNSRecord.parse(data)
                    rep = req.reply()
                    rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("203.0.113.77"), ttl=120))
                    live_sock.sendto(rep.pack(), addr)
                except socket.timeout:
                    break
                except OSError:
                    break

        t = threading.Thread(target=_serve_live, daemon=True)
        t.start()
        try:
            fwd = _UpstreamForwarder(
                servers=[("127.0.0.1", dead_port), ("127.0.0.1", live_port)],
                timeout=2.0,
                hedge_delay=0.15,
            )
            t0 = time.perf_counter()
            resp = fwd.query(DNSRecord.question("fast-hedge.example.com", "A"), use_tcp=False)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertEqual(resp.header.rcode, RCODE.NOERROR)
            self.assertEqual(str(resp.rr[0].rdata), "203.0.113.77")
            # Must recover in ~150-600ms via hedge, NEVER waiting for full 2.0-3.0s timeout!
            self.assertLess(elapsed_ms, 900.0)
        finally:
            stop_flag.set()
            dead_sock.close()
            live_sock.close()
            t.join(timeout=1.0)


class TestFlaskDNSGuardEndpoints(unittest.TestCase):
    """Test Flask /dns-guard dashboard and REST API endpoints."""

    def setUp(self):
        import app as flask_app_mod

        self.tmpdir = tempfile.TemporaryDirectory()
        self.orig_storage = flask_app_mod.dns_guard_storage
        flask_app_mod.dns_guard_storage = DNSGuardStorage(
            os.path.join(self.tmpdir.name, "flask_dns_test.db")
        )
        flask_app_mod.app.config["TESTING"] = True
        self.client = flask_app_mod.app.test_client()
        self.flask_app_mod = flask_app_mod

    def tearDown(self):
        self.flask_app_mod.dns_guard_storage.close()
        self.flask_app_mod.dns_guard_storage = self.orig_storage
        self.tmpdir.cleanup()

    def test_dashboard_and_api_crud(self):
        r = self.client.get("/dns-guard")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Jagantara Autonomous DNS Guard", r.data)

        # Manual block -> verify in rules -> unblock -> allowlist
        r_blk = self.client.post(
            "/api/dns/block",
            json={"domain": "sub.slot-test-api.xyz", "reason": "Test block"},
        )
        self.assertEqual(r_blk.status_code, 200)
        self.assertEqual(r_blk.get_json()["pattern"], "slot-test-api.xyz")

        r_rules = self.client.get("/api/dns/rules?rule_type=BLOCK")
        self.assertEqual(len(r_rules.get_json()["items"]), 1)

        # Sinkhole page renders with 403
        r_page = self.client.get("/blocked?domain=sub.slot-test-api.xyz")
        self.assertEqual(r_page.status_code, 403)
        self.assertIn(b"Domain Terindikasi Judi Online", r_page.data)

        # Live settings update
        r_set = self.client.post(
            "/api/dns/settings",
            json={"mode": "monitor", "block_action": "zero_ip", "ml_block_threshold": 0.88},
        )
        self.assertEqual(r_set.status_code, 200)
        self.assertEqual(r_set.get_json()["settings"]["mode"], "monitor")

        # Unblock + allowlist
        r_unb = self.client.post(
            "/api/dns/unblock",
            json={"domain": "sub.slot-test-api.xyz", "allowlist": True},
        )
        self.assertEqual(r_unb.status_code, 200)
        self.assertEqual(r_unb.get_json()["allowed_pattern"], "slot-test-api.xyz")

        # Stats endpoint
        r_stats = self.client.get("/api/dns/stats")
        self.assertEqual(r_stats.status_code, 200)
        self.assertEqual(r_stats.get_json()["stats"]["active_allow_rules"], 1)


if __name__ == "__main__":
    unittest.main()
