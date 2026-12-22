"""Domain normalization, noise filtering, built-in allowlist, and safe block scoping."""

from __future__ import annotations

import ipaddress
import re
from typing import Set, Tuple

try:
    import tldextract

    # Offline PSL snapshot only — never make HTTP requests during DNS startup.
    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
except Exception:
    _TLD_EXTRACTOR = None

try:
    from predict import KNOWN_JUDOL_AD_NETWORKS, TRUSTED_NEWS_DOMAINS
except Exception:
    KNOWN_JUDOL_AD_NETWORKS = []
    TRUSTED_NEWS_DOMAINS = []

# Internal / non-public suffixes that should never be sent to the ML inspector.
LOCAL_ONLY_SUFFIXES: Set[str] = {
    "local",
    "lan",
    "home",
    "arpa",
    "internal",
    "localhost",
    "localdomain",
    "corp",
    "intranet",
    "home.arpa",
    "localnet",
    "example",
    "invalid",
    "test",
}

# Browser DNS-over-HTTPS canary domains (Mozilla Firefox RFC / Apple iCloud Private Relay).
DOH_CANARY_DOMAINS: Set[str] = {
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
}

# Public DoH/DoT resolver bootstrap domains: blocking these forces Chrome/Edge/Android
# to fall back to Jagantara LAN DNS instead of silently bypassing port 53 over HTTPS.
# (Jagantara DNS itself forwards upstream via raw IP 1.1.1.1 / 8.8.8.8 so it is unaffected.)
DOH_BYPASS_DOMAINS: Set[str] = {
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.opendns.com",
    "dns.nextdns.io",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
    "dns.switch.ch",
}

# Multi-tenant / shared-hosting platforms: if a gambling page is hosted on a
# subdomain here, block ONLY that exact subdomain — never wildcard the platform!
SHARED_HOSTING_SUFFIXES: Set[str] = {
    "blogspot.com",
    "blogspot.co.id",
    "wordpress.com",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "netlify.app",
    "vercel.app",
    "web.app",
    "firebaseapp.com",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "sites.google.com",
    "wixsite.com",
    "weebly.com",
    "carrd.co",
    "linktr.ee",
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "t.me",
    "my.canva.site",
    "notion.site",
    "replit.app",
    "railway.app",
    "onrender.com",
    "fly.dev",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "000webhostapp.com",
    "rf.gd",
    "epizy.com",
    "infinityfreeapp.com",
    "lovable.app",
    "supabase.co",
    "surge.sh",
    "glitch.me",
    "pythonanywhere.com",
    "bubbleapps.io",
    "framer.website",
    "webflow.io",
    "b-cdn.net",
    "r2.dev",
    "storage.googleapis.com",
    "blob.core.windows.net",
}

# Curated built-in safe suffixes (OS, DNS/PKI, CDNs, dev infra, banking, gov/edu, trusted news).
BUILTIN_SAFE_SUFFIXES: Set[str] = {
    # Indonesian government, education, military & official TLDs
    "go.id",
    "ac.id",
    "sch.id",
    "mil.id",
    "gov",
    # Core DNS / NTP / PKI / Certificates
    "ntp.org",
    "digicert.com",
    "letsencrypt.org",
    "lencr.org",
    "pki.goog",
    "sectigo.com",
    "globalsign.com",
    "verisign.com",
    "entrust.net",
    "cloudflare.com",
    "cloudflareinsights.com",
    # Telemetry / observability / dev SaaS (non-web noise reduction)
    "sentry.io",
    "posthog.com",
    "datadoghq.com",
    "clarity.ms",
    "google-analytics.com",
    "googletagmanager.com",
    "gravatar.com",
    "stripe.com",
    "midtrans.com",
    "vscode.dev",
    "visualstudio.com",
    "cursor.sh",
    # Google / Android / YouTube (excluding sites.google.com which is checked first)
    "google.com",
    "google.co.id",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gvt1.com",
    "gvt2.com",
    "youtube.com",
    "ytimg.com",
    "ggpht.com",
    "android.com",
    "recaptcha.net",
    # Apple / iOS / macOS
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "cdn-apple.com",
    "apple-dns.net",
    # Microsoft / Windows
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "msftncsi.com",
    "msftconnecttest.com",
    "live.com",
    "office.com",
    "office365.com",
    "bing.com",
    "msn.com",
    "skype.com",
    "azure.com",
    "msedge.net",
    "sfx.ms",
    # Major CDNs & Dev infrastructure
    "akamai.net",
    "akamaiedge.net",
    "akamaitechnologies.com",
    "akadns.net",
    "fastly.net",
    "fastlylb.net",
    "jsdelivr.net",
    "unpkg.com",
    "mozilla.org",
    "mozilla.com",
    "firefox.com",
    "ubuntu.com",
    "debian.org",
    "canonical.com",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "npmjs.org",
    "pypi.org",
    "python.org",
    "docker.com",
    "docker.io",
    "openai.com",
    "anthropic.com",
    "chatgpt.com",
    "claude.ai",
    "roboflow.com",
    # Major social, messaging, streaming, knowledge
    "whatsapp.com",
    "whatsapp.net",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "cdninstagram.com",
    "tiktok.com",
    "tiktokcdn.com",
    "tiktokv.com",
    "twitter.com",
    "x.com",
    "twimg.com",
    "linkedin.com",
    "licdn.com",
    "discord.com",
    "discordapp.com",
    "discord.gg",
    "telegram.org",
    "zoom.us",
    "spotify.com",
    "scdn.co",
    "netflix.com",
    "nflxvideo.net",
    "wikipedia.org",
    "wikimedia.org",
    "stackoverflow.com",
    "reddit.com",
    "amazon.com",
    # Indonesian banking, fintech, e-commerce, ISP
    "bca.co.id",
    "klikbca.com",
    "bri.co.id",
    "bankmandiri.co.id",
    "bni.co.id",
    "cimbniaga.co.id",
    "bsi.co.id",
    "tokopedia.com",
    "tokopedia.net",
    "shopee.co.id",
    "shopeemobile.com",
    "lazada.co.id",
    "blibli.com",
    "bukalapak.com",
    "gojek.com",
    "gopay.co.id",
    "ovo.id",
    "dana.id",
    "grab.com",
    "traveloka.com",
    "tiket.com",
    "telkom.co.id",
    "telkomsel.com",
    "indihome.co.id",
    "xl.co.id",
    "indosatooredoo.com",
} | {d.strip().lower() for d in TRUSTED_NEWS_DOMAINS if d.strip()}

_KNOWN_ADNET_SET: Set[str] = {
    d.strip().lower() for d in KNOWN_JUDOL_AD_NETWORKS if d.strip()
}

# Common 2-part public suffixes for fallback when tldextract isn't available.
_TWO_PART_TLDS: Set[str] = {
    "co.id",
    "or.id",
    "ac.id",
    "go.id",
    "sch.id",
    "web.id",
    "my.id",
    "biz.id",
    "mil.id",
    "co.uk",
    "org.uk",
    "com.sg",
    "com.my",
    "com.au",
    "co.jp",
}

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(raw: str) -> str:
    """Normalize a DNS name or URL host into a lowercase FQDN without trailing dot."""
    if not raw:
        return ""
    text = raw.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    text = text.split("?", 1)[0]
    text = text.split("#", 1)[0]
    if ":" in text and not text.startswith("["):
        text = text.split(":", 1)[0]
    text = text.strip(".")
    if not text:
        return ""
    try:
        text = text.encode("idna").decode("ascii").lower()
    except Exception:
        pass
    return text


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def domain_matches_suffix(domain: str, suffix: str) -> bool:
    """Return True if *domain* equals *suffix* or is a subdomain of *suffix*."""
    d = normalize_domain(domain)
    s = normalize_domain(suffix)
    if not d or not s:
        return False
    return d == s or d.endswith("." + s)


def domain_matches_any(domain: str, suffixes: Set[str]) -> bool:
    """Fast O(label_count) suffix check against a set of domain suffixes."""
    d = normalize_domain(domain)
    if not d:
        return False
    if d in suffixes:
        return True
    idx = d.find(".")
    while idx != -1:
        parent = d[idx + 1 :]
        if parent in suffixes:
            return True
        idx = d.find(".", idx + 1)
    return False


def is_valid_public_domain(domain: str) -> bool:
    """Return True if *domain* is a publicly routable DNS name suitable for ML inspection."""
    d = normalize_domain(domain)
    if not d or "." not in d or len(d) > 253:
        return False
    if is_ip_address(d):
        return False
    if d.startswith("_") or "._" in d:
        return False
    if domain_matches_any(d, LOCAL_ONLY_SUFFIXES):
        return False

    labels = d.split(".")
    if len(labels) < 2:
        return False
    if labels[-1].isdigit():
        return False
    return all(_LABEL_RE.match(lbl) is not None for lbl in labels)


def extract_registrable_domain(domain: str) -> str:
    """Extract apex / registrable domain (eTLD+1), e.g. 'promo.slot88.xyz' -> 'slot88.xyz'."""
    d = normalize_domain(domain)
    if not d:
        return ""
    if _TLD_EXTRACTOR is not None:
        try:
            ext = _TLD_EXTRACTOR(d)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
        except Exception:
            pass
    parts = d.split(".")
    if len(parts) <= 2:
        return d
    if ".".join(parts[-2:]) in _TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_shared_hosting_subdomain(domain: str) -> bool:
    """Return True if *domain* is a subdomain hosted on a multi-tenant platform."""
    d = normalize_domain(domain)
    if not d:
        return False
    for platform in SHARED_HOSTING_SUFFIXES:
        if d.endswith("." + platform):
            return True
    return False


def compute_block_scope(domain: str) -> Tuple[str, bool]:
    """Determine safe blocklist scope: (pattern, include_subdomains).

    - Normal gambling domain (e.g. 'm.slotgacor88.xyz') -> ('slotgacor88.xyz', True)
      so all subdomains are blocked.
    - Shared-hosting subdomain (e.g. 'slotgacor.blogspot.com') -> ('slotgacor.blogspot.com', True)
      so ONLY that tenant (and its sub-paths/subdomains) is blocked, never 'blogspot.com'.
    """
    d = normalize_domain(domain)
    if not d:
        return "", False

    # If the domain itself IS a shared platform root, never wildcard-block it
    if d in SHARED_HOSTING_SUFFIXES:
        return d, False

    if is_shared_hosting_subdomain(d):
        # Keep the tenant subdomain level (e.g. 'a.b.pages.dev' -> 'b.pages.dev')
        for platform in SHARED_HOSTING_SUFFIXES:
            suffix = "." + platform
            if d.endswith(suffix):
                prefix = d[: -len(suffix)]
                tenant = prefix.split(".")[-1]
                return f"{tenant}.{platform}", True
        return d, False

    apex = extract_registrable_domain(d)
    return (apex or d), True


def is_builtin_safe(domain: str) -> bool:
    """Return True if *domain* belongs to the curated built-in safe list."""
    d = normalize_domain(domain)
    if not d:
        return False
    # Never auto-exempt attacker-controlled shared hosting subdomains (e.g. sites.google.com)
    if is_shared_hosting_subdomain(d) or d in SHARED_HOSTING_SUFFIXES:
        return False
    return domain_matches_any(d, BUILTIN_SAFE_SUFFIXES)


def is_known_judol_ad_network(domain: str) -> bool:
    """Return True if *domain* matches a known gambling ad/popunder network."""
    return domain_matches_any(domain, _KNOWN_ADNET_SET)


def is_doh_canary(domain: str) -> bool:
    """Return True if *domain* is a browser DoH canary domain."""
    return normalize_domain(domain) in DOH_CANARY_DOMAINS


def is_doh_bypass_domain(domain: str) -> bool:
    """Return True if *domain* is a public DoH/DoT resolver bootstrap endpoint."""
    return domain_matches_any(domain, DOH_BYPASS_DOMAINS)
