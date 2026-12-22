"""Dynamic DNS (DDNS) blocker for Jagantara AI.

Monitors A-record changes for one or more target domains via DNS-over-HTTPS
(dns.google) and automatically updates Linux iptables INPUT rules to block
dedicated (non-CDN, non-LAN) malicious IPs.

Supports both:
- Standalone CLI mode (single-shot for cron, or --daemon continuous loop)
- Integrated mode inside Jagantara DNS Guard (auto-syncing blocked domains
  from SQLite and publishing live iptables snapshots for /ddns/status).

Environment variables:
    DDNS_DOMAIN          Comma-separated target domains (optional if synced from DNS Guard)
    DDNS_ALLOW_CIDRS     Extra comma-separated CIDRs to never block
    DDNS_STATE_FILE      Path to JSON state file (default: .ddns_state.json)
    DDNS_LOCK_FILE       Path to lock file (default: .ddns.lock)
    DDNS_DRY_RUN         Set to 'true' to log without modifying iptables (default: false)
    DDNS_SKIP_SHARED_CDN Skip blocking shared CDN IPs like Cloudflare (default: true)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

# Ensure repo root is on the path
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import requests  # already a hard dependency in requirements.txt

# ---------------------------------------------------------------------------
# Module constants & safety CIDRs
# ---------------------------------------------------------------------------
DEFAULT_DNS_RESOLVER = "https://dns.google/resolve"
LOCK_FILE = os.getenv("DDNS_LOCK_FILE", os.path.join(REPO_ROOT, ".ddns.lock"))
STATE_FILE = os.getenv("DDNS_STATE_FILE", os.path.join(REPO_ROOT, ".ddns_state.json"))

# Built-in safety CIDRs: NEVER block loopback, LAN, private networks, or Docker bridges!
BUILTIN_ALLOW_CIDRS: List[str] = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
]

# Shared multi-tenant CDN / PaaS IP ranges (blocking these in iptables would break
# legitimate websites sharing the same edge IP; these domains are safely blocked at DNS level).
SHARED_CDN_CIDRS_RAW: List[str] = [
    # Cloudflare IPv4
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    # Fastly
    "151.101.0.0/16",
    "199.232.0.0/16",
    # GitHub Pages
    "185.199.108.0/22",
    # Google / Firebase / Cloud Run
    "142.250.0.0/15",
    "172.217.0.0/16",
    "216.58.192.0/19",
    "199.36.158.0/24",
]

ALLOW_CIDRS: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
for _cidr in BUILTIN_ALLOW_CIDRS + os.getenv("DDNS_ALLOW_CIDRS", "").split(","):
    _cidr = _cidr.strip()
    if not _cidr:
        continue
    try:
        ALLOW_CIDRS.append(ipaddress.ip_network(_cidr, strict=False))
    except ValueError:
        pass

SHARED_CDN_NETS: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
    ipaddress.ip_network(c, strict=False) for c in SHARED_CDN_CIDRS_RAW
]

WIB_TZ = timezone(timedelta(hours=7))

LOGGER = logging.getLogger("ddns_blocker")
if not LOGGER.handlers:
    LOGGER.setLevel(logging.INFO)
    _HANDLER = logging.StreamHandler()
    _HANDLER.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    LOGGER.addHandler(_HANDLER)


# ---------------------------------------------------------------------------
# State persistence
# ---------------------------------------------------------------------------
def get_state_file(state_file: Optional[str] = None) -> str:
    return state_file or os.getenv("DDNS_STATE_FILE", STATE_FILE)


def _default_state() -> Dict[str, Any]:
    return {
        "domains": [],
        "manual_domains": [],
        "previous_ips": [],
        "blocked_ips": [],
        "ips_by_domain": {},
        "iptables_rules": [],
        "iptables_available": False,
        "iptables_error": "",
        "dry_run": False,
        "skip_shared_cdn": True,
        "sync_from_dns_guard": True,
        "last_run": None,
        "last_run_str": "Belum pernah dijalankan",
    }


def load_state(state_file: Optional[str] = None) -> Dict[str, Any]:
    """Load persisted state (previous IPs, last run timestamp, iptables snapshot)."""
    path = get_state_file(state_file)
    base = _default_state()
    if not os.path.isfile(path):
        return base
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f) or {}
            base.update(data)
            return base
    except Exception as exc:
        LOGGER.warning("Could not read state file %s: %s", path, exc)
        return base


def _load_state() -> Dict[str, Any]:
    return load_state()


def save_state(state: Dict[str, Any], state_file: Optional[str] = None) -> None:
    """Atomically persist state to disk."""
    path = get_state_file(state_file)
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        now = time.time()
        state["last_run"] = now
        state["last_run_str"] = datetime.fromtimestamp(now, tz=WIB_TZ).strftime(
            "%Y-%m-%d %H:%M:%S WIB"
        )
        tmp_path = f"{path}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, path)
    except Exception as exc:
        LOGGER.warning("Could not write state file %s: %s", path, exc)


def _save_state(state: Dict[str, Any]) -> None:
    save_state(state)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _is_locked() -> bool:
    if not os.path.isfile(LOCK_FILE):
        return False
    try:
        mtime = os.path.getmtime(LOCK_FILE)
        return (time.time() - mtime) < 600  # stale after 10 min
    except Exception:
        return True


def _set_lock() -> None:
    try:
        with open(LOCK_FILE, "w", encoding="utf-8") as f:
            f.write(str(time.time()))
    except Exception as exc:
        LOGGER.warning("Could not write DDNS lock: %s", exc)


def _release_lock() -> None:
    try:
        if os.path.isfile(LOCK_FILE):
            os.remove(LOCK_FILE)
    except Exception as exc:
        LOGGER.warning("Could not remove DDNS lock: %s", exc)


def _is_allowlisted(ip_str: str) -> bool:
    """Return True if *ip_str* falls inside built-in safe networks or DDNS_ALLOW_CIDRS."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # never pass malformed IPs to iptables
    return any(ip in net for net in ALLOW_CIDRS)


def is_shared_cdn_ip(ip_str: str) -> bool:
    """Return True if *ip_str* belongs to a known shared CDN/PaaS range (Cloudflare, etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in SHARED_CDN_NETS)


def _validate_ipv4(ip_str: str) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if isinstance(ip_obj, ipaddress.IPv4Address):
            return str(ip_obj)
    except ValueError:
        pass
    return None


def fetch_a_records(domain: str, timeout: int = 8) -> Set[str]:
    """Resolve A records via dns.google DoH with direct 1.1.1.1/8.8.8.8 fallback."""
    clean = domain.strip().lower().strip(".")
    if not clean:
        return set()
    ips: Set[str] = set()
    try:
        resp = requests.get(
            DEFAULT_DNS_RESOLVER,
            params={"name": clean, "type": "A"},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = resp.json()
        for ans in data.get("Answer", []):
            if ans.get("type") == 1 and ans.get("data"):
                valid = _validate_ipv4(str(ans["data"]))
                if valid:
                    ips.add(valid)
        if ips:
            LOGGER.info("Fetched A records for %s (DoH): %s", clean, sorted(ips))
            return ips
    except Exception as exc:
        LOGGER.warning("DoH lookup failed for %s (%s), trying direct DNS...", clean, exc)

    # Fallback: direct UDP DNS query to 1.1.1.1 / 8.8.8.8 (works even if dns.google is blocked)
    try:
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        resolver.lifetime = float(timeout)
        for rdata in resolver.resolve(clean, "A"):
            valid = _validate_ipv4(str(rdata))
            if valid:
                ips.add(valid)
        LOGGER.info("Fetched A records for %s (direct DNS): %s", clean, sorted(ips))
    except Exception as exc:
        LOGGER.error("Failed to fetch A records for %s: %s", clean, exc)
    return ips


# ---------------------------------------------------------------------------
# Firewall management (iptables) — safe subprocess implementation
# ---------------------------------------------------------------------------
def _iptables_bin() -> Optional[str]:
    for candidate in (shutil.which("iptables"), "/usr/sbin/iptables", "/sbin/iptables"):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def read_iptables_drop_rules() -> Tuple[bool, List[str], str]:
    """Read active INPUT DROP rules from iptables.

    Returns (available, drop_rules, error_message).
    """
    ipt = _iptables_bin()
    if not ipt:
        return False, [], "Binary iptables tidak terpasang di lingkungan ini."
    try:
        res = subprocess.run(
            [ipt, "-L", "INPUT", "-n", "--line-numbers"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "permission denied").strip()
            return False, [], f"Gagal membaca iptables: {err}"
        rules = [
            line.strip()
            for line in res.stdout.splitlines()
            if "DROP" in line
        ]
        return True, rules, ""
    except Exception as exc:
        return False, [], f"Exception membaca iptables: {exc}"


def _iptables_rule_exists(ipt: str, ip: str) -> bool:
    try:
        res = subprocess.run(
            [ipt, "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return res.returncode == 0
    except Exception:
        return False


def _iptables_add_block(ip: str, domain: str = "") -> bool:
    """Safely add a deduplicated iptables rule to drop inbound traffic from *ip*."""
    valid_ip = _validate_ipv4(ip)
    if not valid_ip or _is_allowlisted(valid_ip):
        return False
    ipt = _iptables_bin()
    if not ipt:
        LOGGER.warning("iptables binary not found; cannot block %s", valid_ip)
        return False
    try:
        if _iptables_rule_exists(ipt, valid_ip):
            return True
        tag = f"jagantara-ddns:{domain[:40]}" if domain else "jagantara-ddns"
        res = subprocess.run(
            [ipt, "-I", "INPUT", "-s", valid_ip, "-m", "comment", "--comment", tag, "-j", "DROP"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode != 0:
            # Fallback without comment module
            res = subprocess.run(
                [ipt, "-I", "INPUT", "-s", valid_ip, "-j", "DROP"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        if res.returncode == 0:
            LOGGER.info("iptables rule added for blocked IP %s (%s)", valid_ip, domain)
            return True
        LOGGER.warning(
            "iptables add failed (rc=%s) for %s: %s",
            res.returncode,
            valid_ip,
            (res.stderr or "").strip(),
        )
        return False
    except Exception as exc:
        LOGGER.error("Exception while adding iptables rule for %s: %s", valid_ip, exc)
        return False


def iptables_remove_block(ip: str) -> bool:
    """Remove all matching INPUT DROP rules for *ip*."""
    valid_ip = _validate_ipv4(ip)
    if not valid_ip:
        return False
    ipt = _iptables_bin()
    if not ipt:
        return False
    removed = False
    try:
        for _ in range(10):
            # Remove rule regardless of comment by locating its line number
            res = subprocess.run(
                [ipt, "-L", "INPUT", "-n", "--line-numbers"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if res.returncode != 0:
                break
            target_line = None
            for line in res.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[0].isdigit() and parts[1] == "DROP" and parts[4] == valid_ip:
                    target_line = parts[0]
                    break
            if not target_line:
                break
            del_res = subprocess.run(
                [ipt, "-D", "INPUT", target_line],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if del_res.returncode == 0:
                removed = True
            else:
                break
        if removed:
            LOGGER.info("Removed iptables DROP rule(s) for IP %s", valid_ip)
    except Exception as exc:
        LOGGER.error("Exception while removing iptables rule for %s: %s", valid_ip, exc)
    return removed


# ---------------------------------------------------------------------------
# Multi-domain sync (integrated with Jagantara DNS Guard + manual domains)
# ---------------------------------------------------------------------------
def sync_domains(
    domains: Iterable[str],
    dry_run: bool = False,
    skip_shared_cdn: bool = True,
    state_file: Optional[str] = None,
    manual_domains: Optional[List[str]] = None,
    sync_from_dns_guard: bool = True,
) -> Dict[str, Any]:
    """Resolve A-records for all monitored domains, apply safe iptables rules, and persist snapshot."""
    unique_domains: List[str] = []
    seen_d: Set[str] = set()
    for raw in domains:
        d = (raw or "").strip().lower().strip(".")
        if d and d not in seen_d:
            seen_d.add(d)
            unique_domains.append(d)

    all_ips: Set[str] = set()
    blocked_ips: List[str] = []
    skipped_ips: List[str] = []
    ips_by_domain: Dict[str, List[Dict[str, str]]] = {}

    for domain in unique_domains:
        resolved = fetch_a_records(domain)
        entries: List[Dict[str, str]] = []
        for ip in sorted(resolved):
            all_ips.add(ip)
            if _is_allowlisted(ip):
                entries.append({"ip": ip, "status": "skipped_allowlist", "note": "IP privat/LAN dilindungi"})
                skipped_ips.append(ip)
                continue
            if skip_shared_cdn and is_shared_cdn_ip(ip):
                entries.append({
                    "ip": ip,
                    "status": "skipped_cdn",
                    "note": "Shared CDN/Cloudflare IP — aman diblokir di level DNS Guard",
                })
                skipped_ips.append(ip)
                continue
            if dry_run:
                entries.append({"ip": ip, "status": "dry_run", "note": "Mode Dry-Run (tidak ubah iptables)"})
                continue
            if _iptables_add_block(ip, domain=domain):
                entries.append({"ip": ip, "status": "blocked", "note": "Aktif diblokir di iptables INPUT"})
                if ip not in blocked_ips:
                    blocked_ips.append(ip)
            else:
                entries.append({"ip": ip, "status": "error", "note": "Gagal menambahkan aturan iptables"})
        ips_by_domain[domain] = entries

    ipt_ok, ipt_rules, ipt_err = read_iptables_drop_rules()

    state = {
        "domains": unique_domains,
        "manual_domains": manual_domains if manual_domains is not None else unique_domains,
        "previous_ips": sorted(all_ips),
        "blocked_ips": sorted(blocked_ips),
        "skipped_ips": sorted(set(skipped_ips)),
        "ips_by_domain": ips_by_domain,
        "iptables_rules": ipt_rules,
        "iptables_available": ipt_ok,
        "iptables_error": ipt_err,
        "dry_run": dry_run,
        "skip_shared_cdn": skip_shared_cdn,
        "sync_from_dns_guard": sync_from_dns_guard,
    }
    save_state(state, state_file=state_file)
    return state


# ---------------------------------------------------------------------------
# Single-run check (backwards-compatible cron CLI)
# ---------------------------------------------------------------------------
def run_once(domain: str, dry_run: bool = False) -> Dict[str, Any]:
    """Check domain A-records once, block any new IPs, persist state."""
    domains = [d.strip() for d in (domain or "").split(",") if d.strip()]
    skip_cdn = os.getenv("DDNS_SKIP_SHARED_CDN", "true").strip().lower() in ("1", "true", "yes", "on")
    state = sync_domains(
        domains=domains,
        dry_run=dry_run,
        skip_shared_cdn=skip_cdn,
        manual_domains=domains,
        sync_from_dns_guard=False,
    )
    return {
        "domain": domain,
        "current_ips": state["previous_ips"],
        "new_ips": state["previous_ips"],
        "blocked": state["blocked_ips"],
        "skipped": state["skipped_ips"],
        "dry_run": dry_run,
    }


def run_daemon(domain: str, interval: int = 300, dry_run: bool = False) -> None:
    """Continuously monitor domain A-records every *interval* seconds."""
    LOGGER.info("Starting DDNS daemon for %s every %ss (dry_run=%s)", domain, interval, dry_run)
    while True:
        try:
            run_once(domain, dry_run=dry_run)
        except KeyboardInterrupt:
            LOGGER.info("DDNS daemon stopped by user.")
            break
        except Exception as exc:
            LOGGER.exception("Unexpected error in monitoring loop: %s", exc)
        time.sleep(interval)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(
        description="DDNS blocker for Jagantara AI – auto-block dedicated IPs of gambling domains."
    )
    parser.add_argument(
        "--domain",
        required=True,
        help="Target domain(s) to monitor (comma-separated, e.g. slot88.xyz).",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=300,
        help="Polling interval in seconds (only used with --daemon; default 300).",
    )
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Run continuously in a loop instead of a single check.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Log blocked IPs without modifying iptables.",
    )
    args = parser.parse_args(argv)

    if _is_locked():
        LOGGER.error("Another DDNS instance appears to be running – exiting.")
        sys.exit(1)

    _set_lock()
    try:
        if args.daemon:
            run_daemon(args.domain, interval=args.interval, dry_run=args.dry_run)
        else:
            result = run_once(args.domain, dry_run=args.dry_run)
            print(json.dumps({"status": "ok", **result}, ensure_ascii=False, indent=2))
    finally:
        _release_lock()


if __name__ == "__main__":
    main()
