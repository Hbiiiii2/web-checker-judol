"""Dynamic DNS (DDNS) blocker for Jagantara AI.

Monitors A‑record changes for a target domain via DNS-over‑HTTPS (dns.google)
and automatically updates iptables to block new IPs.

Designed to be cron‑friendly: by default it runs **once** per invocation,
compares against a persisted state file, blocks any *new* IPs, then exits.
Cron (or Windows Task Scheduler) is what makes it "autonomous".

Usage (single run — recommended for cron):
    python ddns_blocker.py --domain example-slot.xyz

Usage (daemon / continuous loop):
    python ddns_blocker.py --domain example-slot.xyz --daemon --interval 300

Usage (dry‑run — log only, do not touch iptables):
    python ddns_blocker.py --domain example-slot.xyz --dry-run

Environment variables:
    DDNS_ALLOW_CIDRS   Comma‑separated CIDRs to never block (e.g. 192.168.0.0/16,10.0.0.0/8)
    DDNS_STATE_FILE    Path to JSON state file (default: .ddns_state.json next to this file)
    DDNS_LOCK_FILE     Path to lock file (default: .ddns.lock next to this file)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
import logging
from typing import Set, Dict, Any

# Ensure repo root is on the path
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import requests  # already a hard dependency in requirements.txt

# ---------------------------------------------------------------------------
# Module constants
# ---------------------------------------------------------------------------
DEFAULT_DNS_RESOLVER = "https://dns.google/resolve"
LOCK_FILE = os.getenv("DDNS_LOCK_FILE", os.path.join(REPO_ROOT, ".ddns.lock"))
STATE_FILE = os.getenv("DDNS_STATE_FILE", os.path.join(REPO_ROOT, ".ddns_state.json"))

ALLOW_CIDRS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
_raw_cidrs = os.getenv("DDNS_ALLOW_CIDRS", "")
for cidr in _raw_cidrs.split(","):
    cidr = cidr.strip()
    if not cidr:
        continue
    try:
        ALLOW_CIDRS.append(ipaddress.ip_network(cidr, strict=False))
    except ValueError:
        # Silently ignore malformed CIDRs; operator should fix .env
        pass

LOGGER = logging.getLogger("ddns_blocker")
LOGGER.setLevel(logging.INFO)
_HANDLER = logging.StreamHandler()
_HANDLER.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
LOGGER.addHandler(_HANDLER)


# ---------------------------------------------------------------------------
# State persistence
# ---------------------------------------------------------------------------
def _load_state() -> Dict[str, Any]:
    """Load persisted state (previous IPs, last run timestamp)."""
    if not os.path.isfile(STATE_FILE):
        return {"previous_ips": [], "last_run": None}
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as exc:
        LOGGER.warning(f"Could not read state file {STATE_FILE}: {exc}")
        return {"previous_ips": [], "last_run": None}


def _save_state(state: Dict[str, Any]) -> None:
    """Persist state to disk."""
    try:
        state["last_run"] = time.time()
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
    except Exception as exc:
        LOGGER.warning(f"Could not write state file {STATE_FILE}: {exc}")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _is_locked() -> bool:
    if not os.path.isfile(LOCK_FILE):
        return False
    try:
        mtime = os.path.getmtime(LOCK_FILE)
        return (time.time() - mtime) < 600  # stale after 10 min
    except Exception:
        return True


def _set_lock() -> None:
    try:
        with open(LOCK_FILE, "w") as f:
            f.write(str(time.time()))
    except Exception as exc:
        LOGGER.warning(f"Could not write DDNS lock: {exc}")


def _release_lock() -> None:
    try:
        if os.path.isfile(LOCK_FILE):
            os.remove(LOCK_FILE)
    except Exception as exc:
        LOGGER.warning(f"Could not remove DDNS lock: {exc}")


def _is_allowlisted(ip_str: str) -> bool:
    """Return True if *ip_str* falls inside any DDNS_ALLOW_CIDRS."""
    if not ALLOW_CIDRS:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in ALLOW_CIDRS)


def fetch_a_records(domain: str) -> Set[str]:
    """Resolve A records via dns.google and return a set of IP strings."""
    try:
        resp = requests.get(
            "https://dns.google/resolve",
            params={"name": domain, "type": "A"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json()
        answers = data.get("Answer", [])
        ips = {
            ans["data"]
            for ans in answers
            if ans.get("type") == "A" and ans.get("data")
        }
        LOGGER.info(f"Fetched A records for {domain}: {sorted(ips)}")
        return ips
    except Exception as exc:
        LOGGER.error(f"Failed to fetch A records for {domain}: {exc}")
        return set()


# ---------------------------------------------------------------------------
# Firewall management (iptables)
# ---------------------------------------------------------------------------
def _iptables_add_block(ip: str) -> bool:
    """Add an iptables rule to block inbound traffic from *ip*."""
    try:
        cmd = f"iptables -I INPUT -s {ip} -j DROP"
        ret = os.system(cmd)
        if ret == 0:
            LOGGER.info(f"iptables rule added for blocked IP {ip}")
            return True
        else:
            LOGGER.warning(f"iptables command failed (ret={ret}) for IP {ip}")
            return False
    except Exception as exc:
        LOGGER.error(f"Exception while adding iptables rule for {ip}: {exc}")
        return False


# ---------------------------------------------------------------------------
# Single‑run check (cron‑friendly)
# ---------------------------------------------------------------------------
def run_once(domain: str, dry_run: bool = False) -> Dict[str, Any]:
    """Check domain A‑records once, block any new IPs, persist state.

    Returns a dict summarizing what happened.
    """
    state = _load_state()
    previous_ips: Set[str] = set(state.get("previous_ips", []))

    current_ips = fetch_a_records(domain)

    new_ips = current_ips - previous_ips
    blocked: list[str] = []
    skipped: list[str] = []

    if new_ips:
        LOGGER.warning(f"New IPs detected for {domain}: {sorted(new_ips)}")
        for ip in sorted(new_ips):
            if _is_allowlisted(ip):
                LOGGER.info(f"Allowlisted IP {ip} skipped (matches DDNS_ALLOW_CIDRS)")
                skipped.append(ip)
                continue
            if dry_run:
                LOGGER.info(f"[DRY RUN] Would block IP {ip} via iptables")
                blocked.append(ip)  # counted as "would block"
            else:
                if _iptables_add_block(ip):
                    blocked.append(ip)

    # Persist current IPs as the new baseline
    _save_state({"previous_ips": sorted(current_ips)})

    return {
        "domain": domain,
        "current_ips": sorted(current_ips),
        "new_ips": sorted(new_ips),
        "blocked": blocked,
        "skipped": skipped,
        "dry_run": dry_run,
    }


# ---------------------------------------------------------------------------
# Daemon / continuous loop (optional)
# ---------------------------------------------------------------------------
def run_daemon(domain: str, interval: int = 300, dry_run: bool = False) -> None:
    """Continuously monitor domain A‑records every *interval* seconds."""
    LOGGER.info(
        f"Starting DDNS daemon for {domain} every {interval}s (dry_run={dry_run})"
    )
    while True:
        try:
            run_once(domain, dry_run=dry_run)
        except KeyboardInterrupt:
            LOGGER.info("DDNS daemon stopped by user.")
            break
        except Exception as exc:
            LOGGER.exception(f"Unexpected error in monitoring loop: {exc}")
        time.sleep(interval)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def main(argv=None) -> None:
    parser = argparse.ArgumentParser(
        description="DDNS blocker for Jagantara AI – auto‑block new IPs of a domain."
    )
    parser.add_argument(
        "--domain",
        required=True,
        help="Target domain to monitor (e.g. example-slot.xyz).",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=300,
        help="Polling interval in seconds (only used with --daemon; default 300 = 5 min).",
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

    # Simple process‑level lock
    if _is_locked():
        LOGGER.error("Another DDNS instance appears to be running – exiting.")
        sys.exit(1)

    _set_lock()
    try:
        if args.daemon:
            run_daemon(args.domain, interval=args.interval, dry_run=args.dry_run)
        else:
            result = run_once(args.domain, dry_run=args.dry_run)
            print(
                json.dumps(
                    {
                        "status": "ok",
                        "domain": result["domain"],
                        "current_ips": result["current_ips"],
                        "new_ips": result["new_ips"],
                        "blocked": result["blocked"],
                        "skipped": result["skipped"],
                        "dry_run": result["dry_run"],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
    finally:
        _release_lock()


if __name__ == "__main__":
    main()