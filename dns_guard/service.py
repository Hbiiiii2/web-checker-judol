"""CLI runner for Jagantara Autonomous DNS Guard.

Usage:
    # Development / local test (non-privileged port 5353):
    python -m dns_guard.service --port 5353

    # Production LAN DNS server on Ubuntu (port 53, requires sudo or CAP_NET_BIND_SERVICE):
    sudo .venv/bin/python -m dns_guard.service --host 0.0.0.0 --port 53
"""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
import threading
import time

# Ensure repository root is importable
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from dotenv import load_dotenv

load_dotenv(os.path.join(REPO_ROOT, ".env"))

import ddns_blocker
from dns_guard.config import load_config, parse_upstream_servers
from dns_guard.dns_server import JagantaraDNSServer

LOGGER = logging.getLogger("dns_guard.service")


def _run_ddns_sync_once(storage) -> None:
    """Sync monitored DDNS domains (DNS Guard BLOCK rules + manual domains) & iptables snapshot."""
    settings = storage.get_settings()

    # Process any pending IP removal requests sent from /ddns/status dashboard
    pending_removals = settings.get("ddns_remove_ips") or []
    if pending_removals:
        for ip in list(pending_removals):
            ddns_blocker.iptables_remove_block(str(ip))
        storage.set_setting("ddns_remove_ips", [])

    env_domains = [
        d.strip().lower()
        for d in os.getenv("DDNS_DOMAIN", "").split(",")
        if d.strip()
    ]
    manual_domains = settings.get("ddns_manual_domains")
    if manual_domains is None:
        manual_domains = env_domains
    sync_from_dns_guard = bool(settings.get("ddns_sync_from_dns_guard", True))
    dry_run = bool(
        settings.get(
            "ddns_dry_run",
            os.getenv("DDNS_DRY_RUN", "false").strip().lower() in ("1", "true", "yes"),
        )
    )
    skip_shared_cdn = bool(
        settings.get(
            "ddns_skip_shared_cdn",
            os.getenv("DDNS_SKIP_SHARED_CDN", "true").strip().lower() in ("1", "true", "yes"),
        )
    )

    domains = list(manual_domains)
    if sync_from_dns_guard:
        for rule in storage.get_rules(rule_type="BLOCK", limit=100):
            pat = str(rule.get("pattern") or "").strip().lower()
            if pat and pat not in domains:
                domains.append(pat)

    ddns_blocker.sync_domains(
        domains=domains,
        dry_run=dry_run,
        skip_shared_cdn=skip_shared_cdn,
        manual_domains=list(manual_domains),
        sync_from_dns_guard=sync_from_dns_guard,
    )


def _start_ddns_sync_thread(storage, stop_event: threading.Event) -> threading.Thread:
    interval = max(15, int(os.getenv("DDNS_SYNC_INTERVAL", "60") or "60"))

    def _loop():
        last_sync = 0.0
        last_trigger = 0.0
        while not stop_event.is_set():
            try:
                settings = storage.get_settings()
                trigger_ts = float(settings.get("ddns_trigger_ts", 0) or 0)
                has_removals = bool(settings.get("ddns_remove_ips"))
                now = time.time()
                if has_removals or trigger_ts > last_trigger or (now - last_sync) >= interval:
                    _run_ddns_sync_once(storage)
                    last_sync = time.time()
                    last_trigger = max(last_trigger, trigger_ts)
            except Exception as exc:
                LOGGER.warning("[DDNS-Sync] Sync cycle failed: %s", exc)
            stop_event.wait(2.0)

    t = threading.Thread(target=_loop, name="jagantara-ddns-sync", daemon=True)
    t.start()
    return t


def _setup_logging(verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def main(argv=None) -> None:
    cfg = load_config()
    parser = argparse.ArgumentParser(
        description="Jagantara Autonomous DNS Guard — Passive DNS Traffic Monitor & ML Domain Blocker"
    )
    parser.add_argument("--host", default=cfg.listen_host, help=f"Bind IP (default: {cfg.listen_host})")
    parser.add_argument("--port", type=int, default=cfg.listen_port, help=f"DNS port (default: {cfg.listen_port})")
    parser.add_argument(
        "--mode",
        choices=["autonomous", "monitor"],
        default=cfg.mode,
        help="autonomous = auto-block detected domains; monitor = log & detect only",
    )
    parser.add_argument(
        "--block-action",
        choices=["nxdomain", "zero_ip", "sinkhole"],
        default=cfg.block_action,
        help="DNS reply type for blocked domains",
    )
    parser.add_argument(
        "--sinkhole-ip",
        default=cfg.sinkhole_ip,
        help=f"Sinkhole IP when --block-action=sinkhole (default: {cfg.sinkhole_ip})",
    )
    parser.add_argument(
        "--upstream",
        default=",".join(f"{h}:{p}" for h, p in cfg.upstream_servers),
        help="Comma-separated upstream DNS servers (default: 1.1.1.1:53,8.8.8.8:53)",
    )
    parser.add_argument("--db", default=cfg.db_path, help=f"SQLite DB path (default: {cfg.db_path})")
    parser.add_argument("--workers", type=int, default=cfg.worker_threads, help="Async ML worker threads")
    parser.add_argument("--no-visual", action="store_true", help="Disable Stage 2 Playwright+Roboflow escalation")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    args = parser.parse_args(argv)

    _setup_logging(verbose=args.verbose)

    cfg.listen_host = args.host
    cfg.listen_port = args.port
    cfg.mode = args.mode
    cfg.block_action = args.block_action
    cfg.sinkhole_ip = args.sinkhole_ip
    cfg.upstream_servers = parse_upstream_servers(args.upstream)
    cfg.db_path = args.db
    cfg.worker_threads = max(1, args.workers)
    if args.no_visual:
        cfg.enable_visual_escalation = False

    server = JagantaraDNSServer(config=cfg)

    # Seed initial runtime settings into SQLite if not yet configured
    existing = server.storage.get_settings()
    seed = {}
    for k, v in (
        ("mode", cfg.mode),
        ("block_action", cfg.block_action),
        ("sinkhole_ip", cfg.sinkhole_ip),
        ("inline_inspect_timeout", cfg.inline_inspect_timeout),
        ("unknown_ttl", cfg.unknown_ttl),
        ("blocked_ttl", cfg.blocked_ttl),
        ("ml_block_threshold", cfg.ml_block_threshold),
        ("ml_escalate_low", cfg.ml_escalate_low),
        ("enable_visual_escalation", cfg.enable_visual_escalation),
        ("strict_lexical_block", cfg.strict_lexical_block),
        ("block_doh_canary", cfg.block_doh_canary),
        ("block_doh_resolvers", cfg.block_doh_resolvers),
    ):
        if k not in existing:
            seed[k] = v
    if seed:
        server.storage.update_settings(seed)

    stop_requested = False
    ddns_stop = threading.Event()

    def _handle_signal(signum, _frame):
        nonlocal stop_requested
        stop_requested = True
        ddns_stop.set()

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)

    try:
        server.start()
    except PermissionError:
        print(
            f"\n[!] Gagal bind port {cfg.listen_port} (Permission denied).\n"
            f"    - Untuk port 53 di Linux: jalankan dengan sudo atau berikan CAP_NET_BIND_SERVICE.\n"
            f"    - Untuk testing lokal tanpa root: gunakan --port 5353.\n",
            file=sys.stderr,
        )
        sys.exit(1)
    except OSError as exc:
        print(
            f"\n[!] Gagal bind {cfg.listen_host}:{cfg.listen_port} ({exc}).\n"
            f"    - Di Ubuntu, pastikan systemd-resolved tidak mengunci port 53 "
            f"atau bind ke IP LAN spesifik (mis. --host 192.168.1.100 --port 53).\n",
            file=sys.stderr,
        )
        sys.exit(1)

    print("=" * 66)
    print("  JAGANTARA AI — AUTONOMOUS DNS GUARD SERVICE")
    print("=" * 66)
    print(f"  DNS Listen   : {cfg.listen_host}:{server.bound_port} (UDP + TCP | Pooled)")
    print(f"  Upstream DNS : {', '.join(f'{h}:{p}' for h, p in cfg.upstream_servers)} (Hedge {int(cfg.upstream_hedge_delay * 1000)}ms | Timeout {cfg.upstream_timeout}s)")
    print(f"  DNS Cache    : {cfg.dns_cache_size} entries (In-Memory LRU + Singleflight)")
    print(f"  Mode         : {cfg.mode.upper()} | Block Action: {cfg.block_action.upper()} | Tier-A Inline: {cfg.inline_inspect_timeout}s")
    print(f"  ML Workers   : {cfg.worker_threads} Stage-1 + {cfg.visual_worker_threads} Visual | Visual Escalation: {cfg.enable_visual_escalation}")
    print(f"  Database     : {cfg.db_path}")
    print("-" * 66)
    print("  Uji cepat    : nslookup <domain> 127.0.0.1" + (f" (port {server.bound_port})" if server.bound_port != 53 else ""))
    print("  Dashboard    : http://localhost:8080/dns-guard")
    print("  Tekan Ctrl+C untuk berhenti.")
    print("=" * 66, flush=True)

    # Start integrated DDNS & host iptables monitor (shares /app/output/ddns_state.json)
    ddns_thread = _start_ddns_sync_thread(server.storage, ddns_stop)

    try:
        while not stop_requested:
            time.sleep(0.5)
    finally:
        ddns_stop.set()
        ddns_thread.join(timeout=3.0)
        server.stop()


if __name__ == "__main__":
    main()
