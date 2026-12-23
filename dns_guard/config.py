"""Configuration for Jagantara Autonomous DNS Guard."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import List, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def parse_upstream_servers(raw: str) -> List[Tuple[str, int]]:
    """Parse comma-separated upstream DNS servers like '1.1.1.1:53,8.8.8.8'."""
    servers: List[Tuple[str, int]] = []
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item and not item.startswith("["):
            host, port_s = item.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                port = 53
            servers.append((host.strip(), port))
        else:
            servers.append((item, 53))
    return servers or [("1.1.1.1", 53), ("8.8.8.8", 53)]


@dataclass
class DNSGuardConfig:
    """Runtime settings for Jagantara DNS Guard."""

    listen_host: str = "0.0.0.0"
    listen_port: int = 53
    upstream_servers: List[Tuple[str, int]] = field(
        default_factory=lambda: [("1.1.1.1", 53), ("8.8.8.8", 53)]
    )
    upstream_timeout: float = 2.0
    upstream_hedge_delay: float = 0.25
    dns_cache_size: int = 8192

    db_path: str = os.path.join(REPO_ROOT, "output", "dns_guard.db")

    # 'autonomous' = actively block detected domains; 'monitor' = log & detect only
    mode: str = "autonomous"
    # 'zero_ip' (0.0.0.0 / ::) | 'nxdomain' | 'sinkhole'
    block_action: str = "zero_ip"
    sinkhole_ip: str = "192.168.1.100"

    # Inline first-query ML inspection budget (seconds).
    # Holds ONLY high-risk suspicious domains (Tier A) briefly on Priority-0 lane so
    # Stage 1 ML can block BEFORE page loads, while normal sites resolve in milliseconds!
    # Set to 0 to fall back to purely async inspection.
    inline_inspect_timeout: float = 1.5

    # Dynamic short TTL for unknown domains if inline inspection times out or escalates to Stage 2
    unknown_ttl: int = 10
    blocked_ttl: int = 60

    # Verdict caching
    safe_cache_hours: int = 24
    non_web_cache_hours: int = 6

    # 2-stage ML decision thresholds
    ml_block_threshold: float = 0.85
    ml_escalate_low: float = 0.45
    strict_lexical_block: bool = True
    enable_visual_escalation: bool = True

    # Async worker pools (Stage-1 I/O workers + isolated Stage-2 visual worker)
    worker_threads: int = 6
    visual_worker_threads: int = 1
    queue_max_size: int = 500
    scrape_timeout: int = 4

    # Anti-loop / DoH canary & resolver bypass protection / retention
    ignore_client_ips: List[str] = field(default_factory=list)
    block_doh_canary: bool = True
    block_doh_resolvers: bool = True
    max_traffic_logs: int = 20000
    rules_reload_interval: float = 2.0


def load_config() -> DNSGuardConfig:
    """Load DNSGuardConfig from environment variables."""
    ignore_raw = os.getenv("DNS_GUARD_IGNORE_CLIENTS", "")
    ignore_ips = [ip.strip() for ip in ignore_raw.split(",") if ip.strip()]

    mode = os.getenv("DNS_GUARD_MODE", "autonomous").strip().lower()
    if mode not in ("autonomous", "monitor"):
        mode = "autonomous"

    block_action = os.getenv("DNS_GUARD_BLOCK_ACTION", "zero_ip").strip().lower()
    if block_action not in ("nxdomain", "zero_ip", "sinkhole"):
        block_action = "zero_ip"

    default_db = os.path.join(REPO_ROOT, "output", "dns_guard.db")

    return DNSGuardConfig(
        listen_host=os.getenv("DNS_GUARD_HOST", "0.0.0.0").strip() or "0.0.0.0",
        listen_port=_env_int("DNS_GUARD_PORT", 53),
        upstream_servers=parse_upstream_servers(
            os.getenv("DNS_GUARD_UPSTREAM", "1.1.1.1:53,8.8.8.8:53")
        ),
        upstream_timeout=max(0.5, _env_float("DNS_GUARD_UPSTREAM_TIMEOUT", 2.0)),
        upstream_hedge_delay=max(0.08, min(0.8, _env_float("DNS_GUARD_UPSTREAM_HEDGE_SEC", 0.25))),
        dns_cache_size=max(256, _env_int("DNS_GUARD_CACHE_SIZE", 8192)),
        db_path=os.getenv("DNS_GUARD_DB_PATH", default_db).strip() or default_db,
        mode=mode,
        block_action=block_action,
        sinkhole_ip=os.getenv("DNS_GUARD_SINKHOLE_IP", "192.168.1.100").strip()
        or "192.168.1.100",
        inline_inspect_timeout=max(
            0.0, min(8.0, _env_float("DNS_GUARD_INLINE_TIMEOUT", 1.5))
        ),
        unknown_ttl=max(1, _env_int("DNS_GUARD_UNKNOWN_TTL", 10)),
        blocked_ttl=max(1, _env_int("DNS_GUARD_BLOCKED_TTL", 60)),
        safe_cache_hours=max(1, _env_int("DNS_GUARD_SAFE_CACHE_HOURS", 24)),
        non_web_cache_hours=max(1, _env_int("DNS_GUARD_NON_WEB_CACHE_HOURS", 6)),
        ml_block_threshold=min(
            0.99, max(0.5, _env_float("DNS_GUARD_BLOCK_THRESHOLD", 0.85))
        ),
        ml_escalate_low=min(
            0.84, max(0.1, _env_float("DNS_GUARD_ESCALATE_LOW", 0.45))
        ),
        strict_lexical_block=_env_bool("DNS_GUARD_STRICT_LEXICAL", True),
        enable_visual_escalation=_env_bool("DNS_GUARD_ENABLE_VISUAL", True),
        worker_threads=max(1, _env_int("DNS_GUARD_WORKERS", 6)),
        visual_worker_threads=max(1, min(2, _env_int("DNS_GUARD_VISUAL_WORKERS", 1))),
        queue_max_size=max(20, _env_int("DNS_GUARD_QUEUE_MAX", 500)),
        scrape_timeout=max(2, _env_int("DNS_GUARD_SCRAPE_TIMEOUT", 4)),
        ignore_client_ips=ignore_ips,
        block_doh_canary=_env_bool("DNS_GUARD_BLOCK_DOH_CANARY", True),
        block_doh_resolvers=_env_bool("DNS_GUARD_BLOCK_DOH_RESOLVERS", True),
        max_traffic_logs=max(500, _env_int("DNS_GUARD_MAX_LOGS", 20000)),
        rules_reload_interval=max(0.5, _env_float("DNS_GUARD_RULES_RELOAD_SEC", 2.0)),
    )
