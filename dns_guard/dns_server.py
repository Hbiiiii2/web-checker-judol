"""Jagantara Autonomous DNS Proxy Server (UDP + TCP).

High-performance LAN DNS proxy featuring:
- Zero-SQLite hot path (in-memory rules, settings, verdict cache, and LRU DNS response cache)
- In-flight singleflight coalescing & hedged multi-upstream failover (eliminates 3s packet-drop stalls)
- Pre-warmed ThreadPool UDP/TCP listeners with 4MB kernel socket buffers
- Parallel upstream lookup during Tier A inline ML inspection
- Passive Wireshark-style traffic logging, wildcard & CNAME protection, and RFC 2308 negative caching
"""

from __future__ import annotations

import concurrent.futures
import logging
import select
import socket
import socketserver
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from dnslib import A, AAAA, QTYPE, RCODE, RR, SOA, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from dns_guard.allowlist import (
    domain_matches_suffix,
    is_builtin_safe,
    is_doh_bypass_domain,
    is_doh_canary,
    is_known_judol_ad_network,
    is_valid_public_domain,
    normalize_domain,
    should_inline_inspect,
)
from dns_guard.config import DNSGuardConfig
from dns_guard.inspector import DomainInspector
from dns_guard.storage import DNSGuardStorage, RuleSnapshot

LOGGER = logging.getLogger("dns_guard.dns_server")

INSPECTABLE_QTYPES = {"A", "AAAA", "HTTPS", "SVCB", "CNAME"}

_SYNTHETIC_SOA = SOA(
    mname="guard.jagantara.local.",
    rname="hostmaster.jagantara.local.",
    times=(1, 300, 60, 3600, 60),
)


class _SilentDNSLogger(DNSLogger):
    """Suppress dnslib's noisy default stdout packet dumps."""

    def log_pass(self, *args: Any) -> None:
        return

    log_recv = log_send = log_request = log_reply = log_truncated = log_error = log_data = log_pass


def _add_negative_soa(reply: DNSRecord, ttl: int = 60) -> None:
    """Attach RFC 2308 synthetic SOA so clients negatively cache NXDOMAIN/NODATA cleanly."""
    try:
        reply.add_auth(RR(reply.q.qname, QTYPE.SOA, rdata=_SYNTHETIC_SOA, ttl=max(1, int(ttl))))
    except Exception:
        pass


def _build_blocked_reply(
    request: DNSRecord,
    block_action: str,
    sinkhole_ip: str,
    ttl: int = 60,
) -> Tuple[DNSRecord, str]:
    """Construct a DNS block response for the requested query."""
    reply = request.reply()
    qname = request.q.qname
    qtype = request.q.qtype
    action = (block_action or "nxdomain").lower()

    if action == "zero_ip":
        if qtype == QTYPE.A:
            reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=ttl))
        elif qtype == QTYPE.AAAA:
            reply.add_answer(RR(qname, QTYPE.AAAA, rdata=AAAA("::"), ttl=ttl))
        else:
            # For HTTPS/SVCB/others return NODATA (NOERROR + empty answer + SOA)
            _add_negative_soa(reply, ttl=ttl)
        return reply, "NOERROR"

    if action == "sinkhole":
        if qtype == QTYPE.A:
            try:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(sinkhole_ip), ttl=ttl))
                return reply, "NOERROR"
            except Exception:
                # Fall back to NXDOMAIN if sinkhole_ip is malformed
                reply.header.rcode = RCODE.NXDOMAIN
                _add_negative_soa(reply, ttl=ttl)
                return reply, "NXDOMAIN"
        # Return NODATA for AAAA/HTTPS so clients fall back to IPv4 sinkhole
        _add_negative_soa(reply, ttl=ttl)
        return reply, "NOERROR"

    # Default: NXDOMAIN (cleanest for HTTPS clients — avoids TLS cert mismatch)
    reply.header.rcode = RCODE.NXDOMAIN
    _add_negative_soa(reply, ttl=ttl)
    return reply, "NXDOMAIN"


def _clamp_response_ttl(reply: DNSRecord, max_ttl: int) -> None:
    """Shorten TTL on answers for unknown domains while ML inspection is in progress."""
    for rr in reply.rr:
        if rr.ttl > max_ttl:
            rr.ttl = max_ttl


def _extract_cname_targets(reply: DNSRecord) -> List[str]:
    targets: List[str] = []
    for rr in reply.rr:
        if rr.rtype == QTYPE.CNAME:
            target = normalize_domain(str(rr.rdata))
            if target:
                targets.append(target)
    return targets


def _detect_local_ips(listen_host: str, sinkhole_ip: str) -> Set[str]:
    """Discover local host IPs so inspector probes never self-deadlock on host networking."""
    ips: Set[str] = {"127.0.0.1", "::1"}
    for candidate in (listen_host, sinkhole_ip):
        c = (candidate or "").strip()
        if c and c not in ("0.0.0.0", "::"):
            ips.add(c)
    try:
        _, _, host_ips = socket.gethostbyname_ex(socket.gethostname())
        for ip in host_ips:
            if ip:
                ips.add(ip)
    except Exception:
        pass
    return ips


# ======================================================================
# Thread-Safe TTL-Aware LRU DNS Response Cache
# ======================================================================
class _CacheEntry:
    __slots__ = ("rcode", "rr_items", "auth_items", "cname_targets", "stored_at", "expires_at", "pending")

    def __init__(
        self,
        rcode: int,
        rr_items: List[Tuple[Any, int, int, int, Any]],
        auth_items: List[Tuple[Any, int, int, int, Any]],
        cname_targets: List[str],
        stored_at: float,
        expires_at: float,
        pending: bool = False,
    ) -> None:
        self.rcode = rcode
        self.rr_items = rr_items
        self.auth_items = auth_items
        self.cname_targets = cname_targets
        self.stored_at = stored_at
        self.expires_at = expires_at
        self.pending = pending


class DNSCache:
    """In-memory LRU DNS answer cache with real TTL decrementing and instant block invalidation."""

    def __init__(self, max_entries: int = 8192) -> None:
        self.max_entries = max(256, int(max_entries))
        self._lock = threading.Lock()
        self._store: OrderedDict[Tuple[str, int], _CacheEntry] = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(
        self,
        domain: str,
        qtype_int: int,
        request: DNSRecord,
        allow_pending: bool = True,
    ) -> Optional[Tuple[DNSRecord, List[str]]]:
        key = (domain, qtype_int)
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            if now >= entry.expires_at or (entry.pending and not allow_pending):
                self._store.pop(key, None)
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1

        elapsed = int(now - entry.stored_at)
        reply = request.reply()
        reply.header.ra = 1
        reply.header.rcode = entry.rcode
        for rname, rtype, rclass, orig_ttl, rdata in entry.rr_items:
            rem_ttl = max(1, orig_ttl - elapsed)
            reply.add_answer(RR(rname, rtype, rclass, rem_ttl, rdata))
        for rname, rtype, rclass, orig_ttl, rdata in entry.auth_items:
            rem_ttl = max(1, orig_ttl - elapsed)
            reply.add_auth(RR(rname, rtype, rclass, rem_ttl, rdata))
        return reply, list(entry.cname_targets)

    def put(
        self,
        domain: str,
        qtype_int: int,
        reply: DNSRecord,
        pending: bool = False,
        pending_ttl: int = 10,
    ) -> None:
        rcode = reply.header.rcode
        # Never cache SERVFAIL, REFUSED, FORMERR, or truncated replies
        if rcode not in (RCODE.NOERROR, RCODE.NXDOMAIN) or reply.header.tc:
            return

        now = time.monotonic()
        rr_items = [(rr.rname, rr.rtype, rr.rclass, int(rr.ttl), rr.rdata) for rr in reply.rr]
        auth_items = [(rr.rname, rr.rtype, rr.rclass, int(rr.ttl), rr.rdata) for rr in reply.auth]
        cname_targets = _extract_cname_targets(reply)

        if rr_items:
            min_ttl = min(item[3] for item in rr_items)
            ttl = max(5, min(min_ttl, 3600))
        else:
            # Negative answer (NXDOMAIN or NODATA): cache briefly (15-90s)
            soa_ttls = [item[3] for item in auth_items if item[1] == QTYPE.SOA]
            base_neg = min(soa_ttls) if soa_ttls else 60
            ttl = max(15, min(base_neg, 90))

        if pending:
            ttl = max(2, min(ttl, max(2, int(pending_ttl))))

        entry = _CacheEntry(
            rcode=rcode,
            rr_items=rr_items,
            auth_items=auth_items,
            cname_targets=cname_targets,
            stored_at=now,
            expires_at=now + ttl,
            pending=pending,
        )
        key = (domain, qtype_int)
        with self._lock:
            self._store[key] = entry
            self._store.move_to_end(key)
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def invalidate(self, pattern: str, include_subdomains: bool = True) -> int:
        pat = normalize_domain(pattern)
        if not pat:
            return 0
        removed = 0
        with self._lock:
            for key in list(self._store.keys()):
                dom = key[0]
                if dom == pat or (include_subdomains and domain_matches_suffix(dom, pat)):
                    self._store.pop(key, None)
                    removed += 1
        return removed

    def clear(self) -> None:
        with self._lock:
            self._store.clear()


# ======================================================================
# Health-Aware Hedged Upstream DNS Forwarder
# ======================================================================
class _UpstreamForwarder:
    """Tracks per-upstream EWMA RTT & health and performs hedged UDP failover."""

    def __init__(
        self,
        servers: List[Tuple[str, int]],
        timeout: float = 2.0,
        hedge_delay: float = 0.25,
    ) -> None:
        self.servers = list(servers) or [("1.1.1.1", 53), ("8.8.8.8", 53)]
        self.timeout = max(0.5, float(timeout))
        self.hedge_delay = max(0.08, min(0.8, float(hedge_delay)))
        self._lock = threading.Lock()
        self._stats: Dict[Tuple[str, int], Dict[str, float]] = {
            srv: {"ewma_ms": 15.0 + idx * 5.0, "failures": 0.0, "cooldown_until": 0.0}
            for idx, srv in enumerate(self.servers)
        }

    def _ordered_servers(self) -> List[Tuple[str, int]]:
        now = time.monotonic()
        with self._lock:
            healthy = []
            cooling = []
            for srv in self.servers:
                st = self._stats[srv]
                if st["cooldown_until"] > now:
                    cooling.append((st["ewma_ms"], srv))
                else:
                    healthy.append((st["ewma_ms"], srv))
        healthy.sort(key=lambda x: x[0])
        cooling.sort(key=lambda x: x[0])
        return [s for _, s in healthy] + [s for _, s in cooling]

    def _record_success(self, srv: Tuple[str, int], elapsed_ms: float) -> None:
        with self._lock:
            st = self._stats.get(srv)
            if st is not None:
                st["ewma_ms"] = (0.75 * st["ewma_ms"]) + (0.25 * elapsed_ms)
                st["failures"] = 0.0
                st["cooldown_until"] = 0.0

    def _record_failure(self, srv: Tuple[str, int]) -> None:
        with self._lock:
            st = self._stats.get(srv)
            if st is not None:
                st["failures"] += 1.0
                st["ewma_ms"] = min(2000.0, st["ewma_ms"] * 1.5 + 50.0)
                if st["failures"] >= 3.0:
                    st["cooldown_until"] = time.monotonic() + 30.0

    def _compute_hedge_delay(self, primary: Tuple[str, int]) -> float:
        with self._lock:
            ewma_ms = self._stats.get(primary, {}).get("ewma_ms", 20.0)
        # Dynamic hedge: fast fiber (~5ms) hedges at 150ms; slower links scale up to hedge_delay
        return min(self.hedge_delay, max(0.15, (ewma_ms * 3.0) / 1000.0))

    def query(self, request: DNSRecord, use_tcp: bool = False) -> DNSRecord:
        raw_query = request.pack()
        expected_id = request.header.id
        servers = self._ordered_servers()

        if use_tcp:
            return self._query_tcp(request, raw_query, servers)

        raw_resp, winner = self._query_udp_hedged(raw_query, expected_id, servers)
        if raw_resp is not None:
            try:
                parsed = DNSRecord.parse(raw_resp)
                if parsed.header.tc and winner is not None:
                    # Retry over TCP on the winning server if UDP response was truncated
                    tcp_order = [winner] + [s for s in servers if s != winner]
                    return self._query_tcp(request, raw_query, tcp_order)
                return parsed
            except Exception as exc:
                LOGGER.debug("[DNS] Failed parsing UDP reply from %s: %s", winner, exc)

        LOGGER.warning("[DNS] Upstream resolution failed for %s", request.q.qname)
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply

    def _query_udp_hedged(
        self,
        payload: bytes,
        expected_id: int,
        servers: List[Tuple[str, int]],
    ) -> Tuple[Optional[bytes], Optional[Tuple[str, int]]]:
        """Send UDP query to primary; hedge to secondary after ~150-250ms if no reply yet."""
        t0 = time.monotonic()
        deadline = t0 + self.timeout
        primary = servers[0]
        hedge_at = t0 + self._compute_hedge_delay(primary)

        sockets_map: Dict[socket.socket, Tuple[Tuple[str, int], float]] = {}
        next_srv_idx = 0

        def _launch(srv: Tuple[str, int]) -> None:
            host, port = srv
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                sock.sendto(payload, (host, port))
                sockets_map[sock] = (srv, time.monotonic())
            except OSError:
                try:
                    sock.close()
                except Exception:
                    pass
                self._record_failure(srv)

        try:
            _launch(servers[next_srv_idx])
            next_srv_idx += 1

            while True:
                now = time.monotonic()
                if now >= deadline:
                    break

                # Fire hedged backup query if primary hasn't answered within hedge_delay
                if next_srv_idx < len(servers) and (now >= hedge_at or not sockets_map):
                    _launch(servers[next_srv_idx])
                    next_srv_idx += 1
                    hedge_at = now + self.hedge_delay

                if not sockets_map:
                    break

                wait_until = deadline
                if next_srv_idx < len(servers):
                    wait_until = min(wait_until, hedge_at)
                wait_sec = max(0.005, wait_until - now)

                try:
                    readable, _, _ = select.select(list(sockets_map.keys()), [], [], wait_sec)
                except OSError:
                    break

                for sock in readable:
                    srv, sent_at = sockets_map.get(sock, (primary, t0))
                    try:
                        data, _ = sock.recvfrom(4096)
                    except OSError:
                        # e.g., ICMP Port Unreachable (WinError 10054) — drop dead socket & continue
                        sockets_map.pop(sock, None)
                        try:
                            sock.close()
                        except Exception:
                            pass
                        self._record_failure(srv)
                        continue

                    if len(data) < 12:
                        continue
                    rx_id = int.from_bytes(data[:2], "big")
                    if rx_id != expected_id:
                        continue

                    elapsed_ms = (time.monotonic() - sent_at) * 1000.0
                    self._record_success(srv, elapsed_ms)
                    # Penalize any primary that lost to a backup hedge
                    if srv != primary and len(sockets_map) > 1:
                        self._record_failure(primary)
                    return data, srv

            # All timed out
            for srv, _ in sockets_map.values():
                self._record_failure(srv)
            return None, None
        finally:
            for sock in list(sockets_map.keys()):
                try:
                    sock.close()
                except Exception:
                    pass

    def _query_tcp(
        self,
        request: DNSRecord,
        payload: bytes,
        servers: List[Tuple[str, int]],
    ) -> DNSRecord:
        last_exc: Optional[Exception] = None
        for srv in servers:
            host, port = srv
            t0 = time.monotonic()
            try:
                with socket.create_connection((host, port), timeout=self.timeout) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendall(len(payload).to_bytes(2, "big") + payload)
                    hdr = self._recv_exact(sock, 2)
                    length = int.from_bytes(hdr, "big")
                    raw_resp = self._recv_exact(sock, length)
                parsed = DNSRecord.parse(raw_resp)
                self._record_success(srv, (time.monotonic() - t0) * 1000.0)
                return parsed
            except Exception as exc:
                last_exc = exc
                self._record_failure(srv)
                continue

        LOGGER.warning("[DNS] Upstream TCP resolution failed for %s: %s", request.q.qname, last_exc)
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            chunk = sock.recv(size - len(buf))
            if not chunk:
                raise EOFError("Upstream TCP connection closed prematurely")
            buf.extend(chunk)
        return bytes(buf)


# ======================================================================
# Pre-Warmed ThreadPool UDP & TCP Socket Servers (Zero Per-Packet Thread Spawn)
# ======================================================================
class _PooledUDPServer(socketserver.UDPServer):
    allow_reuse_address = True
    max_packet_size = 4096

    def __init__(self, server_address: Tuple[str, int], handler: Any) -> None:
        if server_address[0] != "" and ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=64, thread_name_prefix="jagantara-udp"
        )
        super().__init__(server_address, handler)

    def server_bind(self) -> None:
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        super().server_bind()

    def process_request(self, request: Any, client_address: Any) -> None:
        self._pool.submit(self._run_request, request, client_address)

    def _run_request(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            self._pool.shutdown(wait=False)
        except Exception:
            pass
        super().server_close()


class _PooledTCPServer(socketserver.TCPServer):
    allow_reuse_address = True
    request_queue_size = 128

    def __init__(self, server_address: Tuple[str, int], handler: Any) -> None:
        if server_address[0] != "" and ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=32, thread_name_prefix="jagantara-tcp"
        )
        super().__init__(server_address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        self._pool.submit(self._run_request, request, client_address)

    def _run_request(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            self._pool.shutdown(wait=False)
        except Exception:
            pass
        super().server_close()


# ======================================================================
# Core Resolver
# ======================================================================
class JagantaraDNSResolver(BaseResolver):
    """Zero-SQLite hot-path DNS resolver with LRU cache, singleflight, hedged upstream, and ML guard."""

    def __init__(
        self,
        config: DNSGuardConfig,
        storage: DNSGuardStorage,
        inspector: DomainInspector,
        upstream_resolver: Optional[Callable[[DNSRecord, bool], Optional[DNSRecord]]] = None,
    ) -> None:
        self.config = config
        self.storage = storage
        self.inspector = inspector
        self._custom_upstream = upstream_resolver

        self._forwarder = _UpstreamForwarder(
            servers=config.upstream_servers,
            timeout=config.upstream_timeout,
            hedge_delay=getattr(config, "upstream_hedge_delay", 0.25),
        )
        self._dns_cache = DNSCache(max_entries=getattr(config, "dns_cache_size", 8192))

        # Singleflight coalescing for concurrent identical upstream cache misses
        self._sf_lock = threading.Lock()
        self._sf_inflight: Dict[Tuple[str, int], Tuple[threading.Event, List[Optional[DNSRecord]]]] = {}

        # Small worker pool to overlap upstream DNS resolution with Tier A inline ML wait
        self._parallel_upstream_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=16, thread_name_prefix="jagantara-upstream"
        )

        self._ignore_ips: Set[str] = set(config.ignore_client_ips or [])
        self._local_ips: Set[str] = _detect_local_ips(config.listen_host, config.sinkhole_ip)

        self._lock = threading.RLock()
        self._rules: RuleSnapshot = self.storage.load_rule_snapshot()
        self._settings: Dict[str, Any] = self._load_live_settings()
        self._snapshot: Tuple[RuleSnapshot, Dict[str, Any]] = (self._rules, self._settings)
        self._last_reload = time.monotonic()

    def close(self) -> None:
        try:
            self._parallel_upstream_pool.shutdown(wait=False)
        except Exception:
            pass

    def _load_live_settings(self) -> Dict[str, Any]:
        return self.storage.get_settings(
            {
                "mode": self.config.mode,
                "block_action": self.config.block_action,
                "sinkhole_ip": self.config.sinkhole_ip,
                "inline_inspect_timeout": self.config.inline_inspect_timeout,
                "unknown_ttl": self.config.unknown_ttl,
                "blocked_ttl": self.config.blocked_ttl,
                "strict_lexical_block": self.config.strict_lexical_block,
                "block_doh_canary": self.config.block_doh_canary,
                "block_doh_resolvers": self.config.block_doh_resolvers,
            }
        )

    def reload_rules(self) -> None:
        """Refresh in-memory rules, settings, and delta verdict cache; evict newly blocked DNS cache entries."""
        new_rules = self.storage.load_rule_snapshot()
        new_settings = self._load_live_settings()
        try:
            self.storage.sync_verdict_cache()
        except Exception:
            pass

        with self._lock:
            old_rules = self._rules
            added_exact = new_rules.block_exact - old_rules.block_exact
            added_wild = new_rules.block_wildcard - old_rules.block_wildcard
            self._rules = new_rules
            self._settings = new_settings
            self._snapshot = (new_rules, new_settings)
            self._last_reload = time.monotonic()

        for pat in added_exact:
            self._dns_cache.invalidate(pat, include_subdomains=False)
        for pat in added_wild:
            self._dns_cache.invalidate(pat, include_subdomains=True)

    def _get_rules_and_settings(self) -> Tuple[RuleSnapshot, Dict[str, Any]]:
        """Lock-free atomic read of the in-memory (rules, settings) snapshot."""
        return self._snapshot

    def _forward_upstream(self, request: DNSRecord, use_tcp: bool = False) -> DNSRecord:
        if self._custom_upstream is not None:
            resp = self._custom_upstream(request, use_tcp)
            if resp is not None:
                return resp
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply
        return self._forwarder.query(request, use_tcp=use_tcp)

    def _resolve_upstream_cached(
        self,
        request: DNSRecord,
        domain: str,
        qtype_int: int,
        use_tcp: bool,
        is_pending: bool,
        unknown_ttl: int,
    ) -> Tuple[DNSRecord, bool]:
        """Resolve via RAM DNS cache with singleflight coalescing on cache miss.

        Returns (reply, from_cache).
        """
        if domain and not use_tcp:
            cached = self._dns_cache.get(
                domain, qtype_int, request, allow_pending=is_pending
            )
            if cached is not None:
                reply, _cnames = cached
                return reply, True

        if not domain or use_tcp:
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            if domain:
                self._dns_cache.put(
                    domain, qtype_int, reply, pending=is_pending, pending_ttl=unknown_ttl
                )
            return reply, False

        # Singleflight coalescing: only 1 WAN query per (domain, qtype) burst
        sf_key = (domain, qtype_int)
        is_leader = False
        with self._sf_lock:
            existing = self._sf_inflight.get(sf_key)
            if existing is None:
                ev = threading.Event()
                box: List[Optional[DNSRecord]] = [None]
                self._sf_inflight[sf_key] = (ev, box)
                is_leader = True
            else:
                ev, box = existing

        if is_leader:
            try:
                reply = self._forward_upstream(request, use_tcp=use_tcp)
                box[0] = reply
                self._dns_cache.put(
                    domain, qtype_int, reply, pending=is_pending, pending_ttl=unknown_ttl
                )
                return reply, False
            finally:
                ev.set()
                with self._sf_lock:
                    self._sf_inflight.pop(sf_key, None)

        # Follower waits briefly for leader's upstream reply
        ev.wait(timeout=self.config.upstream_timeout + 0.5)
        leader_reply = box[0]
        if leader_reply is not None:
            cloned = request.reply()
            cloned.header.ra = 1
            cloned.header.rcode = leader_reply.header.rcode
            for rr in leader_reply.rr:
                cloned.add_answer(RR(rr.rname, rr.rtype, rr.rclass, rr.ttl, rr.rdata))
            for rr in leader_reply.auth:
                cloned.add_auth(RR(rr.rname, rr.rtype, rr.rclass, rr.ttl, rr.rdata))
            return cloned, True

        # Fallback if leader failed unexpectedly
        reply = self._forward_upstream(request, use_tcp=use_tcp)
        return reply, False

    def resolve(self, request: DNSRecord, handler: Any) -> DNSRecord:
        t0 = time.perf_counter()
        client_ip = "unknown"
        use_tcp = False
        if handler is not None:
            addr = getattr(handler, "client_address", None)
            if isinstance(addr, tuple) and addr:
                client_ip = str(addr[0])
            use_tcp = getattr(handler, "protocol", "udp") == "tcp"

        raw_qname = str(request.q.qname)
        domain = normalize_domain(raw_qname)
        qtype_int = int(request.q.qtype)
        qtype = str(QTYPE.get(qtype_int, str(qtype_int)))

        rules, settings = self._get_rules_and_settings()
        mode = str(settings.get("mode", self.config.mode)).lower()
        block_action = str(settings.get("block_action", self.config.block_action)).lower()
        sinkhole_ip = str(settings.get("sinkhole_ip", self.config.sinkhole_ip))
        inline_timeout = float(
            settings.get("inline_inspect_timeout", self.config.inline_inspect_timeout)
            if settings.get("inline_inspect_timeout") is not None
            else self.config.inline_inspect_timeout
        )
        unknown_ttl = int(settings.get("unknown_ttl", self.config.unknown_ttl) or 10)
        blocked_ttl = int(settings.get("blocked_ttl", self.config.blocked_ttl) or 60)
        strict_lexical = bool(
            settings.get("strict_lexical_block", self.config.strict_lexical_block)
        )
        block_doh_canary = bool(settings.get("block_doh_canary", self.config.block_doh_canary))
        block_doh_resolvers = bool(
            settings.get("block_doh_resolvers", self.config.block_doh_resolvers)
        )

        def _log(action: str, reason: str = "", rcode: str = "NOERROR", verdict: str = "") -> None:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            try:
                self.storage.log_query(
                    client_ip=client_ip,
                    domain=domain or raw_qname,
                    qtype=qtype,
                    action=action,
                    reason=reason,
                    rcode=rcode,
                    latency_ms=latency_ms,
                    verdict_status=verdict,
                )
            except Exception as exc:
                LOGGER.debug("[DNS] Failed to log query: %s", exc)

        # 1. Anti-loop: never self-block or re-trigger inspection on inspector's own probes
        if client_ip in self._ignore_ips or (
            client_ip in self._local_ips
            and self.inspector.is_domain_being_inspected(domain)
        ):
            return self._forward_upstream(request, use_tcp=use_tcp)

        # 2. DoH Canary & Public DoH Resolver block (with RFC 2308 negative caching SOA)
        if block_doh_canary and is_doh_canary(domain):
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            _add_negative_soa(reply, ttl=300)
            _log("DOH_CANARY", "Disabled browser DoH canary bypass", "NXDOMAIN", "SYSTEM")
            return reply

        if block_doh_resolvers and is_doh_bypass_domain(domain):
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            _add_negative_soa(reply, ttl=300)
            _log(
                "DOH_BLOCKED",
                f"Blocked public DoH resolver ({domain}) to enforce LAN DNS",
                "NXDOMAIN",
                "SYSTEM",
            )
            return reply

        # 3. Non-public / non-inspectable query types (PTR, SRV, .local, .arpa, etc.)
        if not is_valid_public_domain(domain) or qtype not in INSPECTABLE_QTYPES:
            reply, from_cache = self._resolve_upstream_cached(
                request, domain, qtype_int, use_tcp, is_pending=False, unknown_ttl=unknown_ttl
            )
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log(
                "ALLOWED",
                f"Bypass ({qtype} / non-public)" + (" [cache]" if from_cache else ""),
                rcode,
                "",
            )
            return reply

        # 4. Manual ALLOW rule (highest priority over blocklist)
        allowed_match = rules.is_allowed(domain)
        if allowed_match:
            reply, from_cache = self._resolve_upstream_cached(
                request, domain, qtype_int, use_tcp, is_pending=False, unknown_ttl=unknown_ttl
            )
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log(
                "ALLOWLISTED",
                f"Manual allowlist ({allowed_match})" + (" [cache]" if from_cache else ""),
                rcode,
                "WHITELISTED",
            )
            return reply

        # 5. Built-in Safe Allowlist (OS, CDNs, banking, gov/edu, trusted news)
        if is_builtin_safe(domain):
            reply, from_cache = self._resolve_upstream_cached(
                request, domain, qtype_int, use_tcp, is_pending=False, unknown_ttl=unknown_ttl
            )
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log(
                "ALLOWLISTED",
                "Built-in safe domain" + (" [cache]" if from_cache else ""),
                rcode,
                "SAFE",
            )
            return reply

        # 6. Active Blocklist check (exact or wildcard subdomain match)
        blocked_match = rules.is_blocked(domain)
        if blocked_match:
            matched_pat, reason = blocked_match
            self.storage.increment_rule_hit(matched_pat)
            if mode == "autonomous":
                reply, rcode = _build_blocked_reply(
                    request, block_action=block_action, sinkhole_ip=sinkhole_ip, ttl=blocked_ttl
                )
                _log("BLOCKED", f"Rule {matched_pat}: {reason}", rcode, "BLOCKED")
                return reply
            reply, _ = self._resolve_upstream_cached(
                request, domain, qtype_int, use_tcp, is_pending=False, unknown_ttl=unknown_ttl
            )
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log("MONITOR_WOULD_BLOCK", f"[Monitor] Rule {matched_pat}: {reason}", rcode, "BLOCKED")
            return reply

        # 7. Instant Fast Lexical Pre-Check (< 0.1ms, zero network I/O, zero SQLite I/O)
        fast_hit = self.inspector.quick_lexical_check(domain, strict_lexical=strict_lexical)
        if fast_hit:
            matched_pat, _ = self.storage.block_domain(
                domain=domain,
                source=fast_hit["source"],
                reason=fast_hit["reason"],
                confidence=fast_hit["confidence"],
            )
            self.storage.save_verdict(
                domain=domain,
                status="BLOCKED",
                ml_label="judol",
                confidence=fast_hit["confidence"],
                risk_score=fast_hit["risk_score"],
                stage_used="LEXICAL",
                indicators=[fast_hit["reason"]],
                client_ip=client_ip,
                ttl_seconds=0,
                notes=fast_hit["reason"],
            )
            self.reload_rules()

            if mode == "autonomous":
                reply, rcode = _build_blocked_reply(
                    request, block_action=block_action, sinkhole_ip=sinkhole_ip, ttl=blocked_ttl
                )
                _log("BLOCKED", f"Instant fast-path ({matched_pat}): {fast_hit['reason']}", rcode, "BLOCKED")
                return reply
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log(
                "MONITOR_WOULD_BLOCK",
                f"[Monitor] Instant fast-path: {fast_hit['reason']}",
                rcode,
                "BLOCKED",
            )
            return reply

        # 8. Verdict Cache Check (100% RAM-only, < 0.01ms, ZERO SQLite writes on hot path!)
        verdict_status, should_enqueue = self.storage.register_domain_observation(
            domain, client_ip
        )
        if verdict_status == "BLOCKED":
            # Edge race: verdict was saved just before snapshot refresh
            self.reload_rules()
            if mode == "autonomous":
                reply, rcode = _build_blocked_reply(
                    request, block_action=block_action, sinkhole_ip=sinkhole_ip, ttl=blocked_ttl
                )
                _log("BLOCKED", "Blocked via domain verdict", rcode, "BLOCKED")
                return reply

        # 8b. Tier A Smart Inline First-Query ML Inspection (Priority-0 lane + Parallel Upstream)
        inline_handled = False
        parallel_upstream_future: Optional[concurrent.futures.Future] = None
        if (
            inline_timeout > 0
            and verdict_status in ("PENDING", "SCANNING")
            and should_inline_inspect(domain)
        ):
            # Overlap upstream DNS resolution with ML scrape so SAFE domains incur 0ms extra RTT
            parallel_upstream_future = self._parallel_upstream_pool.submit(
                self._resolve_upstream_cached,
                request,
                domain,
                qtype_int,
                use_tcp,
                True,
                unknown_ttl,
            )
            inline_res = self.inspector.inspect_with_wait(
                domain, client_ip=client_ip, timeout=inline_timeout
            )
            inline_handled = True
            if inline_res is not None:
                res_status = str(inline_res.get("status") or "")
                if res_status == "BLOCKED":
                    self.reload_rules()
                    conf_pct = float(inline_res.get("confidence", 0.0) or 0.0) * 100.0
                    stage = inline_res.get("stage_used", "STAGE1_ML")
                    reason_msg = (
                        f"Autonomous First-Query Auto-Block [{stage}] ({conf_pct:.0f}%)"
                    )
                    if mode == "autonomous":
                        reply, rcode = _build_blocked_reply(
                            request,
                            block_action=block_action,
                            sinkhole_ip=sinkhole_ip,
                            ttl=blocked_ttl,
                        )
                        _log("BLOCKED", reason_msg, rcode, "BLOCKED")
                        return reply
                    reply, _ = parallel_upstream_future.result()
                    rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
                    _log("MONITOR_WOULD_BLOCK", f"[Monitor] {reason_msg}", rcode, "BLOCKED")
                    return reply
                elif res_status in ("SAFE", "NON_WEB", "WHITELISTED"):
                    verdict_status = res_status
                    should_enqueue = False

        # 9. Resolve from RAM DNS Cache or Hedged Upstream
        is_pending = verdict_status in ("PENDING", "SCANNING")
        if parallel_upstream_future is not None:
            reply, from_cache = parallel_upstream_future.result()
            if not is_pending:
                # Promote answer in DNS cache with full upstream TTL now that ML confirmed SAFE
                self._dns_cache.put(
                    domain, qtype_int, reply, pending=False, pending_ttl=unknown_ttl
                )
        else:
            reply, from_cache = self._resolve_upstream_cached(
                request,
                domain,
                qtype_int,
                use_tcp,
                is_pending=is_pending,
                unknown_ttl=unknown_ttl,
            )
        rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))

        # 10. CNAME Cloaking Protection: check if any CNAME target is blocked
        for cname_target in _extract_cname_targets(reply):
            cname_blocked = rules.is_blocked(cname_target)
            if cname_blocked or is_known_judol_ad_network(cname_target):
                reason = (
                    f"CNAME cloaking -> {cname_target} ({cname_blocked[1]})"
                    if cname_blocked
                    else f"CNAME cloaking -> known gambling ad-network ({cname_target})"
                )
                self.storage.block_domain(
                    domain=domain,
                    source="AUTO_CNAME",
                    reason=reason,
                    confidence=0.96,
                )
                self.storage.save_verdict(
                    domain=domain,
                    status="BLOCKED",
                    ml_label="judol",
                    confidence=0.96,
                    risk_score=96,
                    stage_used="CNAME",
                    indicators=[reason],
                    client_ip=client_ip,
                    ttl_seconds=0,
                    notes=reason,
                )
                self.reload_rules()
                if mode == "autonomous":
                    blocked_reply, b_rcode = _build_blocked_reply(
                        request,
                        block_action=block_action,
                        sinkhole_ip=sinkhole_ip,
                        ttl=blocked_ttl,
                    )
                    _log("BLOCKED", reason, b_rcode, "BLOCKED")
                    return blocked_reply
                _log("MONITOR_WOULD_BLOCK", f"[Monitor] {reason}", rcode, "BLOCKED")
                return reply

        # 11. Enqueue async ML inspection (Tier B background) & clamp TTL if still unknown
        if should_enqueue and not inline_handled:
            self.inspector.enqueue(domain, client_ip=client_ip)

        if is_pending:
            _clamp_response_ttl(reply, unknown_ttl)
            _log(
                "QUEUED",
                f"Queued for async ML inspection (short TTL={unknown_ttl}s)"
                + (" [cache]" if from_cache else ""),
                rcode,
                verdict_status,
            )
        else:
            _log(
                "CACHED_SAFE",
                f"Cached verdict ({verdict_status})" + (" [dns-cache]" if from_cache else ""),
                rcode,
                verdict_status,
            )

        return reply


class JagantaraDNSServer:
    """Manages pooled UDP + TCP DNS listeners, background rules sync, ML inspector, and heartbeat."""

    def __init__(
        self,
        config: DNSGuardConfig,
        storage: Optional[DNSGuardStorage] = None,
        inspector: Optional[DomainInspector] = None,
        upstream_resolver: Optional[Callable[[DNSRecord, bool], Optional[DNSRecord]]] = None,
        enable_tcp: bool = True,
        load_models_now: bool = True,
    ) -> None:
        self.config = config
        self.storage = storage or DNSGuardStorage(
            db_path=config.db_path,
            max_traffic_logs=config.max_traffic_logs,
        )
        self.enable_tcp = enable_tcp
        self._resolver_ref: Optional[JagantaraDNSResolver] = None

        self.inspector = inspector or DomainInspector(
            config=config,
            storage=self.storage,
            on_blocklist_updated=self._notify_blocklist_updated,
            load_models_now=load_models_now,
        )
        if self.inspector.on_blocklist_updated is None:
            self.inspector.on_blocklist_updated = self._notify_blocklist_updated

        self.resolver = JagantaraDNSResolver(
            config=config,
            storage=self.storage,
            inspector=self.inspector,
            upstream_resolver=upstream_resolver,
        )
        self._resolver_ref = self.resolver

        self._udp_server: Optional[DNSServer] = None
        self._tcp_server: Optional[DNSServer] = None
        self._bg_stop = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._rules_thread: Optional[threading.Thread] = None
        self.bound_port: int = config.listen_port

    def _notify_blocklist_updated(self) -> None:
        if self._resolver_ref is not None:
            self._resolver_ref.reload_rules()

    def start(self, start_inspector: bool = True) -> None:
        if start_inspector:
            self.inspector.start()

        silent_logger = _SilentDNSLogger()
        self._udp_server = DNSServer(
            self.resolver,
            port=self.config.listen_port,
            address=self.config.listen_host,
            tcp=False,
            logger=silent_logger,
            server=_PooledUDPServer,
        )
        self._udp_server.start_thread()
        # Capture actual port (useful when listen_port=0 in tests)
        self.bound_port = self._udp_server.server.server_address[1]

        if self.enable_tcp:
            try:
                self._tcp_server = DNSServer(
                    self.resolver,
                    port=self.bound_port,
                    address=self.config.listen_host,
                    tcp=True,
                    logger=silent_logger,
                    server=_PooledTCPServer,
                )
                self._tcp_server.start_thread()
            except OSError as exc:
                LOGGER.warning("[DNS] TCP listener could not bind port %d: %s", self.bound_port, exc)
                self._tcp_server = None

        self._bg_stop.clear()
        self._rules_thread = threading.Thread(
            target=self._rules_refresh_loop,
            name="jagantara-rules-sync",
            daemon=True,
        )
        self._rules_thread.start()

        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="jagantara-dns-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread.start()

        LOGGER.info(
            "[DNS] Jagantara DNS Guard listening on %s:%d (UDP%s) | mode=%s | action=%s | cache=%d",
            self.config.listen_host,
            self.bound_port,
            "+TCP" if self._tcp_server else "",
            self.config.mode,
            self.config.block_action,
            self.resolver._dns_cache.max_entries,
        )

    def _rules_refresh_loop(self) -> None:
        """Periodically sync rules, settings, and verdict cache off the DNS hot path."""
        interval = max(0.2, float(self.config.rules_reload_interval))
        while not self._bg_stop.wait(interval):
            try:
                self.resolver.reload_rules()
            except Exception as exc:
                LOGGER.debug("[DNS] Background rules refresh failed: %s", exc)

    def _heartbeat_loop(self) -> None:
        while not self._bg_stop.is_set():
            try:
                self.storage.record_heartbeat(
                    listen_host=self.config.listen_host,
                    listen_port=self.bound_port,
                    queue_size=self.inspector.queue_size,
                )
            except Exception as exc:
                LOGGER.debug("[DNS] Heartbeat update failed: %s", exc)
            self._bg_stop.wait(10.0)

    def stop(self) -> None:
        self._bg_stop.set()
        if self._udp_server is not None:
            try:
                self._udp_server.stop()
                self._udp_server.server.server_close()
            except Exception:
                pass
            self._udp_server = None
        if self._tcp_server is not None:
            try:
                self._tcp_server.stop()
                self._tcp_server.server.server_close()
            except Exception:
                pass
            self._tcp_server = None
        if self._rules_thread is not None:
            self._rules_thread.join(timeout=2.0)
            self._rules_thread = None
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=2.0)
            self._heartbeat_thread = None
        self.resolver.close()
        self.inspector.stop()
        self.storage.flush_logs(wait_timeout=0.0)
        LOGGER.info("[DNS] Jagantara DNS Guard stopped.")
