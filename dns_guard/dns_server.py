"""Jagantara Autonomous DNS Proxy Server (UDP + TCP).

Intercepts LAN DNS queries, logs passive traffic (Wireshark-style), enforces
domain-level blocklists with wildcard & CNAME protection, and feeds unknown
domains into the asynchronous 2-stage ML inspector with dynamic short TTLs.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

from dnslib import A, AAAA, QTYPE, RCODE, RR, DNSRecord
from dnslib.server import BaseResolver, DNSLogger, DNSServer

from dns_guard.allowlist import (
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


class _SilentDNSLogger(DNSLogger):
    """Suppress dnslib's noisy default stdout packet dumps."""

    def log_pass(self, *args: Any) -> None:
        return

    log_recv = log_send = log_request = log_reply = log_truncated = log_error = log_data = log_pass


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
        # For HTTPS/SVCB/others return NODATA (NOERROR + empty answer)
        return reply, "NOERROR"

    if action == "sinkhole":
        if qtype == QTYPE.A:
            try:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(sinkhole_ip), ttl=ttl))
                return reply, "NOERROR"
            except Exception:
                # Fall back to NXDOMAIN if sinkhole_ip is malformed
                reply.header.rcode = RCODE.NXDOMAIN
                return reply, "NXDOMAIN"
        # Return NODATA for AAAA/HTTPS so clients fall back to IPv4 sinkhole
        return reply, "NOERROR"

    # Default: NXDOMAIN (cleanest for HTTPS clients — avoids TLS cert mismatch)
    reply.header.rcode = RCODE.NXDOMAIN
    return reply, "NXDOMAIN"


def _clamp_response_ttl(reply: DNSRecord, max_ttl: int) -> None:
    """Shorten TTL on answers for unknown domains while ML inspection is in progress."""
    for rr in reply.rr:
        if rr.ttl > max_ttl:
            rr.ttl = max_ttl


def _extract_cname_targets(reply: DNSRecord) -> list[str]:
    targets: list[str] = []
    for rr in reply.rr:
        if rr.rtype == QTYPE.CNAME:
            target = normalize_domain(str(rr.rdata))
            if target:
                targets.append(target)
    return targets


class JagantaraDNSResolver(BaseResolver):
    """Core dnslib resolver integrating passive traffic capture, blocklist, and ML queue."""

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

        self._lock = threading.RLock()
        self._rules: RuleSnapshot = self.storage.load_rule_snapshot()
        self._settings: Dict[str, Any] = self._load_live_settings()
        self._last_reload = time.time()

    def _load_live_settings(self) -> Dict[str, Any]:
        return self.storage.get_settings(
            {
                "mode": self.config.mode,
                "block_action": self.config.block_action,
                "sinkhole_ip": self.config.sinkhole_ip,
                "inline_inspect_timeout": self.config.inline_inspect_timeout,
                "unknown_ttl": self.config.unknown_ttl,
                "blocked_ttl": self.config.blocked_ttl,
                "block_doh_canary": self.config.block_doh_canary,
                "block_doh_resolvers": self.config.block_doh_resolvers,
            }
        )

    def reload_rules(self) -> None:
        """Immediately refresh in-memory rules and runtime settings from SQLite."""
        rules = self.storage.load_rule_snapshot()
        settings = self._load_live_settings()
        with self._lock:
            self._rules = rules
            self._settings = settings
            self._last_reload = time.time()

    def _get_rules_and_settings(self) -> Tuple[RuleSnapshot, Dict[str, Any]]:
        now = time.time()
        if (now - self._last_reload) >= self.config.rules_reload_interval:
            self.reload_rules()
        with self._lock:
            return self._rules, dict(self._settings)

    def _forward_upstream(self, request: DNSRecord, use_tcp: bool = False) -> DNSRecord:
        if self._custom_upstream is not None:
            resp = self._custom_upstream(request, use_tcp)
            if resp is not None:
                return resp
            reply = request.reply()
            reply.header.rcode = RCODE.SERVFAIL
            return reply

        raw_query = request.pack()
        last_exc: Optional[Exception] = None
        for host, port in self.config.upstream_servers:
            try:
                raw_resp = self._send_raw(raw_query, host, port, tcp=use_tcp)
                parsed = DNSRecord.parse(raw_resp)
                if not use_tcp and parsed.header.tc:
                    # Retry over TCP if response was truncated
                    raw_resp = self._send_raw(raw_query, host, port, tcp=True)
                    parsed = DNSRecord.parse(raw_resp)
                return parsed
            except Exception as exc:
                last_exc = exc
                continue

        LOGGER.warning("[DNS] Upstream resolution failed for %s: %s", request.q.qname, last_exc)
        reply = request.reply()
        reply.header.rcode = RCODE.SERVFAIL
        return reply

    def _send_raw(self, payload: bytes, host: str, port: int, tcp: bool = False) -> bytes:
        timeout = self.config.upstream_timeout
        if tcp:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(len(payload).to_bytes(2, "big") + payload)
                hdr = self._recv_exact(sock, 2)
                length = int.from_bytes(hdr, "big")
                return self._recv_exact(sock, length)
        else:
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(payload, (host, port))
                data, _ = sock.recvfrom(4096)
                return data

    @staticmethod
    def _recv_exact(sock: socket.socket, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            chunk = sock.recv(size - len(buf))
            if not chunk:
                raise EOFError("Upstream TCP connection closed prematurely")
            buf.extend(chunk)
        return bytes(buf)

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
        qtype = str(QTYPE.get(request.q.qtype, str(request.q.qtype)))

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
        if client_ip in self.config.ignore_client_ips or (
            client_ip in ("127.0.0.1", "::1")
            and self.inspector.is_domain_being_inspected(domain)
        ):
            return self._forward_upstream(request, use_tcp=use_tcp)

        # 2. DoH Canary & Public DoH Resolver block (stops browsers from bypassing LAN DNS)
        if block_doh_canary and is_doh_canary(domain):
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            _log("DOH_CANARY", "Disabled browser DoH canary bypass", "NXDOMAIN", "SYSTEM")
            return reply

        if block_doh_resolvers and is_doh_bypass_domain(domain):
            reply = request.reply()
            reply.header.rcode = RCODE.NXDOMAIN
            _log("DOH_BLOCKED", f"Blocked public DoH resolver ({domain}) to enforce LAN DNS", "NXDOMAIN", "SYSTEM")
            return reply

        # 3. Non-public / non-inspectable query types (PTR, SRV, .local, .arpa, etc.)
        if not is_valid_public_domain(domain) or qtype not in INSPECTABLE_QTYPES:
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log("ALLOWED", f"Bypass ({qtype} / non-public)", rcode, "")
            return reply

        # 4. Manual ALLOW rule (highest priority over blocklist)
        allowed_match = rules.is_allowed(domain)
        if allowed_match:
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log("ALLOWLISTED", f"Manual allowlist ({allowed_match})", rcode, "WHITELISTED")
            return reply

        # 5. Built-in Safe Allowlist (OS, CDNs, banking, gov/edu, trusted news)
        if is_builtin_safe(domain):
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log("ALLOWLISTED", "Built-in safe domain", rcode, "SAFE")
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
            reply = self._forward_upstream(request, use_tcp=use_tcp)
            rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
            _log("MONITOR_WOULD_BLOCK", f"[Monitor] Rule {matched_pat}: {reason}", rcode, "BLOCKED")
            return reply

        # 7. Instant Fast Lexical Pre-Check (< 2ms, zero network I/O)
        fast_hit = self.inspector.quick_lexical_check(domain)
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

        # 8. Verdict Cache Check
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

        # 8b. Tier A Smart Inline First-Query ML Inspection:
        # Hold Query #1 ONLY for rule-flagged suspicious domains (risky TLDs, gambling tokens,
        # suspicious shared-hosting pages) so gambling sites are blocked BEFORE loading, while
        # normal productive sites & CSS/CDN assets resolve immediately (<15ms) via Tier B async!
        inline_handled = False
        if (
            inline_timeout > 0
            and verdict_status in ("PENDING", "SCANNING")
            and should_inline_inspect(domain)
        ):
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
                    reply = self._forward_upstream(request, use_tcp=use_tcp)
                    rcode = str(RCODE.get(reply.header.rcode, "NOERROR"))
                    _log("MONITOR_WOULD_BLOCK", f"[Monitor] {reason_msg}", rcode, "BLOCKED")
                    return reply
                elif res_status in ("SAFE", "NON_WEB", "WHITELISTED"):
                    verdict_status = res_status
                    should_enqueue = False

        # 9. Forward to upstream DNS
        reply = self._forward_upstream(request, use_tcp=use_tcp)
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

        # 11. Enqueue async ML inspection (if not already started inline) & clamp TTL
        if should_enqueue and not inline_handled:
            self.inspector.enqueue(domain, client_ip=client_ip)

        if verdict_status in ("PENDING", "SCANNING"):
            _clamp_response_ttl(reply, unknown_ttl)
            _log(
                "QUEUED",
                f"Queued for async ML inspection (short TTL={unknown_ttl}s)",
                rcode,
                verdict_status,
            )
        else:
            _log("CACHED_SAFE", f"Cached verdict ({verdict_status})", rcode, verdict_status)

        return reply


class JagantaraDNSServer:
    """Manages UDP + TCP DNS listeners, ML inspector pool, and service heartbeat."""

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
        self._heartbeat_stop = threading.Event()
        self._heartbeat_thread: Optional[threading.Thread] = None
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
                )
                self._tcp_server.start_thread()
            except OSError as exc:
                LOGGER.warning("[DNS] TCP listener could not bind port %d: %s", self.bound_port, exc)
                self._tcp_server = None

        self._heartbeat_stop.clear()
        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="jagantara-dns-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread.start()

        LOGGER.info(
            "[DNS] Jagantara DNS Guard listening on %s:%d (UDP%s) | mode=%s | action=%s",
            self.config.listen_host,
            self.bound_port,
            "+TCP" if self._tcp_server else "",
            self.config.mode,
            self.config.block_action,
        )

    def _heartbeat_loop(self) -> None:
        while not self._heartbeat_stop.is_set():
            try:
                self.storage.record_heartbeat(
                    listen_host=self.config.listen_host,
                    listen_port=self.bound_port,
                    queue_size=self.inspector.queue_size,
                )
            except Exception as exc:
                LOGGER.debug("[DNS] Heartbeat update failed: %s", exc)
            self._heartbeat_stop.wait(10.0)

    def stop(self) -> None:
        self._heartbeat_stop.set()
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
        self.inspector.stop()
        self.storage.flush_logs(wait_timeout=0.0)
        LOGGER.info("[DNS] Jagantara DNS Guard stopped.")
