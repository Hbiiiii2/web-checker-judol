"""Thread-safe SQLite (WAL) storage for Jagantara Autonomous DNS Guard."""

from __future__ import annotations

import json
import os
import queue
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from dns_guard.allowlist import (
    compute_block_scope,
    domain_matches_any,
    extract_registrable_domain,
    normalize_domain,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS dns_queries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    client_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    apex_domain TEXT NOT NULL,
    qtype TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT DEFAULT '',
    rcode TEXT DEFAULT 'NOERROR',
    latency_ms REAL DEFAULT 0.0,
    verdict_status TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_dns_queries_ts ON dns_queries(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_dns_queries_domain ON dns_queries(domain);
CREATE INDEX IF NOT EXISTS idx_dns_queries_action ON dns_queries(action);
CREATE INDEX IF NOT EXISTS idx_dns_queries_client ON dns_queries(client_ip);

CREATE TABLE IF NOT EXISTS domain_verdicts (
    domain TEXT PRIMARY KEY,
    apex_domain TEXT NOT NULL,
    status TEXT NOT NULL,
    ml_label TEXT DEFAULT '',
    confidence REAL DEFAULT 0.0,
    risk_score INTEGER DEFAULT 0,
    stage_used TEXT DEFAULT '',
    title TEXT DEFAULT '',
    indicators_json TEXT DEFAULT '[]',
    ocr_keywords_json TEXT DEFAULT '[]',
    visual_detected INTEGER DEFAULT 0,
    final_url TEXT DEFAULT '',
    first_client_ip TEXT DEFAULT '',
    hit_count INTEGER DEFAULT 1,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    last_checked REAL DEFAULT 0,
    expires_at REAL DEFAULT 0,
    notes TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_verdicts_status ON domain_verdicts(status);
CREATE INDEX IF NOT EXISTS idx_verdicts_apex ON domain_verdicts(apex_domain);
CREATE INDEX IF NOT EXISTS idx_verdicts_last_seen ON domain_verdicts(last_seen DESC);

CREATE TABLE IF NOT EXISTS domain_rules (
    pattern TEXT PRIMARY KEY,
    rule_type TEXT NOT NULL,
    include_subdomains INTEGER NOT NULL DEFAULT 1,
    source TEXT NOT NULL,
    reason TEXT DEFAULT '',
    confidence REAL DEFAULT 0.0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    hit_count INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_rules_type ON domain_rules(rule_type);

CREATE TABLE IF NOT EXISTS guard_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);
"""


class RuleSnapshot:
    """Immutable in-memory snapshot of active ALLOW and BLOCK rules for <1ms lookups."""

    __slots__ = (
        "allow_exact",
        "allow_wildcard",
        "block_exact",
        "block_wildcard",
        "reasons",
        "loaded_at",
    )

    def __init__(
        self,
        allow_exact: Set[str],
        allow_wildcard: Set[str],
        block_exact: Set[str],
        block_wildcard: Set[str],
        reasons: Dict[str, str],
    ) -> None:
        self.allow_exact = allow_exact
        self.allow_wildcard = allow_wildcard
        self.block_exact = block_exact
        self.block_wildcard = block_wildcard
        self.reasons = reasons
        self.loaded_at = time.time()

    def is_allowed(self, domain: str) -> Optional[str]:
        d = normalize_domain(domain)
        if not d:
            return None
        if d in self.allow_exact:
            return d
        if domain_matches_any(d, self.allow_wildcard):
            return self._find_matching_suffix(d, self.allow_wildcard)
        return None

    def is_blocked(self, domain: str) -> Optional[Tuple[str, str]]:
        d = normalize_domain(domain)
        if not d:
            return None
        if d in self.block_exact:
            return d, self.reasons.get(d, "Blocked domain")
        matched = self._find_matching_suffix(d, self.block_wildcard)
        if matched:
            return matched, self.reasons.get(matched, "Blocked domain")
        return None

    @staticmethod
    def _find_matching_suffix(domain: str, suffixes: Set[str]) -> Optional[str]:
        if domain in suffixes:
            return domain
        idx = domain.find(".")
        while idx != -1:
            parent = domain[idx + 1 :]
            if parent in suffixes:
                return parent
            idx = domain.find(".", idx + 1)
        return None


class DNSGuardStorage:
    """SQLite WAL persistence shared between DNS Server, ML Workers, and Flask Dashboard."""

    def __init__(self, db_path: str, max_traffic_logs: int = 20000) -> None:
        self.db_path = db_path
        self.max_traffic_logs = max_traffic_logs
        self._lock = threading.RLock()
        self._flush_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._local = threading.local()
        self._open_conns: Set[sqlite3.Connection] = set()
        self._closed = False

        self._query_writes = 0
        self._log_queue: queue.Queue[Optional[Tuple[Any, ...]]] = queue.Queue(maxsize=10000)
        self._hit_queue: queue.Queue[str] = queue.Queue(maxsize=4000)
        self._pending_observations: Dict[str, Tuple[str, str, float]] = {}
        self._verdict_hit_counts: Dict[str, Tuple[int, float]] = {}
        # In-memory verdict cache: domain -> (status, expires_at, last_checked)
        self._verdict_cache: Dict[str, Tuple[str, float, float]] = {}
        self._last_verdict_sync: float = 0.0
        # Short-TTL settings cache for non-hot callers
        self._settings_cache: Optional[Dict[str, Any]] = None
        self._settings_cache_ts: float = 0.0

        self._log_event = threading.Event()
        self._log_stop = threading.Event()
        self._log_thread: Optional[threading.Thread] = None

        parent = os.path.dirname(os.path.abspath(db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_db()
        self._load_verdict_cache()
        self._start_log_writer()

    def _start_log_writer(self) -> None:
        self._log_stop.clear()
        self._log_thread = threading.Thread(
            target=self._log_writer_loop,
            name="jagantara-db-log-writer",
            daemon=True,
        )
        self._log_thread.start()

    def _log_writer_loop(self) -> None:
        while not self._log_stop.is_set():
            self._log_event.wait(timeout=0.2)
            self._log_event.clear()
            try:
                self.flush_logs()
            except Exception:
                pass

    def flush_logs(self, wait_timeout: float = 0.0) -> None:
        """Flush queued traffic logs, observations, and hit counts in a single fast transaction."""
        if self._closed:
            return
        with self._flush_lock:
            batch: List[Tuple[Any, ...]] = []
            hits: Dict[str, int] = {}

            while len(batch) < 500:
                try:
                    item = self._log_queue.get_nowait()
                    if item is not None:
                        batch.append(item)
                except queue.Empty:
                    break

            while True:
                try:
                    pat = self._hit_queue.get_nowait()
                    if pat:
                        hits[pat] = hits.get(pat, 0) + 1
                except queue.Empty:
                    break

            with self._cache_lock:
                pending_obs = self._pending_observations
                self._pending_observations = {}
                verdict_hits = self._verdict_hit_counts
                self._verdict_hit_counts = {}

            if not batch and not hits and not pending_obs and not verdict_hits:
                return

            with self._lock:
                conn = self._connect()
                if batch:
                    conn.executemany(
                        """
                        INSERT INTO dns_queries
                            (timestamp, client_ip, domain, apex_domain, qtype, action, reason, rcode, latency_ms, verdict_status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        batch,
                    )
                    self._query_writes += len(batch)
                    if self._query_writes >= 500 and self.max_traffic_logs > 0:
                        self._query_writes = 0
                        conn.execute(
                            """
                            DELETE FROM dns_queries
                            WHERE id <= (
                                SELECT id FROM dns_queries ORDER BY id DESC LIMIT 1 OFFSET ?
                            )
                            """,
                            (self.max_traffic_logs,),
                        )
                if pending_obs:
                    conn.executemany(
                        """
                        INSERT INTO domain_verdicts
                            (domain, apex_domain, status, first_client_ip, hit_count, first_seen, last_seen, last_checked)
                        VALUES (?, ?, 'PENDING', ?, 1, ?, ?, ?)
                        ON CONFLICT(domain) DO UPDATE SET
                            status = CASE
                                WHEN domain_verdicts.status IN ('SAFE', 'NON_WEB', 'ERROR')
                                     AND domain_verdicts.expires_at > 0
                                     AND domain_verdicts.expires_at <= excluded.last_seen
                                THEN 'PENDING'
                                ELSE domain_verdicts.status
                            END,
                            hit_count = domain_verdicts.hit_count + 1,
                            last_seen = MAX(domain_verdicts.last_seen, excluded.last_seen)
                        """,
                        [
                            (dom, apex, cip, ts, ts, ts)
                            for dom, (apex, cip, ts) in pending_obs.items()
                        ],
                    )
                if verdict_hits:
                    conn.executemany(
                        """
                        UPDATE domain_verdicts
                        SET hit_count = hit_count + ?, last_seen = MAX(last_seen, ?)
                        WHERE domain = ?
                        """,
                        [(cnt, ts, dom) for dom, (cnt, ts) in verdict_hits.items()],
                    )
                if hits:
                    now = time.time()
                    conn.executemany(
                        "UPDATE domain_rules SET hit_count = hit_count + ?, updated_at = ? WHERE pattern = ?",
                        [(cnt, now, pat) for pat, cnt in hits.items()],
                    )
                conn.commit()

    def close(self) -> None:
        self._log_stop.set()
        self._log_event.set()
        if self._log_thread is not None:
            self._log_thread.join(timeout=2.0)
            self._log_thread = None
        try:
            self.flush_logs()
        except Exception:
            pass
        self._closed = True
        with self._conn_lock:
            for conn in list(self._open_conns):
                try:
                    conn.close()
                except Exception:
                    pass
            self._open_conns.clear()
        self._local = threading.local()

    def _connect(self) -> sqlite3.Connection:
        conn: Optional[sqlite3.Connection] = getattr(self._local, "conn", None)
        if conn is not None:
            with self._conn_lock:
                if conn in self._open_conns:
                    return conn
            self._local.conn = None

        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA cache_size=-8000;")
        with self._conn_lock:
            self._open_conns.add(conn)
        self._local.conn = conn
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(SCHEMA_SQL)
            conn.commit()

    def _load_verdict_cache(self) -> None:
        now = time.time()
        conn = self._connect()
        rows = conn.execute(
            "SELECT domain, status, expires_at, last_checked FROM domain_verdicts"
        ).fetchall()
        with self._cache_lock:
            for r in rows:
                self._verdict_cache[r["domain"]] = (
                    str(r["status"]),
                    float(r["expires_at"] or 0.0),
                    float(r["last_checked"] or 0.0),
                )
            self._last_verdict_sync = now

    def sync_verdict_cache(self) -> None:
        """Incrementally refresh RAM verdict cache from SQLite (picks up cross-container edits)."""
        now = time.time()
        since = max(0.0, self._last_verdict_sync - 5.0)
        conn = self._connect()
        rows = conn.execute(
            """
            SELECT domain, status, expires_at, last_checked
            FROM domain_verdicts
            WHERE last_checked >= ?
            """,
            (since,),
        ).fetchall()
        if rows:
            with self._cache_lock:
                for r in rows:
                    self._verdict_cache[r["domain"]] = (
                        str(r["status"]),
                        float(r["expires_at"] or 0.0),
                        float(r["last_checked"] or 0.0),
                    )
        self._last_verdict_sync = now

    # ------------------------------------------------------------------
    # Settings & Heartbeat
    # ------------------------------------------------------------------
    def get_settings(self, defaults: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        result: Dict[str, Any] = dict(defaults or {})
        conn = self._connect()
        rows = conn.execute("SELECT key, value FROM guard_settings").fetchall()
        raw_map: Dict[str, Any] = {}
        for row in rows:
            try:
                val = json.loads(row["value"])
            except Exception:
                val = row["value"]
            raw_map[row["key"]] = val
            result[row["key"]] = val
        with self._cache_lock:
            self._settings_cache = raw_map
            self._settings_cache_ts = time.time()
        return result

    def get_settings_cached(
        self, defaults: Optional[Dict[str, Any]] = None, max_age: float = 1.5
    ) -> Dict[str, Any]:
        """Fast in-memory cached settings read (avoids per-query SQLite roundtrips)."""
        now = time.time()
        with self._cache_lock:
            cached = self._settings_cache
            age = now - self._settings_cache_ts
        if cached is not None and age < max_age:
            result: Dict[str, Any] = dict(defaults or {})
            result.update(cached)
            return result
        return self.get_settings(defaults)

    def set_setting(self, key: str, value: Any) -> None:
        now = time.time()
        serialized = json.dumps(value)
        with self._lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO guard_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                """,
                (key, serialized, now),
            )
            conn.commit()
        with self._cache_lock:
            if self._settings_cache is not None:
                self._settings_cache[key] = value
                self._settings_cache_ts = now

    def update_settings(self, values: Dict[str, Any]) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            conn = self._connect()
            for key, value in values.items():
                conn.execute(
                    """
                    INSERT INTO guard_settings (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                    """,
                    (key, json.dumps(value), now),
                )
            conn.commit()
        with self._cache_lock:
            self._settings_cache = None
        return self.get_settings()

    def record_heartbeat(
        self, listen_host: str, listen_port: int, queue_size: int = 0
    ) -> None:
        self.set_setting(
            "dns_service_heartbeat",
            {
                "timestamp": time.time(),
                "listen_host": listen_host,
                "listen_port": listen_port,
                "queue_size": queue_size,
                "pid": os.getpid(),
            },
        )

    # ------------------------------------------------------------------
    # Rules (Blocklist / Allowlist)
    # ------------------------------------------------------------------
    def load_rule_snapshot(self) -> RuleSnapshot:
        allow_exact: Set[str] = set()
        allow_wildcard: Set[str] = set()
        block_exact: Set[str] = set()
        block_wildcard: Set[str] = set()
        reasons: Dict[str, str] = {}

        conn = self._connect()
        rows = conn.execute(
            "SELECT pattern, rule_type, include_subdomains, reason FROM domain_rules"
        ).fetchall()
        for row in rows:
            pat = normalize_domain(row["pattern"])
            if not pat:
                continue
            is_sub = bool(row["include_subdomains"])
            rtype = (row["rule_type"] or "").upper()
            if rtype == "ALLOW":
                if is_sub:
                    allow_wildcard.add(pat)
                else:
                    allow_exact.add(pat)
            elif rtype == "BLOCK":
                if is_sub:
                    block_wildcard.add(pat)
                else:
                    block_exact.add(pat)
                reasons[pat] = row["reason"] or "Blocked by Jagantara AI"

        return RuleSnapshot(
            allow_exact=allow_exact,
            allow_wildcard=allow_wildcard,
            block_exact=block_exact,
            block_wildcard=block_wildcard,
            reasons=reasons,
        )

    def add_rule(
        self,
        pattern: str,
        rule_type: str,
        include_subdomains: bool = True,
        source: str = "MANUAL",
        reason: str = "",
        confidence: float = 1.0,
    ) -> str:
        pat = normalize_domain(pattern)
        if not pat:
            return ""
        rtype = rule_type.strip().upper()
        if rtype not in ("BLOCK", "ALLOW"):
            raise ValueError(f"Unsupported rule_type: {rule_type}")

        now = time.time()
        with self._lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO domain_rules
                    (pattern, rule_type, include_subdomains, source, reason, confidence, created_at, updated_at, hit_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(pattern) DO UPDATE SET
                    rule_type=excluded.rule_type,
                    include_subdomains=excluded.include_subdomains,
                    source=excluded.source,
                    reason=excluded.reason,
                    confidence=excluded.confidence,
                    updated_at=excluded.updated_at
                """,
                (
                    pat,
                    rtype,
                    1 if include_subdomains else 0,
                    source,
                    reason,
                    float(confidence or 0.0),
                    now,
                    now,
                ),
            )
            conn.commit()
        return pat

    def remove_rule(self, pattern: str) -> bool:
        pat = normalize_domain(pattern)
        if not pat:
            return False
        with self._lock:
            conn = self._connect()
            cur = conn.execute("DELETE FROM domain_rules WHERE pattern = ?", (pat,))
            conn.commit()
            return cur.rowcount > 0

    def increment_rule_hit(self, pattern: str) -> None:
        pat = normalize_domain(pattern)
        if not pat:
            return
        try:
            self._hit_queue.put_nowait(pat)
            self._log_event.set()
        except queue.Full:
            pass

    def block_domain(
        self,
        domain: str,
        source: str = "AUTO_ML",
        reason: str = "Terdeteksi situs judi online oleh Jagantara ML",
        confidence: float = 0.95,
        exact_only: bool = False,
    ) -> Tuple[str, bool]:
        """Add domain to active blocklist using safe apex/shared-hosting scope."""
        d = normalize_domain(domain)
        if not d:
            return "", False
        if exact_only:
            pattern, include_sub = d, False
        else:
            pattern, include_sub = compute_block_scope(d)

        self.add_rule(
            pattern=pattern,
            rule_type="BLOCK",
            include_subdomains=include_sub,
            source=source,
            reason=reason,
            confidence=confidence,
        )
        return pattern, include_sub

    def unblock_domain(
        self, domain: str, add_to_allowlist: bool = False, reason: str = "Manual unblock"
    ) -> Dict[str, Any]:
        """Remove matching block rule(s) and optionally add an ALLOW override."""
        d = normalize_domain(domain)
        if not d:
            return {"ok": False, "removed": []}
        apex = extract_registrable_domain(d)
        scope_pat, scope_sub = compute_block_scope(d)
        candidates = {d, apex, scope_pat}

        removed: List[str] = []
        now = time.time()
        new_status = "WHITELISTED" if add_to_allowlist else "SAFE"
        new_exp = now + 24 * 3600
        with self._lock:
            conn = self._connect()
            for cand in candidates:
                if not cand:
                    continue
                cur = conn.execute(
                    "DELETE FROM domain_rules WHERE pattern = ? AND rule_type = 'BLOCK'",
                    (cand,),
                )
                if cur.rowcount > 0:
                    removed.append(cand)
            conn.execute(
                """
                UPDATE domain_verdicts
                SET status = ?, notes = ?, last_checked = ?, expires_at = ?
                WHERE domain = ? OR apex_domain = ?
                """,
                (
                    new_status,
                    reason,
                    now,
                    new_exp,
                    d,
                    apex,
                ),
            )
            conn.commit()

        with self._cache_lock:
            for dom_key in list(self._verdict_cache.keys()):
                if dom_key == d or (apex and extract_registrable_domain(dom_key) == apex):
                    self._verdict_cache[dom_key] = (new_status, new_exp, now)

        allowed_pattern = ""
        if add_to_allowlist:
            allowed_pattern = self.add_rule(
                pattern=scope_pat or d,
                rule_type="ALLOW",
                include_subdomains=scope_sub,
                source="MANUAL",
                reason=reason,
                confidence=1.0,
            )

        return {
            "ok": True,
            "removed": removed,
            "allowed_pattern": allowed_pattern,
        }

    # ------------------------------------------------------------------
    # Traffic Log (Wireshark-style passive log)
    # ------------------------------------------------------------------
    def log_query(
        self,
        client_ip: str,
        domain: str,
        qtype: str,
        action: str,
        reason: str = "",
        rcode: str = "NOERROR",
        latency_ms: float = 0.0,
        verdict_status: str = "",
    ) -> None:
        d = normalize_domain(domain)
        apex = extract_registrable_domain(d) if d else ""
        now = time.time()
        row = (
            now,
            client_ip or "unknown",
            d or domain,
            apex,
            qtype,
            action,
            reason[:240],
            rcode,
            round(float(latency_ms), 2),
            verdict_status,
        )
        try:
            self._log_queue.put_nowait(row)
            self._log_event.set()
        except queue.Full:
            pass

    # ------------------------------------------------------------------
    # Domain Verdicts & Inspection Queue Deduplication
    # ------------------------------------------------------------------
    def get_verdict(self, domain: str) -> Optional[Dict[str, Any]]:
        d = normalize_domain(domain)
        if not d:
            return None
        self.flush_logs(wait_timeout=0.0)
        conn = self._connect()
        row = conn.execute(
            "SELECT * FROM domain_verdicts WHERE domain = ?", (d,)
        ).fetchone()
        return self._row_to_verdict(row) if row else None

    def register_domain_observation(
        self, domain: str, client_ip: str
    ) -> Tuple[str, bool]:
        """Record a seen domain in RAM (<0.01ms, zero SQLite I/O) and decide if ML should scan.

        Returns (current_status, should_enqueue).
        """
        d = normalize_domain(domain)
        if not d:
            return "ERROR", False
        apex = extract_registrable_domain(d)
        now = time.time()

        with self._cache_lock:
            entry = self._verdict_cache.get(d)
            if entry is None:
                self._verdict_cache[d] = ("PENDING", 0.0, now)
                self._pending_observations[d] = (apex, client_ip, now)
                self._log_event.set()
                return "PENDING", True

            status, expires_at, last_checked = entry
            stale_inflight = status in ("PENDING", "SCANNING") and (
                (now - last_checked) > 300.0 if last_checked else False
            )
            expired_cache = status in ("SAFE", "NON_WEB", "ERROR") and (
                expires_at > 0.0 and now >= expires_at
            )

            if stale_inflight or expired_cache:
                self._verdict_cache[d] = ("PENDING", 0.0, now)
                self._pending_observations[d] = (apex, client_ip, now)
                self._log_event.set()
                return "PENDING", True

            prev = self._verdict_hit_counts.get(d)
            self._verdict_hit_counts[d] = ((prev[0] + 1) if prev else 1, now)
            self._log_event.set()
            return status, False

    def mark_scanning(self, domain: str) -> None:
        d = normalize_domain(domain)
        if not d:
            return
        apex = extract_registrable_domain(d)
        now = time.time()
        with self._cache_lock:
            self._verdict_cache[d] = ("SCANNING", 0.0, now)
            self._pending_observations.pop(d, None)
        with self._lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO domain_verdicts
                    (domain, apex_domain, status, first_client_ip, hit_count, first_seen, last_seen, last_checked)
                VALUES (?, ?, 'SCANNING', '', 1, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    status = 'SCANNING',
                    last_checked = excluded.last_checked,
                    last_seen = MAX(domain_verdicts.last_seen, excluded.last_seen)
                """,
                (d, apex, now, now, now),
            )
            conn.commit()

    def save_verdict(
        self,
        domain: str,
        status: str,
        ml_label: str = "",
        confidence: float = 0.0,
        risk_score: int = 0,
        stage_used: str = "",
        title: str = "",
        indicators: Optional[List[str]] = None,
        ocr_keywords: Optional[List[str]] = None,
        visual_detected: bool = False,
        final_url: str = "",
        client_ip: str = "",
        ttl_seconds: int = 86400,
        notes: str = "",
    ) -> None:
        d = normalize_domain(domain)
        if not d:
            return
        apex = extract_registrable_domain(d)
        now = time.time()
        expires_at = (now + ttl_seconds) if ttl_seconds > 0 else 0.0

        with self._cache_lock:
            self._verdict_cache[d] = (status, expires_at, now)
            self._pending_observations.pop(d, None)

        with self._lock:
            conn = self._connect()
            conn.execute(
                """
                INSERT INTO domain_verdicts (
                    domain, apex_domain, status, ml_label, confidence, risk_score,
                    stage_used, title, indicators_json, ocr_keywords_json, visual_detected,
                    final_url, first_client_ip, hit_count, first_seen, last_seen,
                    last_checked, expires_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    apex_domain=excluded.apex_domain,
                    status=excluded.status,
                    ml_label=excluded.ml_label,
                    confidence=excluded.confidence,
                    risk_score=excluded.risk_score,
                    stage_used=excluded.stage_used,
                    title=excluded.title,
                    indicators_json=excluded.indicators_json,
                    ocr_keywords_json=excluded.ocr_keywords_json,
                    visual_detected=excluded.visual_detected,
                    final_url=excluded.final_url,
                    last_seen=MAX(domain_verdicts.last_seen, excluded.last_seen),
                    last_checked=excluded.last_checked,
                    expires_at=excluded.expires_at,
                    notes=excluded.notes
                """,
                (
                    d,
                    apex,
                    status,
                    ml_label,
                    float(confidence or 0.0),
                    int(risk_score or 0),
                    stage_used,
                    (title or "")[:240],
                    json.dumps(indicators or [], ensure_ascii=False),
                    json.dumps(ocr_keywords or [], ensure_ascii=False),
                    1 if visual_detected else 0,
                    (final_url or "")[:500],
                    client_ip or "",
                    now,
                    now,
                    now,
                    expires_at,
                    (notes or "")[:500],
                ),
            )
            conn.commit()

    # ------------------------------------------------------------------
    # Dashboard Queries & Stats
    # ------------------------------------------------------------------
    def get_recent_traffic(
        self,
        limit: int = 120,
        action: str = "",
        search: str = "",
        client_ip: str = "",
        since_id: int = 0,
    ) -> List[Dict[str, Any]]:
        self.flush_logs(wait_timeout=0.0)
        clauses = ["1=1"]
        params: List[Any] = []
        if since_id > 0:
            clauses.append("id > ?")
            params.append(since_id)
        if action:
            clauses.append("action = ?")
            params.append(action.strip().upper())
        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip.strip())
        if search:
            clauses.append("(domain LIKE ? OR client_ip LIKE ? OR reason LIKE ?)")
            like = f"%{search.strip().lower()}%"
            params.extend([like, like, like])

        sql = f"""
            SELECT id, timestamp, client_ip, domain, apex_domain, qtype, action,
                   reason, rcode, latency_ms, verdict_status
            FROM dns_queries
            WHERE {' AND '.join(clauses)}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 500)))
        conn = self._connect()
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_verdicts(
        self, status: str = "", search: str = "", limit: int = 100
    ) -> List[Dict[str, Any]]:
        self.flush_logs(wait_timeout=0.0)
        clauses = ["1=1"]
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.strip().upper())
        if search:
            clauses.append("(domain LIKE ? OR title LIKE ? OR notes LIKE ?)")
            like = f"%{search.strip().lower()}%"
            params.extend([like, like, like])

        sql = f"""
            SELECT * FROM domain_verdicts
            WHERE {' AND '.join(clauses)}
            ORDER BY last_seen DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 500)))
        conn = self._connect()
        rows = conn.execute(sql, params).fetchall()
        return [self._row_to_verdict(r) for r in rows]

    def get_rules(
        self, rule_type: str = "", search: str = "", limit: int = 200
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if rule_type:
            clauses.append("rule_type = ?")
            params.append(rule_type.strip().upper())
        if search:
            clauses.append("(pattern LIKE ? OR reason LIKE ?)")
            like = f"%{search.strip().lower()}%"
            params.extend([like, like])

        sql = f"""
            SELECT pattern, rule_type, include_subdomains, source, reason,
                   confidence, created_at, updated_at, hit_count
            FROM domain_rules
            WHERE {' AND '.join(clauses)}
            ORDER BY updated_at DESC
            LIMIT ?
        """
        params.append(max(1, min(limit, 500)))
        conn = self._connect()
        rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["include_subdomains"] = bool(d["include_subdomains"])
            out.append(d)
        return out

    def get_stats(self) -> Dict[str, Any]:
        self.flush_logs(wait_timeout=0.0)
        now = time.time()
        day_ago = now - 86400
        conn = self._connect()
        total_queries = conn.execute(
            "SELECT COUNT(*) AS c FROM dns_queries"
        ).fetchone()["c"]
        queries_24h = conn.execute(
            "SELECT COUNT(*) AS c FROM dns_queries WHERE timestamp >= ?", (day_ago,)
        ).fetchone()["c"]
        blocked_queries = conn.execute(
            "SELECT COUNT(*) AS c FROM dns_queries WHERE action IN ('BLOCKED', 'MONITOR_WOULD_BLOCK')"
        ).fetchone()["c"]
        blocked_queries_24h = conn.execute(
            "SELECT COUNT(*) AS c FROM dns_queries WHERE timestamp >= ? AND action IN ('BLOCKED', 'MONITOR_WOULD_BLOCK')",
            (day_ago,),
        ).fetchone()["c"]
        unique_clients = conn.execute(
            "SELECT COUNT(DISTINCT client_ip) AS c FROM dns_queries WHERE timestamp >= ?",
            (day_ago,),
        ).fetchone()["c"]
        active_block_rules = conn.execute(
            "SELECT COUNT(*) AS c FROM domain_rules WHERE rule_type = 'BLOCK'"
        ).fetchone()["c"]
        active_allow_rules = conn.execute(
            "SELECT COUNT(*) AS c FROM domain_rules WHERE rule_type = 'ALLOW'"
        ).fetchone()["c"]
        scanning_count = conn.execute(
            "SELECT COUNT(*) AS c FROM domain_verdicts WHERE status IN ('PENDING', 'SCANNING')"
        ).fetchone()["c"]
        verdict_counts = {
            r["status"]: r["c"]
            for r in conn.execute(
                "SELECT status, COUNT(*) AS c FROM domain_verdicts GROUP BY status"
            ).fetchall()
        }
        top_blocked = [
            dict(r)
            for r in conn.execute(
                """
                SELECT domain, COUNT(*) AS hits, MAX(timestamp) AS last_hit
                FROM dns_queries
                WHERE action IN ('BLOCKED', 'MONITOR_WOULD_BLOCK')
                GROUP BY domain
                ORDER BY hits DESC
                LIMIT 8
                """
            ).fetchall()
        ]
        top_clients = [
            dict(r)
            for r in conn.execute(
                """
                SELECT client_ip,
                       COUNT(*) AS total_queries,
                       SUM(CASE WHEN action IN ('BLOCKED', 'MONITOR_WOULD_BLOCK') THEN 1 ELSE 0 END) AS blocked_queries
                FROM dns_queries
                WHERE timestamp >= ?
                GROUP BY client_ip
                ORDER BY total_queries DESC
                LIMIT 8
                """,
                (day_ago,),
            ).fetchall()
        ]

        settings = self.get_settings()
        hb = settings.get("dns_service_heartbeat") or {}
        hb_ts = float(hb.get("timestamp", 0) or 0)
        dns_online = (now - hb_ts) < 35.0 if hb_ts else False

        return {
            "total_queries": total_queries,
            "queries_24h": queries_24h,
            "blocked_queries": blocked_queries,
            "blocked_queries_24h": blocked_queries_24h,
            "unique_clients_24h": unique_clients,
            "active_block_rules": active_block_rules,
            "active_allow_rules": active_allow_rules,
            "scanning_count": scanning_count,
            "verdict_counts": verdict_counts,
            "top_blocked": top_blocked,
            "top_clients": top_clients,
            "dns_online": dns_online,
            "dns_heartbeat": hb,
        }

    @staticmethod
    def _row_to_verdict(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        try:
            d["indicators"] = json.loads(d.pop("indicators_json") or "[]")
        except Exception:
            d["indicators"] = []
        try:
            d["ocr_keywords"] = json.loads(d.pop("ocr_keywords_json") or "[]")
        except Exception:
            d["ocr_keywords"] = []
        d["visual_detected"] = bool(d.get("visual_detected"))
        return d
