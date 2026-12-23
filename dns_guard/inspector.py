"""Asynchronous 2-stage ML + Visual/OCR domain inspector for Jagantara DNS Guard."""

from __future__ import annotations

import itertools
import logging
import queue
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

import predict
from dns_guard.allowlist import (
    extract_registrable_domain,
    is_asset_or_infra_subdomain,
    is_builtin_safe,
    is_known_judol_ad_network,
    is_valid_public_domain,
    normalize_domain,
    should_inline_inspect,
)
from dns_guard.config import DNSGuardConfig
from dns_guard.storage import DNSGuardStorage

try:
    import visual_detector
except Exception:
    visual_detector = None

LOGGER = logging.getLogger("dns_guard.inspector")

# Strong compound gambling domain patterns for optional instant strict pre-block
# (kept deliberately conservative to avoid false positives).
_STRONG_DOMAIN_COMPOUND_RE = re.compile(
    r"(judol|slotgacor|gacorslot|maxwinslot|slotmaxwin|bandartogel|situsjudi|agenslot|rtpslot|dewaslot|rajazeus|pragmaticslot)",
    re.IGNORECASE,
)


def _extract_judol_prob(probabilities: Dict[str, Any], label: str, confidence: float) -> float:
    if not isinstance(probabilities, dict):
        return confidence if str(label).lower() in ("judol", "malicious") else (1.0 - confidence)
    for key in ("judol", "malicious", "gambling"):
        if key in probabilities:
            try:
                return float(probabilities[key])
            except (TypeError, ValueError):
                pass
    if str(label).lower() in ("judol", "malicious"):
        return float(confidence or 0.0)
    return max(0.0, 1.0 - float(confidence or 0.0))


def _summarize_indicators(features: Dict[str, Any], visual_res: Dict[str, Any]) -> List[str]:
    indicators: List[str] = []
    if not isinstance(features, dict):
        features = {}
    hits = int(features.get("judol_hits_total", 0) or 0)
    if hits > 0:
        indicators.append(f"{hits} keyword judol terdeteksi")
    if features.get("is_suspicious_tld"):
        indicators.append("TLD berisiko tinggi")
    if features.get("ad_networks_found"):
        indicators.append("Ad-network judol: " + ", ".join(features["ad_networks_found"][:4]))
    if features.get("piracy_found"):
        indicators.append("Piracy carrier: " + ", ".join(features["piracy_found"][:4]))
    if features.get("is_raw_ip"):
        indicators.append("Raw IP shadow host")

    if isinstance(visual_res, dict):
        rf = visual_res.get("roboflow") or {}
        ocr = visual_res.get("ocr") or {}
        if rf.get("gambling_detected") or int(rf.get("ad_count", 0) or 0) > 0:
            indicators.append(f"Visual Roboflow: {rf.get('ad_count', 0)} banner judol")
        ocr_kws = ocr.get("ocr_keywords_found") or []
        if ocr_kws:
            indicators.append("OCR banner: " + ", ".join(ocr_kws[:6]))
    return indicators


def _has_concrete_gambling_evidence(
    domain: str, features: Dict[str, Any], visual_detected: bool = False
) -> bool:
    """Rule-based guardrail: prevent ML false positives on empty CDNs, CSS hosts,
    analytics pixels, and normal productive sites that contain ZERO gambling evidence.
    """
    if visual_detected:
        return True
    if not isinstance(features, dict):
        return False

    hits = int(features.get("judol_hits_total", 0) or 0)
    has_adnet = bool(features.get("ad_networks_found"))
    has_piracy = bool(features.get("piracy_found"))
    is_raw_ip = bool(features.get("is_raw_ip"))
    suspicious_tld = bool(features.get("is_suspicious_tld"))
    suspicious_sub = float(features.get("suspicious_subdomain_score", 0.0) or 0.0) > 0.0

    # Extra strict protection for static CDN/asset/pixel subdomains (e.g. cdn.*, akcdn.*, static.*)
    if is_asset_or_infra_subdomain(domain):
        return has_adnet or has_piracy or hits >= 2

    if has_adnet or has_piracy or is_raw_ip:
        return True
    if hits >= 2:
        return True
    if hits >= 1 and (suspicious_tld or suspicious_sub or should_inline_inspect(domain)):
        return True
    return False


class DomainInspector:
    """Thread-pooled 2-stage ML domain inspector feeding Jagantara DNS Guard."""

    def __init__(
        self,
        config: DNSGuardConfig,
        storage: DNSGuardStorage,
        on_blocklist_updated: Optional[Callable[[], None]] = None,
        scrape_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        predict_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        visual_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        load_models_now: bool = True,
    ) -> None:
        self.config = config
        self.storage = storage
        self.on_blocklist_updated = on_blocklist_updated

        self._scrape_fn = scrape_fn or predict.auto_scrape
        self._predict_fn = predict_fn or predict.predict_single
        self._visual_fn = visual_fn or (
            visual_detector.analyze_target_visual_and_ocr if visual_detector else None
        )

        self._model = None
        self._vectorizer = None
        self._scaler = None
        self._ml_lock = threading.Lock()

        if load_models_now and predict_fn is None:
            self._ensure_models_loaded()

        # Priority queue: (priority, seq, domain, client_ip, force_visual, is_inline)
        # priority 0 = Tier A interactive inline (never starved by Tier B!)
        # priority 1 = Tier B background async
        self._queue: queue.PriorityQueue[Tuple[int, int, str, str, bool, bool]] = queue.PriorityQueue(
            maxsize=config.queue_max_size
        )
        self._seq_counter = itertools.count()
        # Isolated Stage 2 Visual/OCR queue so Playwright+Roboflow (10-30s) NEVER stalls Stage 1 workers!
        self._visual_queue: queue.Queue[Optional[Dict[str, Any]]] = queue.Queue(maxsize=100)
        self._in_queue: Set[str] = set()
        self._active_inspections: Set[str] = set()
        self._completion_events: Dict[str, threading.Event] = {}
        self._recent_results: Dict[str, Dict[str, Any]] = {}
        self._inline_released: Dict[str, float] = {}
        self._state_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._workers: List[threading.Thread] = []
        self._visual_workers: List[threading.Thread] = []

    def _ensure_models_loaded(self) -> bool:
        if self._model is not None and self._vectorizer is not None and self._scaler is not None:
            return True
        with self._ml_lock:
            if self._model is not None:
                return True
            try:
                self._model, self._vectorizer, self._scaler = predict.load_models()
                LOGGER.info("[Inspector] ML models loaded successfully.")
                return True
            except Exception as exc:
                LOGGER.error("[Inspector] Failed to load ML models: %s", exc)
                return False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._workers:
            return
        self._stop_event.clear()
        for idx in range(self.config.worker_threads):
            t = threading.Thread(
                target=self._worker_loop,
                name=f"jagantara-ml-worker-{idx + 1}",
                daemon=True,
            )
            t.start()
            self._workers.append(t)

        visual_threads = max(1, min(2, getattr(self.config, "visual_worker_threads", 1)))
        for idx in range(visual_threads):
            vt = threading.Thread(
                target=self._visual_worker_loop,
                name=f"jagantara-visual-worker-{idx + 1}",
                daemon=True,
            )
            vt.start()
            self._visual_workers.append(vt)

        LOGGER.info(
            "[Inspector] Started %d Stage-1 ML workers + %d isolated Stage-2 Visual workers.",
            len(self._workers),
            len(self._visual_workers),
        )

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        for _ in self._workers:
            try:
                self._queue.put_nowait((99, next(self._seq_counter), "", "", False, False))
            except queue.Full:
                pass
        for _ in self._visual_workers:
            try:
                self._visual_queue.put_nowait(None)
            except queue.Full:
                pass
        for t in self._workers:
            t.join(timeout=timeout)
        self._workers.clear()
        for vt in self._visual_workers:
            vt.join(timeout=timeout)
        self._visual_workers.clear()

    @property
    def queue_size(self) -> int:
        return self._queue.qsize() + self._visual_queue.qsize()

    def is_domain_being_inspected(self, domain: str) -> bool:
        """Used by DNS server to prevent self-blocking while the inspector probes a host."""
        d = normalize_domain(domain)
        if not d:
            return False
        with self._state_lock:
            if d in self._active_inspections:
                return True
            apex = extract_registrable_domain(d)
            return apex in self._active_inspections

    # ------------------------------------------------------------------
    # Fast Lexical Pre-Check (< 1ms, zero network I/O, zero SQLite I/O)
    # ------------------------------------------------------------------
    def quick_lexical_check(
        self, domain: str, strict_lexical: Optional[bool] = None
    ) -> Optional[Dict[str, Any]]:
        """Instant zero-I/O check for known gambling ad-networks or overt judol domains."""
        d = normalize_domain(domain)
        if not d or is_builtin_safe(d):
            return None

        if is_known_judol_ad_network(d):
            return {
                "source": "AUTO_ADNET",
                "reason": f"Known gambling ad/popunder network ({d})",
                "confidence": 0.98,
                "risk_score": 98,
            }

        if strict_lexical is None:
            settings = self._live_settings()
            strict_lexical = bool(
                settings.get("strict_lexical_block", self.config.strict_lexical_block)
            )
        if strict_lexical and _STRONG_DOMAIN_COMPOUND_RE.search(d):
            return {
                "source": "AUTO_LEXICAL",
                "reason": f"Explicit gambling compound domain pattern ({d})",
                "confidence": 0.94,
                "risk_score": 94,
            }
        return None

    # ------------------------------------------------------------------
    # Queue Submission (Priority-Isolated Tier A vs Tier B)
    # ------------------------------------------------------------------
    def enqueue(self, domain: str, client_ip: str = "", force_visual: bool = False) -> bool:
        d = normalize_domain(domain)
        if not d or not is_valid_public_domain(d):
            return False
        with self._state_lock:
            if d in self._in_queue or d in self._active_inspections:
                return False
            try:
                self._queue.put_nowait(
                    (1, next(self._seq_counter), d, client_ip or "unknown", force_visual, False)
                )
                self._in_queue.add(d)
                if d not in self._completion_events:
                    self._completion_events[d] = threading.Event()
                return True
            except queue.Full:
                LOGGER.warning("[Inspector] Queue full (%d); dropping %s", self.config.queue_max_size, d)
                return False

    def inspect_with_wait(
        self, domain: str, client_ip: str = "", timeout: float = 1.5
    ) -> Optional[Dict[str, Any]]:
        """Coalesce concurrent queries for *domain* on Priority-0 express lane and wait up to *timeout*s.

        If Stage 1 completes within *timeout* seconds, returns the verdict dict immediately
        so the DNS server can block gambling domains on the VERY FIRST query.
        If it exceeds *timeout* (or escalates to Stage 2 visual), releases immediately and
        marks the domain so follow-up queries never stall a second time while background finishes.
        """
        d = normalize_domain(domain)
        if not d or not is_valid_public_domain(d):
            return None

        now = time.time()
        event: Optional[threading.Event] = None
        with self._state_lock:
            # Never stall a second time if inline wait already timed out / escalated recently
            released_ts = self._inline_released.get(d)
            if released_ts is not None:
                if (now - released_ts) < 45.0:
                    return None
                self._inline_released.pop(d, None)

            existing_event = self._completion_events.get(d)
            if existing_event is not None:
                event = existing_event
            elif d in self._recent_results:
                res = self._recent_results[d]
                if (now - float(res.get("_ts", 0))) < 15.0:
                    return res

            if event is None:
                event = threading.Event()
                self._completion_events[d] = event
                if d not in self._in_queue and d not in self._active_inspections:
                    try:
                        # Priority 0 = Express Tier A (jumps ahead of all Tier B background tasks!)
                        self._queue.put_nowait(
                            (0, next(self._seq_counter), d, client_ip or "unknown", False, True)
                        )
                        self._in_queue.add(d)
                    except queue.Full:
                        self._completion_events.pop(d, None)
                        return None

        if timeout <= 0:
            return None

        finished = event.wait(timeout=timeout)
        if not finished:
            with self._state_lock:
                self._inline_released[d] = time.time()
                if len(self._inline_released) > 500:
                    cutoff = time.time() - 60.0
                    self._inline_released = {
                        k: v for k, v in self._inline_released.items() if v >= cutoff
                    }
            return None
        with self._state_lock:
            return self._recent_results.get(d)

    def _signal_inline_result(self, domain: str, result: Dict[str, Any]) -> None:
        result_copy = dict(result)
        result_copy["_ts"] = time.time()
        with self._state_lock:
            self._recent_results[domain] = result_copy
            if result_copy.get("status") == "SCANNING":
                self._inline_released[domain] = result_copy["_ts"]
            else:
                self._inline_released.pop(domain, None)
            # Keep bounded cache size
            if len(self._recent_results) > 500:
                oldest = sorted(
                    self._recent_results.items(), key=lambda kv: kv[1].get("_ts", 0)
                )[:100]
                for k, _ in oldest:
                    self._recent_results.pop(k, None)
            ev = self._completion_events.get(domain)
            if ev is not None:
                ev.set()

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                _prio, _seq, domain, client_ip, force_visual, is_inline = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue

            if not domain:
                self._queue.task_done()
                continue

            result: Dict[str, Any] = {"domain": domain, "status": "ERROR"}
            try:
                result = self.inspect_domain(
                    domain,
                    client_ip=client_ip,
                    force_visual=force_visual,
                    inline_fast=is_inline,
                )
            except Exception as exc:
                LOGGER.exception("[Inspector] Error inspecting %s: %s", domain, exc)
            finally:
                self._signal_inline_result(domain, result)
                with self._state_lock:
                    self._in_queue.discard(domain)
                    self._completion_events.pop(domain, None)
                self._queue.task_done()

    def _visual_worker_loop(self) -> None:
        """Dedicated Stage-2 Playwright+Roboflow+OCR worker isolated from Stage-1 ML."""
        while not self._stop_event.is_set():
            try:
                job = self._visual_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            if job is None:
                self._visual_queue.task_done()
                continue
            try:
                self._complete_stage2_visual(job)
            except Exception as exc:
                LOGGER.exception(
                    "[Inspector] Stage-2 Visual worker error for %s: %s",
                    job.get("domain", "?"),
                    exc,
                )
            finally:
                d = job.get("domain", "")
                apex = job.get("apex", "")
                with self._state_lock:
                    if d:
                        self._active_inspections.discard(d)
                        self._inline_released.pop(d, None)
                    if apex:
                        self._active_inspections.discard(apex)
                self._visual_queue.task_done()

    # ------------------------------------------------------------------
    # Core 2-Stage Inspection Pipeline
    # ------------------------------------------------------------------
    def _live_settings(self) -> Dict[str, Any]:
        return self.storage.get_settings_cached(
            {
                "mode": self.config.mode,
                "ml_block_threshold": self.config.ml_block_threshold,
                "ml_escalate_low": self.config.ml_escalate_low,
                "enable_visual_escalation": self.config.enable_visual_escalation,
                "strict_lexical_block": self.config.strict_lexical_block,
            }
        )

    def _probe_http(
        self, domain: str, timeout: int, inline_fast: bool = False
    ) -> Tuple[str, Dict[str, Any]]:
        """Fast HTTPS-first probe; skips redundant HTTP fallback when HTTPS already answered."""
        is_default_scraper = self._scrape_fn is predict.auto_scrape
        t_start = time.perf_counter()

        https_url = f"https://{domain}"
        if is_default_scraper:
            https_timeout: Any = (0.85, 1.0) if inline_fast else (1.5, 2.0)
            scraped = predict.auto_scrape(
                https_url, timeout=https_timeout, verbose=False, max_bytes=131072
            )
        else:
            https_timeout = max(2, min(timeout, 3))
            scraped = self._scrape_fn(https_url, timeout=https_timeout, verbose=False)

        if scraped.get("reachable"):
            return https_url, scraped

        # If HTTPS connected and returned an HTTP error (403 CloudFront/WAF, 404 API root,
        # 401/405/429/5xx), do NOT waste another 1-2s probing plain HTTP!
        if int(scraped.get("status_code") or 0) > 0:
            return https_url, scraped

        # For inline queries, if HTTPS already took >0.9s to fail/timeout, skip HTTP fallback
        # so the user's browser isn't stalled twice.
        if inline_fast and (time.perf_counter() - t_start) > 0.9:
            return https_url, scraped

        http_url = f"http://{domain}"
        if is_default_scraper:
            http_timeout: Any = (0.6, 0.7) if inline_fast else (1.2, 1.5)
            scraped_http = predict.auto_scrape(
                http_url, timeout=http_timeout, verbose=False, max_bytes=131072
            )
        else:
            http_timeout = max(2, min(timeout, 2))
            scraped_http = self._scrape_fn(http_url, timeout=http_timeout, verbose=False)

        if scraped_http.get("reachable"):
            return http_url, scraped_http
        return https_url, scraped

    def _run_ml_prediction(
        self,
        url: str,
        title: str,
        meta_description: str,
        triggered_signals: str,
        visual_result: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if self._predict_fn is predict.predict_single:
            self._ensure_models_loaded()
        with self._ml_lock:
            return self._predict_fn(
                url=url,
                title=title,
                meta_description=meta_description,
                triggered_signals=triggered_signals,
                model=self._model,
                vectorizer=self._vectorizer,
                scaler=self._scaler,
                auto_fetch=False,
                auto_open=False,
                visual_result=visual_result if visual_result is not None else {},
                enable_visual=False,
                verbose=False,
            )

    def inspect_domain(
        self,
        domain: str,
        client_ip: str = "manual",
        force_visual: bool = False,
        inline_fast: bool = False,
    ) -> Dict[str, Any]:
        """Run Stage 1 (HTTP scrape + ML) and optional Stage 2 (Visual + OCR) on *domain*."""
        d = normalize_domain(domain)
        apex = extract_registrable_domain(d)
        if not d or not is_valid_public_domain(d):
            return {"domain": d, "status": "ERROR", "reason": "Invalid public domain"}

        # Respect manual ALLOW rule and built-in safe list
        rules = self.storage.load_rule_snapshot()
        if rules.is_allowed(d) or is_builtin_safe(d):
            self.storage.save_verdict(
                domain=d,
                status="WHITELISTED",
                ml_label="safe",
                confidence=1.0,
                risk_score=0,
                stage_used="ALLOWLIST",
                client_ip=client_ip,
                ttl_seconds=self.config.safe_cache_hours * 3600,
                notes="Allowlisted domain",
            )
            return {"domain": d, "status": "WHITELISTED"}

        with self._state_lock:
            self._active_inspections.add(d)
            if apex:
                self._active_inspections.add(apex)

        self.storage.mark_scanning(d)
        settings = self._live_settings()
        block_threshold = float(
            settings.get("ml_block_threshold", self.config.ml_block_threshold)
        )
        escalate_low = float(
            settings.get("ml_escalate_low", self.config.ml_escalate_low)
        )
        allow_visual = bool(
            settings.get("enable_visual_escalation", self.config.enable_visual_escalation)
        )

        handed_off_to_visual = False
        try:
            # ── STAGE 1: HTTP Scrape + ML Text/Numeric Classifier ──
            target_url, scraped = self._probe_http(
                d, timeout=self.config.scrape_timeout, inline_fast=inline_fast
            )
            reachable = bool(scraped.get("reachable", False))
            is_html = bool(scraped.get("is_html", True))
            final_url = str(scraped.get("final_url") or target_url)
            title = str(scraped.get("title") or "")
            meta_desc = str(scraped.get("meta_description") or "")
            signals = str(scraped.get("triggered_signals") or "")
            text_len = int(scraped.get("text_length") or 0)
            final_host = normalize_domain(urlparse(final_url).netloc)

            # Guardrail 1: If domain redirects to a built-in safe or manually allowlisted site
            # (e.g. ad.doubleclick.net -> marketingplatform.google.com), immediately mark SAFE.
            if reachable and final_host and (
                is_builtin_safe(final_host) or rules.is_allowed(final_host)
            ):
                self.storage.save_verdict(
                    domain=d,
                    status="SAFE",
                    ml_label="safe",
                    confidence=0.99,
                    risk_score=1,
                    stage_used="RULE_GUARD",
                    title=title,
                    final_url=final_url,
                    client_ip=client_ip,
                    ttl_seconds=self.config.safe_cache_hours * 3600,
                    notes=f"Redirects to trusted safe host ({final_host})",
                )
                return {"domain": d, "status": "SAFE", "stage_used": "RULE_GUARD"}

            # Guardrail 2: Non-HTML endpoints (CSS, JS, images, JSON APIs, fonts) are static
            # assets — never classify them with an HTML text ML model.
            if reachable and not is_html and not force_visual:
                self.storage.save_verdict(
                    domain=d,
                    status="NON_WEB",
                    ml_label="safe",
                    confidence=0.98,
                    risk_score=2,
                    stage_used="RULE_GUARD",
                    final_url=final_url,
                    client_ip=client_ip,
                    ttl_seconds=self.config.safe_cache_hours * 3600,
                    notes=f"Non-HTML static/API endpoint ({scraped.get('content_type', '')})",
                )
                return {"domain": d, "status": "NON_WEB", "stage_used": "RULE_GUARD"}

            ml_res = self._run_ml_prediction(
                url=final_url if reachable else target_url,
                title=title,
                meta_description=meta_desc,
                triggered_signals=signals,
                visual_result={},
            )

            label = str(ml_res.get("label", "unknown")).lower()
            confidence = float(ml_res.get("confidence", 0.0) or 0.0)
            probs = ml_res.get("probabilities") or {}
            features = ml_res.get("features") or {}
            judol_prob = _extract_judol_prob(probs, label, confidence)

            # Check if final_url actually redirected cross-domain onto an already-blocked domain
            redirect_blocked = bool(
                final_host and final_host != d and rules.is_blocked(final_host)
            )
            has_evidence = _has_concrete_gambling_evidence(d, features, visual_detected=False)

            # Guardrail 3: Empty 200 OK CDN/pixel root (no title, no meta, <60 chars text,
            # zero gambling evidence, not suspicious domain) -> NON_WEB, never false-positive block!
            if (
                reachable
                and not force_visual
                and not redirect_blocked
                and not has_evidence
                and not title
                and not meta_desc
                and text_len < 60
                and not should_inline_inspect(d)
            ):
                self.storage.save_verdict(
                    domain=d,
                    status="NON_WEB",
                    ml_label="safe",
                    confidence=0.95,
                    risk_score=5,
                    stage_used="RULE_GUARD",
                    final_url=final_url,
                    client_ip=client_ip,
                    ttl_seconds=self.config.safe_cache_hours * 3600,
                    notes="Empty CDN/pixel/asset endpoint with zero gambling indicators",
                )
                return {"domain": d, "status": "NON_WEB", "stage_used": "RULE_GUARD"}

            # Unreachable / non-web host safeguard
            if not reachable and not redirect_blocked and not force_visual:
                domain_hits = int(features.get("judol_hits_total", 0) or 0)
                if domain_hits >= 2 and judol_prob >= max(0.92, block_threshold):
                    return self._finalize_block(
                        domain=d,
                        final_host=final_host,
                        final_url=final_url,
                        client_ip=client_ip,
                        stage="STAGE1_LEXICAL",
                        confidence=judol_prob,
                        title=title,
                        features=features,
                        visual_res={},
                        notes="Unreachable host with strong gambling domain indicators",
                    )

                self.storage.save_verdict(
                    domain=d,
                    status="NON_WEB",
                    ml_label="safe",
                    confidence=1.0 - judol_prob,
                    risk_score=int(judol_prob * 30),
                    stage_used="STAGE1_ML",
                    title=title,
                    indicators=_summarize_indicators(features, {}),
                    final_url=final_url,
                    client_ip=client_ip,
                    ttl_seconds=self.config.non_web_cache_hours * 3600,
                    notes="Host did not serve HTTP/HTTPS web content",
                )
                return {"domain": d, "status": "NON_WEB", "judol_prob": judol_prob}

            if redirect_blocked:
                return self._finalize_block(
                    domain=d,
                    final_host=final_host,
                    final_url=final_url,
                    client_ip=client_ip,
                    stage="REDIRECT",
                    confidence=0.97,
                    title=title,
                    features=features,
                    visual_res={},
                    notes=f"Redirects to blocked gambling domain ({final_host})",
                )

            # Stage 1 High-Confidence JUDOL — gated by concrete gambling evidence!
            if (
                label in ("judol", "malicious")
                and judol_prob >= block_threshold
                and has_evidence
                and not force_visual
            ):
                return self._finalize_block(
                    domain=d,
                    final_host=final_host,
                    final_url=final_url,
                    client_ip=client_ip,
                    stage="STAGE1_ML",
                    confidence=judol_prob,
                    title=title,
                    features=features,
                    visual_res={},
                    notes="High-confidence Stage 1 ML + gambling evidence detection",
                )

            # Determine if we should escalate to Stage 2 (Visual Roboflow + OCR)
            # Only escalate genuinely suspicious or gray-zone pages (never static CDNs/assets).
            sparse_suspicious = (
                reachable
                and text_len < 120
                and not is_asset_or_infra_subdomain(d)
                and (
                    bool(features.get("is_suspicious_tld"))
                    or int(features.get("judol_hits_total", 0) or 0) > 0
                    or bool(features.get("ad_networks_found"))
                    or should_inline_inspect(d)
                )
            )
            ml_high_without_evidence = (
                label in ("judol", "malicious")
                and judol_prob >= block_threshold
                and not has_evidence
                and should_inline_inspect(d)
                and not is_asset_or_infra_subdomain(d)
            )
            in_gray_zone = (
                (
                    escalate_low <= judol_prob < block_threshold
                    and (has_evidence or should_inline_inspect(d))
                    and not is_asset_or_infra_subdomain(d)
                )
                or sparse_suspicious
                or ml_high_without_evidence
            )
            should_run_visual = (force_visual or (allow_visual and in_gray_zone)) and (
                self._visual_fn is not None
            )

            visual_res: Dict[str, Any] = {}
            stage_used = "STAGE1_ML"

            if should_run_visual:
                stage_used = "STAGE2_VISUAL"
                # Release any inline DNS waiter immediately so the browser doesn't stall
                # waiting for Playwright/Roboflow while Stage 2 runs asynchronously.
                if not force_visual:
                    self._signal_inline_result(
                        d, {"domain": d, "status": "SCANNING", "stage_used": "STAGE2_VISUAL"}
                    )
                    # Offload Stage 2 to dedicated visual worker pool so Stage 1 threads
                    # are NEVER tied up for 15-30s by headless Chromium / Roboflow!
                    if self._visual_workers:
                        job = {
                            "domain": d,
                            "apex": apex,
                            "target_url": target_url,
                            "final_url": final_url,
                            "final_host": final_host,
                            "reachable": reachable,
                            "title": title,
                            "meta_desc": meta_desc,
                            "signals": signals,
                            "client_ip": client_ip,
                            "label": label,
                            "confidence": confidence,
                            "probs": probs,
                            "features": features,
                            "judol_prob": judol_prob,
                            "block_threshold": block_threshold,
                        }
                        try:
                            self._visual_queue.put_nowait(job)
                            handed_off_to_visual = True
                            LOGGER.info(
                                "[Inspector] Offloaded %s to isolated Stage-2 Visual worker (stage1 prob=%.2f)",
                                d,
                                judol_prob,
                            )
                            return {
                                "domain": d,
                                "status": "SCANNING",
                                "stage_used": "STAGE2_VISUAL",
                            }
                        except queue.Full:
                            LOGGER.warning(
                                "[Inspector] Stage-2 Visual queue full; skipping visual escalation for %s",
                                d,
                            )
                            stage_used = "STAGE1_ML"
                            should_run_visual = False

                if should_run_visual:
                    LOGGER.info(
                        "[Inspector] Escalating %s to Stage 2 Visual/OCR (stage1 prob=%.2f)",
                        d,
                        judol_prob,
                    )
                    try:
                        visual_res = self._visual_fn(url=final_url or target_url) or {}
                    except Exception as exc:
                        LOGGER.warning("[Inspector] Visual escalation failed for %s: %s", d, exc)
                        visual_res = {}

                    if visual_res:
                        ml_res = self._run_ml_prediction(
                            url=final_url if reachable else target_url,
                            title=title,
                            meta_description=meta_desc,
                            triggered_signals=signals,
                            visual_result=visual_res,
                        )
                        label = str(ml_res.get("label", label)).lower()
                        confidence = float(ml_res.get("confidence", confidence) or confidence)
                        probs = ml_res.get("probabilities") or probs
                        features = ml_res.get("features") or features
                        judol_prob = _extract_judol_prob(probs, label, confidence)

            return self._finalize_verdict(
                domain=d,
                final_host=final_host,
                final_url=final_url,
                client_ip=client_ip,
                stage_used=stage_used,
                label=label,
                judol_prob=judol_prob,
                block_threshold=block_threshold,
                title=title,
                features=features,
                visual_res=visual_res,
            )
        finally:
            if not handed_off_to_visual:
                with self._state_lock:
                    self._active_inspections.discard(d)
                    if apex:
                        self._active_inspections.discard(apex)

    def _complete_stage2_visual(self, job: Dict[str, Any]) -> Dict[str, Any]:
        """Execute Stage 2 Visual/OCR on dedicated visual worker and persist final verdict."""
        d = job["domain"]
        target_url = job["target_url"]
        final_url = job["final_url"]
        final_host = job["final_host"]
        reachable = job["reachable"]
        title = job["title"]
        meta_desc = job["meta_desc"]
        signals = job["signals"]
        client_ip = job["client_ip"]
        label = job["label"]
        confidence = job["confidence"]
        probs = job["probs"]
        features = job["features"]
        judol_prob = job["judol_prob"]
        block_threshold = job["block_threshold"]

        visual_res: Dict[str, Any] = {}
        try:
            if self._visual_fn is not None:
                visual_res = self._visual_fn(url=final_url or target_url) or {}
        except Exception as exc:
            LOGGER.warning("[Inspector] Visual escalation failed for %s: %s", d, exc)
            visual_res = {}

        if visual_res:
            ml_res = self._run_ml_prediction(
                url=final_url if reachable else target_url,
                title=title,
                meta_description=meta_desc,
                triggered_signals=signals,
                visual_result=visual_res,
            )
            label = str(ml_res.get("label", label)).lower()
            confidence = float(ml_res.get("confidence", confidence) or confidence)
            probs = ml_res.get("probabilities") or probs
            features = ml_res.get("features") or features
            judol_prob = _extract_judol_prob(probs, label, confidence)

        return self._finalize_verdict(
            domain=d,
            final_host=final_host,
            final_url=final_url,
            client_ip=client_ip,
            stage_used="STAGE2_VISUAL",
            label=label,
            judol_prob=judol_prob,
            block_threshold=block_threshold,
            title=title,
            features=features,
            visual_res=visual_res,
        )

    def _finalize_verdict(
        self,
        domain: str,
        final_host: str,
        final_url: str,
        client_ip: str,
        stage_used: str,
        label: str,
        judol_prob: float,
        block_threshold: float,
        title: str,
        features: Dict[str, Any],
        visual_res: Dict[str, Any],
    ) -> Dict[str, Any]:
        visual_detected = bool(
            visual_res.get("visual_judol_flag")
            or (visual_res.get("roboflow") or {}).get("gambling_detected")
            or (visual_res.get("ocr") or {}).get("has_judol")
        )
        final_evidence = _has_concrete_gambling_evidence(
            domain, features, visual_detected=visual_detected
        )

        if visual_detected or (
            label in ("judol", "malicious")
            and judol_prob >= block_threshold
            and final_evidence
        ):
            return self._finalize_block(
                domain=domain,
                final_host=final_host,
                final_url=final_url,
                client_ip=client_ip,
                stage=stage_used,
                confidence=max(judol_prob, 0.96 if visual_detected else judol_prob),
                title=title,
                features=features,
                visual_res=visual_res,
                notes=(
                    "Detected via Stage 2 Visual/OCR multimodal fusion"
                    if visual_detected
                    else "Confirmed gambling site by ML classifier + evidence"
                ),
            )

        # Otherwise SAFE (includes ML-only flags blocked by the zero-evidence guardrail)
        guard_protected = label in ("judol", "malicious") and not final_evidence
        risk_score = 15 if guard_protected else min(40, max(1, int(judol_prob * 100)))
        self.storage.save_verdict(
            domain=domain,
            status="SAFE",
            ml_label="safe",
            confidence=0.92 if guard_protected else max(0.0, 1.0 - judol_prob),
            risk_score=risk_score,
            stage_used="RULE_GUARD" if guard_protected else stage_used,
            title=title,
            indicators=_summarize_indicators(features, visual_res),
            ocr_keywords=(visual_res.get("ocr") or {}).get("ocr_keywords_found") or [],
            visual_detected=False,
            final_url=final_url,
            client_ip=client_ip,
            ttl_seconds=self.config.safe_cache_hours * 3600,
            notes=(
                "Protected by rule-based guardrail (zero gambling indicators)"
                if guard_protected
                else "Verified safe by Jagantara ML"
            ),
        )
        return {
            "domain": domain,
            "status": "SAFE",
            "judol_prob": judol_prob,
            "stage_used": "RULE_GUARD" if guard_protected else stage_used,
        }

    def _finalize_block(
        self,
        domain: str,
        final_host: str,
        final_url: str,
        client_ip: str,
        stage: str,
        confidence: float,
        title: str,
        features: Dict[str, Any],
        visual_res: Dict[str, Any],
        notes: str,
    ) -> Dict[str, Any]:
        indicators = _summarize_indicators(features, visual_res)
        ocr_keywords = (visual_res.get("ocr") or {}).get("ocr_keywords_found") or []
        visual_detected = bool(
            visual_res.get("visual_judol_flag")
            or (visual_res.get("roboflow") or {}).get("gambling_detected")
            or (visual_res.get("ocr") or {}).get("has_judol")
        )
        risk_score = max(80, min(100, int(confidence * 100)))
        reason_summary = f"[{stage}] {notes}" + (
            f" ({'; '.join(indicators[:2])})" if indicators else ""
        )

        # 1. Block the queried domain (with safe apex / shared-hosting scope)
        blocked_pattern, include_sub = self.storage.block_domain(
            domain=domain,
            source="AUTO_ML",
            reason=reason_summary,
            confidence=confidence,
        )

        # 2. Also block redirect destination domain if different and not built-in safe
        redirect_blocked_pattern = ""
        if (
            final_host
            and final_host != domain
            and is_valid_public_domain(final_host)
            and not is_builtin_safe(final_host)
        ):
            redirect_blocked_pattern, _ = self.storage.block_domain(
                domain=final_host,
                source="AUTO_REDIRECT",
                reason=f"Redirect destination from blocked domain {domain}",
                confidence=confidence,
            )

        self.storage.save_verdict(
            domain=domain,
            status="BLOCKED",
            ml_label="judol",
            confidence=confidence,
            risk_score=risk_score,
            stage_used=stage,
            title=title,
            indicators=indicators,
            ocr_keywords=ocr_keywords,
            visual_detected=visual_detected,
            final_url=final_url,
            client_ip=client_ip,
            ttl_seconds=0,
            notes=notes,
        )

        LOGGER.warning(
            "[Inspector] AUTO-BLOCKED %s (rule=%s, wildcard=%s, conf=%.2f, stage=%s)",
            domain,
            blocked_pattern,
            include_sub,
            confidence,
            stage,
        )

        if self.on_blocklist_updated:
            try:
                self.on_blocklist_updated()
            except Exception as exc:
                LOGGER.warning("[Inspector] on_blocklist_updated hook error: %s", exc)

        return {
            "domain": domain,
            "status": "BLOCKED",
            "blocked_pattern": blocked_pattern,
            "include_subdomains": include_sub,
            "redirect_blocked_pattern": redirect_blocked_pattern,
            "confidence": confidence,
            "risk_score": risk_score,
            "stage_used": stage,
            "indicators": indicators,
        }
