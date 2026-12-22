"""Jagantara Autonomous DNS Guard package.

Provides passive LAN DNS traffic capture, 2-stage asynchronous ML gambling
detection, and autonomous domain-level blocking.
"""

from dns_guard.config import DNSGuardConfig, load_config

__all__ = ["DNSGuardConfig", "load_config"]
