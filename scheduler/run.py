"""Simple scheduled runner for the Jagantara AI dossier pipeline.

This module is intended to be invoked by a cron job (or Windows Task Scheduler)
every ``N`` minutes.  It triggers the OSINT scan + auto‑reporting pipeline
without any manual UI interaction.

Typical usage (Linux/macOS cron):
    */5 * * * * source /path/to/.venv/bin/activate && python -m scheduler.run

Typical usage (Windows Task Scheduler):
    cmd /C "C:\\laragon\\www\\web-checker-judol\\.venv\\Scripts\\activate.bat &
    & C:\\laragon\\www\\web-checker-judol\\python -m scheduler.run"
"""

from __future__ import annotations

import json
import os
import sys
import logging
from datetime import datetime

# Add repo root to path so we can import the app package
REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from app import app  # noqa: F401  – Flask app is loaded for side effects (model load, etc.)

# ---------------------------------------------------------------------------
# Configuration (can be overridden by environment variables)
# ---------------------------------------------------------------------------
SCAN_INTERVAL_SECONDS = int(os.getenv("SCAN_INTERVAL_SECONDS", "300"))  # default 5 min
OUTPUT_DIR = os.getenv("DOSSIER_OUTPUT_DIR", os.path.join(REPO_ROOT, "output", "dossiers"))
TARGET_URL = os.getenv("AUTO_SCAN_URL", "")  # leave empty to use last‑saved dossier target
TEAM = os.getenv("AUTO_SCAN_TEAM", "Garuda Null")
MEMBERS = int(os.getenv("AUTO_SCAN_MEMBERS", "3"))
CONTACT = os.getenv("AUTO_SCAN_CONTACT", "ketua@example.com")

# Lock file to prevent overlapping runs
LOCK_FILE = os.getenv("SCAN_LOCK_FILE", os.path.join(REPO_ROOT, ".scan.lock"))


def _is_locked() -> bool:
    """Check if another scan instance is currently running."""
    if not os.path.isfile(LOCK_FILE):
        return False
    try:
        mtime = datetime.fromtimestamp(os.path.getmtime(LOCK_FILE))
        age = (datetime.now() - mtime).total_seconds()
        # Consider lock stale after 10 minutes if the process crashed
        return age < 600
    except Exception:
        return True


def _set_lock() -> None:
    """Create a lock file with current timestamp."""
    try:
        with open(LOCK_FILE, "w", encoding="utf-8") as f:
            f.write(datetime.now().isoformat())
    except Exception as exc:
        logging.getLogger(__name__).warning(f"Could not write scan lock: {exc}")


def _release_lock() -> None:
    """Remove the lock file after a successful scan."""
    try:
        if os.path.isfile(LOCK_FILE):
            os.remove(LOCK_FILE)
    except Exception as exc:
        logging.getLogger(__name__).warning(f"Could not remove scan lock: {exc}")


def run_scan() -> dict:
    """Execute one full OSINT scan + dossier generation cycle.

    Returns a dict with status, submission_id, and output paths.
    """
    logger = logging.getLogger("scheduler")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    # Guard against overlapping runs
    if _is_locked():
        logger.info("Previous scan still in progress – skipping this run.")
        return {"status": "skipped", "reason": "lock_active"}

    _set_lock()
    logger.info("Starting automated dossier scan ...")

    try:
        with app.app_context():
            # Build the payload exactly as the UI form would send
            payload = {
                "url": TARGET_URL if TARGET_URL else "",
                "team": TEAM,
                "members": MEMBERS,
                "contact": CONTACT,
                "capture_screenshots": True,
            }

            # Call the API endpoint that the UI uses
            import requests
            api_url = f"http://127.0.0.1:{os.getenv('PORT', '3000')}/api/dossier/scan"

            resp = requests.post(api_url, json=payload, timeout=120)
            resp.raise_for_status()
            data = resp.json()

            if not data.get("ok"):
                logger.error(f"Scan API returned error: {data.get('error')}")
                return {"status": "error", "error": data.get("error")}

            dossier_data = data.get("dossier", {})
            computed = data.get("computed", {})

            sub_id = dossier_data.get("submission_id", "unknown")

            # Save a tiny JSON summary for debugging / audit
            summary_path = os.path.join(OUTPUT_DIR, f"{sub_id}_summary.json")
            os.makedirs(OUTPUT_DIR, exist_ok=True)
            with open(summary_path, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "submission_id": sub_id,
                        "scanned_at": datetime.now().isoformat(),
                        "seed_domain": dossier_data.get("seed_domain"),
                        "capped_total": computed.get("capped_total"),
                        "raw_total": computed.get("raw_total"),
                        "is_capped": computed.get("is_capped"),
                    },
                    f,
                    ensure_ascii=False,
                    indent=2,
                )

            logger.info(
                f"Scan complete – submission_id={sub_id}, "
                f"raw_total={computed.get('raw_total')}, "
                f"capped_total={computed.get('capped_total')}"
            )

            # OPTIONAL: trigger auto‑reporting drafts
            try:
                draft_resp = requests.post(
                    f"http://127.0.0.1:{os.getenv('PORT', '3000')}/api/dossier/abuse-drafts",
                    json=dossier_data,
                    timeout=60,
                )
                if draft_resp.ok:
                    draft_data = draft_resp.json()
                    logger.info(
                        f"Auto‑reporting drafts generated: "
                        f"{len(draft_data.get('drafts', []))} drafts"
                    )
                else:
                    logger.warning(
                        f"Failed to generate abuse drafts: {draft_resp.status_code} {draft_resp.text}"
                    )
            except Exception as e:
                logger.warning(f"Auto‑reporting drafts step failed: {e}")

            return {
                "status": "ok",
                "submission_id": sub_id,
                "raw_total": computed.get("raw_total"),
                "capped_total": computed.get("capped_total"),
                "has_pdf": bool(data.get("dossier", {}).get("screenshots")),
            }

    except Exception as exc:
        logger.exception(f"Unexpected error during scan: {exc}")
        return {"status": "error", "error": str(exc)}
    finally:
        _release_lock()


def main() -> None:
    """Entry point when invoked as ``python -m scheduler.run``."""
    result = run_scan()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(0 if result.get("status") in ("ok", "skipped") else 1)


if __name__ == "__main__":
    main()