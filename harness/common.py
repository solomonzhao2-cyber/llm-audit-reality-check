"""Shared atomic state helpers for scout.py, coverage_ledger.py, verify_finding.py, and run_pipeline.py.

history.json v2 layout:
{
  "version": 2,
  "repos": {
    "<owner/repo lowercased>": {
      "url": "...", "status": "done|failed|skipped",
      "attempts": 1, "last_stage": "...", "last_error": "...",
      "last_run_id": "...", "sha": "...", "report": "...", "updated_at": "..."
    }
  }
}
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

AUTOMATION_DIR = Path(__file__).resolve().parent
WORK_ROOT = AUTOMATION_DIR.parent
HISTORY_PATH = AUTOMATION_DIR / "history.json"
CANDIDATES_PATH = AUTOMATION_DIR / "CANDIDATES.json"

MAX_ATTEMPTS = 2
TERMINAL_STATUSES = {"done", "skipped"}

_GITHUB_URL_RE = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.IGNORECASE)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def repo_key(full_name_or_url: str) -> str:
    """Canonical dedupe key: lowercased 'owner/repo' without .git suffix."""
    text = str(full_name_or_url).strip()
    m = _GITHUB_URL_RE.search(text)
    if m:
        text = f"{m.group(1)}/{m.group(2)}"
    text = text.strip("/").removesuffix(".git")
    return text.lower()


def atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def load_history(path: Path = HISTORY_PATH) -> dict[str, Any]:
    """Load history, migrating v1 formats. Never raises on a corrupt file."""
    empty: dict[str, Any] = {"version": 2, "repos": {}}
    if not path.exists():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        backup = path.with_name(path.name + ".corrupt")
        if not backup.exists():
            try:
                backup.write_bytes(path.read_bytes())
            except OSError:
                pass
        print(f"[history] WARNING: cannot read {path} ({exc}); treating as empty (copy kept at {backup.name})", flush=True)
        return empty
    if isinstance(data, dict) and data.get("version") == 2 and isinstance(data.get("repos"), dict):
        return data
    urls: list[Any] = []
    if isinstance(data, list):
        urls = data
    elif isinstance(data, dict) and isinstance(data.get("processed_urls"), list):
        urls = data["processed_urls"]
    for item in urls:
        url = item.get("url") if isinstance(item, dict) else item
        if url:
            empty["repos"][repo_key(str(url))] = {
                "url": str(url),
                "status": "done",
                "attempts": 1,
                "updated_at": utc_now(),
            }
    return empty


def is_exhausted(entry: dict[str, Any] | None) -> bool:
    """True when a repo should not be picked again (finished, skipped, or out of retries)."""
    if not entry:
        return False
    if entry.get("status") in TERMINAL_STATUSES:
        return True
    return entry.get("status") == "failed" and int(entry.get("attempts") or 0) >= MAX_ATTEMPTS


def update_history(key: str, path: Path = HISTORY_PATH, **fields: Any) -> dict[str, Any]:
    history = load_history(path)
    entry = history["repos"].setdefault(key, {"attempts": 0})
    entry.update({k: v for k, v in fields.items() if v is not None})
    entry["updated_at"] = utc_now()
    atomic_write_json(path, history)
    return entry
