#!/usr/bin/env python3
"""Lightweight parent-owned module coverage ledger for multi-slice repository audits.

Design adapted from Cloudflare `security-audit-skill` coverage-ledger discipline, trimmed for low cost:
  - Parent-only writer (`harness/module_ledger.json`): agents never edit the ledger directly.
  - Baton 1 outputs ranked priority modules (`runs/<run_id>/modules.json` + `ATTACK_SURFACE.md`).
  - Each pipeline pass audits a bounded slice (default 2 modules) in priority order and records
    `covered` ONLY after Baton 2 & Baton 3 complete cleanly.
  - On `--next-slice` at the same commit SHA, the pipeline reuses the existing `ATTACK_SURFACE.md`
    (skipping Baton 1) and assigns the next uncovered modules (e.g. Priority 3-4) to Baton 2.
  - Across commit updates, `covered` status carries over ONLY when `git diff --quiet <old> <new> -- <paths>`
    confirms the module's files did not change; modified modules reopen as `planned`.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    AUTOMATION_DIR,
    HISTORY_PATH,
    WORK_ROOT,
    atomic_write_json,
    load_history,
    repo_key,
    utc_now,
)

MODULE_LEDGER_PATH = AUTOMATION_DIR / "module_ledger.json"
GIT_SAFE = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]

_PRIORITY_HEADING_RE = re.compile(
    r"^###\s+(?:Priority|Module|模块|优先级)\s*(\d+)\s*(?:[：:—–\-·.]\s*(.+))?$",
    re.IGNORECASE,
)
_BACKTICK_CODE_RE = re.compile(r"`([^`\n]{2,200})`")
_FILE_LIKE_RE = re.compile(
    r"^(?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.*-]+(?:\.[A-Za-z0-9_+-]+)?$"
    r"|^[A-Za-z0-9_.-]+\.(?:py|ts|tsx|js|mjs|cjs|go|java|kt|rs|rb|php|cs|c|cc|cpp|h|hpp|yaml|yml|json|toml)$"
)
_LINE_SUFFIX_RE = re.compile(r":\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*$")


def normalize_repo_rel_path(raw: Any) -> str | None:
    """Normalize `src/auth/m2m.ts:241-295` -> `src/auth/m2m.ts`; reject unsafe/non-path tokens."""
    if not isinstance(raw, str):
        return None
    text = raw.strip().strip("`'\"")
    text = _LINE_SUFFIX_RE.sub("", text).strip()
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if not text or " " in text or ".." in text.split("/") or text.startswith("-"):
        return None
    if text.endswith("/*"):
        text = text[:-2]
    if "*" in text:
        return None
    if not _FILE_LIKE_RE.match(text):
        return None
    return text


def _slug_id(index: int, name: str) -> str:
    tokens = re.findall(r"[a-z0-9]+", name.lower())[:4]
    suffix = "-".join(tokens) if tokens else "module"
    return f"m{index}-{suffix}"[:48]


def load_ledger(path: Path = MODULE_LEDGER_PATH) -> dict[str, Any]:
    empty: dict[str, Any] = {"version": 1, "repos": {}}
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
        print(f"[ledger] WARNING: cannot read {path} ({exc}); treating as empty", flush=True)
        return empty
    if isinstance(data, dict) and data.get("version") == 1 and isinstance(data.get("repos"), dict):
        return data
    return empty


def save_ledger(data: dict[str, Any], path: Path = MODULE_LEDGER_PATH) -> None:
    atomic_write_json(path, data)


def parse_modules_json(raw: Any) -> list[dict[str, Any]]:
    """Validate structured `modules.json` emitted by Baton 1."""
    items = raw.get("modules") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("title") or "").strip()
        if not name:
            continue
        raw_paths = item.get("paths") or item.get("files") or []
        if isinstance(raw_paths, str):
            raw_paths = [raw_paths]
        paths: list[str] = []
        for p in raw_paths if isinstance(raw_paths, list) else []:
            norm = normalize_repo_rel_path(p)
            if norm and norm not in paths:
                paths.append(norm)
        if not paths:
            continue
        try:
            prio = int(item.get("priority") or idx)
        except (TypeError, ValueError):
            prio = idx
        mod_id = re.sub(r"[^a-z0-9_-]", "-", str(item.get("module_id") or "").strip().lower()).strip("-")
        if not mod_id or mod_id in seen_ids:
            mod_id = _slug_id(prio, name)
        while mod_id in seen_ids:
            mod_id = f"{mod_id}-{idx}"
        seen_ids.add(mod_id)
        out.append({
            "module_id": mod_id,
            "priority": prio,
            "name": name[:160],
            "paths": paths[:15],
            "rationale": str(item.get("rationale") or item.get("focus") or "").strip()[:300],
        })
    out.sort(key=lambda m: (int(m["priority"]), m["module_id"]))
    return out


def extract_modules_from_surface(markdown_text: str) -> list[dict[str, Any]]:
    """Fallback parser extracting `### Priority N: <name>` blocks from `ATTACK_SURFACE.md`."""
    sections: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    in_code = False
    for line in markdown_text.splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if line.startswith("## ") and cur is not None:
            sections.append(cur)
            cur = None
            continue
        m = _PRIORITY_HEADING_RE.match(line.strip())
        if m:
            if cur is not None:
                sections.append(cur)
            prio = int(m.group(1))
            title = (m.group(2) or f"Priority {prio}").strip()
            cur = {"priority": prio, "name": title, "lines": [], "file_lines": []}
            continue
        if line.startswith("### ") and cur is not None:
            sections.append(cur)
            cur = None
            continue
        if cur is not None:
            cur["lines"].append(line)
            low = line.lower()
            if any(lbl in low for lbl in ("core file", "key file", "files:", "核心文件", "文件：", "路径：")):
                cur["file_lines"].append(line)
    if cur is not None:
        sections.append(cur)

    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, sec in enumerate(sections, start=1):
        source_lines = sec["file_lines"] or sec["lines"]
        paths: list[str] = []
        for ln in source_lines:
            for tok in _BACKTICK_CODE_RE.findall(ln):
                norm = normalize_repo_rel_path(tok)
                if norm and norm not in paths:
                    paths.append(norm)
        if not paths:
            for ln in sec["lines"]:
                for tok in _BACKTICK_CODE_RE.findall(ln):
                    norm = normalize_repo_rel_path(tok)
                    if norm and norm not in paths:
                        paths.append(norm)
        if not paths:
            continue
        rationale = ""
        for ln in sec["lines"]:
            stripped = re.sub(r"^\s*(?:[-*]|\d+\.)\s+", "", ln).strip()
            if stripped and not any(lbl in stripped.lower() for lbl in ("core file", "key file", "focus", "核心文件", "重点审查方向")):
                rationale = stripped.replace("**", "")[:260]
                break
        mod_id = _slug_id(sec["priority"], sec["name"])
        while mod_id in seen_ids:
            mod_id = f"{mod_id}-{idx}"
        seen_ids.add(mod_id)
        out.append({
            "module_id": mod_id,
            "priority": sec["priority"],
            "name": sec["name"][:160],
            "paths": paths[:15],
            "rationale": rationale,
        })
    out.sort(key=lambda m: (int(m["priority"]), m["module_id"]))
    return out


def paths_unchanged_between_commits(target_dir: Path, old_sha: str, new_sha: str, paths: list[str]) -> bool:
    """Return True only when old_sha == new_sha or `git diff --quiet` proves module paths did not change."""
    if not old_sha or not new_sha:
        return False
    if old_sha == new_sha:
        return True
    if not paths or not (target_dir / ".git").exists():
        return False
    git = shutil.which("git") or "git"
    res = subprocess.run(
        [git, *GIT_SAFE, "-C", str(target_dir), "diff", "--quiet", old_sha, new_sha, "--", *paths],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return res.returncode == 0


def _path_overlap_ratio(paths_a: list[str], paths_b: list[str]) -> float:
    set_a, set_b = set(paths_a), set(paths_b)
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / min(len(set_a), len(set_b))


def reconcile_modules(
    existing_entry: dict[str, Any] | None,
    discovered: list[dict[str, Any]],
    current_sha: str,
    target_dir: Path,
) -> list[dict[str, Any]]:
    """Merge newly parsed modules with prior module coverage, invalidating changed-source modules."""
    prior_mods = (existing_entry or {}).get("modules") or []
    merged: list[dict[str, Any]] = []
    used_prior: set[int] = set()

    for mod in discovered:
        match_idx: int | None = None
        for idx, pm in enumerate(prior_mods):
            if idx in used_prior or not isinstance(pm, dict):
                continue
            if pm.get("module_id") == mod["module_id"] or _path_overlap_ratio(pm.get("paths") or [], mod["paths"]) >= 0.5:
                match_idx = idx
                break
        entry = {
            "module_id": mod["module_id"],
            "priority": mod["priority"],
            "name": mod["name"],
            "paths": mod["paths"],
            "rationale": mod.get("rationale") or "",
            "status": "planned",
            "covered_sha": None,
            "covered_run_id": None,
            "covered_slice": None,
            "covered_at": None,
        }
        if match_idx is not None:
            used_prior.add(match_idx)
            pm = prior_mods[match_idx]
            if pm.get("status") == "covered" and pm.get("covered_sha"):
                if paths_unchanged_between_commits(target_dir, str(pm["covered_sha"]), current_sha, mod["paths"]):
                    entry["status"] = "covered"
                    entry["covered_sha"] = pm.get("covered_sha")
                    entry["covered_run_id"] = pm.get("covered_run_id")
                    entry["covered_slice"] = pm.get("covered_slice")
                    entry["covered_at"] = pm.get("covered_at")
                else:
                    entry["reopen_reason"] = "source_changed_since_prior_pass"
        merged.append(entry)
    return merged


def bootstrap_from_prior_run(
    key: str,
    full_name: str,
    history_entry: dict[str, Any] | None,
    runs_dir: Path = WORK_ROOT / "runs",
    default_slice_size: int = 2,
    ledger_path: Path = MODULE_LEDGER_PATH,
) -> dict[str, Any] | None:
    """Seed `module_ledger.json` for a finished repo from its archived `runs/<last_run_id>/`."""
    if not history_entry or history_entry.get("status") != "done":
        return None
    last_run_id = str(history_entry.get("last_run_id") or "").strip()
    sha = str(history_entry.get("sha") or "").strip()
    if not last_run_id or not sha:
        return None
    run_dir = runs_dir / last_run_id
    surface_path = run_dir / "ATTACK_SURFACE.md"
    modules_json_path = run_dir / "modules.json"
    if not surface_path.is_file() and not modules_json_path.is_file():
        return None

    discovered: list[dict[str, Any]] = []
    if modules_json_path.is_file():
        try:
            discovered = parse_modules_json(json.loads(modules_json_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            discovered = []
    if not discovered and surface_path.is_file():
        discovered = extract_modules_from_surface(surface_path.read_text(encoding="utf-8", errors="replace"))
    if not discovered:
        return None

    modules_state: list[dict[str, Any]] = []
    for idx, mod in enumerate(discovered):
        is_covered = idx < default_slice_size
        modules_state.append({
            "module_id": mod["module_id"],
            "priority": mod["priority"],
            "name": mod["name"],
            "paths": mod["paths"],
            "rationale": mod.get("rationale") or "",
            "status": "covered" if is_covered else "planned",
            "covered_sha": sha if is_covered else None,
            "covered_run_id": last_run_id if is_covered else None,
            "covered_slice": 1 if is_covered else None,
            "covered_at": history_entry.get("updated_at") if is_covered else None,
        })

    ledger = load_ledger(ledger_path)
    repo_entry = {
        "full_name": full_name,
        "sha": sha,
        "surface_path": str(surface_path) if surface_path.is_file() else None,
        "passes_completed": 1,
        "bootstrapped_from_run": last_run_id,
        "updated_at": utc_now(),
        "modules": modules_state,
    }
    ledger["repos"][key] = repo_entry
    save_ledger(ledger, ledger_path)
    return repo_entry


def select_next_slice(
    repo_entry: dict[str, Any] | None,
    slice_size: int = 2,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return `(assigned_planned_modules, already_covered_modules)`."""
    if not repo_entry:
        return [], []
    mods = [m for m in (repo_entry.get("modules") or []) if isinstance(m, dict)]
    mods.sort(key=lambda m: (int(m.get("priority") or 999), str(m.get("module_id") or "")))
    covered = [m for m in mods if m.get("status") == "covered"]
    planned = [m for m in mods if m.get("status") != "covered"]
    return planned[: max(1, slice_size)], covered


def has_uncovered_modules(
    key: str,
    full_name: str,
    history_entry: dict[str, Any] | None,
    runs_dir: Path = WORK_ROOT / "runs",
    ledger_path: Path = MODULE_LEDGER_PATH,
) -> tuple[bool, dict[str, Any] | None]:
    ledger = load_ledger(ledger_path)
    entry = ledger["repos"].get(key)
    if entry is None and history_entry and history_entry.get("status") == "done":
        entry = bootstrap_from_prior_run(key, full_name, history_entry, runs_dir=runs_dir, ledger_path=ledger_path)
    if not entry:
        return False, None
    planned, _ = select_next_slice(entry, slice_size=1)
    return bool(planned), entry


def upsert_repo_modules(
    key: str,
    full_name: str,
    sha: str,
    surface_path: Path,
    discovered: list[dict[str, Any]],
    target_dir: Path,
    ledger_path: Path = MODULE_LEDGER_PATH,
) -> dict[str, Any]:
    ledger = load_ledger(ledger_path)
    prev = ledger["repos"].get(key)
    merged = reconcile_modules(prev, discovered, sha, target_dir)
    entry = {
        "full_name": full_name,
        "sha": sha,
        "surface_path": str(surface_path),
        "passes_completed": int((prev or {}).get("passes_completed") or 0),
        "updated_at": utc_now(),
        "modules": merged,
    }
    ledger["repos"][key] = entry
    save_ledger(ledger, ledger_path)
    return entry


def mark_slice_covered(
    key: str,
    assigned_ids: list[str],
    sha: str,
    run_id: str,
    slice_num: int,
    ledger_path: Path = MODULE_LEDGER_PATH,
) -> dict[str, Any] | None:
    """Parent-only update executed ONLY after Baton 2 & Baton 3 succeed."""
    ledger = load_ledger(ledger_path)
    entry = ledger["repos"].get(key)
    if not entry:
        return None
    wanted = set(assigned_ids)
    now = utc_now()
    for mod in entry.get("modules") or []:
        if isinstance(mod, dict) and mod.get("module_id") in wanted:
            mod["status"] = "covered"
            mod["covered_sha"] = sha
            mod["covered_run_id"] = run_id
            mod["covered_slice"] = slice_num
            mod["covered_at"] = now
            mod.pop("reopen_reason", None)
    entry["passes_completed"] = max(int(entry.get("passes_completed") or 0) + 1, slice_num)
    entry["sha"] = sha
    entry["updated_at"] = now
    save_ledger(ledger, ledger_path)
    return entry


def print_ledger_summary(
    repo_filter: str | None = None,
    bootstrap_done: bool = True,
    ledger_path: Path = MODULE_LEDGER_PATH,
    history_path: Path = HISTORY_PATH,
) -> int:
    history = load_history(history_path)["repos"]
    if bootstrap_done:
        ledger_now = load_ledger(ledger_path)["repos"]
        for k, h_entry in history.items():
            if repo_filter and k != repo_key(repo_filter):
                continue
            if k not in ledger_now and h_entry.get("status") == "done":
                bootstrap_from_prior_run(k, k, h_entry, ledger_path=ledger_path)

    repos = load_ledger(ledger_path)["repos"]
    if repo_filter:
        rk = repo_key(repo_filter)
        repos = {rk: repos[rk]} if rk in repos else {}
    if not repos:
        print("No module coverage entries recorded yet.")
        return 0

    print("# Module Coverage Ledger\n")
    print("| Repository @ SHA | Covered / Total | Covered Modules | Planned Modules (Priority Order) | Continue Command |")
    print("|---|---|---|---|---|")
    for key, entry in sorted(repos.items()):
        mods = entry.get("modules") or []
        cov = [m for m in mods if m.get("status") == "covered"]
        plan = [m for m in mods if m.get("status") != "covered"]
        sha7 = str(entry.get("sha") or "")[:7]
        cov_str = ", ".join(f"P{m.get('priority')}:{m.get('name')[:24]}" for m in cov) or "-"
        plan_str = ", ".join(f"P{m.get('priority')}:{m.get('name')[:24]}" for m in plan) or "All covered"
        fname = entry.get("full_name") or key
        cmd = f"`--candidate {fname} --next-slice`" if plan else "-"
        print(f"| `{fname}@{sha7}` | {len(cov)} / {len(mods)} | {cov_str} | {plan_str} | {cmd} |")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Inspect or bootstrap lightweight module coverage ledger")
    p.add_argument("--repo", help="Filter to a single owner/repo")
    p.add_argument("--no-bootstrap", action="store_true", help="Do not auto-bootstrap finished runs")
    args = p.parse_args(argv)
    return print_ledger_summary(repo_filter=args.repo, bootstrap_done=not args.no_bootstrap)


if __name__ == "__main__":
    raise SystemExit(main())
