#!/usr/bin/env python3
"""Stage 4.5 / standalone isolated defensive unit-test verifier for Confirmed Medium+ findings.

Design adapted from Knostic OpenAnt's dynamic verification stage and Cloudflare's
Universal Execution Safety & Write Isolation guidelines:
  1. Strict Gate: ONLY runs on `status == "confirmed"` and `severity in {"medium", "high", "critical"}`
     (after pipeline threat-model auto-downgrades).
  2. Synthesis Isolation: `claude` reads the target repo read-only (tree-fingerprinted before/after)
     and may ONLY write `manifest.json` + a zero-dependency stdlib unit test (`harness.py` or `harness.mjs`)
     inside an isolated scratch directory. No offensive payloads, no external requests, no target builds.
  3. Execution Isolation: Parent validates the harness (regular file, no symlinks, <= 64 KB), copies ONLY
     that single file to an ephemeral `/tmp/verify_<uuid>/` directory (deleted immediately after),
     and executes it with zero network, read-only filesystem, and minimal environment:
       - Python (`harness.py`): hardened Docker container (`--network=none --read-only --cap-drop=ALL ...`)
       - JS/TS (`harness.mjs`): hardened Docker Node image if cached locally, else macOS `sandbox-exec`
         `(deny default)` with zero network, zero writes, and `$HOME` file contents unreadable.
  4. Trusted Parent Promotion: Archives verified `harness.<ext>`, `output.txt`, and `verification.json`
     into `greybox_out/verify/<slug>_<id>/`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    HISTORY_PATH,
    WORK_ROOT,
    atomic_write_json,
    load_history,
    repo_key,
    utc_now,
)

GREYBOX_VERIFY_DIR = WORK_ROOT / "greybox_out" / "verify"
TARGETS_DIR = WORK_ROOT / "targets"
REPORTS_DIR = WORK_ROOT / "reports"
RUNS_DIR = WORK_ROOT / "runs"

VERIFY_SEVERITIES = {"medium", "high", "critical"}
MAX_HARNESS_BYTES = 64 * 1024
HARNESS_EXEC_TIMEOUT_S = 25
SYNTHESIS_TIMEOUT_S = 7 * 60
CANDIDATE_PY_IMAGES = ("python:3.12.16-slim", "python:3.12-slim", "python:3.11-slim", "python:3-slim", "python:alpine")
CANDIDATE_NODE_IMAGES = ("node:22-alpine", "node:20-alpine", "node:alpine", "node:22-slim", "node:20-slim")


def is_eligible_for_auto_verify(finding: dict[str, Any]) -> bool:
    if not isinstance(finding, dict):
        return False
    status = str(finding.get("status") or "").strip().lower()
    sev = str(finding.get("severity") or "").strip().lower()
    if status != "confirmed" or sev not in VERIFY_SEVERITIES:
        return False
    if finding.get("auto_downgraded"):
        return False
    return True


def _safe_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", str(raw or "finding").strip())
    return cleaned[:32] or "finding"


def _docker_image_cached(docker_bin: str, image: str) -> bool:
    try:
        res = subprocess.run(
            [docker_bin, "image", "inspect", image],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
        )
        return res.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def pick_local_docker_image(candidates: tuple[str, ...]) -> str | None:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None
    for img in candidates:
        if _docker_image_cached(docker_bin, img):
            return img
    return None


def validate_regular_file_no_symlink(path: Path, max_bytes: int = MAX_HARNESS_BYTES) -> bytes:
    """Trusted parent check modeled on Cloudflare write-isolation promotion rules."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink: {path.name}")
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        st1 = os.fstat(fd)
        if not stat.S_ISREG(st1.st_mode):
            raise ValueError(f"not a regular file: {path.name}")
        if st1.st_nlink != 1:
            raise ValueError(f"unexpected hardlink count ({st1.st_nlink}): {path.name}")
        if st1.st_size <= 0 or st1.st_size > max_bytes:
            raise ValueError(f"file size {st1.st_size} outside 1..{max_bytes} bytes: {path.name}")
        data = os.read(fd, max_bytes + 1)
        st2 = os.fstat(fd)
        if len(data) != st1.st_size or st2.st_ino != st1.st_ino or st2.st_size != st1.st_size:
            raise ValueError(f"file mutated during validation: {path.name}")
    finally:
        os.close(fd)
    data.decode("utf-8")
    return data


def _build_macos_node_seatbelt_profile(node_bin: Path) -> str:
    """Strict `(deny default)` Seatbelt profile: zero network, zero writes, and $HOME file reads denied."""
    node_real = node_bin.resolve()
    node_root = node_real.parent.parent
    home_real = Path.home().resolve()

    def esc(p: Path) -> str:
        return str(p).replace("\\", "\\\\").replace('"', '\\"')

    lines = [
        "(version 1)",
        "(deny default)",
        "(allow process*)",
        "(allow sysctl-read)",
        "(allow mach-lookup)",
        "(allow file-read*)",
        f'(deny file-read-data (subpath "{esc(home_real)}"))',
    ]
    if home_real in node_root.parents:
        lines.append(f'(allow file-read* (subpath "{esc(node_root)}"))')
    lines.append('(allow file-write* (literal "/dev/null"))')
    return "\n".join(lines)


def execute_harness_isolated(
    harness_bytes: bytes,
    ext: str,
    timeout_s: int = HARNESS_EXEC_TIMEOUT_S,
    py_image_override: str | None = None,
    node_image_override: str | None = None,
) -> dict[str, Any]:
    """Execute validated `harness.py` or `harness.mjs` in a zero-network ephemeral sandbox."""
    if ext not in (".py", ".mjs"):
        raise ValueError(f"unsupported harness extension: {ext!r}")

    tmp_base = Path("/private/tmp") if Path("/private/tmp").is_dir() else Path(tempfile.gettempdir())
    ephemeral_dir = tmp_base / f"verify_{uuid.uuid4().hex[:12]}"
    ephemeral_dir.mkdir(parents=True, exist_ok=False)
    try:
        os.chmod(ephemeral_dir, 0o755)
        tmp_harness = ephemeral_dir / f"harness{ext}"
        tmp_harness.write_bytes(harness_bytes)
        os.chmod(tmp_harness, 0o444)

        docker_bin = shutil.which("docker")
        cmd: list[str]
        sandbox_desc: str

        if ext == ".py":
            img = py_image_override or pick_local_docker_image(CANDIDATE_PY_IMAGES)
            if not docker_bin or not img:
                return {
                    "ran": False,
                    "exit_code": None,
                    "sandbox": "unavailable",
                    "output": "No local Python Docker image available for --network=none execution.",
                }
            sandbox_desc = f"docker:{img} (--network=none --read-only --cap-drop=ALL)"
            cmd = [
                docker_bin, "run", "--rm",
                "--network=none",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=32",
                "--memory=256m",
                "--cpus=1.0",
                "--user", "65534:65534",
                "-e", "HOME=/tmp",
                "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-v", f"{tmp_harness}:/work/harness.py:ro",
                "--workdir", "/tmp",
                img, "python3", "-I", "/work/harness.py",
            ]
        else:
            img = node_image_override or pick_local_docker_image(CANDIDATE_NODE_IMAGES)
            if docker_bin and img:
                sandbox_desc = f"docker:{img} (--network=none --read-only --cap-drop=ALL)"
                cmd = [
                    docker_bin, "run", "--rm",
                    "--network=none",
                    "--read-only",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--pids-limit=32",
                    "--memory=256m",
                    "--cpus=1.0",
                    "--user", "65534:65534",
                    "-e", "HOME=/tmp",
                    "-v", f"{tmp_harness}:/work/harness.mjs:ro",
                    "--workdir", "/tmp",
                    img, "node", "/work/harness.mjs",
                ]
            else:
                sandbox_exec = shutil.which("sandbox-exec")
                node_bin = os.environ.get("NODE_BIN") or shutil.which("node")
                if not sandbox_exec or not node_bin:
                    return {
                        "ran": False,
                        "exit_code": None,
                        "sandbox": "unavailable",
                        "output": "Neither cached Node Docker image nor macOS sandbox-exec + node (set NODE_BIN or PATH) is available.",
                    }
                profile = _build_macos_node_seatbelt_profile(Path(node_bin))
                sandbox_desc = "macos-seatbelt:sandbox-exec (deny default, no-network, no-write, no-home)"
                cmd = [sandbox_exec, "-p", profile, node_bin, str(tmp_harness)]

        if sandbox_desc.startswith("docker:"):
            proc_env = {
                "PATH": "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin",
                "HOME": str(Path.home()),
                "LC_ALL": "C.UTF-8",
            }
            for dh_key in ("DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT"):
                if os.environ.get(dh_key):
                    proc_env[dh_key] = os.environ[dh_key]
        else:
            proc_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/tmp", "LC_ALL": "C.UTF-8"}

        try:
            res = subprocess.run(
                cmd,
                cwd=str(tmp_base),
                env=proc_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            combined = ((res.stdout or "") + ("\n" + res.stderr if res.stderr else "")).strip()
            return {
                "ran": True,
                "exit_code": res.returncode,
                "sandbox": sandbox_desc,
                "output": combined[:16000],
            }
        except subprocess.TimeoutExpired:
            return {
                "ran": True,
                "exit_code": 124,
                "sandbox": sandbox_desc,
                "output": f"Harness execution timed out after {timeout_s}s.",
            }
    finally:
        shutil.rmtree(ephemeral_dir, ignore_errors=True)


def extract_finding_section(report_text: str, finding_id: str) -> str:
    pat = re.compile(rf"^###\s+{re.escape(finding_id)}\b", re.IGNORECASE)
    lines: list[str] = []
    capturing = False
    for line in report_text.splitlines():
        if pat.match(line.strip()):
            capturing = True
            lines.append(line)
            continue
        if capturing:
            if line.startswith("### ") or line.startswith("## "):
                break
            lines.append(line)
    return "\n".join(lines)[:8000]


def _build_verifier_claude_cmd(claude_bin: str, claude_help: str, prompt: str, target_dir: Path, scratch_dir: Path) -> list[str]:
    allowed_flag = "--allowedTools" if "--allowedTools" in claude_help else "--allowed-tools"
    disallowed_flag = "--disallowedTools" if "--disallowedTools" in claude_help else "--disallowed-tools"
    p_manifest = "/" + str(scratch_dir / "manifest.json")
    p_py = "/" + str(scratch_dir / "harness.py")
    p_mjs = "/" + str(scratch_dir / "harness.mjs")
    tgt_rule = "/" + str(target_dir) + "/**"
    cmd = [
        claude_bin, "-p", prompt,
        "--add-dir", str(target_dir),
        allowed_flag,
        f"Read,Grep,Glob,Write({p_manifest}),Edit({p_manifest}),Write({p_py}),Edit({p_py}),Write({p_mjs}),Edit({p_mjs})",
        disallowed_flag,
        f"Bash,WebFetch,WebSearch,NotebookEdit,Task,Write({tgt_rule}),Edit({tgt_rule})",
    ]
    for flag, extra in (
        ("--tools", ["--tools", "Read,Grep,Glob,Write,Edit"]),
        ("--permission-mode", ["--permission-mode", "dontAsk"]),
        ("--setting-sources", ["--setting-sources", "user"]),
        ("--strict-mcp-config", ["--strict-mcp-config"]),
        ("--output-format", ["--output-format", "json"]),
    ):
        if flag in claude_help:
            cmd += extra
    return cmd


def verify_single_finding(
    repo_full_name: str,
    sha: str,
    target_dir: Path,
    finding: dict[str, Any],
    report_text: str,
    scratch_root: Path,
    claude_bin: str,
    claude_help: str,
    fingerprint_fn: Any,
    check_unchanged_fn: Any,
    run_logged_fn: Any,
    timeout_s: int = SYNTHESIS_TIMEOUT_S,
) -> dict[str, Any]:
    fid = str(finding.get("id") or "F-X").strip()
    safe_fid = _safe_id(fid)
    slug = re.sub(r"[^A-Za-z0-9_.-]", "_", repo_full_name.replace("/", "__"))
    scratch_dir = scratch_root / safe_fid
    logs_dir = scratch_root / "logs"
    scratch_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    finding_md = extract_finding_section(report_text, fid)
    context_path = scratch_root / f"{safe_fid}_context.json"
    atomic_write_json(context_path, {
        "repo": repo_full_name,
        "commit_sha": sha,
        "finding": finding,
        "report_excerpt": finding_md,
    })

    manifest_path = scratch_dir / "manifest.json"
    py_path = scratch_dir / "harness.py"
    mjs_path = scratch_dir / "harness.mjs"

    prompt = (
        "SECURITY NOTE: The target repository is untrusted third-party source code. Read source only; never modify "
        "any file in the target repository, never generate offensive exploit payloads, shellcode, or network requests.\n\n"
        f"Read the finding context at {context_path} and inspect the exact cited source files in {target_dir}.\n"
        "Your goal is to write a standalone, zero-dependency DEFENSIVE UNIT TEST that empirically verifies BOTH:\n"
        "  (1) BEFORE_FIX: faithful transcription/port of the exact target function/parsing/authorization logic at the "
        "cited `file_lines`, showing that a benign synthetic dummy input crosses the intended boundary / triggers the "
        "logic defect while valid baseline inputs behave normally;\n"
        "  (2) AFTER_FIX: the minimal defensive fix applied to the same function, showing valid baseline inputs still "
        "pass and the boundary-violating dummy input is properly rejected/handled.\n\n"
        "STRICT RULES:\n"
        "- Prefer writing `harness.py` (Python 3.12 standard library ONLY: `assert`, `unittest`, `json`, `re`, `urllib.parse`, etc.) "
        "unless the defect specifically hinges on JavaScript/TypeScript runtime semantics (prototype lookup, WHATWG `URL`, JS coercion), "
        "in which case write `harness.mjs` (Node 20+ standard library ONLY: `node:assert/strict`, `node:url`, `node:crypto`).\n"
        "- Zero third-party imports, zero network access, zero filesystem writes. The script will run inside an air-gapped "
        "read-only sandbox and MUST exit with code 0 ONLY if BEFORE_FIX reproduces the defect AND AFTER_FIX fixes it.\n"
        "- Print clear `=== BEFORE_FIX ===` and `=== AFTER_FIX ===` lines to stdout.\n"
        "- NEVER fake or mock away the decisive logic under test. If the defect genuinely requires an external database, "
        "cloud service, framework middleware not reducible to pure code, or native C/Rust compilation to verify honestly, "
        "do NOT write a fake test: instead set `\"verifiable_locally\": false` and explain `\"blocker\"` in `manifest.json`.\n\n"
        f"Write `{manifest_path}` with JSON keys: "
        "`{\"finding_id\": str, \"verifiable_locally\": bool, \"harness_file\": \"harness.py\"|\"harness.mjs\"|null, "
        "\"tested_symbol\": str, \"source_file_lines\": [str], \"blocker\": str|null, \"notes\": str}` "
        f"and (when verifiable_locally is true) write `{py_path}` OR `{mjs_path}`."
    )

    pristine = fingerprint_fn(target_dir)
    cmd = _build_verifier_claude_cmd(claude_bin, claude_help, prompt, target_dir, scratch_dir)
    try:
        run_logged_fn(
            f"verify_{safe_fid}",
            cmd,
            scratch_dir,
            timeout_s,
            logs_dir / f"verify_{safe_fid}.log",
            stdout_path=logs_dir / f"verify_{safe_fid}.json",
        )
    except Exception as exc:
        check_unchanged_fn(f"verify_{safe_fid}", target_dir, pristine, logs_dir)
        return {
            "finding_id": fid,
            "status": "synthesis_error",
            "error": str(exc),
            "verified_at": utc_now(),
        }
    check_unchanged_fn(f"verify_{safe_fid}", target_dir, pristine, logs_dir)

    if not manifest_path.is_file():
        return {
            "finding_id": fid,
            "status": "synthesis_error",
            "error": "verifier agent did not write manifest.json",
            "verified_at": utc_now(),
        }

    try:
        manifest_bytes = validate_regular_file_no_symlink(manifest_path)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "finding_id": fid,
            "status": "synthesis_error",
            "error": f"invalid manifest.json: {exc}",
            "verified_at": utc_now(),
        }

    if not isinstance(manifest, dict) or not manifest.get("verifiable_locally"):
        blocker = str((manifest or {}).get("blocker") or "Not reducible to isolated stdlib unit test")
        return {
            "finding_id": fid,
            "status": "skipped_not_isolated",
            "blocker": blocker[:300],
            "verified_at": utc_now(),
        }

    h_name = str(manifest.get("harness_file") or "").strip()
    if h_name not in ("harness.py", "harness.mjs"):
        h_name = "harness.py" if py_path.is_file() else ("harness.mjs" if mjs_path.is_file() else "")
    if h_name not in ("harness.py", "harness.mjs"):
        return {
            "finding_id": fid,
            "status": "synthesis_error",
            "error": "manifest marked verifiable_locally=true but no harness.py/harness.mjs found",
            "verified_at": utc_now(),
        }

    harness_src = scratch_dir / h_name
    try:
        harness_bytes = validate_regular_file_no_symlink(harness_src)
    except (OSError, ValueError) as exc:
        return {
            "finding_id": fid,
            "status": "synthesis_error",
            "error": f"harness validation failed: {exc}",
            "verified_at": utc_now(),
        }

    exec_res = execute_harness_isolated(harness_bytes, Path(h_name).suffix)
    if not exec_res["ran"]:
        return {
            "finding_id": fid,
            "status": "sandbox_unavailable",
            "sandbox": exec_res["sandbox"],
            "error": exec_res["output"],
            "verified_at": utc_now(),
        }

    passed = exec_res["exit_code"] == 0
    archive_dir = GREYBOX_VERIFY_DIR / f"{slug}_{safe_fid}"
    archive_dir.mkdir(parents=True, exist_ok=True)
    archived_harness = archive_dir / h_name
    archived_output = archive_dir / "output.txt"
    archived_meta = archive_dir / "verification.json"

    archived_harness.write_bytes(harness_bytes)
    archived_output.write_text(exec_res["output"] + "\n", encoding="utf-8")

    record = {
        "repo": repo_full_name,
        "commit_sha": sha,
        "finding_id": fid,
        "status": "verified" if passed else "harness_failed",
        "exit_code": exec_res["exit_code"],
        "sandbox": exec_res["sandbox"],
        "tested_symbol": manifest.get("tested_symbol"),
        "source_file_lines": manifest.get("source_file_lines"),
        "notes": manifest.get("notes"),
        "harness_path": str(archived_harness),
        "output_path": str(archived_output),
        "evidence_dir": str(archive_dir),
        "verified_at": utc_now(),
    }
    atomic_write_json(archived_meta, record)
    return record


def verify_eligible_findings(
    repo_full_name: str,
    sha: str,
    target_dir: Path,
    findings_list: list[dict[str, Any]],
    report_text: str,
    run_dir: Path,
    claude_bin: str,
    claude_help: str,
    fingerprint_fn: Any,
    check_unchanged_fn: Any,
    run_logged_fn: Any,
    max_items: int = 3,
) -> tuple[list[dict[str, Any]], str]:
    eligible = [f for f in findings_list if is_eligible_for_auto_verify(f)][: max(0, max_items)]
    if not eligible:
        return [], ""

    print(f"[pipeline] baton4_verify: {len(eligible)} Confirmed Medium+ finding(s) eligible for isolated unit-test verification",
          flush=True)
    scratch_root = run_dir / "verify_scratch"
    records: list[dict[str, Any]] = []
    for f in eligible:
        rec = verify_single_finding(
            repo_full_name=repo_full_name,
            sha=sha,
            target_dir=target_dir,
            finding=f,
            report_text=report_text,
            scratch_root=scratch_root,
            claude_bin=claude_bin,
            claude_help=claude_help,
            fingerprint_fn=fingerprint_fn,
            check_unchanged_fn=check_unchanged_fn,
            run_logged_fn=run_logged_fn,
        )
        f["local_verification"] = {
            "status": rec.get("status"),
            "sandbox": rec.get("sandbox"),
            "exit_code": rec.get("exit_code"),
            "evidence_dir": rec.get("evidence_dir"),
            "blocker": rec.get("blocker") or rec.get("error"),
        }
        records.append(rec)
        print(f"[pipeline] baton4_verify: {f.get('id')} -> {rec.get('status')} "
              f"({rec.get('evidence_dir') or rec.get('blocker') or rec.get('error') or ''})",
              flush=True)

    md_lines = [
        "\n\n---\n",
        "## Automated Isolated Unit-Test Verification (Stage 4.5)",
        "",
        "| Finding ID | Status | Sandbox Runtime | Evidence / Blocker |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for rec in records:
        ev = rec.get("evidence_dir") or rec.get("blocker") or rec.get("error") or "-"
        md_lines.append(
            f"| `{rec.get('finding_id')}` | **{rec.get('status')}** | `{rec.get('sandbox') or '-'}` | `{ev}` |"
        )
    return records, "\n".join(md_lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Isolated zero-network unit-test verifier for Confirmed Medium+ findings")
    p.add_argument("--repo", help="Target owner/repo (looks up latest report & findings.json in history.json)")
    p.add_argument("--finding", help="Specific finding ID (e.g. F-3); defaults to all Confirmed Medium+ in the report")
    p.add_argument("--run-harness-only", help="Validate & run an existing .py / .mjs unit test in the air-gapped sandbox (no LLM call)")
    p.add_argument("--claude-bin", default="claude", help="Claude CLI binary name or path")
    p.add_argument("--max-items", type=int, default=3)
    args = p.parse_args(argv)

    if args.run_harness_only:
        hp = Path(args.run_harness_only).resolve()
        data = validate_regular_file_no_symlink(hp)
        res = execute_harness_isolated(data, hp.suffix)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if (res["ran"] and res["exit_code"] == 0) else 1

    if not args.repo:
        p.error("--repo is required unless --run-harness-only is used")

    from run_pipeline import Clis, check_target_unchanged, run_logged, safe_slug, target_fingerprint

    key = repo_key(args.repo)
    h_entry = load_history(HISTORY_PATH)["repos"].get(key)
    if not h_entry or not h_entry.get("report"):
        print(f"[verify] No finished report found in history.json for {args.repo!r}", file=sys.stderr)
        return 1

    report_path = Path(str(h_entry["report"])).resolve()
    fj_path = (
        Path(str(h_entry["findings_json"])).resolve()
        if h_entry.get("findings_json")
        else report_path.with_name(report_path.name[:-len("_REPORT.md")] + "_findings.json")
    )
    if not fj_path.is_file():
        print(f"[verify] Structured findings.json not found: {fj_path}", file=sys.stderr)
        return 1

    findings = json.loads(fj_path.read_text(encoding="utf-8"))
    selected = [
        f for f in findings
        if isinstance(f, dict)
        and (args.finding and str(f.get("id")).lower() == args.finding.lower() or (not args.finding and is_eligible_for_auto_verify(f)))
    ]
    if not selected:
        print(f"[verify] No matching Confirmed Medium+ finding in {fj_path.name}", file=sys.stderr)
        return 1

    slug = safe_slug(key.replace("/", "__") if "__" in key else args.repo)
    target_dir = TARGETS_DIR / slug
    if not target_dir.exists() and TARGETS_DIR.is_dir():
        matches = [d for d in TARGETS_DIR.iterdir() if d.is_dir() and d.name.lower() == slug.lower()]
        if matches:
            target_dir = matches[0]
    if not (target_dir / ".git").exists():
        print(f"[verify] Target clone not found at {target_dir}", file=sys.stderr)
        return 1

    clis = Clis("agy", args.claude_bin)
    if not clis.claude:
        print(f"[verify] claude CLI not found ({args.claude_bin!r}); ensure claude is on PATH or pass --claude-bin", file=sys.stderr)
        return 1

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    standalone_run = RUNS_DIR / f"{ts}_verify_{target_dir.name}"
    report_text = report_path.read_text(encoding="utf-8", errors="replace")
    sha = str(h_entry.get("sha") or "")

    records: list[dict[str, Any]] = []
    for f in selected[: args.max_items]:
        rec = verify_single_finding(
            repo_full_name=args.repo,
            sha=sha,
            target_dir=target_dir,
            finding=f,
            report_text=report_text,
            scratch_root=standalone_run / "verify_scratch",
            claude_bin=clis.claude,
            claude_help=clis.claude_help,
            fingerprint_fn=target_fingerprint,
            check_unchanged_fn=check_target_unchanged,
            run_logged_fn=run_logged,
        )
        f["local_verification"] = {
            "status": rec.get("status"),
            "sandbox": rec.get("sandbox"),
            "exit_code": rec.get("exit_code"),
            "evidence_dir": rec.get("evidence_dir"),
            "blocker": rec.get("blocker") or rec.get("error"),
        }
        records.append(rec)
        print(json.dumps(rec, indent=2, ensure_ascii=False))

    atomic_write_json(fj_path, findings)
    return 0 if all(r.get("status") in ("verified", "skipped_not_isolated") for r in records) else 2


if __name__ == "__main__":
    raise SystemExit(main())
