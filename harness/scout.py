#!/usr/bin/env python3
"""Open-source repository scout combining bounty-targets-data and GitHub API.

Phase 1 parses references/bounty-targets-data/data/*.json structurally and only keeps
GitHub repositories listed under a program's `in_scope` targets (never `out_of_scope`),
recording the program and whether the target is eligible for bounty.
Phase 2 (optional) supplements with GitHub Repository Search, keeping only repos that
publish a SECURITY.md.

Repos are deduplicated by canonical lowercased `owner/repo` (as returned by the GitHub API,
so renamed/transferred repos collapse too) against each other and against automation/history.json.
Writes automation/CANDIDATES.json incrementally, so partial results survive errors.

Recommended (bounty-eligible, small enough for one pipeline run):
    python3 automation/scout.py --require-eligible --max-size-mb 30 --max-stars 20000
A huntr hit from SECURITY.md text is recorded with needs_manual_review=true and its evidence sentence;
run_pipeline.py will not pick it automatically.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import random
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))  # works under `python3 -I` too
from common import (  # noqa: E402
    CANDIDATES_PATH,
    HISTORY_PATH,
    WORK_ROOT,
    atomic_write_json,
    is_exhausted,
    load_history,
    repo_key,
)

BOUNTY_DATA_DIR = WORK_ROOT / "references" / "bounty-targets-data" / "data"
_CUSTOM_PLATFORMS_CFG = WORK_ROOT / "harness" / "config" / "platforms.json"
PLATFORMS_CONFIG_PATH = _CUSTOM_PLATFORMS_CFG if _CUSTOM_PLATFORMS_CFG.exists() else (WORK_ROOT / "harness" / "config" / "platforms.example.json")
DEFAULT_ALLOWED_PLATFORMS = ("bugcrowd", "intigriti", "huntr", "hackerone")
BOUNTY_DATA_PLATFORMS = ("hackerone", "bugcrowd", "intigriti")  # huntr is not in bounty-targets-data
EXCLUDED_PLATFORM_HINTS = ("yeswehack.com", "immunefi.com", "federacy.com", "hackenproof.com")
HUNTR_HINTS = ("huntr.com", "huntr.dev")
# A sentence mentioning a platform only counts as a positive signal when it does not negate it.
NEGATION_RE = re.compile(
    r"\b(not|no|never|don't|dont|do not|does not|doesn't|cannot|can't|won't|will not|no longer|without|"
    r"except|instead of|rather than|neither|nor|unsupported|deprecated|discontinued)\b",
    re.IGNORECASE,
)
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

GITHUB_API = "https://api.github.com"
# Vulnhuntr-inspired focus: prioritize TypeScript/JavaScript/Python web backends, auth SDKs, and AI/LLM gateways
# over Go/Java/Rust low-level infra or K8s operational toolchains (override anytime with --languages).
DEFAULT_LANGUAGES = ("TypeScript", "Python", "JavaScript")
DEFAULT_LIMIT = 5
RATE_LIMIT_RESERVE = 2  # stop before burning the last few core requests
# First path segments on github.com that are never "owner/repo".
RESERVED_OWNERS = {
    "orgs", "marketplace", "sponsors", "apps", "settings", "topics", "features", "enterprise",
    "advisories", "security", "collections", "explore", "about", "pricing", "login", "join",
    "site", "trending", "users", "notifications", "codespaces", "organizations", "customer-stories",
}


class RateLimited(RuntimeError):
    pass


def build_ssl_context() -> ssl.SSLContext:
    """Create a verified SSL context, using macOS system CA bundle if needed."""
    cafile = os.environ.get("SSL_CERT_FILE")
    if not cafile and Path("/etc/ssl/cert.pem").exists():
        cafile = "/etc/ssl/cert.pem"
    return ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()


SSL_CONTEXT = build_ssl_context()


def build_headers() -> dict[str, str]:
    """Build GitHub API headers, using GITHUB_TOKEN if available."""
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "local-defensive-audit-scout/3.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def github_get_json(url: str, headers: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
    """GET and return (status, parsed_json, lowercased_headers). Never raises:
    network/TLS/timeout/parse failures come back as status 0 with a message."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=SSL_CONTEXT) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            try:
                return resp.status, json.loads(body), resp_headers
            except json.JSONDecodeError as exc:
                return 0, {"message": f"non-JSON response from {url}: {exc}"}, resp_headers
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
        try:
            body = exc.read().decode("utf-8", errors="replace")
            parsed: Any = json.loads(body)
        except (json.JSONDecodeError, OSError):
            parsed = {"message": str(exc)}
        return exc.code, parsed if isinstance(parsed, dict) else {"message": str(parsed)}, resp_headers
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return 0, {"message": f"network error for {url}: {exc}"}, {}


def is_rate_limited(status: int, data: Any, headers: dict[str, str]) -> bool:
    """429 always; 403 only when GitHub says it is a (primary or secondary) rate limit.
    A plain 403 such as 'Repository access blocked' is a per-repo problem, not a global stop."""
    if status == 429:
        return True
    if status != 403:
        return False
    if headers.get("x-ratelimit-remaining") == "0" or "retry-after" in headers:
        return True
    message = str((data or {}).get("message", "")).lower() if isinstance(data, dict) else ""
    return "rate limit" in message


def rate_limit_hint(headers: dict[str, str]) -> str:
    reset = headers.get("x-ratelimit-reset")
    if reset and reset.isdigit():
        when = dt.datetime.fromtimestamp(int(reset), dt.timezone.utc).strftime("%H:%M:%SZ")
        return f" (resets at {when}; set GITHUB_TOKEN for 5000 req/h)"
    if headers.get("retry-after"):
        return f" (retry after {headers['retry-after']}s)"
    return ""


class GitHub:
    """Thin client that tracks remaining core quota and raises RateLimited instead of looping."""

    def __init__(self, headers: dict[str, str]):
        self.headers = headers
        self.remaining: int | None = None
        self.calls = 0

    def get(self, url: str) -> tuple[int, Any]:
        if self.remaining is not None and self.remaining <= RATE_LIMIT_RESERVE and "/search/" not in url:
            raise RateLimited(f"core quota nearly exhausted (remaining={self.remaining})")
        self.calls += 1
        status, data, headers = github_get_json(url, self.headers)
        rem = headers.get("x-ratelimit-remaining")
        if rem and rem.isdigit() and "/search/" not in url:
            self.remaining = int(rem)
        if is_rate_limited(status, data, headers):
            msg = data.get("message", "") if isinstance(data, dict) else ""
            raise RateLimited(f"HTTP {status}: {msg}{rate_limit_hint(headers)}")
        return status, data


# ---------------------------------------------------------------- bounty-targets-data parsing


def _num(value: Any) -> float:
    if isinstance(value, dict):
        value = value.get("value")
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _github_owner_repo(raw: Any) -> str | None:
    """Return 'owner/repo' for a GitHub repository URL, else None (org-wide or non-repo URLs)."""
    if not isinstance(raw, str) or "github.com" not in raw.lower():
        return None
    text = raw.strip()
    if "://" not in text:
        text = "https://" + text
    try:
        parsed = urllib.parse.urlparse(text)
    except ValueError:
        return None
    if parsed.hostname not in ("github.com", "www.github.com"):
        return None
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2 or parts[0].lower() in RESERVED_OWNERS or "*" in parts[0] or "*" in parts[1]:
        return None
    repo = parts[1].removesuffix(".git")
    if not repo or repo in (".", ".."):
        return None
    return f"{parts[0]}/{repo}"


def _platform_rules(platform: str, prog: dict[str, Any]):
    """Return (url_of(target), eligible(target)) for a platform's schema."""
    if platform == "hackerone":
        prog_open = prog.get("submission_state") == "open" and prog.get("offers_bounties", True) is not False
        return (
            lambda t: t.get("asset_identifier"),
            lambda t: bool(prog_open and t.get("eligible_for_bounty") and t.get("eligible_for_submission", True)),
        )
    if platform == "bugcrowd":
        paid = _num(prog.get("max_payout")) > 0
        return (lambda t: t.get("target") or t.get("uri"), lambda t: paid)
    if platform == "intigriti":
        paid = prog.get("status") == "open" and _num(prog.get("max_bounty")) > 0
        return (lambda t: t.get("endpoint"), lambda t: paid)
    raise ValueError(f"no parsing rules for platform {platform!r}")


DEFAULT_EXCLUDE_EXACT_NAMES = {
    "org", "website", "docs", "examples", "samples", "benchmarks", "k8s.io",
    "developer-documentation", "skills", "agent-skills",
}
DEFAULT_EXCLUDE_SUBSTRINGS = (
    "code-generator", "-docs", "-examples", "-template", "-starter", "awesome-",
    "kubectl", "kubeadm", "terraform-provider-", "orb-firmware", "orb-secure-element",
)
DEFAULT_DEPRIORITIZE_INFRA_OWNERS = {
    "kubernetes", "chia-network", "electroneum", "tronprotocol", "worldcoin",
}


def load_allowed_platforms(path: Path = PLATFORMS_CONFIG_PATH) -> tuple[str, ...]:
    """Load allowed platform names from automation/platforms.json.

    Falls back to the AGENTS.md allowlist with a loud WARNING when the file is missing or malformed, and
    drops (with a WARNING) any name outside that allowlist, so a config typo can never widen the scope."""
    def warn(msg: str) -> None:
        print(f"[scout] WARNING: {path}: {msg}; using default allowlist {list(DEFAULT_ALLOWED_PLATFORMS)}",
              file=sys.stderr)

    if not path.exists():
        warn("file not found")
        return DEFAULT_ALLOWED_PLATFORMS
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
        warn(f"cannot parse ({exc})")
        return DEFAULT_ALLOWED_PLATFORMS
    raw = data.get("allowed_platforms") if isinstance(data, dict) else None
    if not isinstance(raw, list):
        warn("missing or non-list 'allowed_platforms'")
        return DEFAULT_ALLOWED_PLATFORMS
    cleaned = tuple(dict.fromkeys(str(p).strip().lower() for p in raw if str(p).strip()))
    unknown = [p for p in cleaned if p not in DEFAULT_ALLOWED_PLATFORMS]
    if unknown:
        print(f"[scout] WARNING: {path}: ignoring platforms outside the AGENTS.md allowlist: {unknown}",
              file=sys.stderr)
    cleaned = tuple(p for p in cleaned if p in DEFAULT_ALLOWED_PLATFORMS)
    if not cleaned:
        warn("'allowed_platforms' has no recognised platform")
        return DEFAULT_ALLOWED_PLATFORMS
    return cleaned


def load_bounty_targets(data_dir: Path, allowed_platforms: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """Map canonical repo key -> {owner_repo, platform, program, program_url, eligible_for_bounty}.

    Only `in_scope` targets from allowlisted platforms count; a repo the same program also lists
    under `out_of_scope` is dropped. When several programs list the same repo, an eligible listing wins.
    """
    result: dict[str, dict[str, Any]] = {}
    for platform in BOUNTY_DATA_PLATFORMS:
        if platform not in allowed_platforms:
            continue
        path = data_dir / f"{platform}_data.json"
        if not path.exists():
            continue
        try:
            programs = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"[scout] WARNING: cannot parse {path.name}: {exc}", file=sys.stderr)
            continue
        for prog in programs if isinstance(programs, list) else []:
            if not isinstance(prog, dict):
                continue
            targets = prog.get("targets") or {}
            url_of, eligible = _platform_rules(platform, prog)
            out_raw = targets.get("out_of_scope") or []
            out_keys = {repo_key(r) for t in out_raw if (r := _github_owner_repo(url_of(t)))}
            oos_notes: list[str] = []
            for t in out_raw:
                if not isinstance(t, dict):
                    continue
                ident = str(url_of(t) or t.get("asset_identifier") or t.get("target") or "").strip()
                instr = str(t.get("instruction") or t.get("instructions") or "").strip()
                note = f"{ident}: {instr}" if (ident and instr) else (instr or ident)
                if note:
                    oos_notes.append(note[:220])
                if len(oos_notes) >= 5:
                    break
            for t in targets.get("in_scope") or []:
                owner_repo = _github_owner_repo(url_of(t))
                if not owner_repo:
                    continue
                key = repo_key(owner_repo)
                if key in out_keys:
                    continue
                prog_name = str(prog.get("name") or prog.get("handle") or "")
                info = {
                    "owner_repo": owner_repo,
                    "platform": platform,
                    "program": prog_name or prog.get("handle"),
                    "program_url": prog.get("url"),
                    "eligible_for_bounty": eligible(t),
                    "out_of_scope_notes": oos_notes,
                }
                prev = result.get(key)
                if prev is None or (info["eligible_for_bounty"] and not prev["eligible_for_bounty"]):
                    result[key] = info
    return result


# ---------------------------------------------------------------- GitHub checks


def fetch_security_md(gh: GitHub, full_name: str) -> tuple[str | None, str | None, str]:
    """Check SECURITY.md or .github/SECURITY.md and return (path, short summary, full text).
    The full text is what platform detection scans; the summary is only for CANDIDATES.json."""
    for candidate_path in ("SECURITY.md", ".github/SECURITY.md"):
        status, data = gh.get(f"{GITHUB_API}/repos/{full_name}/contents/{candidate_path}")
        if status == 200 and isinstance(data, dict) and data.get("content"):
            try:
                raw = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
            except (ValueError, TypeError):
                return candidate_path, "(Unable to decode SECURITY.md content)", ""
            joined = " ".join(line.strip() for line in raw.splitlines() if line.strip())
            return candidate_path, joined[:360] + ("..." if len(joined) > 360 else ""), raw
    return None, None, ""


def load_repo_exclusions(path: Path = PLATFORMS_CONFIG_PATH) -> tuple[set[str], tuple[str, ...], set[str]]:
    """Load non-runtime repo exclusions and infra de-prioritization owners from automation/platforms.json."""
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                exact = data.get("exclude_exact_repo_names")
                subs = data.get("exclude_name_substrings")
                infra = data.get("deprioritize_infra_owners")
                exact_set = {str(x).strip().lower() for x in exact if str(x).strip()} if isinstance(exact, list) else set(DEFAULT_EXCLUDE_EXACT_NAMES)
                subs_tup = tuple(str(x).strip().lower() for x in subs if str(x).strip()) if isinstance(subs, list) else DEFAULT_EXCLUDE_SUBSTRINGS
                infra_set = {str(x).strip().lower() for x in infra if str(x).strip()} if isinstance(infra, list) else set(DEFAULT_DEPRIORITIZE_INFRA_OWNERS)
                return exact_set, subs_tup, infra_set
        except (json.JSONDecodeError, OSError):
            pass
    return set(DEFAULT_EXCLUDE_EXACT_NAMES), DEFAULT_EXCLUDE_SUBSTRINGS, set(DEFAULT_DEPRIORITIZE_INFRA_OWNERS)


def repo_matches_criteria(repo: dict[str, Any], args: argparse.Namespace, cutoff_iso: str,
                          exclude_exact: set[str] | None = None,
                          exclude_subs: tuple[str, ...] | None = None,
                          min_stars_override: int | None = None) -> str | None:
    """Return None when the repo qualifies, else a short rejection reason."""
    if repo.get("archived") or repo.get("fork") or repo.get("disabled"):
        return "archived/fork/disabled"
    if not getattr(args, "include_non_runtime", False):
        name_l = str(repo.get("name") or "").strip().lower()
        if exclude_exact and name_l in exclude_exact:
            return f"non-runtime-name={name_l}"
        if exclude_subs and any(sub in name_l for sub in exclude_subs):
            return f"non-runtime-pattern={name_l}"
    stars = int(repo.get("stargazers_count") or 0)
    min_stars = args.min_stars if min_stars_override is None else min_stars_override
    if not (min_stars <= stars <= args.max_stars):
        return f"stars={stars}"
    if repo.get("language") not in args.languages:
        return f"language={repo.get('language')}"
    if args.max_size_mb and int(repo.get("size") or 0) > args.max_size_mb * 1024:
        return f"size={int(repo.get('size') or 0) // 1024}MB"
    if str(repo.get("pushed_at") or "") < cutoff_iso:
        return "stale"
    return None


def _mentions(text: str, hints: tuple[str, ...]) -> tuple[list[str], list[str]]:
    """Split the sentences of `text` that mention any hint into (affirmative, negated)."""
    affirmative: list[str] = []
    negated: list[str] = []
    for sentence in SENTENCE_SPLIT_RE.split(text):
        s = " ".join(sentence.split())
        if any(h in s.lower() for h in hints):
            (negated if NEGATION_RE.search(s) else affirmative).append(s[:240])
    return affirmative, negated


def detect_platform_from_text(repo: dict[str, Any], security_text: str | None) -> dict[str, Any]:
    """Scan the repo homepage/description and the FULL SECURITY.md text for platform hints.

    Returns {"platform": "huntr"|None, "excluded": bool, "evidence": str|None}. Only affirmative sentences
    count ("We do NOT accept reports via huntr.dev" is ignored). Text hints are never treated as an
    authoritative in-scope listing: callers must mark a huntr hit as needing manual confirmation."""
    text = "\n".join([str(repo.get("homepage") or ""), str(repo.get("description") or ""), str(security_text or "")])
    excl_yes, _ = _mentions(text, EXCLUDED_PLATFORM_HINTS)
    huntr_yes, _ = _mentions(text, HUNTR_HINTS)
    if huntr_yes:
        return {"platform": "huntr", "excluded": False, "evidence": huntr_yes[0]}
    if excl_yes:
        return {"platform": None, "excluded": True, "evidence": excl_yes[0]}
    return {"platform": None, "excluded": False, "evidence": None}


POSITIVE_SURFACE_WEIGHTS = {
    # Auth, SSO, OAuth2, JWT & RBAC SDKs / services (top historical yield)
    "auth": 4, "authentication": 4, "authorization": 4, "oauth": 4, "oauth2": 4,
    "oidc": 4, "saml": 4, "sso": 4, "jwt": 4, "session": 3, "rbac": 4, "m2m": 4,
    "passkey": 3, "webauthn": 3, "identity": 3, "permissions": 3,
    # AI Agents, LLM Gateways, MCP & Tool-Calling backends (Vulnhuntr / huntr sweet spot)
    "ai": 3, "llm": 4, "agent": 3, "agents": 3, "mcp": 4, "rag": 4,
    "langchain": 3, "openai": 2, "tool-calling": 3, "workflow": 3, "chat": 2,
    # Business backends, API gateways & web frameworks
    "api": 3, "http": 3, "server": 3, "web": 2, "gateway": 4, "proxy": 3,
    "router": 2, "parser": 2, "openapi": 2, "graphql": 3, "webhook": 3,
    "upload": 3, "multi-tenant": 4, "saas": 3, "dashboard": 2, "backend": 3,
    "framework": 2, "express": 3, "fastapi": 3, "django": 3, "flask": 3,
    "nextjs": 3, "sveltekit": 3, "nuxt": 3, "rpc": 2, "websocket": 2,
}
NEGATIVE_SURFACE_WEIGHTS = {
    # Low-level infra, K8s ops toolchains, firmware & smart-contract repos
    "kubernetes": -5, "k8s": -5, "kubectl": -5, "kubeadm": -5, "helm": -4,
    "terraform": -4, "ansible": -4, "devops": -3, "daemon": -3, "exporter": -4,
    "metrics": -3, "telemetry": -2, "firmware": -5, "kernel": -5, "ebpf": -4,
    "blockchain": -4, "smart-contract": -4, "solidity": -5,
    "cli": -2, "installer": -3, "build": -2, "ci": -2, "test": -2, "harness": -2,
    "linter": -4, "formatter": -4, "boilerplate": -3,
}
_AUTH_OR_AI_CORE = {
    "auth", "authentication", "authorization", "oauth", "oauth2", "oidc", "saml",
    "sso", "jwt", "session", "rbac", "m2m", "ai", "llm", "agent", "agents", "mcp", "rag", "gateway",
}
_PRE_PROBE_HIGH_SIGNAL = (
    "auth", "oauth", "oidc", "saml", "sso", "jwt", "rbac", "session", "m2m",
    "ai", "llm", "agent", "mcp", "rag", "chat", "workflow", "gateway", "proxy",
    "nextjs", "nuxt", "svelte", "nitro", "node", "python", "js", "ts",
)
_PRE_PROBE_LOW_SIGNAL = (
    "kubectl", "kube", "helm", "terraform", "ansible", "do-agent", "droplet-agent",
    "-contracts", "cctp", "blockchain", "firmware", "secure-element", "-ios", "-android",
    "flutter", "react-native", "workstation", "rpki-",
)


def pre_score_bounty_target(info: dict[str, Any], infra_owners: set[str]) -> int:
    """Rank bounty-targets-data entries BEFORE spending GitHub API probe quota."""
    owner_repo = str(info.get("owner_repo") or "").lower()
    owner, _, repo = owner_repo.partition("/")
    prog = str(info.get("program") or "").lower()
    score = 0
    if owner in infra_owners:
        score -= 10
    tokens = set(re.findall(r"[a-z0-9]+", f"{owner} {repo} {prog}"))
    hyphen_tokens = set(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)+", f"{owner} {repo}"))
    all_toks = tokens | hyphen_tokens
    for kw in _PRE_PROBE_HIGH_SIGNAL:
        if kw in all_toks or kw in repo:
            score += 3
    for sub in _PRE_PROBE_LOW_SIGNAL:
        if sub in owner_repo:
            score -= 6
    return score


def score_attack_surface(repo: dict[str, Any]) -> tuple[int, list[str]]:
    """Heuristic attack-surface score using whole-word token matching (no substring false hits)."""
    topics = " ".join(str(t) for t in (repo.get("topics") or []))
    blob = f"{repo.get('full_name') or repo.get('name') or ''} {repo.get('description') or ''} {topics}".lower()
    tokens = set(re.findall(r"[a-z0-9]+", blob))
    hyphen_tokens = set(re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)+", blob))
    all_tokens = tokens | hyphen_tokens
    score = 0
    reasons: list[str] = []
    for kw, w in POSITIVE_SURFACE_WEIGHTS.items():
        if kw in all_tokens:
            score += w
            reasons.append(f"+{w}:{kw}")
    for kw, w in NEGATIVE_SURFACE_WEIGHTS.items():
        if kw in all_tokens:
            score += w
            reasons.append(f"{w}:{kw}")
    if ("sdk" in all_tokens or "middleware" in all_tokens) and (all_tokens & _AUTH_OR_AI_CORE):
        score += 2
        reasons.append("+2:auth-or-ai-sdk")
    if repo.get("language") in ("TypeScript", "JavaScript", "Python"):
        score += 2
        reasons.append("+2:ts-py-lang")
    return score, reasons[:8]


def make_candidate(repo: dict[str, Any], source: str, bounty: dict[str, Any] | None,
                   sec_path: str | None, sec_summary: str | None,
                   detected: dict[str, Any] | None = None) -> dict[str, Any]:
    """`bounty` (a structured in_scope listing) is authoritative. A text hint (`detected`) is not: it is
    recorded with its evidence sentence and flagged needs_manual_review, which run_pipeline.py honours."""
    full_name = str(repo.get("full_name"))
    hinted = None if bounty else (detected or {}).get("platform")
    if bounty:
        platform, basis = bounty["platform"], f"{bounty['platform']}-in-scope"
    elif hinted:
        platform, basis = hinted, f"{hinted}-text-hint-unverified"
    else:  # never emitted today (phase 2 drops these), kept explicit for AGENTS.md's platform requirement
        platform, basis = "unaffiliated-security-md", "security-md"
    surface_score, surface_reasons = score_attack_surface(repo)
    return {
        "key": repo_key(full_name),
        "name": repo.get("name"),
        "full_name": full_name,
        "url": repo.get("html_url"),
        "clone_url": repo.get("clone_url"),
        "default_branch": repo.get("default_branch"),
        "language": repo.get("language"),
        "stars": repo.get("stargazers_count"),
        "size_kb": repo.get("size"),
        "pushed_at": repo.get("pushed_at"),
        "updated_at": repo.get("updated_at"),
        "attack_surface_score": surface_score,
        "attack_surface_reasons": surface_reasons,
        "description": repo.get("description") or "",
        "platform": platform,
        "source": source,
        "authorization_basis": basis,
        "needs_manual_review": bool(hinted),
        "platform_evidence": (detected or {}).get("evidence") if hinted else None,
        "bounty_program": bounty,
        "eligible_for_bounty": bounty["eligible_for_bounty"] if bounty else None,
        "security_md_path": sec_path,
        "security_md_summary": sec_summary or "(No SECURITY.md found)",
        "scouted_at": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def search_huntr_repo_names(gh: GitHub, args: argparse.Namespace, per_page: int = 40) -> list[str]:
    """Targeted discovery of active AI/LLM/Web/Auth repos disclosing via huntr.com / huntr.dev.

    Strategy:
      1. When authenticated (GitHub Code Search requires auth), query `SECURITY.md` files directly
         mentioning `huntr.com` or `huntr.dev` (high precision, zero non-huntr dilution).
      2. Only when unauthenticated (Code Search unavailable), fall back to AI/LLM/Agent/MCP repo search.
    """
    found: list[str] = []
    seen_names: set[str] = set()
    if "Authorization" in gh.headers:
        for domain in ("huntr.com", "huntr.dev"):
            q = f'"{domain}" filename:SECURITY.md'
            params = urllib.parse.urlencode({"q": q, "per_page": per_page})
            status, data = gh.get(f"{GITHUB_API}/search/code?{params}")
            if status == 200 and isinstance(data, dict):
                for item in data.get("items") or []:
                    fn = ((item.get("repository") or {}).get("full_name") or "").strip()
                    if fn and fn.lower() not in seen_names:
                        seen_names.add(fn.lower())
                        found.append(fn)
        if found:
            return found
    since_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=args.days)).strftime("%Y-%m-%d")
    lang_clause = " ".join(f"language:{lang}" for lang in sorted(args.languages))
    for topic_q in ("topic:llm", "topic:ai-agents", "topic:mcp"):
        query = f"{topic_q} {lang_clause} stars:{args.min_stars}..{args.max_stars} pushed:>={since_date} archived:false fork:false"
        if args.max_size_mb:
            query += f" size:<={args.max_size_mb * 1024}"
        params = urllib.parse.urlencode({"q": query, "sort": "updated", "order": "desc", "per_page": 15})
        status, data = gh.get(f"{GITHUB_API}/search/repositories?{params}")
        if status == 200 and isinstance(data, dict):
            for r in data.get("items") or []:
                fn = str((r or {}).get("full_name") or "").strip()
                if fn and fn.lower() not in seen_names:
                    seen_names.add(fn.lower())
                    found.append(fn)
    return found


def search_repositories(gh: GitHub, args: argparse.Namespace, per_page: int = 30) -> list[dict[str, Any]]:
    since_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=args.days)).strftime("%Y-%m-%d")
    lang_clause = " ".join(f"language:{lang}" for lang in sorted(args.languages))
    query = f"{lang_clause} stars:{args.min_stars}..{args.max_stars} pushed:>={since_date} archived:false fork:false"
    if args.max_size_mb:
        query += f" size:<={args.max_size_mb * 1024}"
    params = urllib.parse.urlencode({"q": query, "sort": "updated", "order": "desc", "per_page": per_page})
    status, data = gh.get(f"{GITHUB_API}/search/repositories?{params}")
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"GitHub Search API failed (HTTP {status}): {data.get('message', data) if isinstance(data, dict) else data}")
    return [r for r in data.get("items", []) if isinstance(r, dict)]


# ---------------------------------------------------------------- main


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Scout active OSS repos from bounty-targets-data + huntr + GitHub API")
    p.add_argument("--days", type=int, default=45, help="Lookback window in days (default: 45)")
    p.add_argument("--limit", type=int, default=DEFAULT_LIMIT, help="Number of structured in-scope candidates to select (default: 5)")
    p.add_argument("--huntr-limit", type=int, default=2,
                   help="Additional huntr SECURITY.md candidates (marked needs_manual_review=true) to append (default: 2; 0 to disable)")
    p.add_argument("--bounty-probe-limit", type=int, default=45, help="Max bounty-targets-data repos to probe via API (default: 45)")
    p.add_argument("--bounty-min-stars", type=int, default=30, help="Min stars for bounty-targets-data Phase 1 (default: 30)")
    p.add_argument("--min-stars", type=int, default=300, help="Min stars for huntr / GitHub Search Phase 2 (default: 300)")
    p.add_argument("--max-stars", type=int, default=60000)
    p.add_argument("--max-size-mb", type=int, default=200, help="Skip repos larger than this (GitHub historical 'size', default: 200MB; 0 = no limit)")
    p.add_argument("--languages", default=",".join(DEFAULT_LANGUAGES), help="Comma-separated GitHub languages (default: TypeScript,Python,JavaScript)")
    p.add_argument("--require-eligible", action="store_true",
                   help="Only in-scope bounty targets with eligible_for_bounty=true (huntr supplement still runs unless --huntr-limit 0)")
    p.add_argument("--no-search", action="store_true", help="Skip generic GitHub Search supplement phase")
    p.add_argument("--include-infra", action="store_true",
                   help="Do not de-prioritize or skip low-level infra/K8s owners (kubernetes, chia-network, etc.)")
    p.add_argument("--include-non-runtime", action="store_true",
                   help="Do not skip docs/org/code-generator/template repositories")
    p.add_argument("--seed", type=int, default=None, help="Shuffle seed for probe order within equal priority tiers (default: random)")
    args = p.parse_args(argv)
    args.languages = {s.strip() for s in args.languages.split(",") if s.strip()}
    if args.require_eligible:
        args.no_search = True
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gh = GitHub(build_headers())
    history = load_history(HISTORY_PATH)["repos"]
    cutoff_iso = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=args.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[scout] GitHub auth: {'GITHUB_TOKEN set' if 'Authorization' in gh.headers else 'unauthenticated (60 req/h)'}")
    print(f"[scout] Languages: {sorted(args.languages)} | max_size_mb={args.max_size_mb} | include_infra={args.include_infra}")

    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(candidate: dict[str, Any]) -> None:
        candidates.append(candidate)
        seen.add(candidate["key"])
        atomic_write_json(CANDIDATES_PATH, candidates)  # incremental: survives later crashes
        print(f"[scout] + [{candidate['platform']} / {candidate['source']}] (#{len(candidates)}): {candidate['full_name']} "
              f"[{candidate['language']}, {candidate['stars']}★, score={candidate['attack_surface_score']}, "
              f"eligible={candidate['eligible_for_bounty']}, review={candidate['needs_manual_review']}]")

    exit_code = 0
    try:
        # Phase 1: in-scope bounty targets (4-platform allowlist only), pre-ranked toward Auth / Web / AI
        allowed_platforms = load_allowed_platforms()
        exclude_exact, exclude_subs, infra_owners = load_repo_exclusions()
        active_infra_owners = set() if args.include_infra else infra_owners
        bounty = load_bounty_targets(BOUNTY_DATA_DIR, allowed_platforms)
        keys = [k for k in bounty if not is_exhausted(history.get(k))]
        if args.require_eligible:
            keys = [k for k in keys if bounty[k]["eligible_for_bounty"]]
        if not args.include_infra:
            keys = [k for k in keys if k.split("/")[0].lower() not in active_infra_owners]
        rng = random.Random(args.seed)
        rng.shuffle(keys)
        keys.sort(
            key=lambda k: (
                not bounty[k]["eligible_for_bounty"],
                -pre_score_bounty_target(bounty[k], active_infra_owners),
            )
        )
        print(f"[scout] {len(bounty)} in-scope GitHub repos in bounty-targets-data, {len(keys)} candidate pool"
              f"{' (eligible & non-infra)' if args.require_eligible and not args.include_infra else ''}; "
              f"probing up to {args.bounty_probe_limit}")

        probed = 0
        structured_count = 0
        for key in keys:
            if structured_count >= args.limit or probed >= args.bounty_probe_limit:
                break
            if key in seen:
                continue
            probed += 1
            info = bounty[key]
            status, repo = gh.get(f"{GITHUB_API}/repos/{info['owner_repo']}")
            if status != 200 or not isinstance(repo, dict) or not repo.get("full_name"):
                msg = repo.get("message", "") if isinstance(repo, dict) else ""
                print(f"[scout]   skip {info['owner_repo']}: HTTP {status} {msg}".rstrip())
                continue
            canon = repo_key(repo["full_name"])  # follows renames/transfers and normalises case
            if canon in seen or is_exhausted(history.get(canon)):
                continue
            if not args.include_infra and canon.split("/")[0] in active_infra_owners:
                print(f"[scout]   skip {repo['full_name']}: infra-owner")
                continue
            reason = repo_matches_criteria(repo, args, cutoff_iso, exclude_exact, exclude_subs,
                                           min_stars_override=args.bounty_min_stars)
            if reason:
                print(f"[scout]   skip {repo['full_name']}: {reason}")
                continue
            try:
                sec_path, sec_summary, _ = fetch_security_md(gh, repo["full_name"])
            except RateLimited:
                # The repo itself already qualified (in-scope listing is the authorization basis): keep it.
                add(make_candidate(repo, "bounty-targets-data", info, None, "(SECURITY.md not checked: rate limited)"))
                raise
            add(make_candidate(repo, "bounty-targets-data", info, sec_path, sec_summary))
            structured_count += 1

        # Phase 1.5: Targeted huntr discovery (AI/LLM/Agent/Web/Auth repos citing huntr.com / huntr.dev in SECURITY.md)
        if args.huntr_limit > 0 and "huntr" in allowed_platforms:
            print(f"[scout] Probing targeted huntr SECURITY.md repositories (up to {args.huntr_limit})...")
            huntr_added = 0
            huntr_probed = 0
            for full_name in search_huntr_repo_names(gh, args):
                if huntr_added >= args.huntr_limit or huntr_probed >= 40:
                    break
                canon_guess = repo_key(full_name)
                if not canon_guess or canon_guess in seen or is_exhausted(history.get(canon_guess)):
                    continue
                if not args.include_infra and canon_guess.split("/")[0] in active_infra_owners:
                    continue
                huntr_probed += 1
                status, repo = gh.get(f"{GITHUB_API}/repos/{full_name}")
                if status != 200 or not isinstance(repo, dict) or not repo.get("full_name"):
                    continue
                canon = repo_key(repo["full_name"])
                if canon in seen or is_exhausted(history.get(canon)):
                    continue
                if repo_matches_criteria(repo, args, cutoff_iso, exclude_exact, exclude_subs, min_stars_override=100):
                    continue
                sec_path, sec_summary, sec_text = fetch_security_md(gh, repo["full_name"])
                if not sec_path:
                    continue
                bounty_info = bounty.get(canon)
                if bounty_info is None:
                    detected = detect_platform_from_text(repo, sec_text)
                    if detected["excluded"] or detected["platform"] != "huntr":
                        continue
                else:
                    detected = None
                add(make_candidate(repo, "huntr-security-md", bounty_info, sec_path, sec_summary, detected))
                huntr_added += 1

        # Phase 2: Generic GitHub Search supplement (when --require-eligible is not set)
        if structured_count < args.limit and not args.no_search:
            print(f"[scout] Supplementing via GitHub Search API (need {args.limit - structured_count} more)...")
            for repo in search_repositories(gh, args):
                if structured_count >= args.limit:
                    break
                canon = repo_key(str(repo.get("full_name") or ""))
                if not canon or canon in seen or is_exhausted(history.get(canon)):
                    continue
                if repo_matches_criteria(repo, args, cutoff_iso, exclude_exact, exclude_subs):
                    continue
                sec_path, sec_summary, sec_text = fetch_security_md(gh, repo["full_name"])
                if not sec_path:
                    continue
                bounty_info = bounty.get(canon)
                if bounty_info is None:
                    detected = detect_platform_from_text(repo, sec_text)
                    if detected["excluded"] or detected["platform"] not in allowed_platforms:
                        continue
                else:
                    detected = None
                add(make_candidate(repo, "github-search", bounty_info, sec_path, sec_summary, detected))
                structured_count += 1
    except RateLimited as err:
        print(f"[scout] Rate limited, stopping early: {err}", file=sys.stderr)
    except RuntimeError as err:
        print(f"[scout] {err}", file=sys.stderr)
    finally:
        quota = f"{gh.calls} API calls{f', core remaining {gh.remaining}' if gh.remaining is not None else ''}"
        if candidates:
            candidates.sort(
                key=lambda c: (
                    bool(c.get("needs_manual_review")),
                    not bool(c.get("eligible_for_bounty")),
                    -int(c.get("attack_surface_score") or 0),
                    -int(c.get("stars") or 0),
                )
            )
            atomic_write_json(CANDIDATES_PATH, candidates)
            print(f"[scout] Saved {len(candidates)} candidates to {CANDIDATES_PATH} ({quota})")
        else:
            # Don't clobber the previous list with [] just because this round was rate limited / found nothing.
            exit_code = 3
            print(f"[scout] No new candidates ({quota}); left the existing {CANDIDATES_PATH.name} untouched",
                  file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
