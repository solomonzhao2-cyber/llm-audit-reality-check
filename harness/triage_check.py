#!/usr/bin/env python3
"""Pre-triage duplicate & recent-fix checker for Greybox Step 0.5.

Queries public GitHub repository metadata (Issues/PRs per keyword with OR semantics,
published Security Advisories, and recent commits on the affected file) across the
target repo and optional upstream/dependency repos (`--also-repo`) BEFORE spending
human verification effort.

Strictly read-only against GitHub REST API; never touches target services.
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scout import GITHUB_API, build_headers, github_get_json  # noqa: E402


def search_issues_and_prs_or(
    owner_repo: str, keywords: list[str], headers: dict[str, str], limit: int = 8
) -> tuple[list[dict[str, Any]], list[str]]:
    """Query each keyword separately (OR semantics) and deduplicate results by issue/PR number."""
    merged: dict[int, dict[str, Any]] = {}
    errors: list[str] = []
    for kw in keywords:
        q = f"repo:{owner_repo} {kw}"
        url = f"{GITHUB_API}/search/issues?{urllib.parse.urlencode({'q': q, 'sort': 'updated', 'order': 'desc', 'per_page': limit})}"
        status, data, _ = github_get_json(url, headers)
        if status != 200 or not isinstance(data, dict):
            msg = data.get("message", "") if isinstance(data, dict) else str(data)
            errors.append(f"{kw!r}: HTTP {status} {msg}".strip())
            continue
        for item in data.get("items") or []:
            num = item.get("number")
            if isinstance(num, int):
                entry = merged.setdefault(num, {**item, "_matched_keywords": []})
                if kw not in entry["_matched_keywords"]:
                    entry["_matched_keywords"].append(kw)
    items = sorted(merged.values(), key=lambda x: str(x.get("updated_at") or ""), reverse=True)
    return items, errors


def fetch_security_advisories(
    owner_repo: str, headers: dict[str, str], limit: int = 8
) -> tuple[int, list[dict[str, Any]], str]:
    url = f"{GITHUB_API}/repos/{owner_repo}/security-advisories?per_page={limit}"
    status, data, _ = github_get_json(url, headers)
    if status != 200 or not isinstance(data, list):
        msg = data.get("message", "") if isinstance(data, dict) else str(data)
        return status, [], msg
    return status, data, ""


def fetch_recent_file_commits(
    owner_repo: str, file_path: str, headers: dict[str, str], limit: int = 8
) -> tuple[int, list[dict[str, Any]], str]:
    params = urllib.parse.urlencode({"path": file_path, "per_page": limit})
    url = f"{GITHUB_API}/repos/{owner_repo}/commits?{params}"
    status, data, _ = github_get_json(url, headers)
    if status != 200 or not isinstance(data, list):
        msg = data.get("message", "") if isinstance(data, dict) else str(data)
        return status, [], msg
    return status, data, ""


def check_repo(owner_repo: str, keywords: list[str], file_path: str, headers: dict[str, str], check_file: bool) -> None:
    print(f"--- Repository: {owner_repo} ---")
    items, errs = search_issues_and_prs_or(owner_repo, keywords, headers)
    print("[1] Issues & PRs (per-keyword OR search):")
    if errs:
        print(f"    (partial query errors: {'; '.join(errs)})")
    if not items:
        print("    No matching Issues/PRs found.")
    else:
        for item in items[:15]:
            kind = "PR" if "pull_request" in item else "Issue"
            kws = ", ".join(item.get("_matched_keywords") or [])
            print(f"    - [{kind} #{item.get('number')} | {item.get('state')} | match:{kws}] {item.get('title')} ({item.get('html_url')})")

    st_a, advisories, msg_a = fetch_security_advisories(owner_repo, headers)
    print(f"[2] Published Security Advisories (HTTP {st_a}):")
    if st_a != 200:
        print(f"    (unavailable: {msg_a})")
    elif not advisories:
        print("    No published security advisories.")
    else:
        kw_l = [k.lower() for k in keywords]
        for adv in advisories:
            text = f"{adv.get('summary', '')} {adv.get('description', '')}".lower()
            matched = [k for k in kw_l if k in text]
            marker = f" **KEYWORD MATCH: {matched}**" if matched else ""
            print(f"    - [{adv.get('ghsa_id')} | {adv.get('severity')}] {adv.get('summary')}{marker} ({adv.get('html_url')})")

    if check_file and file_path:
        st_c, commits, msg_c = fetch_recent_file_commits(owner_repo, file_path, headers)
        print(f"[3] Recent Commits touching '{file_path}' (HTTP {st_c}):")
        if st_c != 200:
            print(f"    (unavailable: {msg_c})")
        elif not commits:
            print("    No commits found for this path.")
        else:
            for c in commits:
                sha = str(c.get("sha") or "")[:7]
                commit = c.get("commit") or {}
                date = ((commit.get("committer") or {}).get("date") or "")[:10]
                title = str(commit.get("message") or "").splitlines()[0]
                print(f"    - {sha} ({date}): {title}")
    print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Step 0.5 GitHub duplicate & recent-fix checker")
    parser.add_argument("owner_repo", help="Primary target repository in owner/repo format")
    parser.add_argument("--keywords", required=True, help="Comma-separated function/symbol/bug keywords (OR semantics)")
    parser.add_argument("--file", dest="file_path", default="", help="Optional repo-relative file path to check recent commits")
    parser.add_argument("--also-repo", action="append", default=[],
                        help="Additional upstream/related owner/repo to search (repeatable or comma-separated)")
    args = parser.parse_args(argv)

    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()]
    if not keywords:
        print("[triage_check] At least one keyword is required.", file=sys.stderr)
        return 1

    extra_repos: list[str] = []
    for raw in args.also_repo:
        for item in raw.split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in extra_repos and cleaned != args.owner_repo:
                extra_repos.append(cleaned)

    headers = build_headers()
    print(f"Keywords : {keywords}")
    print(f"Auth     : {'GITHUB_TOKEN set' if 'Authorization' in headers else 'unauthenticated'}\n")

    check_repo(args.owner_repo, keywords, args.file_path, headers, check_file=True)
    for extra in extra_repos:
        check_repo(extra, keywords, "", headers, check_file=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
