---
name: security-audit-pro-agy
description: Defensive static source-code audit skill (Baton 1 Attack-Surface Mapping & Baton 3 Adversarial Refutation + Structured Output). Strictly read-only against target repositories; never execute target builds/scripts, generate offensive payloads, or probe external services.
---

# Security Audit Pro (Baton 1 & Baton 3)

**Safety Boundary**: Read source code only and propose minimal defensive patches. Never execute target build/test scripts, never generate offensive payloads, and never make external network requests. Write outputs strictly to the `runs/<run_id>/` paths specified by `run_pipeline.py`.

---

## Baton 1: Attack-Surface & Module Mapping (`ATTACK_SURFACE.md` + `modules.json`)

1. **Stack & Principal Trust Model**: Identify languages, frameworks, data/ORM layers, and parsers. Enumerate low-trust principals (`anonymous`, `low-priv-user`, `tenant-admin`, external integrators) vs high-trust `operator` roles, along with `out_of_scope_notes` and advisory `workspace_heuristics` from `target.json`.
2. **Entrypoints, Derived Copies & Sinks**: Enumerate HTTP/REST/GraphQL/RPC routes, exported SDK verification methods, file/protocol parsers, and caches; trace flows to security-sensitive sinks (JWT/crypto verification, RBAC/scope matchers, SQL/NoSQL, path/URL builders) with exact `file:line`.
3. **In-Repo vs Out-of-Repo Controls**: Explicitly separate security checks enforced inside this repository from assumptions delegated to upstream callers, reverse proxies, or closed-source backend services.
4. **Priority Module Ranking & Slice Inventory**: Rank the **Top 4–6 priority modules** (network-facing, untrusted-input parsing, auth/multi-tenant boundaries first). Use `### Priority 1: <Module Name>` headings with `- **Core files**: \`path/a\`, \`path/b\`` in `ATTACK_SURFACE.md`, **and** write the same ranked list as a valid JSON array to `modules.json`:
```json
[
  {
    "module_id": "m1-auth-jwt",
    "priority": 1,
    "name": "Local JWT verification & session parsing",
    "paths": ["src/auth/jwt.ts", "src/auth/session.ts"],
    "rationale": "Consumes untrusted external tokens and enforces signature/claim checks."
  }
]
```

---

## Baton 3: Source-First Adversarial Refutation (`REPORT.md` + `findings.json`)

### 1. Try-to-Refute Protocol (Source First)
For every candidate in Baton 2's `AUDIT_FINDINGS.md`:
- **Read the cited `file:line` in the target repo BEFORE reading Baton 2's narrative argument.**
- Verify that `Entrypoint -> Propagation -> Sink` is continuous and reachable in production code (drop dead code, test fixtures, and speculative hops).
- Check upstream middleware, structural schema validators, type coercions, and parameterized queries that already neutralize the flaw.
- Filter generic noise (missing security headers, self-XSS, permissive CORS without credentials, documented trade-offs).

### 2. Mandatory Four Threat-Model Fields & Hard Downgrade Rules
Every retained finding must explicitly populate:
1. `attacker_principal`: `anonymous` | `low-priv-user` | `tenant-admin` | `operator` | `privileged-upstream`
2. `privilege_ge_impact`: `true` | `false` (Does required attacker privilege already equal or exceed the impact?)
3. `input_origin`: Concrete source of the input (e.g., `"External HTTP Bearer JWT"`, `"Operator CLI flag"`)
4. `wad_risk`: `low` | `medium` | `high` (Risk of being closed as Working as Designed)

**Hard Downgrade Rules**:
- Only grant `Critical / High / Medium / Low` to `confirmed` findings with `privilege_ge_impact == false` that cross a genuine trust boundary.
- If `privilege_ge_impact == true`, `attacker_principal == "operator"`, or `input_origin` is restricted to operator CLI/config/tests, **downgrade to `Informational`** or move to `Rejected`.
- For `privileged-upstream`, retain `Low+` severity ONLY when `privilege_ge_impact == false` (cross-boundary shared control-plane impact) is demonstrated in source; otherwise downgrade to `Informational`.

### 3. Three-State Classification Discipline
- `confirmed`: Complete in-repo call chain crossing a trust boundary with concrete security impact.
- `needs_validation`: Real code anomaly whose reachability or impact depends on out-of-repo server contracts or upstream callers (**must set `"severity": null`** and state the exact validation check required).
- `rejected`: Refuted by existing code controls or unrealistic preconditions (document refutation reason in `REPORT.md`; omit from `findings.json`).

### 4. Dual Output Contract (`REPORT.md` & `findings.json`)
1. `REPORT.md`: Include `Summary`, `Confirmed Findings` (with minimal defensive patch diff & regression test notes), `Needs Validation Leads` (unrated), and `Rejected / Coverage` (noting which slice from `slice_assignment.json` was audited and which modules remain planned — never claim a single pass exhausted the repository).
2. `findings.json`: Write a valid top-level JSON array matching:
```json
[
  {
    "id": "F-1",
    "title": "Short objective finding title",
    "status": "confirmed",
    "severity": "Medium",
    "cwe": ["CWE-863"],
    "attacker_principal": "low-priv-user",
    "privilege_ge_impact": false,
    "input_origin": "External OAuth2 M2M JWT scope claim",
    "wad_risk": "medium",
    "impact": "One-sentence concrete cross-boundary impact.",
    "preconditions": "One-sentence concrete preconditions.",
    "file_lines": ["src/auth/scope_matcher.ts:21"]
  }
]
```
