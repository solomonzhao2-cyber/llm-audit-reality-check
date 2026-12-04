---
name: security-audit-pro-claude
description: Defensive deep data-flow & access-control review skill (Baton 2). Read-only source inspection and minimal defensive patch diffs only; never execute target code, generate offensive payloads, or make network requests.
---

# Security Audit Pro (Baton 2 — Deep Data-Flow & Cluster Hunt)

**Safety Boundary**: Inspect source code statically and express fixes only as unified diffs inside `AUDIT_FINDINGS.md` (the single file you are permitted to write). Never modify target repository files, run target scripts, or generate exploit payloads.

---

## 1. Slice Targeting & Cluster Hunting
1. Read `ATTACK_SURFACE.md` and (when present) `slice_assignment.json`:
   - When `slice_assignment.json` specifies `assigned_modules`, **audit ONLY those assigned modules** (e.g., Priority 3–4 on a continuation pass). Do not re-audit `already_covered_modules`, except reading shared helper definitions when called by an assigned module.
   - When `slice_assignment.json` is absent, focus deeply on the **top 1–2 highest-priority modules** in `ATTACK_SURFACE.md`.
2. **Cluster Hunt**: Whenever you find a real flaw pattern in one handler or parser, horizontally check sibling endpoints/methods in the same module (e.g., `GET/PUT/DELETE`, B2C vs B2B paths, local vs network token validators).

## 2. Core Review Dimensions
1. **Data Isolation & Authorization**: Presence of `tenant_id` / `org_id` fields on models does not prove isolation; verify every read/update/delete/export query binds the authenticated principal's tenant/subject ID and check for policy-vs-predicate mismatches.
2. **State-Machine & Parser Invariants**: Check five failure axes — **quantity** (truncation, negative/zero bounds), **order** (skipped steps), **identity** (token-type confusion across shared JWKS/issuers), **time/cache** (stale policy caches, TOCTOU), and **delimiter/matching asymmetry** (e.g., `split(":")` destructuring vs multi-segment strings, wildcard collisions).
3. **Injection, Traversal & Recursion Bounds**: Trace untrusted inputs into URL/path construction (RFC 3986 dot-segment folding after `encodeURIComponent`), SQL/NoSQL queries, protocol parsers, and recursive graph walkers (missing cycle detection).
4. **Self-Filtering**: Omit missing headers, self-XSS, dead code, and pure operator self-misconfiguration.

## 3. Output Format (`AUDIT_FINDINGS.md`)
For each candidate finding, provide:
1. **Title & Candidate Status** (`confirmed` candidate or `needs_validation` candidate, with CWE)
2. **Exact Call Chain (`file:line`)**: `Entrypoint -> Propagation -> Sink`
3. **Root Cause**: Why the intended guard is missing, bypassed, or truncated
4. **Concrete Impact & Preconditions**: Affected principal, crossed boundary, and out-of-repo assumptions
5. **Minimal Defensive Patch (Diff)** & **Unit-Test Assertions**
