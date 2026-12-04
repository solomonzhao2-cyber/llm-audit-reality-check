# Worked Example: Multi-Colon OAuth2 M2M Scope Truncation

> **Anonymization Notice**: Because this finding was intentionally withheld from submission and has not undergone coordinated public disclosure, vendor, repository, method names, error codes, and API documentation text below are abstracted (`Vendor-X Node Auth SDK`). The underlying parsing mechanism, air-gapped verification steps, and triage trade-offs reflect our actual audit run.

This example illustrates **both** what static + sandboxed LLM auditing can genuinely uncover **and** why the decisive steps — checking out-of-repo server contracts (the *Oracle*) and deciding whether a triager will close the report as Working as Designed (the *Cost Filter*) — still belong to a human.

---

## 1. What the Static Pipeline Found (30% of the Work)

During a 3-baton pass (~14 minutes, ~\$1.80 API cost) on an in-scope commercial authentication SDK:
- **Baton 1 (`agy`)** mapped local JWT verification and scope-matching helpers as Priority 1 & 2 modules.
- **Baton 2 (`claude`)** traced the exported token-verification entrypoint into its default scope-policy helper (`verifyAccessToken()` -> `evaluateScopePolicy()`) and spotted a classic JavaScript two-element destructuring truncation:
  ```js
  // Abstracted pattern: 2-tuple destructuring silently drops segments after the 2nd colon
  if (rawScope.includes(":")) {
    [action, resource] = rawScope.split(":");
  }
  ```
- **Baton 3 (`agy`)** verified the line numbers, confirmed `attacker_principal: "low-priv-user"` (an authenticated M2M client holding a narrow tenant scope) and `privilege_ge_impact: false`, and emitted a `Confirmed (Medium)` entry in `findings.json`.

**Why static analysis stops short here**: Looking only at the SDK repository, **nobody knows whether the vendor's closed-source OAuth2 server actually allows creating or signing scopes with two colons** (such as `read:org:tenantA`). If the server API rejects `:` after the second segment at creation time, the SDK bug is unreachable dead logic (`Informative`).

---

## 2. What Human + Copilot Greybox Verification Added (The Other 70%)

Following `methodology/GREYBOX_CHECKLIST.md`:

1. **Step 0.5 — Duplicate Check (`triage_check.py`)**:
   - Searched Issues, PRs, GHSAs, and recent commits on the target repository -> **0 prior reports or fixes**.
2. **Step 3 — Out-of-Repo Server Contract Check (Human Sandbox Test, 5 minutes)**:
   - Checked the vendor's public scope-validation error documentation (which prohibited whitespace, backslashes, and quotes, with no restriction on multiple `:` separators).
   - Created an isolated, free **Developer Test Project** (own dummy account only; zero third-party traffic):
     - Created a test M2M client with scope `read:org:tenantA` -> **accepted and persisted verbatim**.
     - Requested a `client_credentials` JWT from the test token endpoint -> **returned a signed JWT with `"scope": "read:org:tenantA"`**.
3. **Step 5 — Air-Gapped Unit-Test Verification (`scope_check_test.mjs`)**:
   - Executed `scope_check_test.mjs` inside the zero-network sandbox:
     ```bash
     python3 harness/verify_finding.py --run-harness-only examples/worked-example-m2m-scope/scope_check_test.mjs
     ```
   - Confirmed both `BEFORE_FIX` (`read:org:tenantA` cross-authorizes `read:org:tenantB` and `read:org`) and `AFTER_FIX` (`indexOf(":")` preserves full qualifiers while baseline controls pass).

---

## 3. Why We Ultimately Held Back From Submitting (The Cost Filter in Action)

Even with:
- clean static root cause,
- zero public duplicates,
- air-gapped `BEFORE_FIX -> AFTER_FIX` unit proof, **and**
- live test-sandbox confirmation that the server signs `read:org:tenantA`,

we still decided **not** to submit this as a bug-bounty report. Why?

Reading the API documentation directly on the token-verification helper revealed a crucial contract caveat: the default scope matcher explicitly assumed either flat string scopes or two-part `action:resource` strings, and directed callers with other scope formats to supply a custom authorization callback.

From a **product security engineering** perspective, silently truncating `read:org:tenantA` to `read:org` instead of rejecting or matching the full remainder is a real footgun worth fixing.
From a **bug-bounty economics** perspective (especially on a new account where an `Informative` closure carries opportunity and reputation cost), that single documented caveat gives a program triager a textbook **"Documented Assumption / Working as Designed"** exit.

**Takeaway**: Stage 4.5 proved *the mechanism works*; our Test Project proved *the token exists*; only human cost-calibration recognized *the triager escape hatch in the contract*.
