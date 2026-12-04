# Greybox Verification Checklist (Post-Scan Human & Copilot SOP)

> **Why this exists**: Static LLM code scanning only answers *"what does this function look like in isolation?"* In our 12-repository experiment, ~95% of plausible static leads died during the steps below — due to public duplicates, upstream guards, empty default policies, or Working-as-Designed (WAD) server contracts.
>
> **Safety boundary**: Read-only against target source code and public metadata. Any local verification harness must run single-function unit tests with synthetic dummy inputs inside an air-gapped container or OS sandbox — never probe third-party production endpoints or generate offensive exploit scripts.

---

## Step 0.5 — Duplicate & Recent-Fix Check (Before Reading Deeply)

Run `harness/triage_check.py` before investing 30+ minutes in call-chain analysis:

```bash
GITHUB_TOKEN="$(gh auth token)" python3 harness/triage_check.py <owner/repo> \
  --keywords "symbolName,handlerName,configKey" \
  --file "src/path/to/file.ts"
```

- **Kill immediately if**:
  - An open or closed Issue/PR already discusses the exact behavior or trade-off (e.g., our run on `slackhq/nebula` flagged unauthenticated `RecvError` teardown, which `triage_check.py` immediately matched to public Issues `#1563` on unauthenticated teardown / `listen.accept_recv_error` and `#1458` on relayed `RecvError` handling).
  - A published GitHub Security Advisory (GHSA) or recent commit on `main` already patched or documented it.

---

## Step 1 — External Entrypoint & Caller Reachability

Trace backward from the flagged sink to an untrusted caller:

```text
Untrusted Input -> Public API / Exported SDK Entrypoint -> Intermediate Wrappers -> Flagged Sink
```

- **Questions to answer with exact `file:line`**:
  1. Who controls the input? (`anonymous`, `low-priv-user`, `tenant-admin`, `operator`, or `privileged-upstream`?)
  2. If the target is a library/SDK, how do real upstream callers invoke it? (Use `--also-repo <upstream/repo>` in `triage_check.py` or inspect official integration code.)
  3. Is the vulnerable parameter exposed to untrusted input in normal usage, or is it a static developer configuration value?

---

## Step 2 — Upstream Guards & Schema Filters

Static single-module passes routinely miss guards enforced two layers higher:
- Framework authentication/authorization middleware or route-group decorators;
- Structural schema validation / pruning prior to custom validators (e.g., OpenAPI structural schema checks rejecting non-string types before format validators run);
- Type-system or reverse-proxy canonicalization upstream of the handler.

If an upstream guard blocks the input on all default paths, mark **Rejected**.

---

## Step 3 — Preconditions & Out-of-Repo System Contracts (The Oracle Check)

List every precondition required for the bug to matter in production:

| # | Precondition | Controlled By | Verified Where? | Realistic in Default Deployments? |
| :--- | :--- | :--- | :--- | :--- |
| 1 | e.g., Feature/filter key is non-empty | Operator config | `config.properties` / integration tests | Check default value & test fixtures |
| 2 | e.g., Backend issues tokens with 2+ colons | Closed-source server | Vendor docs + own sandbox test account | Must verify before claiming impact |

- **Crucial rule**: Never guess how an out-of-repo server behaves. Verify against official documentation or your own isolated developer sandbox account (using only your own dummy project/tenant).

---

## Step 4 — Concrete Security Impact & WAD Calibration (The Cost Filter)

Ask the triager's two favorite rejection questions *before* writing a report:
1. **Does `required_privilege >= achieved_impact`?**
   - If exploiting the flaw requires `operator` access, local CLI flags, or editing trusted config files, stop — it is hardening (`Informational`), not a vulnerability.
2. **Is there a documented assumption that makes this Working as Designed (WAD)?**
   - Read the JSDoc, README, and error-code catalogue around the function. If the docs state *"this helper assumes `action:resource` two-part strings; pass a custom callback otherwise"*, expect a high probability of an `Informative` closure even when the code defect is real.

---

## Step 5 — Bounded Air-Gapped Unit Verification

For surviving `Confirmed` (`Medium+`) candidates whose core defect resides in deterministic code:
1. Write (or synthesize via `harness/verify_finding.py`) a zero-dependency stdlib unit test (`harness.py` or `harness.mjs`).
2. Assert **three** things inside `--network=none --read-only` Docker or `sandbox-exec`:
   - **Baseline control**: valid authorized inputs pass and invalid unrelated inputs fail;
   - **`BEFORE_FIX`**: exact target logic allows the boundary-violating dummy input through;
   - **`AFTER_FIX`**: minimal defensive patch rejects the boundary-violating dummy input while keeping baseline controls green.
