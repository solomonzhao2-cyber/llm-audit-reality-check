# Failure-Modes Ledger: How ~95% of Plausible Static LLM Leads Died

Across 12 mature, in-scope open-source repositories (~42 static leads before human greybox filtering), **zero** findings were hallucinated line numbers — Baton 3's source-first verification completely eliminated fabricated code citations.

Yet almost none survived as high-confidence bounty submissions. Below are the **five recurring failure modes** that killed technically accurate static observations once real-world context was applied.

---

## Archetype 1 — Publicly Known Trade-Off / Duplicate Collision
- **What the pipeline found**: In `slackhq/nebula`, Baton 2 & Baton 3 correctly identified that `listen.accept_recv_error` defaults to `"always"` and `handleRecvError` skips source-address validation when a relay-only tunnel has no direct remote endpoint — allowing an unauthenticated sender who learns a 32-bit index to tear down a relay tunnel (`Low`).
- **How it died (Greybox Step 0.5)**: Running `harness/triage_check.py slackhq/nebula --keywords "handleRecvError,accept_recv_error"` immediately surfaced public GitHub Issues `#1563` (unauthenticated `RecvError` tunnel teardown, which introduced `listen.accept_recv_error` in `v1.10.1`) and `#1458` (relayed-packet `RecvError` index handling), confirming the mechanism and trade-offs were already publicly tracked.
- **Lesson**: Mature repositories discuss subtle protocol trade-offs in Issues years before changing defaults. Skipping automated Issue/PR deduplication guarantees embarrassing duplicates.

---

## Archetype 2 — Real Parser Bug Behind a Default-Empty Non-Security Filter
- **What the pipeline found**: In a mature Java network-registry server, a servlet path filter threw a `NullPointerException` when a path-only block rule received a query string (`?foo=1`) and returned `false` (bypass) on prefix rules with query strings, while inspecting uncanonicalized `request.getRequestURI()`. Air-gapped JDK 17 unit tests confirmed every branch.
- **How it died (Greybox Step 3 — Oracle & Deployment Context)**: Inspecting integration tests and production configuration defaults showed the blocked-paths property defaulted to **empty** and was used operationally to throttle abusive public lookup queries — **not** to protect authentication or admin endpoints.
- **Lesson**: A 100% real "filter bypass" in code has near-zero security impact if the filter is an optional traffic-shaper rather than an access-control boundary.

---

## Archetype 3 — Library Sink Blocked by Upstream Caller Pre-Validation
- **What the pipeline found**: In an OpenAPI schema validation library, passing a JSON array to a field declared `type: string` with a custom `format` validator bypassed both type and format validation due to an early type-switch return. Standalone unit tests reproduced the bypass cleanly.
- **How it died / stalled (Greybox Step 1 & 2 — Cross-Repo Call Chain)**: In the upstream orchestrator that actually consumes this library, custom resource payloads pass through a separate structural schema validator/pruner *before* reaching format validation on standard paths. Proving end-to-end exploitability required tracing a separate multi-million-line upstream codebase rather than the library repo under audit.
- **Lesson**: Auditing an extracted library without its primary caller leaves you blind to upstream structural guards.

---

## Archetype 4 — Operator Self-Misconfiguration (`privilege_ge_impact == true`)
- **What early pipeline versions flagged**: Custom base URL configs allowing `http://` alongside `https://`, CLI flags accepting untrusted local file paths, or admin-only policy APIs lacking secondary confirmation.
- **How we killed it structurally**: Enforcing the 4-field threat-model schema (`attacker_principal == "operator"` or `privilege_ge_impact == true` -> automatic programmatic downgrade to `Informational` in `run_pipeline.py`).
- **Lesson**: Prompting *"be conservative with severity"* fails under RLHF helpfulness pressure. Forcing structured principal/privilege fields and downgrading in Python eliminated this class of noise deterministically.

---

## Archetype 5 — Closed-Source Backend Contract / Documented SDK Caveat
- **What the pipeline found**: Multi-colon scope truncation (`read:org:tenantA` -> `read:org`) in an OAuth2 M2M SDK (`examples/worked-example-m2m-scope/`).
- **Why it stalled at the Cost Filter**: Even after confirming the vendor's server issued multi-colon scopes in a test sandbox, the SDK's own API documentation stated that the default helper assumed two-part `action:resource` strings and offered a custom callback override — creating a high `Informative / WAD` rejection risk.
- **Lesson**: SDKs sit on a split contract between vendor servers and customer integration code, giving triagers wide latitude to classify edge cases as integration guidance rather than vulnerabilities.
