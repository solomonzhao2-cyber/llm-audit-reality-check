# LLM Source-Code Bug Bounty: A Reality Check

> **Status**: *Experience Report & Reproducible Defensive Methodology — Not an "autonomous 0-day scanner", and archived as a static research artifact (not actively maintained).*
>
> [中文版说明 (Chinese Summary)](./README.zh-CN.md)

**Core Thesis**: Do **not** build fully autonomous LLM source-code scanners against mature, in-scope open-source repositories expecting bug bounties — the structural yield approaches zero. **Do** use LLMs aggressively as a high-leverage **Copilot** (for call-chain exhaustion, cross-repo differential checks, and air-gapped unit verification) while keeping two irreducibly human functions in your own hands: **supplying the security Oracle** and **enforcing the Cost Filter**.

---

## Safety & Defensive Scope

Everything in this repository is strictly **defensive**:
- **Read-only static analysis** against public repositories listed in authorized disclosure scopes (`HackerOne`, `Bugcrowd`, `Intigriti`, `huntr`).
- **Single-function air-gapped unit tests only** (`docker run --network=none --read-only` or macOS `sandbox-exec` with network, writes, and `$HOME` access denied) using synthetic dummy inputs to verify before-fix vs. after-fix invariants.
- **Zero external probing, zero target build execution on the host, zero offensive exploit payloads, and a mandatory human approval gate.**

---

## 1. The Experiment & What Actually Happened

We built a hardened dual-model 3-baton static audit pipeline (`agy` + `claude`), added programmatic threat-model downgrades, stateful module-slice tracking, pre-triage GitHub deduplication, and air-gapped unit-test verification, and ran it across **12 mature, bounty-eligible open-source repositories** (~13–15 minutes and ~\$1.30–\$2.20 per repository pass).

```mermaid
flowchart LR
    S["scout.py<br/>In-Scope Target Selection"] --> B1["Baton 1 (agy)<br/>Attack Surface & Module Map"]
    B1 --> B2["Baton 2 (claude)<br/>Deep Slice Data-Flow Hunt"]
    B2 --> B3["Baton 3 (agy)<br/>Source-First Refutation + 4-Field Gate"]
    B3 --> V["Stage 4.5 (verify_finding.py)<br/>Air-Gapped Unit Test (Before/After Fix)"]
    V --> G["Human Greybox & Cost Filter<br/>(triage_check.py + GREYBOX_CHECKLIST.md)"]
```

### Empirical Funnel Across 12 Mature In-Scope Targets

| Stage | Surviving Items | What Happened |
| :--- | :--- | :--- |
| **Raw Baton 2 / Baton 3 Static Candidates** | ~42 findings / leads | **0 hallucinated `file:line` citations** — Baton 3's source-first refutation eliminated fabricated code references completely. |
| **After 4-Field Threat-Model Gate (`run_pipeline.py`)** | ~14 `Confirmed` / `Needs Validation` | Programmatic rules automatically downgraded `operator` self-misconfigurations and `privilege_ge_impact == true` items to `Informational`. |
| **After Step 0.5 Deduplication (`triage_check.py`)** | ~10 leads | Caught publicly known protocol trade-offs already discussed in upstream Issues (e.g., `slackhq/nebula` Issues `#1563` / `#1458`). |
| **After Human Greybox Context (`GREYBOX_CHECKLIST.md`)** | **1 end-to-end verified mechanism** | Most remaining leads died on out-of-repo context: default-empty non-security filters, or upstream caller schema validators blocking the library sink (see [`examples/failure-modes-ledger.md`](./examples/failure-modes-ledger.md)). |
| **After Final Bounty Cost Filter** | **0 submitted** | Even our single best hit — confirmed in an isolated vendor Test Sandbox and air-gapped unit test — sat on a documented two-part `action:resource` API caveat giving triagers an easy `Informative / WAD` exit (see [`examples/worked-example-m2m-scope/WALKTHROUGH.md`](./examples/worked-example-m2m-scope/WALKTHROUGH.md)). |

**Why did this happen?** Not because the pipeline was poorly engineered — on safety isolation and hallucination control, it outperformed most open-source wrappers. It happened because **"safe static LLM review + mature public `main` branches"** hits a hard structural ceiling. Mature main branches have already been picked clean by maintainers, CodeQL/Semgrep, and hundreds of other LLM scanners; what remains cannot be judged from isolated repository text alone.

---

## 2. Deconstructing "Security Intuition" Into Four Parts

Why can't adding Stage 5, Stage 6, or 10x more autonomous agents fix this ceiling? Because "human bug-hunting intuition" is not one thing — it is four distinct capabilities with radically different automation properties:

| Component of "Intuition" | Current LLM Capability | Why |
| :--- | :--- | :--- |
| **1. Pattern Priors**<br/>*(Where bugs hide: unverified retry paths, patch regressions, missing `org_id` predicates, `split(":")` truncation)* | **Strong** (often broader than individual humans) | Distilled from thousands of historical CVEs, patches, and writeups in pretraining data. |
| **2. Call-Chain & Guard Exhaustion**<br/>*(Tracing `Route -> Middleware -> Service -> Sink` across 15 files in 60 seconds)* | **Strong & Fast** | Pure mechanical symbol/control-flow traversal inside visible source text. |
| **3. Live Perception-Action Loop**<br/>*(Clicking through a running app, noticing weird state transitions, testing hypotheses on the fly)* | **Weak in static pipelines — a wiring gap, not a reasoning gap** | When wired to a local Docker testbed with dummy `Tenant A` / `Tenant B` accounts, agents close over half of this gap via empirical feedback. |
| **4. System Oracle + Cost Filter**<br/>*(What invariant did the product actually promise? Which of 50 plausible anomalies will a triager actually pay for?)* | **Fundamentally Bottlenecked** | **See below — the two irreducible human bottlenecks.** |

### The Two Irreducible Human Bottlenecks

1. **The Oracle (Unwritten Product Intent)**
   "Can Member A list Member B's email inside the same Organization?" In an internal team chat app, that is a core feature (**100% Working as Designed**). In an external B2B supplier portal built on the exact same codebase, it is a severe cross-customer data leak. That distinction does not live in the AST — it lives in commercial positioning and product intent outside the repository.
2. **The Cost Filter (Misaligned RLHF + Non-Stationary Markets)**
   - **Inverse RLHF calibration**: Frontier models are aligned to be helpful compliance assistants — listing eight hypothetical risks earns positive reward during training, while saying *"nothing vulnerable here"* looks unhelpful. Guessing wrong costs the model nothing; guessing wrong costs a human hunter days of validation and platform Signal/reputation.
   - **Private negative examples**: The public internet contains the <5% of reports that became CVEs, not the 95% closed as `Informative`, `N/A`, or `Duplicate` inside private triage queues.
   - **Non-stationary crowding**: Even if a static pattern is genuine, once frontier models share the same prior on public repos, duplicate probability spikes toward 1 on legacy branches.

### Where AI *Actually* Delivers High Leverage
- **Target diffs, not legacy main branches**: Monitor newly merged PRs touching auth, multi-tenant isolation, webhooks, or parsers.
- **Amortize one human Oracle across a family**: Spend 15 minutes setting up a local full-stack Docker lab or developer sandbox once, write 10 lines of explicit product invariants, and task the agent with cross-SDK differential checks and exhaustive call-chain verification.

---

## 3. Reusable Engineering & Methodology Artifacts

Even though full automation does not print bounties, three standalone pieces from this project are directly reusable for internal AppSec engineering and Copilot-assisted reviews:

1. **Untrusted-Repository Agent Isolation ([`harness/run_pipeline.py`](./harness/run_pipeline.py))**
   - Runs agents from an owned `runs/<run_id>/` working directory (`--add-dir` read-only target access) so malicious target `.claude/settings.json`, MCP configs, or `AGENTS.md` files are never auto-loaded as trusted project instructions.
   - Strips `GITHUB_TOKEN` / `GH_TOKEN` from child environments (`child_env()`), disables Git hooks/fsmonitor (`-c core.hooksPath=/dev/null -c core.fsmonitor=false`), restricts `agy` to a prefix-safe read-only command allowlist (`ls`, `cat`, `head`, `tail`, `wc`, `grep`, `file`, `stat` — deliberately omitting `-exec`/`--pre` escape vectors like `find` and `rg`), locks `claude` writes to a single output file, and verifies a SHA-256 worktree + `.git/config` fingerprint after every baton.
2. **Explicit Threat-Model Gate & Greybox SOP ([`methodology/`](./methodology/))**
   - [`methodology/THREAT_MODEL_RULES.md`](./methodology/THREAT_MODEL_RULES.md): 4-field structured schema + deterministic Python auto-downgrades.
   - [`methodology/GREYBOX_CHECKLIST.md`](./methodology/GREYBOX_CHECKLIST.md): Step-by-step post-scan funnel paired with [`harness/triage_check.py`](./harness/triage_check.py) and [`harness/coverage_ledger.py`](./harness/coverage_ledger.py).
3. **Zero-Network Isolated Unit-Test Verifier ([`harness/verify_finding.py`](./harness/verify_finding.py))**
   - Validates regular-file / no-symlink invariants and executes standalone stdlib unit tests (`BEFORE_FIX` reproduction + `AFTER_FIX` regression check) inside `docker run --rm --network=none --read-only --cap-drop=ALL` (Python/Node) or macOS `sandbox-exec` (`deny default`: network, writes, and `$HOME` reads blocked).

---

## 4. Repository Layout

```text
.
├── README.md                                     # Main experience report & architectural analysis
├── README.zh-CN.md                               # Concise Chinese summary
├── methodology/
│   ├── GREYBOX_CHECKLIST.md                      # Step 0.5 deduplication through Step 5 unit proof
│   ├── THREAT_MODEL_RULES.md                     # 4-field schema & auto-downgrade logic
│   └── skills/
│       ├── agy-security-audit-pro.md             # Baton 1 (surface/slices) & Baton 3 (refutation)
│       └── claude-security-audit-pro.md          # Baton 2 (deep slice data-flow & cluster hunt)
├── harness/                                      # Pure Python 3.11+ stdlib (zero pip dependencies)
│   ├── common.py                                 # Atomic JSON state helpers
│   ├── scout.py                                  # 4-platform in-scope parser & SECURITY.md filter
│   ├── triage_check.py                           # GitHub Issues/PRs/GHSA duplicate checker
│   ├── coverage_ledger.py                        # Stateful multi-slice module coverage ledger
│   ├── verify_finding.py                         # Air-gapped Docker / Seatbelt unit-test runner
│   ├── run_pipeline.py                           # Hardened multi-baton orchestrator
│   └── config/
│       ├── platforms.example.json
│       └── program_policies.example.json
├── examples/
│   ├── worked-example-m2m-scope/                 # End-to-end anonymized M2M scope truncation case
│   │   ├── WALKTHROUGH.md
│   │   ├── scope_check_test.mjs
│   │   └── expected_output.txt
│   └── failure-modes-ledger.md                   # 5 recurring static-scan failure archetypes
└── tests/
    └── test_harness.py                           # Self-contained unit & sandbox test suite
```

---

## 5. Reproducing the Tests & Worked Example Locally

No API keys or third-party Python packages are required to run the test suite or the air-gapped worked example (Python 3.11+, plus Node 20+ or Docker for the sandbox test):

```bash
# 1. Run all unit tests (4-field downgrade gate, slice ledger, SECURITY.md negation filter, sandbox runner)
python3 tests/test_harness.py

# 2. Run the worked-example unit test inside the zero-network OS/container sandbox
python3 harness/verify_finding.py --run-harness-only examples/worked-example-m2m-scope/scope_check_test.mjs

# 3. Example: check public Issues/PRs/GHSAs for known trade-offs before manual triage (read-only GitHub API)
python3 harness/triage_check.py slackhq/nebula --keywords "handleRecvError,accept_recv_error"
```

---

## Related Engineering Lifecycle Tools

- **Commit Phase → [`agent-commit-gate`](https://github.com/solomonzhao2-cyber/agent-commit-gate)** — Before code reaches security review, enforce clean-context independent reviews on every commit via a zero-dependency Git `pre-commit` + `SHA-256` staged-blob receipt gate and `PreToolUse` `--no-verify` guard.
- **Delivery Phase → [`cross-platform-delivery-skill`](https://github.com/solomonzhao2-cyber/cross-platform-delivery-skill)** — When packaging verified local Python/AI tools from macOS for non-technical Windows users, prevent encoding, chat-transfer, and AV false-positive failures with deterministic ZIP header checks.

---

## License

MIT — see [`LICENSE`](./LICENSE). Provided strictly for defensive security engineering and research.
