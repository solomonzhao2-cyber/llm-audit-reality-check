# Four-Field Threat-Model Gate & Auto-Downgrade Rules

Out-of-the-box LLMs suffer from a systematic RLHF bias: **reporting hypothetical risks is rewarded during alignment, while saying "no vulnerability found" is penalized as unhelpful.** Left unchecked in a code-audit pipeline, models routinely inflate operator misconfigurations, self-DoS, and documented trade-offs into `Medium` or `High` findings.

To counteract this structurally, Baton 3 (`methodology/skills/agy-security-audit-pro.md`) requires every candidate in `findings.json` to populate four explicit threat-model fields, and `validate_and_normalize_findings()` in `harness/run_pipeline.py` enforces deterministic downgrades in code.

---

## 1. Required Fields per Finding (`findings.json`)

| Field | Allowed Values / Type | Purpose |
| :--- | :--- | :--- |
| `attacker_principal` | `anonymous` \| `low-priv-user` \| `tenant-admin` \| `operator` \| `privileged-upstream` | Forces the model to name *who* supplies the malicious input instead of hiding behind passive voice ("if a crafted config is passed..."). |
| `privilege_ge_impact` | `boolean` (`true` / `false`) | Explicitly tests whether the attacker's starting privilege already equals or exceeds the resulting impact. |
| `input_origin` | Short string (e.g., `"HTTP Bearer JWT claim"`, `"CLI flag"`, `"Trusted config file"`) | Distinguishes remote untrusted network inputs from local operator/test inputs. |
| `wad_risk` | `low` \| `medium` \| `high` | Estimates the likelihood that a program triager classifies the behavior as Working as Designed (informed by `workspace_heuristics` and `out_of_scope_notes`). |

---

## 2. Deterministic Programmatic Rules (`run_pipeline.py`)

Prompts alone are advisory; models occasionally emit `"privilege_ge_impact": true` and still label a finding `Medium`, or emit `"true"` as a JSON string. `validate_and_normalize_findings()` enforces:

1. **Strict Status Gate**:
   - Only `confirmed` and `needs_validation` entries are retained in `findings.json` (`rejected` items are excluded).
2. **No Severity on Unverified Leads**:
   - Any `needs_validation` entry has its `severity` forcibly cleared to `null` (preventing speculative "High if reachable" noise in summary tables).
3. **Boolean Coercion with Audit Warning**:
   - String booleans (`"true"` / `"false"`) are coerced to Python `bool` with a pipeline `WARN`; unparseable values normalize to `None` (fail-safe).
4. **Unconditional Auto-Downgrade to `Informational`**:
   - If `status == "confirmed"` and `severity` is `Low`/`Medium`/`High`/`Critical`:
     - `privilege_ge_impact is True` -> downgraded to `Informational` (`original_severity` preserved, banner prepended to `REPORT.md`);
     - `attacker_principal == "operator"` -> downgraded to `Informational`;
     - `attacker_principal == "privileged-upstream"` AND `privilege_ge_impact is None` -> downgraded to `Informational`.
5. **Nuanced `privileged-upstream` Exception**:
   - When `attacker_principal == "privileged-upstream"` and `privilege_ge_impact is False` (e.g., a compromised extension API server crashing the shared control plane across tenant boundaries, analogous to public precedent `CVE-2022-3172`), the severity is kept and flagged with a mandatory manual-review `WARN`.
