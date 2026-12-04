#!/usr/bin/env python3
"""Reproducible unit & sandbox verification suite for llm-audit-reality-check."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))

import coverage_ledger as cl  # noqa: E402
import run_pipeline as rp  # noqa: E402
import scout  # noqa: E402
import verify_finding as vf  # noqa: E402


class ThreatModelRulesTests(unittest.TestCase):
    def test_auto_downgrade_and_validation_rules(self) -> None:
        raw = [
            {
                "id": "F-1",
                "title": "Operator flag allows HTTP endpoint",
                "status": "confirmed",
                "severity": "Medium",
                "attacker_principal": "operator",
                "privilege_ge_impact": False,
                "input_origin": "CLI flag",
                "wad_risk": "high",
                "impact": "Plaintext traffic if operator misconfigures URL",
                "preconditions": "Operator sets custom HTTP URL",
                "file_lines": ["src/client.ts:45"],
            },
            {
                "id": "F-2",
                "title": "String boolean privilege_ge_impact coerced and downgraded",
                "status": "confirmed",
                "severity": "High",
                "attacker_principal": "tenant-admin",
                "privilege_ge_impact": "true",
                "input_origin": "Admin API",
                "wad_risk": "medium",
                "impact": "Admin modifies own org policy",
                "preconditions": "Valid admin session",
                "file_lines": ["src/rbac.ts:80"],
            },
            {
                "id": "F-3",
                "title": "Privileged upstream with explicit false preserved with warning",
                "status": "confirmed",
                "severity": "Medium",
                "attacker_principal": "privileged-upstream",
                "privilege_ge_impact": False,
                "input_origin": "Aggregated API response",
                "wad_risk": "medium",
                "impact": "Control-plane panic across tenants",
                "preconditions": "Compromised extension server",
                "file_lines": ["pkg/aggregator/walker.go:55"],
            },
            {
                "id": "F-4",
                "title": "Needs validation clears severity",
                "status": "needs_validation",
                "severity": "High",
                "attacker_principal": "low-priv-user",
                "privilege_ge_impact": False,
                "input_origin": "Bearer token",
                "wad_risk": "medium",
                "impact": "Depends on server scope rules",
                "preconditions": "Multi-colon scopes enabled",
                "file_lines": ["src/m2m.ts:21"],
            },
        ]
        norm, warns = rp.validate_and_normalize_findings(raw)
        self.assertEqual(len(norm), 4)
        self.assertEqual(norm[0]["severity"], "Informational")
        self.assertTrue(norm[0]["auto_downgraded"])
        self.assertEqual(norm[1]["severity"], "Informational")
        self.assertIs(norm[1]["privilege_ge_impact"], True)
        self.assertEqual(norm[2]["severity"], "Medium")
        self.assertFalse(norm[2].get("auto_downgraded", False))
        self.assertIsNone(norm[3]["severity"])
        self.assertTrue(any("kept Medium for manual review" in w for w in warns))


class CoverageLedgerTests(unittest.TestCase):
    def test_surface_extraction_and_slice_continuation(self) -> None:
        sample_md = """# Attack Surface
## 4. Priority Modules
### Priority 1: Local JWT Verification
- **Core files**: `src/auth/jwt.ts:10-90`, `src/auth/session.ts`
### Priority 2: M2M Scope Matcher
- **Core files**: `src/auth/scope_matcher.ts:9-45`
### Priority 3: RBAC Policy Cache
- **Core files**: `src/rbac/cache.ts`
### Priority 4: HTTP Request Builder
- **Core files**: `src/http/request.ts`
"""
        mods = cl.extract_modules_from_surface(sample_md)
        self.assertEqual([m["priority"] for m in mods], [1, 2, 3, 4])
        self.assertEqual(mods[1]["paths"], ["src/auth/scope_matcher.ts"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            run1 = root / "runs" / "run1"
            run1.mkdir(parents=True)
            (run1 / "ATTACK_SURFACE.md").write_text(sample_md, encoding="utf-8")
            lp = root / "ledger.json"
            hist = {"status": "done", "last_run_id": "run1", "sha": "abc1234" * 5 + "abc12", "updated_at": "2026-12-03T00:00:00Z"}
            entry = cl.bootstrap_from_prior_run("org/repo", "org/repo", hist, runs_dir=root / "runs", ledger_path=lp)
            assigned, covered = cl.select_next_slice(entry, slice_size=2)
            self.assertEqual([m["priority"] for m in covered], [1, 2])
            self.assertEqual([m["priority"] for m in assigned], [3, 4])


class ScoutHeuristicsTests(unittest.TestCase):
    def test_negated_huntr_sentence_ignored(self) -> None:
        neg = "Project X does not participate in Huntr.com's bug bounty program."
        det_neg = scout.detect_platform_from_text({"homepage": "", "description": ""}, neg)
        self.assertIsNone(det_neg["platform"])

        pos = "We accept security vulnerability reports via https://huntr.dev platform."
        det_pos = scout.detect_platform_from_text({"homepage": "", "description": ""}, pos)
        self.assertEqual(det_pos["platform"], "huntr")

    def test_auth_and_ai_scored_above_infra(self) -> None:
        s_auth, _ = scout.score_attack_surface({
            "full_name": "acme/oauth-sdk",
            "description": "TypeScript OAuth2, JWT and RBAC authentication SDK",
            "topics": ["auth", "jwt", "sdk"],
            "language": "TypeScript",
        })
        s_k8s, _ = scout.score_attack_surface({
            "full_name": "kubernetes/kubectl",
            "description": "Kubernetes CLI tool",
            "topics": ["kubernetes", "cli"],
            "language": "Go",
        })
        self.assertGreater(s_auth, 12)
        self.assertLess(s_k8s, 0)


class IsolatedSandboxTests(unittest.TestCase):
    def test_eligibility_gate(self) -> None:
        self.assertTrue(vf.is_eligible_for_auto_verify({"status": "confirmed", "severity": "Medium"}))
        self.assertFalse(vf.is_eligible_for_auto_verify({"status": "confirmed", "severity": "Low"}))
        self.assertFalse(vf.is_eligible_for_auto_verify({"status": "needs_validation", "severity": "High"}))
        self.assertFalse(vf.is_eligible_for_auto_verify({"status": "confirmed", "severity": "High", "auto_downgraded": True}))

    def test_worked_example_executes_in_sandbox_if_available(self) -> None:
        example = ROOT / "examples" / "worked-example-m2m-scope" / "scope_check_test.mjs"
        if not example.is_file():
            self.skipTest("worked example not created yet")
        data = vf.validate_regular_file_no_symlink(example)
        res = vf.execute_harness_isolated(data, ".mjs")
        if not res["ran"]:
            self.skipTest(f"local JS sandbox runtime unavailable: {res['output']}")
        self.assertEqual(res["exit_code"], 0, msg=res["output"])
        self.assertIn("BEFORE FIX", res["output"])
        self.assertIn("AFTER FIX", res["output"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
