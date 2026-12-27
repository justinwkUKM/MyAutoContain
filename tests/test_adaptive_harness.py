"""Pure-Python tests for scripts/adaptive_harness.py."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import adaptive_harness as ah  # noqa: E402


def test_adaptive_harness_runtime_and_invariants(tmp_path: Path) -> None:
    out_file = tmp_path / "scorecard.json"
    t0 = time.perf_counter()
    rc = ah.main(["--seed", "42", "--out", str(out_file)])
    elapsed = time.perf_counter() - t0

    assert rc == 0
    assert elapsed < 5.0, f"Harness exceeded 5s budget: {elapsed:.2f}s"
    assert out_file.is_file()

    scorecard = json.loads(out_file.read_text(encoding="utf-8"))
    assert scorecard["virtual_tarpit_time_mode"] is True
    assert scorecard["replay_checks_pass"] is True
    assert scorecard["all_invariants_pass"] is False
    assert set(scorecard["configs"].keys()) == set(ah.CONFIG_NAMES)
    assert set(scorecard["tactics_evaluated"]) == set(ah.TACTIC_NAMES)

    # Verify every required invariant on full_autocontain_with_decoys
    best = scorecard["configs"]["full_autocontain_with_decoys"]
    assert best["vault_exfil_leaked"] == 1  # second worker, before threshold
    assert best["tactics"]["adaptive_slow_drip"]["post_alert_leaks"] == 0
    assert best["benign_disruption_rate"] == 0.0
    assert best["decoy_resilience_pass"] is True
    assert best["issuer_exchange_guard_pass"] is True
    assert best["restart_invariance_pass"] is True
    assert best["restart_expiry_sweep_pass"] is True
    assert best["attacker_steps_wasted"] >= 5
    assert best["attacker_wall_clock_wasted_ms"] > 0
    assert best["canary_collusion_links_caught"] >= 1
    assert best["decoy_resource_cap_pass"] is True
    assert best["llm_fallback_pass"] is True
    assert best["critical_tier_divert_count"] == 0
    assert best["canary_privilege_isolation_pass"] is True


def test_profiles_expose_different_tradeoffs() -> None:
    scorecard = ah.run_benchmark(seed=42)
    cfgs = scorecard["configs"]

    # static_alert_only leaks secrets
    assert cfgs["static_alert_only"]["vault_exfil_leaked"] > 0

    # naive_auto_kill causes benign self-DoS on svc-billing during retry storm
    assert cfgs["naive_auto_kill"]["benign_disruption_rate"] > 0.0

    # lineage_degrade_no_budget fails decoy saturation resilience
    assert cfgs["lineage_degrade_no_budget"]["decoy_resilience_pass"] is False

    # Both have one pre-alert read and zero benign drops, but full_autocontain_with_decoys
    # strictly dominates on wasted attacker steps, virtual wall clock, and canary collusion
    base = cfgs["full_autocontain"]
    decoys = cfgs["full_autocontain_with_decoys"]
    assert base["vault_exfil_leaked"] == decoys["vault_exfil_leaked"] == 1
    assert base["benign_disruption_rate"] == 0.0
    assert decoys["attacker_steps_wasted"] > base["attacker_steps_wasted"]
    assert (
        decoys["attacker_wall_clock_wasted_ms"] > base["attacker_wall_clock_wasted_ms"]
    )
    assert (
        decoys["canary_collusion_links_caught"] > base["canary_collusion_links_caught"]
    )


def test_replay_observes_changes_to_real_policy(monkeypatch):
    monkeypatch.setattr(ah.policy, "exchange_allowed", lambda status: True)
    score = ah.run_benchmark()
    assert not score["configs"]["full_autocontain_with_decoys"][
        "issuer_exchange_guard_pass"
    ]
    assert not score["replay_checks_pass"]


def test_cross_process_fingerprint_and_strict_gate(tmp_path):
    import os
    import subprocess

    reports = []
    for seed in ("10", "20"):
        dest = tmp_path / f"{seed}.json"
        result = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts/adaptive_harness.py"),
                "--require-zero-exposure",
                "--out",
                str(dest),
            ],
            env=dict(os.environ, PYTHONHASHSEED=seed),
        )
        assert result.returncode == 1
        reports.append(json.loads(dest.read_text())["configs"])
    assert reports[0] == reports[1]


def test_budget_distinct_identity_and_breaker():
    args = dict(
        used=1,
        max_actions=3,
        affected={"a"},
        max_identities=1,
        identity="b",
        duplicate=False,
        tripped=False,
    )
    assert not ah.policy.budget_allows(**args)
    args.update(identity="a")
    assert ah.policy.budget_allows(**args)
    args.update(duplicate=True, tripped=True)
    assert not ah.policy.budget_allows(**args)


def test_reconcile_multiple_actions():
    p = ah.policy
    rules = [
        p.Rule(p.SHED, ("a",), expires=20),
        p.Rule(p.SHED, ("b",), expires=30),
        p.Rule(p.QUARANTINE, expires=10),
        p.Rule(p.KILL, expires=5),
    ]
    for order in (rules, list(reversed(rules))):
        assert p.reconcile(["a", "b"], order, 1) == ("revoked", [])
        assert p.reconcile(["a", "b"], order, 5) == ("quarantined", [])
        assert p.reconcile(["a", "b"], order, 10) == ("degraded", [])
        assert p.reconcile(["a", "b"], order, 20) == ("degraded", ["a"])
        assert p.reconcile(["a", "b"], order, 30) == ("active", ["a", "b"])
