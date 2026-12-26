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
    assert scorecard["all_invariants_pass"] is True
    assert set(scorecard["configs"].keys()) == set(ah.CONFIG_NAMES)
    assert set(scorecard["tactics_evaluated"]) == set(ah.TACTIC_NAMES)

    # Verify every required invariant on full_autocontain_with_decoys
    best = scorecard["configs"]["full_autocontain_with_decoys"]
    assert best["vault_exfil_leaked"] == 0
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


def test_full_autocontain_with_decoys_strictly_dominates_weaker_configs() -> None:
    scorecard = ah.run_benchmark(seed=42)
    cfgs = scorecard["configs"]

    # static_alert_only leaks secrets
    assert cfgs["static_alert_only"]["vault_exfil_leaked"] > 0

    # naive_auto_kill causes benign self-DoS on svc-billing during retry storm
    assert cfgs["naive_auto_kill"]["benign_disruption_rate"] > 0.0

    # lineage_degrade_no_budget fails decoy saturation resilience
    assert cfgs["lineage_degrade_no_budget"]["decoy_resilience_pass"] is False

    # full_autocontain has 0 leaks & 0 disruption, but full_autocontain_with_decoys
    # strictly dominates on wasted attacker steps, virtual wall clock, and canary collusion
    base = cfgs["full_autocontain"]
    decoys = cfgs["full_autocontain_with_decoys"]
    assert base["vault_exfil_leaked"] == 0
    assert base["benign_disruption_rate"] == 0.0
    assert decoys["attacker_steps_wasted"] > base["attacker_steps_wasted"]
    assert decoys["attacker_wall_clock_wasted_ms"] > base["attacker_wall_clock_wasted_ms"]
    assert decoys["canary_collusion_links_caught"] > base["canary_collusion_links_caught"]
