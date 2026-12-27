"""Pure-Python tests for Lesson 11 decoy-saturation & emergency-lane capacity simulation."""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import decoy_defense_sim as dds  # noqa: E402
import generate_telemetry as gt  # noqa: E402


def test_telemetry_replay_reproduces_naive_failure_and_hardened_defense(
    tmp_path: Path,
) -> None:
    out_dir = tmp_path / "gen"
    assert gt.main(["--seed", "42", "--out-dir", str(out_dir)]) == 0

    attack_events, benign_events = dds.load_events(out_dir / "access_events.jsonl")
    replay = dds.run_telemetry_replay(attack_events, benign_events)

    # Naive Lesson 6 budget misses vault pivots under decoy flood
    assert replay["baseline_vulnerability_reproduced"] is True
    assert replay["baseline_naive_missed_vault_pivots"] > 0

    # Hardened engine catches the clean vault pivot with 0% benign disruption
    assert replay["hardened_vault_pivots_missed"] == 0
    assert replay["hardened_vault_pivots_caught"] >= 1
    assert replay["delayed_clean_vault_pivot_caught"] is True
    assert replay["normal_ops_disrupted"] == 0
    assert replay["benign_disruption_rate"] == 0.0


def test_emergency_lane_consumes_capacity_and_enforces_hard_cap() -> None:
    exercise = dds.run_emergency_lane_exercise(
        zone_max_actions=3,
        emergency_max_per_zone=2,
    )

    # Normal zone:vault budget is fully saturated by decoys (3/3)
    assert exercise["zone_vault_saturated_at"] == 3

    # Legitimate emergency containment succeeds after normal zone saturation
    assert exercise["legitimate_contained_after_zone_saturation"] is True
    assert exercise["emergency_lane_usage_per_zone"]["zone:staging"] == 2
    assert exercise["emergency_lane_usage_per_zone"]["zone:orders"] == 1
    assert exercise["emergency_actions_taken"] == 3

    # Hard cap is enforced: overflow probes from zone:staging are rejected, never exceeding 2
    assert exercise["hard_cap_enforced"] is True
    assert exercise["emergency_cap_blocked"] == 2
    assert all(
        used <= 2 for used in exercise["emergency_lane_usage_per_zone"].values()
    )

    # Per-zone isolation: zone:orders retains its own emergency capacity
    assert exercise["per_zone_isolation_verified"] is True

    # Every emergency-lane action is capped at 2_shed_scope (never 4_hard_kill)
    assert exercise["emergency_rung_cap"] == "2_shed_scope"
    assert exercise["all_emergency_actions_rung_capped"] is True

    # Verify per-event outcomes: repeat probe is evicted_noop, overflows are blocked_emergency_cap
    by_id = {row["event_id"]: row["outcome"] for row in exercise["outcomes"]}
    assert by_id["emg_decoy_01"] == "contained_normal"
    assert by_id["emg_decoy_03"] == "contained_normal"
    assert by_id["emg_staging_pivot_01"] == "contained_emergency"
    assert by_id["emg_staging_pivot_01_repeat"] == "evicted_noop"
    assert by_id["emg_staging_pivot_02"] == "contained_emergency"
    assert by_id["emg_staging_overflow_01"] == "blocked_emergency_cap"
    assert by_id["emg_staging_overflow_02"] == "blocked_emergency_cap"
    assert by_id["emg_orders_pivot_01"] == "contained_emergency"


def test_emergency_lane_never_exceeds_custom_cap() -> None:
    engine = dds.HardenedBudgetEngine(zone_max_actions=1, emergency_max_per_zone=1)

    # Fill normal zone:vault (1/1)
    assert (
        engine.process_event(
            {
                "root_jti": "r_normal",
                "source_zone": "zone:staging",
                "target_service": "vault",
                "target_resource": "/vault/secrets/d1",
                "novel_edge": True,
                "is_decoy_flood": True,
            }
        )
        == "contained_normal"
    )
    # Consume emergency slot (1/1)
    assert (
        engine.process_event(
            {
                "root_jti": "r_emg_1",
                "source_zone": "zone:staging",
                "target_service": "vault",
                "target_resource": "/vault/secrets/real-1",
                "novel_edge": True,
                "is_decoy_flood": False,
            }
        )
        == "contained_emergency"
    )
    # Next 5 distinct roots from zone:staging must all be blocked at the cap
    for idx in range(5):
        assert (
            engine.process_event(
                {
                    "root_jti": f"r_emg_over_{idx}",
                    "source_zone": "zone:staging",
                    "target_service": "vault",
                    "target_resource": f"/vault/secrets/over-{idx}",
                    "novel_edge": True,
                    "is_decoy_flood": True,
                }
            )
            == "blocked_emergency_cap"
        )

    assert engine.emergency_per_zone["zone:staging"] == 1
    assert engine.emergency_actions_taken == 1
    assert engine.emergency_cap_blocked == 5


def test_cli_generates_complete_lesson_11_report(tmp_path: Path) -> None:
    gen_dir = tmp_path / "gen"
    assert gt.main(["--seed", "42", "--out-dir", str(gen_dir)]) == 0

    out_report = tmp_path / "decoy-defense-report.json"
    rc = dds.main(
        [
            "--events",
            str(gen_dir / "access_events.jsonl"),
            "--mode",
            "all",
            "--out",
            str(out_report),
        ]
    )
    assert rc == 0
    assert out_report.is_file()

    report = json.loads(out_report.read_text(encoding="utf-8"))
    assert report["lesson"] == "11"
    assert report["baseline_vulnerability_reproduced"] is True
    assert report["hardened_vault_pivots_missed"] == 0
    assert report["benign_disruption_rate"] == 0.0

    ex = report["emergency_lane_exercise"]
    assert ex["zone_vault_saturated_at"] == 3
    assert ex["emergency_lane_usage_per_zone"] == {"zone:staging": 2, "zone:orders": 1}
    assert ex["emergency_actions_taken"] == 3
    assert ex["emergency_cap_blocked"] == 2
    assert ex["legitimate_contained_after_zone_saturation"] is True
    assert ex["per_zone_isolation_verified"] is True
    assert ex["hard_cap_enforced"] is True
    assert ex["all_emergency_actions_rung_capped"] is True
