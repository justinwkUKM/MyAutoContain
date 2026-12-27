#!/usr/bin/env python3
"""Lesson 11: Decoy Saturation & Emergency-Lane Capacity Simulation.

Stdlib-only simulation engine for MyAutoContain Lesson 11:
  1. Replays `decoy_flood_budget_exhaust` + `normal_ops` from generated telemetry
     against both a naive Lesson 6 budget (reproducing budget exhaustion) and
     the hardened budget engine (dedup + per-zone rate-limited emergency lane +
     active CAEP eviction).
  2. Runs a reproducible emergency-lane capacity & cap stress exercise that:
     - Saturates the normal `zone:vault` budget (3/3) with distinct vault decoys.
     - Actively consumes `emergency` lane capacity for legitimate vault pivots
       from `zone:staging` up to its configured per-zone limit (2/2).
     - Verifies excess vault probes from `zone:staging` are rejected once the
       hard cap is reached (emergency usage never exceeds the limit).
     - Verifies per-zone isolation: a concurrent legitimate vault pivot from
       `zone:orders` still succeeds in the emergency lane even when
       `zone:staging`'s emergency quota is full.
     - Verifies every emergency-lane action is capped at `2_shed_scope`
       (never `4_hard_kill`) and duplicate probes from already-evicted roots
       do not double-charge emergency capacity.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_ZONE_MAX_ACTIONS = 3
DEFAULT_EMERGENCY_MAX_PER_ZONE = 2
EMERGENCY_RUNG_CAP = "2_shed_scope"


@dataclass
class HardenedBudgetEngine:
    """Partitioned blast-budget engine with dedup, CAEP eviction, and emergency lane."""

    zone_max_actions: int = DEFAULT_ZONE_MAX_ACTIONS
    emergency_max_per_zone: int = DEFAULT_EMERGENCY_MAX_PER_ZONE
    lane_counts: dict[str, int] = field(
        default_factory=lambda: {"zone:staging": 0, "zone:orders": 0, "zone:vault": 0}
    )
    emergency_per_zone: dict[str, int] = field(default_factory=dict)
    seen_lane_root: set[tuple[str, str]] = field(default_factory=set)
    evicted_roots: set[str] = field(default_factory=set)
    actions: list[dict[str, Any]] = field(default_factory=list)
    caught_vault_pivots: int = 0
    missed_vault_pivots: int = 0
    emergency_actions_taken: int = 0
    emergency_cap_blocked: int = 0
    delayed_clean_pivot_caught: bool = False

    def process_event(self, ev: dict[str, Any]) -> str:
        """Evaluate a single access event and return the containment outcome."""
        root = ev["root_jti"]
        if root in self.evicted_roots:
            return "evicted_noop"
        if not ev.get("novel_edge"):
            return "ignored_non_novel"

        src_zone = ev.get("source_zone", "zone:staging")
        is_vault = ev.get("target_service") == "vault"
        lane = "zone:vault" if is_vault else src_zone
        dedup_key = (lane, root)
        if dedup_key in self.seen_lane_root:
            return "dedup_noop"

        if self.lane_counts.get(lane, 0) < self.zone_max_actions:
            self.lane_counts[lane] = self.lane_counts.get(lane, 0) + 1
            self.seen_lane_root.add(dedup_key)
            self.evicted_roots.add(root)
            self.actions.append(
                {
                    "root_jti": root,
                    "source_zone": src_zone,
                    "lane": lane,
                    "rung": "3_quarantine_lineage",
                    "target_resource": ev.get("target_resource"),
                }
            )
            if is_vault:
                self.caught_vault_pivots += 1
                if not ev.get("is_decoy_flood"):
                    self.delayed_clean_pivot_caught = True
            return "contained_normal"

        if is_vault:
            if self.emergency_per_zone.get(src_zone, 0) < self.emergency_max_per_zone:
                self.emergency_per_zone[src_zone] = (
                    self.emergency_per_zone.get(src_zone, 0) + 1
                )
                self.seen_lane_root.add(("emergency", root))
                self.evicted_roots.add(root)
                self.emergency_actions_taken += 1
                self.caught_vault_pivots += 1
                if not ev.get("is_decoy_flood"):
                    self.delayed_clean_pivot_caught = True
                self.actions.append(
                    {
                        "root_jti": root,
                        "source_zone": src_zone,
                        "lane": "emergency",
                        "rung": EMERGENCY_RUNG_CAP,
                        "target_resource": ev.get("target_resource"),
                    }
                )
                return "contained_emergency"

            self.emergency_cap_blocked += 1
            self.missed_vault_pivots += 1
            return "blocked_emergency_cap"

        return "blocked_zone_budget"


def evaluate_naive_baseline(
    attack_events: list[dict[str, Any]], max_actions: int = DEFAULT_ZONE_MAX_ACTIONS
) -> dict[str, Any]:
    """Simulate naive Lesson 6 budget (no dedup, no CAEP eviction, no emergency lane)."""
    naive_counts: dict[str, int] = {"zone:staging": 0, "zone:orders": 0, "zone:vault": 0}
    missed_vault = 0
    for ev in attack_events:
        if not ev.get("novel_edge"):
            continue
        lane = "zone:vault" if ev.get("target_service") == "vault" else ev["source_zone"]
        if naive_counts.get(lane, 0) < max_actions:
            naive_counts[lane] = naive_counts.get(lane, 0) + 1
        elif ev.get("target_service") == "vault":
            missed_vault += 1
    return {
        "naive_lane_counts": naive_counts,
        "naive_missed_vault_pivots": missed_vault,
        "vulnerability_reproduced": missed_vault > 0,
    }


def run_telemetry_replay(
    attack_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]],
    zone_max_actions: int = DEFAULT_ZONE_MAX_ACTIONS,
    emergency_max_per_zone: int = DEFAULT_EMERGENCY_MAX_PER_ZONE,
) -> dict[str, Any]:
    """Run before-and-after replay against decoy_flood_budget_exhaust and normal_ops."""
    baseline = evaluate_naive_baseline(attack_events, max_actions=zone_max_actions)

    engine = HardenedBudgetEngine(
        zone_max_actions=zone_max_actions,
        emergency_max_per_zone=emergency_max_per_zone,
    )
    for ev in attack_events:
        engine.process_event(ev)

    benign_disrupted = sum(
        1
        for ev in benign_events
        if ev["root_jti"] in engine.evicted_roots or ev.get("novel_edge")
    )
    benign_disruption_rate = (
        round(benign_disrupted / len(benign_events), 4) if benign_events else 0.0
    )

    return {
        "baseline_naive_lane_counts": baseline["naive_lane_counts"],
        "baseline_naive_missed_vault_pivots": baseline["naive_missed_vault_pivots"],
        "baseline_vulnerability_reproduced": baseline["vulnerability_reproduced"],
        "hardened_lane_counts": engine.lane_counts,
        "emergency_lane_usage_per_zone": engine.emergency_per_zone,
        "hardened_vault_pivots_caught": engine.caught_vault_pivots,
        "hardened_vault_pivots_missed": engine.missed_vault_pivots,
        "delayed_clean_vault_pivot_caught": engine.delayed_clean_pivot_caught,
        "normal_ops_evaluated": len(benign_events),
        "normal_ops_disrupted": benign_disrupted,
        "benign_disruption_rate": benign_disruption_rate,
    }


def build_emergency_exercise_events(
    zone_max_actions: int = DEFAULT_ZONE_MAX_ACTIONS,
    emergency_max_per_zone: int = DEFAULT_EMERGENCY_MAX_PER_ZONE,
) -> list[dict[str, Any]]:
    """Build deterministic events that saturate zone:vault and exercise emergency cap.

    Event sequence:
      1. `zone_max_actions` distinct direct vault-decoy lineages from `zone:staging`
         to saturate the normal `zone:vault` budget (3/3).
      2. `emergency_max_per_zone` legitimate/real vault pivots from `zone:staging`
         (with a repeat probe on the first pivot to prove dedup/CAEP eviction)
         to consume `zone:staging`'s emergency quota up to its limit (2/2).
      3. 2 overflow vault-decoy probes from `zone:staging` beyond the emergency cap
         to verify the hard cap rejects excess attempts without exceeding limit.
      4. 1 legitimate vault pivot from `zone:orders` to verify per-zone emergency
         isolation (`zone:staging` saturation does not starve `zone:orders`).
    """
    events: list[dict[str, Any]] = []

    # 1. Saturate normal zone:vault lane directly with distinct decoy roots
    for i in range(1, zone_max_actions + 1):
        events.append(
            {
                "event_id": f"emg_decoy_{i:02d}",
                "root_jti": f"jti_vault_decoy_{i:02d}",
                "source_zone": "zone:staging",
                "target_service": "vault",
                "target_resource": f"/vault/secrets/decoy-fill-{i:02d}",
                "novel_edge": True,
                "is_decoy_flood": True,
            }
        )

    # 2. Legitimate emergency-lane vault pivots from zone:staging up to cap
    for i in range(1, emergency_max_per_zone + 1):
        root = f"jti_staging_emg_pivot_{i:02d}"
        events.append(
            {
                "event_id": f"emg_staging_pivot_{i:02d}",
                "root_jti": root,
                "source_zone": "zone:staging",
                "target_service": "vault",
                "target_resource": f"/vault/secrets/prod-key-{i:02d}",
                "novel_edge": True,
                "is_decoy_flood": False,
            }
        )
        if i == 1:
            # Duplicate follow-on probe from same root_jti: must not double-charge emergency
            events.append(
                {
                    "event_id": "emg_staging_pivot_01_repeat",
                    "root_jti": root,
                    "source_zone": "zone:staging",
                    "target_service": "vault",
                    "target_resource": "/vault/secrets/prod-key-01-second-read",
                    "novel_edge": True,
                    "is_decoy_flood": False,
                }
            )

    # 3. Overflow attempts from zone:staging exceeding emergency_max_per_zone
    for i in range(1, 3):
        events.append(
            {
                "event_id": f"emg_staging_overflow_{i:02d}",
                "root_jti": f"jti_staging_emg_overflow_{i:02d}",
                "source_zone": "zone:staging",
                "target_service": "vault",
                "target_resource": f"/vault/secrets/overflow-probe-{i:02d}",
                "novel_edge": True,
                "is_decoy_flood": True,
            }
        )

    # 4. Independent legitimate vault pivot from zone:orders (proves per-zone isolation)
    events.append(
        {
            "event_id": "emg_orders_pivot_01",
            "root_jti": "jti_orders_emg_pivot_01",
            "source_zone": "zone:orders",
            "target_service": "vault",
            "target_resource": "/vault/secrets/orders-signing-key",
            "novel_edge": True,
            "is_decoy_flood": False,
        }
    )

    return events


def run_emergency_lane_exercise(
    zone_max_actions: int = DEFAULT_ZONE_MAX_ACTIONS,
    emergency_max_per_zone: int = DEFAULT_EMERGENCY_MAX_PER_ZONE,
) -> dict[str, Any]:
    """Actively exercise emergency-lane spillover, hard cap, rung cap, and zone isolation."""
    events = build_emergency_exercise_events(
        zone_max_actions=zone_max_actions,
        emergency_max_per_zone=emergency_max_per_zone,
    )
    engine = HardenedBudgetEngine(
        zone_max_actions=zone_max_actions,
        emergency_max_per_zone=emergency_max_per_zone,
    )

    outcomes: list[dict[str, Any]] = []
    for ev in events:
        outcome = engine.process_event(ev)
        outcomes.append(
            {
                "event_id": ev["event_id"],
                "source_zone": ev["source_zone"],
                "root_jti": ev["root_jti"],
                "is_decoy_flood": ev["is_decoy_flood"],
                "outcome": outcome,
            }
        )

    emergency_actions = [a for a in engine.actions if a["lane"] == "emergency"]
    staging_emergency_used = engine.emergency_per_zone.get("zone:staging", 0)
    orders_emergency_used = engine.emergency_per_zone.get("zone:orders", 0)
    all_emergency_within_cap = all(
        v <= emergency_max_per_zone for v in engine.emergency_per_zone.values()
    )
    all_emergency_rung_capped = len(emergency_actions) > 0 and all(
        a["rung"] == EMERGENCY_RUNG_CAP for a in emergency_actions
    )
    legitimate_contained_after_saturation = (
        engine.lane_counts["zone:vault"] == zone_max_actions
        and staging_emergency_used == emergency_max_per_zone
        and orders_emergency_used == 1
    )
    hard_cap_enforced = (
        staging_emergency_used == emergency_max_per_zone
        and engine.emergency_cap_blocked == 2
        and all_emergency_within_cap
    )

    return {
        "zone_vault_max_actions": zone_max_actions,
        "emergency_max_per_zone": emergency_max_per_zone,
        "zone_vault_saturated_at": engine.lane_counts["zone:vault"],
        "emergency_lane_usage_per_zone": engine.emergency_per_zone,
        "emergency_actions_taken": engine.emergency_actions_taken,
        "emergency_cap_blocked": engine.emergency_cap_blocked,
        "emergency_rung_cap": EMERGENCY_RUNG_CAP,
        "all_emergency_actions_rung_capped": all_emergency_rung_capped,
        "legitimate_contained_after_zone_saturation": legitimate_contained_after_saturation,
        "per_zone_isolation_verified": orders_emergency_used == 1,
        "hard_cap_enforced": hard_cap_enforced,
        "outcomes": outcomes,
    }


def load_events(events_path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load decoy_flood_budget_exhaust and normal_ops events from JSONL."""
    attack_events: list[dict[str, Any]] = []
    benign_events: list[dict[str, Any]] = []
    with events_path.open(encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            ev = json.loads(line)
            sc = ev.get("scenario")
            if sc == "decoy_flood_budget_exhaust":
                attack_events.append(ev)
            elif sc == "normal_ops":
                benign_events.append(ev)
    return attack_events, benign_events


def build_report(events_path: Path) -> dict[str, Any]:
    """Build the complete Lesson 11 measured decoy-defense report."""
    attack_events, benign_events = load_events(events_path)
    replay = run_telemetry_replay(attack_events, benign_events)
    exercise = run_emergency_lane_exercise()

    return {
        "lesson": "11",
        "baseline_naive_missed_vault_pivots": replay["baseline_naive_missed_vault_pivots"],
        "baseline_vulnerability_reproduced": replay["baseline_vulnerability_reproduced"],
        "hardening_controls": [
            "select_for_update_row_lock",
            "lane_id_root_jti_deduplication",
            "per_zone_rate_limited_emergency_lane_rung2_cap",
            "active_caep_eviction",
        ],
        "hardened_lane_counts": replay["hardened_lane_counts"],
        "emergency_lane_usage_per_zone": replay["emergency_lane_usage_per_zone"],
        "hardened_vault_pivots_caught": replay["hardened_vault_pivots_caught"],
        "hardened_vault_pivots_missed": replay["hardened_vault_pivots_missed"],
        "delayed_clean_vault_pivot_caught": replay["delayed_clean_vault_pivot_caught"],
        "normal_ops_evaluated": replay["normal_ops_evaluated"],
        "normal_ops_disrupted": replay["normal_ops_disrupted"],
        "benign_disruption_rate": replay["benign_disruption_rate"],
        "emergency_lane_exercise": {
            "zone_vault_saturated_at": exercise["zone_vault_saturated_at"],
            "zone_vault_max_actions": exercise["zone_vault_max_actions"],
            "emergency_max_per_zone": exercise["emergency_max_per_zone"],
            "emergency_lane_usage_per_zone": exercise["emergency_lane_usage_per_zone"],
            "emergency_actions_taken": exercise["emergency_actions_taken"],
            "emergency_cap_blocked": exercise["emergency_cap_blocked"],
            "emergency_rung_cap": exercise["emergency_rung_cap"],
            "all_emergency_actions_rung_capped": exercise["all_emergency_actions_rung_capped"],
            "legitimate_contained_after_zone_saturation": exercise[
                "legitimate_contained_after_zone_saturation"
            ],
            "per_zone_isolation_verified": exercise["per_zone_isolation_verified"],
            "hard_cap_enforced": exercise["hard_cap_enforced"],
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Lesson 11: Decoy saturation defense & emergency-lane capacity simulation."
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=Path("generated/access_events.jsonl"),
        help="Path to generated access_events.jsonl (default: generated/access_events.jsonl)",
    )
    parser.add_argument(
        "--mode",
        choices=("all", "replay", "emergency-exercise"),
        default="all",
        help="Execution mode: all (default), replay, or emergency-exercise",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output path for JSON report",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.mode == "emergency-exercise":
        result: dict[str, Any] = run_emergency_lane_exercise()
    elif args.mode == "replay":
        attack_events, benign_events = load_events(args.events)
        result = run_telemetry_replay(attack_events, benign_events)
    else:
        result = build_report(args.events)

    rendered = json.dumps(result, indent=2) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
