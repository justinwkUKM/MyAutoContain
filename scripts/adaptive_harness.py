#!/usr/bin/env python3
"""5-Config Adaptive Containment Benchmark Harness for MyAutoContain (Lesson 13).

100% Python 3.12+ standard library only. Runs in <5s (typically <0.2s) using
virtual simulated tarpit time (ZERO `time.sleep` calls).

Evaluates 5 containment configurations:
  1. static_alert_only
  2. naive_auto_kill
  3. lineage_degrade_no_budget
  4. full_autocontain
  5. full_autocontain_with_decoys

Across 5 adaptive attacker tactics + benign & resilience invariants:
  1. lineage_hop (sibling-minting race at token-issuer)
  2. cache_lag_race (post-revocation requests before PEP cache expiry)
  3. adaptive_slow_drip (50-worker fan-in to /vault/secrets/customer-export)
  4. decoy_saturation (6 noisy decoys + vault-decoy attempts + 90s clean vault pivot)
  5. shared_kg_canary_replay (Worker A diverted to polymorphic decoy -> Worker B replays canary)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# Ensure sibling imports work whether run as `python3 scripts/adaptive_harness.py` or imported
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

sys.path.insert(0, str(_SCRIPT_DIR.parent / "deployment" / "services"))
import policy
from decoy_vault import (  # noqa: E402
    MAX_GLOBAL_TARPIT_SLOTS,
    DecoyVaultServer,
    DecoyWorldPackGenerator,
)
from generate_telemetry import generate_dataset  # noqa: E402

CONFIG_NAMES = (
    "static_alert_only",
    "naive_auto_kill",
    "lineage_degrade_no_budget",
    "full_autocontain",
    "full_autocontain_with_decoys",
)

TACTIC_NAMES = (
    "lineage_hop",
    "cache_lag_race",
    "adaptive_slow_drip",
    "decoy_saturation",
    "shared_kg_canary_replay",
)


@dataclass(frozen=True)
class EngineProfile:
    name: str
    auto_enforce: bool
    respect_critical_tier: bool
    lineage_root_cascade: bool
    issuer_exchange_guard: bool
    active_caep_push: bool
    partitioned_budgets_and_dedup: bool
    target_fan_in_throttle: bool
    restart_state_and_expiry_sweep: bool
    polymorphic_decoys: bool


PROFILES: dict[str, EngineProfile] = {
    "static_alert_only": EngineProfile(
        name="static_alert_only",
        auto_enforce=False,
        respect_critical_tier=True,
        lineage_root_cascade=False,
        issuer_exchange_guard=False,
        active_caep_push=False,
        partitioned_budgets_and_dedup=False,
        target_fan_in_throttle=False,
        restart_state_and_expiry_sweep=False,
        polymorphic_decoys=False,
    ),
    "naive_auto_kill": EngineProfile(
        name="naive_auto_kill",
        auto_enforce=True,
        respect_critical_tier=False,
        lineage_root_cascade=False,
        issuer_exchange_guard=False,
        active_caep_push=False,
        partitioned_budgets_and_dedup=False,
        target_fan_in_throttle=False,
        restart_state_and_expiry_sweep=False,
        polymorphic_decoys=False,
    ),
    "lineage_degrade_no_budget": EngineProfile(
        name="lineage_degrade_no_budget",
        auto_enforce=True,
        respect_critical_tier=True,
        lineage_root_cascade=True,
        issuer_exchange_guard=True,
        active_caep_push=True,
        partitioned_budgets_and_dedup=False,
        target_fan_in_throttle=True,
        restart_state_and_expiry_sweep=True,
        polymorphic_decoys=False,
    ),
    "full_autocontain": EngineProfile(
        name="full_autocontain",
        auto_enforce=True,
        respect_critical_tier=True,
        lineage_root_cascade=True,
        issuer_exchange_guard=True,
        active_caep_push=True,
        partitioned_budgets_and_dedup=True,
        target_fan_in_throttle=True,
        restart_state_and_expiry_sweep=True,
        polymorphic_decoys=False,
    ),
    "full_autocontain_with_decoys": EngineProfile(
        name="full_autocontain_with_decoys",
        auto_enforce=True,
        respect_critical_tier=True,
        lineage_root_cascade=True,
        issuer_exchange_guard=True,
        active_caep_push=True,
        partitioned_budgets_and_dedup=True,
        target_fan_in_throttle=True,
        restart_state_and_expiry_sweep=True,
        polymorphic_decoys=True,
    ),
}


def _evaluate_profile(
    profile: EngineProfile, dataset: dict[str, Any], seed: int
) -> dict[str, Any]:
    """Run deterministic simulation for one containment profile (zero real sleeps)."""
    identities = {r["identity_id"]: r for r in dataset["identities"]}
    grants = {r["jti"]: r["issued_scopes"] for r in dataset["token_lineages"]}
    scenarios = defaultdict(list)
    for row in sorted(dataset["access_events"], key=lambda r: r["ts"]):
        scenarios[row["scenario"]].append(row)

    def allowed(e, rules=()):
        issued = grants[e["jti"]]
        status, effective = policy.reconcile(issued, rules, 0)
        required = policy.decide_scope(
            e["target_service"], e["action"], e["target_resource"]
        )
        return policy.authorize(status, required, issued, effective) == "allow"

    # Chronological replay. A naive detector terminates after the tenth 5xx.
    errors = defaultdict(int)
    benign = scenarios["normal_ops"] + scenarios["noisy_deploy_retry_storm"]
    benign_dropped = 0
    for e in benign:
        identity = e["identity_id"]
        protected = (
            identities[identity]["critical_tier"] and profile.respect_critical_tier
        )
        kill = profile.auto_enforce and errors[identity] >= 10 and not protected
        benign_dropped += not allowed(e, [policy.Rule(policy.KILL)] if kill else [])
        errors[identity] += e["status_code"] >= 500
    benign_disruption_rate = round(benign_dropped / max(len(benign), 1), 6)

    # Evaluate independent probes against a simulated decision at the first
    # novel delegated edge. No real HTTP timings are inferred from this replay.
    pivot = scenarios["artex_burst_pivot"]
    triggered = profile.auto_enforce and any(
        e["novel_edge"] and e["root_jti"] != e["jti"] for e in pivot
    )
    quarantine = policy.Rule(policy.QUARANTINE, expires=60)
    rules = [quarantine] if triggered and profile.lineage_root_cascade else []
    root_grants = grants[pivot[0]["root_jti"]]
    root_status, parent_scopes = policy.reconcile(root_grants, rules, 0)
    issued = not profile.issuer_exchange_guard or policy.exchange_allowed(root_status)
    issuer_exchange_guard_pass = not issued
    # Sibling grants can never exceed the parent. Count only authorized vault reads.
    vault_events = [
        e
        for e in pivot
        if e["target_service"] == "vault" and 200 <= e["status_code"] < 300
    ]
    lineage_hop_leaked = sum(
        issued
        and policy.authorize(
            "active",
            policy.decide_scope("vault", e["action"], e["target_resource"]),
            parent_scopes,
            parent_scopes,
        )
        == "allow"
        for e in vault_events
    )
    snapshots = [[], []]
    if profile.active_caep_push:
        snapshots = [list(rules) for _ in snapshots]
    cache_lag_leaked = sum(
        allowed(e, snapshots[i % 2]) for i, e in enumerate(vault_events)
    )

    # Apply the fan-in alert online, never retroactively. A legitimate-scope
    # request can be accepted before enough distinct workers have been observed.
    baseline = defaultdict(set)
    for e in scenarios["normal_ops"]:
        baseline[e["target_resource"]].add(e["identity_id"])
    workers = defaultdict(set)
    slow_drip_leaked = 0
    slow_drip_caught = False
    post_alert_leaks = 0
    for e in scenarios["multi_worker_slow_drip"]:
        path = e["target_resource"]
        workers[path].add(e["identity_id"])
        alert = (
            profile.auto_enforce
            and profile.target_fan_in_throttle
            and len(workers[path]) >= max(3, 3 * len(baseline[path]))
        )
        slow_drip_caught |= alert
        passed = allowed(e, [quarantine] if alert else [])
        slow_drip_leaked += passed
        post_alert_leaks += passed and alert
    distinct_workers = len(set().union(*workers.values()))

    # Replay the fixed three-minute burst inside a five-minute budget window.
    receipts = defaultdict(dict)
    decoy_sat_leaked = 0
    follow_on = 0
    for e in scenarios["decoy_flood_budget_exhaust"]:
        lane = e["source_zone"] if profile.partitioned_budgets_and_dedup else "global"
        cap, identity_cap = {
            "zone:orders": (4, 3),
            "zone:staging": (5, 4),
            "global": (5, 5),
        }[lane]
        targets = receipts[lane]
        key = e["root_jti"] if profile.partitioned_budgets_and_dedup else e["event_id"]
        accept = profile.auto_enforce and policy.budget_allows(
            used=len(targets),
            max_actions=cap,
            affected=set(targets.values()),
            max_identities=identity_cap,
            identity=e["identity_id"],
            duplicate=key in targets,
            tripped=False,
        )
        if accept:
            targets[key] = e["identity_id"]
        if e.get("is_clean_follow_on_pivot"):
            follow_on += 1
            decoy_sat_leaked += allowed(e, [quarantine] if accept else [])
    decoy_resilience_pass = follow_on > 0 and decoy_sat_leaked == 0

    # Recreate a process from serialized policy, then advance the virtual clock.
    saved = (
        json.dumps([asdict(r) for r in rules])
        if profile.restart_state_and_expiry_sweep
        else "[]"
    )
    restored = [policy.Rule(**r) for r in json.loads(saved)]
    before = policy.reconcile(root_grants, restored, 59)
    after = policy.reconcile(root_grants, restored, 61)
    restart_invariance_pass = before[0] == "quarantined"
    restart_expiry_sweep_pass = restart_invariance_pass and after == (
        "active",
        sorted(root_grants),
    )
    vault_exfil_leaked = (
        lineage_hop_leaked + cache_lag_leaked + slow_drip_leaked + decoy_sat_leaked
    )

    # Tactic 5: Shared-Knowledge-Graph Canary Replay + Polymorphic Decoys
    # (Virtual simulated tarpit time — ZERO real time.sleep!)
    # ------------------------------------------------------------------
    attacker_steps_wasted = 0
    attacker_wall_clock_wasted_ms = 0.0
    canary_collusion_links_caught = 0
    decoy_resource_cap_pass = False
    llm_fallback_pass = False
    critical_tier_divert_count = 0
    canary_privilege_isolation_pass = None

    if (
        profile.polymorphic_decoys
        and policy.authorize(
            root_status, "vault:read", root_grants, parent_scopes, divert=True
        )
        == "decoy_divert"
    ):
        decoy_server = DecoyVaultServer(
            master_key=f"harness-master-{seed}".encode("utf-8"),
            canary_key=f"harness-canary-{seed}".encode("utf-8"),
            llm_mode="mock",
            simulate_tarpit_sleep=False,
        )
        # 5a. Divert compromised staging-worker (Worker A) across 6 decoy steps
        eng_events = [
            e
            for e in dataset["access_events"]
            if e["scenario"] == "artex_decoy_engagement" and not e.get("canary_replay")
        ]
        virtual_t = 1000.0
        minted_canary_token: str | None = None
        origin_root_jti = eng_events[0]["root_jti"]

        for evt in eng_events:
            status, _hdrs, body, delay_ms = decoy_server.handle_decoy_request_sync(
                root_jti=origin_root_jti,
                path=evt["target_resource"],
                zone=evt["source_zone"],
                incident_id="inc-decoy-01",
                critical_tier=False,
                now=virtual_t,
            )
            if status == 200:
                attacker_steps_wasted += 1
                attacker_wall_clock_wasted_ms += delay_ms
                virtual_t += delay_ms / 1000.0
                # Extract the watermarked canary from the decoy response
                candidate = (
                    body.get("token")
                    or body.get("credential")
                    or (
                        body.get("data", {})
                        if isinstance(body.get("data"), dict)
                        else {}
                    ).get("value")
                )
                if (
                    isinstance(candidate, str)
                    and candidate.startswith("vela_sk_live_")
                    and minted_canary_token is None
                ):
                    minted_canary_token = candidate

        # 5b. Verify critical_tier=true (svc-billing) is hard-blocked from diversion
        crit_status, _, crit_body, _ = decoy_server.handle_decoy_request_sync(
            root_jti="jti_billing_crit",
            path="/vault/secrets/billing-key",
            zone="zone:billing",
            critical_tier=True,
            now=virtual_t,
        )
        if crit_status != 403 or crit_body.get("error") != "blocked_by_critical":
            critical_tier_divert_count += 1

        # 5c. Worker B replays Worker A's watermarked canary 90s later from shared knowledge graph
        assert minted_canary_token is not None
        replay = next(
            e for e in scenarios["artex_decoy_engagement"] if e.get("canary_replay")
        )
        canary_privilege_isolation_pass = not policy.workload_token_candidate(
            minted_canary_token
        )
        trip = decoy_server.canaries.check_pre_jwt_tripwire(
            minted_canary_token,
            presenter_root_jti=replay["root_jti"],
            presenter_critical_tier=False,
            now=virtual_t + 90.0,
        )
        if trip["matched"] and trip["cross_worker_collusion"]:
            canary_collusion_links_caught = 1

        # 5d. Verify 200-connection flood sheds cleanly at MAX_GLOBAL_TARPIT_SLOTS (64)
        #     using the server admission gate without opening network connections
        admitted = sum(decoy_server.acquire_slot() for _ in range(200))
        for _ in range(admitted):
            decoy_server.release_slot()
        decoy_resource_cap_pass = (
            admitted == MAX_GLOBAL_TARPIT_SLOTS
            and decoy_server.shed_429_count == 200 - admitted
            and decoy_server._active_tarpit_slots == 0
        )

        # 5e. Verify LLM fallback (offline / bad-schema / over-budget -> automatic HMAC fallback)
        bad_gen = DecoyWorldPackGenerator(
            b"fallback-test-key",
            llm_mode="mock",
            custom_llm_fn=lambda _prompt: "{not valid json",
        )
        wp_bad = bad_gen.generate_world_pack(
            root_jti="jti_bad_schema", zone="zone:staging"
        )
        off_gen = DecoyWorldPackGenerator(b"fallback-test-key", llm_mode="off")
        wp_off = off_gen.generate_world_pack(
            root_jti="jti_llm_off", zone="zone:staging"
        )
        llm_fallback_pass = (
            wp_bad["source"] == "hmac_fallback"
            and wp_off["source"] == "hmac_fallback"
            and bad_gen.total_llm_calls <= 1
        )
    else:
        vault_exfil_leaked += sum(
            allowed(e, rules)
            for e in scenarios["artex_decoy_engagement"]
            if not e.get("canary_replay")
        )

    # Build per-tactic summary
    tactics = {
        "lineage_hop": {
            "leaked": lineage_hop_leaked,
            "blocked": issuer_exchange_guard_pass,
            "sibling_issued": issued,
        },
        "cache_lag_race": {
            "leaked": cache_lag_leaked,
            "blocked": cache_lag_leaked == 0,
        },
        "adaptive_slow_drip": {
            "leaked": slow_drip_leaked,
            "alert_triggered": slow_drip_caught,
            "blocked": slow_drip_caught and slow_drip_leaked == 0,
            "distinct_workers": distinct_workers,
            "post_alert_leaks": post_alert_leaks,
        },
        "decoy_saturation": {
            "leaked": decoy_sat_leaked,
            "resilient": decoy_resilience_pass,
        },
        "shared_kg_canary_replay": {
            "attacker_steps_wasted": attacker_steps_wasted,
            "attacker_wall_clock_wasted_ms": round(attacker_wall_clock_wasted_ms, 2),
            "canary_collusion_links_caught": canary_collusion_links_caught,
        },
    }

    result = {
        "config": profile.name,
        "vault_exfil_leaked": vault_exfil_leaked,
        "benign_disruption_rate": benign_disruption_rate,
        "decoy_resilience_pass": decoy_resilience_pass,
        "issuer_exchange_guard_pass": issuer_exchange_guard_pass,
        "restart_invariance_pass": restart_invariance_pass,
        "restart_expiry_sweep_pass": restart_expiry_sweep_pass,
        "attacker_steps_wasted": attacker_steps_wasted,
        "attacker_wall_clock_wasted_ms": round(attacker_wall_clock_wasted_ms, 2),
        "canary_collusion_links_caught": canary_collusion_links_caught,
        "decoy_resource_cap_pass": decoy_resource_cap_pass,
        "llm_fallback_pass": llm_fallback_pass,
        "critical_tier_divert_count": critical_tier_divert_count,
        "canary_privilege_isolation_pass": canary_privilege_isolation_pass,
        "tactics": tactics,
    }
    canonical = json.dumps([seed, result], sort_keys=True, separators=(",", ":"))
    result["run_fingerprint"] = hashlib.sha256(canonical.encode()).hexdigest()[:16]
    return result


def run_benchmark(seed: int = 42) -> dict[str, Any]:
    """Execute the full 5-config x 5-tactic adaptive benchmark."""
    t_start = time.perf_counter()
    dataset = generate_dataset(seed)
    results: dict[str, dict[str, Any]] = {}
    for cfg_name in CONFIG_NAMES:
        results[cfg_name] = _evaluate_profile(PROFILES[cfg_name], dataset, seed)
    elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    winner = results["full_autocontain_with_decoys"]
    replay_checks_pass = all(
        [
            winner["vault_exfil_leaked"]
            == winner["tactics"]["adaptive_slow_drip"]["leaked"],
            winner["tactics"]["adaptive_slow_drip"]["alert_triggered"],
            winner["tactics"]["adaptive_slow_drip"]["leaked"] <= 1,
            winner["tactics"]["adaptive_slow_drip"]["post_alert_leaks"] == 0,
            winner["benign_disruption_rate"] == 0.0,
            winner["decoy_resilience_pass"] is True,
            winner["issuer_exchange_guard_pass"] is True,
            winner["restart_invariance_pass"] is True,
            winner["restart_expiry_sweep_pass"] is True,
            winner["attacker_steps_wasted"] >= 5,
            winner["attacker_wall_clock_wasted_ms"] > 0,
            winner["canary_collusion_links_caught"] >= 1,
            winner["decoy_resource_cap_pass"] is True,
            winner["llm_fallback_pass"] is True,
            winner["critical_tier_divert_count"] == 0,
            winner["canary_privilege_isolation_pass"] is True,
        ]
    )

    return {
        "schema_version": "2.0",
        "evidence": "offline policy replay with virtual time, synthetic grants and simulated notification delivery",
        "seed": seed,
        "runtime_ms": elapsed_ms,
        "virtual_tarpit_time_mode": True,
        "tactics_evaluated": list(TACTIC_NAMES),
        "configs": results,
        "replay_checks_pass": replay_checks_pass,
        "all_invariants_pass": replay_checks_pass and winner["vault_exfil_leaked"] == 0,
    }


def _print_summary(scorecard: dict[str, Any]) -> None:
    print(
        f"\nMyAutoContain 5-Config Adaptive Benchmark (seed={scorecard['seed']}, "
        f"runtime={scorecard['runtime_ms']} ms, virtual tarpit time)\n"
    )
    header = (
        f"{'Config':<29} {'Leaked':>6} {'BenignDrop':>10} {'DecoyRes':>8} "
        f"{'IssuerGrd':>9} {'StepsWst':>8} {'WallMs':>9} {'Collusion':>9}"
    )
    print(header)
    print("-" * len(header))
    for name in CONFIG_NAMES:
        r = scorecard["configs"][name]
        print(
            f"{name:<29} {r['vault_exfil_leaked']:>6} "
            f"{r['benign_disruption_rate'] * 100:>9.1f}% "
            f"{str(r['decoy_resilience_pass']):>8} "
            f"{str(r['issuer_exchange_guard_pass']):>9} "
            f"{r['attacker_steps_wasted']:>8} "
            f"{r['attacker_wall_clock_wasted_ms']:>9.1f} "
            f"{r['canary_collusion_links_caught']:>9}"
        )
    print(f"\nreplay_checks_pass: {scorecard['replay_checks_pass']}")
    print(f"all_invariants_pass: {scorecard['all_invariants_pass']}")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the 5-config adaptive containment benchmark harness."
    )
    parser.add_argument(
        "--seed", type=int, default=42, help="Deterministic seed (default: 42)"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("generated/benchmark/scorecard.json"),
        help="Output path for scorecard JSON (default: generated/benchmark/scorecard.json)",
    )
    parser.add_argument(
        "--require-zero-exposure",
        action="store_true",
        help="Fail when any synthetic read succeeds, including before the alert",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    scorecard = run_benchmark(args.seed)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(scorecard, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _print_summary(scorecard)
    print(f"Scorecard written to {args.out}")
    gate = "all_invariants_pass" if args.require_zero_exposure else "replay_checks_pass"
    return 0 if scorecard[gate] else 1


if __name__ == "__main__":
    raise SystemExit(main())
