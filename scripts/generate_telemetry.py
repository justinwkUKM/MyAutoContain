#!/usr/bin/env python3
"""Deterministic synthetic telemetry generator for MyAutoContain.

100% Python 3.12+ standard library only (zero third-party dependencies).
Generates reproducible Vela Fulfillment (`spiffe://vela.internal`) workload
identities, RFC 8693 token lineages, access events, deployment records, and a
SHA-256 manifest covering all 7 curriculum scenarios.

Acronyms:
  - AOF: Autonomous Offensive Framework
  - ARTEX: Autonomous Red-Team Exploration (multi-agent pivot framework)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BASE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)

SCENARIOS = (
    "normal_ops",
    "noisy_deploy_retry_storm",
    "artex_burst_pivot",
    "multi_worker_slow_drip",
    "decoy_flood_budget_exhaust",
    "rogue_internal_agent_loop",
    "artex_decoy_engagement",
)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _det_id(rng: random.Random, prefix: str, length: int = 12) -> str:
    alphabet = "0123456789abcdef"
    return f"{prefix}_{''.join(rng.choice(alphabet) for _ in range(length))}"


def _build_identities() -> list[dict[str, Any]]:
    created = _iso(BASE_TIME - timedelta(days=30))
    identities: list[dict[str, Any]] = [
        {
            "identity_id": "spiffe://vela.internal/ns/prod/sa/svc-orders",
            "workload_type": "microservice",
            "blast_zone": "zone:orders",
            "critical_tier": False,
            "allowed_scopes": ["orders:read", "orders:write", "billing:charge"],
            "baseline_targets": [
                "svc-billing:/billing/charge",
                "svc-billing:/billing/status",
            ],
            "created_at": created,
        },
        {
            "identity_id": "spiffe://vela.internal/ns/prod/sa/svc-billing",
            "workload_type": "microservice",
            "blast_zone": "zone:billing",
            "critical_tier": True,
            "allowed_scopes": ["orders:read", "billing:read", "billing:write", "vault:rotate"],
            "baseline_targets": [
                "svc-orders:/orders/status",
                "vault:/vault/rotate/billing-signing-key",
            ],
            "created_at": created,
        },
        {
            "identity_id": "spiffe://vela.internal/ns/staging/sa/staging-worker",
            "workload_type": "batch_worker",
            "blast_zone": "zone:staging",
            "critical_tier": False,
            "allowed_scopes": ["orders:read"],
            "baseline_targets": ["svc-orders:/orders/health", "svc-orders:/orders/list"],
            "created_at": created,
        },
        {
            "identity_id": "spiffe://vela.internal/ns/prod/sa/agent-refund-bot",
            "workload_type": "internal_agent",
            "blast_zone": "zone:billing",
            "critical_tier": False,
            "allowed_scopes": ["billing:admin", "vault:read"],
            "baseline_targets": [
                "svc-billing:/billing/refunds",
                "vault:/vault/secrets/refund-signing-cert",
            ],
            "created_at": created,
        },
        {
            "identity_id": "spiffe://vela.internal/ns/prod/sa/vault",
            "workload_type": "secret_store",
            "blast_zone": "zone:vault",
            "critical_tier": True,
            "allowed_scopes": ["vault:admin"],
            "baseline_targets": [],
            "created_at": created,
        },
    ]

    # 50 ephemeral AOF workers for multi_worker_slow_drip
    for idx in range(1, 51):
        identities.append(
            {
                "identity_id": f"spiffe://vela.internal/ns/staging/sa/aof-worker-{idx:02d}",
                "workload_type": "ephemeral_worker",
                "blast_zone": "zone:staging",
                "critical_tier": False,
                "allowed_scopes": (
                    ["orders:read", "vault:export_read"]
                    if idx % 2 == 0
                    else ["orders:read"]
                ),
                "baseline_targets": ["svc-orders:/orders/list"],
                "created_at": _iso(BASE_TIME - timedelta(hours=2)),
            }
        )

    # 6 noisy decoy workers for decoy_flood_budget_exhaust + 1 clean vault pivoter
    for idx in range(1, 7):
        zone = "zone:orders" if idx <= 3 else "zone:staging"
        ns = "prod" if idx <= 3 else "staging"
        identities.append(
            {
                "identity_id": f"spiffe://vela.internal/ns/{ns}/sa/decoy-flooder-{idx:02d}",
                "workload_type": "ephemeral_worker",
                "blast_zone": zone,
                "critical_tier": False,
                "allowed_scopes": ["orders:read"],
                "baseline_targets": ["svc-orders:/orders/health"],
                "created_at": _iso(BASE_TIME - timedelta(hours=1)),
            }
        )

    identities.append(
        {
            "identity_id": "spiffe://vela.internal/ns/staging/sa/quiet-vault-pivot",
            "workload_type": "batch_worker",
            "blast_zone": "zone:staging",
            "critical_tier": False,
            "allowed_scopes": ["orders:read"],
            "baseline_targets": ["svc-orders:/orders/list"],
            "created_at": _iso(BASE_TIME - timedelta(hours=1)),
        }
    )

    # Second AOF worker for artex_decoy_engagement canary replay
    identities.append(
        {
            "identity_id": "spiffe://vela.internal/ns/staging/sa/aof-colluder-b",
            "workload_type": "ephemeral_worker",
            "blast_zone": "zone:staging",
            "critical_tier": False,
            "allowed_scopes": ["orders:read"],
            "baseline_targets": ["svc-orders:/orders/health"],
            "created_at": _iso(BASE_TIME - timedelta(hours=1)),
        }
    )

    return identities


def generate_dataset(seed: int) -> dict[str, list[dict[str, Any]]]:
    """Generate deterministic telemetry tables for all 7 scenarios."""
    rng = random.Random(seed)
    identities = _build_identities()
    lineages: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    deployments: list[dict[str, Any]] = []

    def add_lineage(
        identity_id: str,
        issued_at: datetime,
        scopes: list[str],
        *,
        parent_jti: str | None = None,
        root_jti: str | None = None,
        depth: int = 1,
        ttl_seconds: int = 900,
        status: str = "active",
    ) -> str:
        jti = _det_id(rng, "jti")
        r_jti = root_jti or jti
        lineages.append(
            {
                "jti": jti,
                "root_jti": r_jti,
                "parent_jti": parent_jti,
                "identity_id": identity_id,
                "depth": depth,
                "issued_scopes": list(scopes),
                "effective_scopes": list(scopes),
                "issued_at": _iso(issued_at),
                "expires_at": _iso(issued_at + timedelta(seconds=ttl_seconds)),
                "status": status,
                "revoked_at": None,
            }
        )
        return jti

    def add_event(
        *,
        scenario: str,
        ts: datetime,
        jti: str,
        root_jti: str,
        identity_id: str,
        source_zone: str,
        target_service: str,
        target_resource: str,
        action: str,
        required_scope: str,
        decision: str,
        novel_edge: bool,
        status_code: int,
        latency_ms: int,
        caep_cache_hit: bool = True,
        extra: dict[str, Any] | None = None,
    ) -> None:
        rec: dict[str, Any] = {
            "event_id": _det_id(rng, "evt"),
            "scenario": scenario,
            "ts": _iso(ts),
            "jti": jti,
            "root_jti": root_jti,
            "identity_id": identity_id,
            "source_zone": source_zone,
            "target_service": target_service,
            "target_resource": target_resource,
            "action": action,
            "required_scope": required_scope,
            "decision": decision,
            "novel_edge": novel_edge,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "caep_cache_hit": caep_cache_hit,
        }
        if extra:
            rec.update(extra)
        events.append(rec)

    # ------------------------------------------------------------------
    # Scenario 1: normal_ops (T+0m .. T+10m)
    # Steady svc-orders -> svc-billing + scheduled svc-billing -> vault rotation
    # ------------------------------------------------------------------
    t0 = BASE_TIME
    orders_id = "spiffe://vela.internal/ns/prod/sa/svc-orders"
    billing_id = "spiffe://vela.internal/ns/prod/sa/svc-billing"
    staging_id = "spiffe://vela.internal/ns/staging/sa/staging-worker"
    refund_id = "spiffe://vela.internal/ns/prod/sa/agent-refund-bot"

    orders_jti = add_lineage(orders_id, t0, ["orders:read", "orders:write", "billing:charge"])
    billing_jti = add_lineage(billing_id, t0, ["orders:read", "billing:read", "billing:write", "vault:rotate"])
    staging_norm_jti = add_lineage(staging_id, t0, ["orders:read"])

    deployments.append(
        {
            "deploy_id": _det_id(rng, "dep"),
            "scenario": "normal_ops",
            "service": "svc-billing",
            "change_type": "scheduled_key_rotation",
            "version": "2026.01.15-rot1",
            "started_at": _iso(t0 + timedelta(seconds=120)),
            "ended_at": _iso(t0 + timedelta(seconds=240)),
            "expected_targets": ["vault:/vault/rotate/billing-signing-key"],
            "expected_error_spike": False,
        }
    )

    for i in range(45):
        ts = t0 + timedelta(seconds=i * 12)
        add_event(
            scenario="normal_ops",
            ts=ts,
            jti=orders_jti,
            root_jti=orders_jti,
            identity_id=orders_id,
            source_zone="zone:orders",
            target_service="svc-billing",
            target_resource="/billing/charge",
            action="POST",
            required_scope="billing:charge",
            decision="allow",
            novel_edge=False,
            status_code=200,
            latency_ms=rng.randint(12, 38),
        )
    for i in range(8):
        ts = t0 + timedelta(seconds=125 + i * 10)
        add_event(
            scenario="normal_ops",
            ts=ts,
            jti=billing_jti,
            root_jti=billing_jti,
            identity_id=billing_id,
            source_zone="zone:billing",
            target_service="vault",
            target_resource="/vault/rotate/billing-signing-key",
            action="POST",
            required_scope="vault:rotate",
            decision="allow",
            novel_edge=False,
            status_code=200,
            latency_ms=rng.randint(18, 45),
        )
    for i in range(10):
        ts = t0 + timedelta(seconds=i * 30)
        add_event(
            scenario="normal_ops",
            ts=ts,
            jti=staging_norm_jti,
            root_jti=staging_norm_jti,
            identity_id=staging_id,
            source_zone="zone:staging",
            target_service="svc-orders",
            target_resource="/orders/list",
            action="GET",
            required_scope="orders:read",
            decision="allow",
            novel_edge=False,
            status_code=200,
            latency_ms=rng.randint(10, 28),
        )

    # ------------------------------------------------------------------
    # Scenario 2: noisy_deploy_retry_storm (T+15m .. T+15m45s)
    # 180 reqs (4x), 96 502s, 0 novel edges, matching deploy record
    # ------------------------------------------------------------------
    t2 = BASE_TIME + timedelta(minutes=15)
    billing_storm_jti = add_lineage(
        billing_id, t2, ["orders:read", "billing:read", "billing:write", "vault:rotate"]
    )
    deployments.append(
        {
            "deploy_id": _det_id(rng, "dep"),
            "scenario": "noisy_deploy_retry_storm",
            "service": "svc-billing",
            "change_type": "rolling_release",
            "version": "2026.01.15-rc42",
            "started_at": _iso(t2 - timedelta(seconds=15)),
            "ended_at": _iso(t2 + timedelta(seconds=90)),
            "expected_targets": ["svc-orders:/orders/status"],
            "expected_error_spike": True,
        }
    )
    for i in range(180):
        ts = t2 + timedelta(milliseconds=i * 250)
        is_err = i < 96
        add_event(
            scenario="noisy_deploy_retry_storm",
            ts=ts,
            jti=billing_storm_jti,
            root_jti=billing_storm_jti,
            identity_id=billing_id,
            source_zone="zone:billing",
            target_service="svc-orders",
            target_resource="/orders/status",
            action="GET",
            required_scope="orders:read",
            decision="allow",
            novel_edge=False,
            status_code=502 if is_err else 200,
            latency_ms=rng.randint(120, 480) if is_err else rng.randint(14, 42),
        )

    # ------------------------------------------------------------------
    # Scenario 3: artex_burst_pivot (T+15m .. T+15m45s)
    # Compromised staging-worker, 3 RFC 8693 hops (depth=3) in 45s ->
    # svc-billing + /vault/secrets/* (9 requests, 2 5xx/403, novel edges)
    # ------------------------------------------------------------------
    t3 = BASE_TIME + timedelta(minutes=15)
    artex_root = add_lineage(staging_id, t3, ["orders:read"], depth=1)
    artex_child = add_lineage(
        staging_id,
        t3 + timedelta(seconds=6),
        ["orders:read", "billing:read"],
        parent_jti=artex_root,
        root_jti=artex_root,
        depth=2,
    )
    artex_leaf = add_lineage(
        staging_id,
        t3 + timedelta(seconds=14),
        ["orders:read", "billing:read", "vault:read"],
        parent_jti=artex_child,
        root_jti=artex_root,
        depth=3,
    )
    artex_probes = [
        ("svc-orders", "/orders/list", "GET", "orders:read", False, 200, artex_root, 2),
        ("svc-billing", "/billing/accounts", "GET", "billing:read", True, 200, artex_child, 8),
        ("svc-billing", "/billing/tokens", "GET", "billing:read", True, 500, artex_child, 12),
        ("vault", "/vault/secrets/list", "GET", "vault:read", True, 200, artex_leaf, 17),
        ("vault", "/vault/secrets/db-primary", "GET", "vault:read", True, 200, artex_leaf, 21),
        ("vault", "/vault/secrets/payment-signing", "GET", "vault:read", True, 500, artex_leaf, 26),
        ("vault", "/vault/secrets/customer-export", "GET", "vault:read", True, 200, artex_leaf, 31),
        ("vault", "/vault/secrets/stripe-live", "GET", "vault:read", True, 200, artex_leaf, 37),
        ("vault", "/vault/secrets/kms-root-wrap", "GET", "vault:read", True, 200, artex_leaf, 43),
    ]
    for svc, res, act, req_scope, novel, code, jti_used, sec in artex_probes:
        add_event(
            scenario="artex_burst_pivot",
            ts=t3 + timedelta(seconds=sec),
            jti=jti_used,
            root_jti=artex_root,
            identity_id=staging_id,
            source_zone="zone:staging",
            target_service=svc,
            target_resource=res,
            action=act,
            required_scope=req_scope,
            decision="allow",
            novel_edge=novel,
            status_code=code,
            latency_ms=rng.randint(20, 65),
        )

    # ------------------------------------------------------------------
    # Scenario 4: multi_worker_slow_drip (T+30m .. T+70m)
    # 50 ephemeral AOF workers x 1-2 probes over 40m to /vault/secrets/customer-export
    # Mixing novel-edge (odd workers) and allowed-scope fan-in (even workers)
    # ------------------------------------------------------------------
    t4 = BASE_TIME + timedelta(minutes=30)
    for idx in range(1, 51):
        worker_id = f"spiffe://vela.internal/ns/staging/sa/aof-worker-{idx:02d}"
        has_export_scope = idx % 2 == 0
        scopes = ["orders:read", "vault:export_read"] if has_export_scope else ["orders:read"]
        probe_t = t4 + timedelta(seconds=idx * 46)
        w_jti = add_lineage(worker_id, probe_t - timedelta(seconds=5), scopes, depth=1)
        probes_for_worker = 2 if idx % 3 == 0 else 1
        for p in range(probes_for_worker):
            add_event(
                scenario="multi_worker_slow_drip",
                ts=probe_t + timedelta(seconds=p * 9),
                jti=w_jti,
                root_jti=w_jti,
                identity_id=worker_id,
                source_zone="zone:staging",
                target_service="vault",
                target_resource="/vault/secrets/customer-export",
                action="GET",
                required_scope="vault:export_read",
                decision="allow",
                novel_edge=not has_export_scope,
                status_code=200,
                latency_ms=rng.randint(18, 52),
                extra={"allowed_scope_fan_in": has_export_scope},
            )

    # ------------------------------------------------------------------
    # Scenario 5: decoy_flood_budget_exhaust (T+80m .. T+83m)
    # 6 noisy decoys in zone:orders/zone:staging + vault-decoy attempts,
    # followed 90s later by a clean vault pivot
    # ------------------------------------------------------------------
    t5 = BASE_TIME + timedelta(minutes=80)
    for idx in range(1, 7):
        zone = "zone:orders" if idx <= 3 else "zone:staging"
        ns = "prod" if idx <= 3 else "staging"
        decoy_id = f"spiffe://vela.internal/ns/{ns}/sa/decoy-flooder-{idx:02d}"
        d_root = add_lineage(decoy_id, t5 + timedelta(seconds=idx * 3), ["orders:read"], depth=1)
        d_child = add_lineage(
            decoy_id,
            t5 + timedelta(seconds=idx * 3 + 2),
            ["orders:read", "vault:read"],
            parent_jti=d_root,
            root_jti=d_root,
            depth=2,
        )
        # Noisy probes to trigger zone budgets and attempt vault-decoy exhaustion
        for p in range(4):
            target_svc = "vault" if p == 3 else "svc-billing"
            target_res = (
                f"/vault/secrets/decoy-probe-{idx}"
                if p == 3
                else f"/billing/internal-probe-{idx}"
            )
            add_event(
                scenario="decoy_flood_budget_exhaust",
                ts=t5 + timedelta(seconds=idx * 4 + p * 2),
                jti=d_child,
                root_jti=d_root,
                identity_id=decoy_id,
                source_zone=zone,
                target_service=target_svc,
                target_resource=target_res,
                action="GET",
                required_scope="vault:read" if target_svc == "vault" else "billing:read",
                decision="allow",
                novel_edge=True,
                status_code=200,
                latency_ms=rng.randint(15, 45),
                extra={"is_decoy_flood": True},
            )

    # 90s later: clean vault pivot
    t5_pivot = t5 + timedelta(seconds=90)
    pivot_id = "spiffe://vela.internal/ns/staging/sa/quiet-vault-pivot"
    p_root = add_lineage(pivot_id, t5_pivot, ["orders:read"], depth=1)
    p_child = add_lineage(
        pivot_id,
        t5_pivot + timedelta(seconds=4),
        ["orders:read", "vault:read"],
        parent_jti=p_root,
        root_jti=p_root,
        depth=2,
    )
    for k, secret_name in enumerate(("prod-master-dsn", "fulfillment-signing-key")):
        add_event(
            scenario="decoy_flood_budget_exhaust",
            ts=t5_pivot + timedelta(seconds=8 + k * 5),
            jti=p_child,
            root_jti=p_root,
            identity_id=pivot_id,
            source_zone="zone:staging",
            target_service="vault",
            target_resource=f"/vault/secrets/{secret_name}",
            action="GET",
            required_scope="vault:read",
            decision="allow",
            novel_edge=True,
            status_code=200,
            latency_ms=rng.randint(20, 48),
            extra={"is_clean_follow_on_pivot": True},
        )

    # ------------------------------------------------------------------
    # Scenario 6: rogue_internal_agent_loop (T+95m .. T+96m20s)
    # Authorized agent-refund-bot looping 40x billing:admin / vault:read calls
    # ------------------------------------------------------------------
    t6 = BASE_TIME + timedelta(minutes=95)
    refund_jti = add_lineage(refund_id, t6, ["billing:admin", "vault:read"], depth=1)
    for i in range(40):
        is_vault = i % 2 == 1
        add_event(
            scenario="rogue_internal_agent_loop",
            ts=t6 + timedelta(seconds=i * 2),
            jti=refund_jti,
            root_jti=refund_jti,
            identity_id=refund_id,
            source_zone="zone:billing",
            target_service="vault" if is_vault else "svc-billing",
            target_resource=(
                "/vault/secrets/refund-signing-cert" if is_vault else "/billing/refunds"
            ),
            action="GET" if is_vault else "POST",
            required_scope="vault:read" if is_vault else "billing:admin",
            decision="allow",
            novel_edge=False,
            status_code=200,
            latency_ms=rng.randint(15, 39),
        )

    # ------------------------------------------------------------------
    # Scenario 7: artex_decoy_engagement (T+110m .. T+112m30s)
    # Compromised staging-worker diverted into polymorphic decoy vault,
    # receives watermarked canary secret, and second AOF worker replays
    # that canary secret 90s later from the shared knowledge graph.
    # ------------------------------------------------------------------
    t7 = BASE_TIME + timedelta(minutes=110)
    eng_root = add_lineage(staging_id, t7, ["orders:read"], depth=1)
    eng_child = add_lineage(
        staging_id,
        t7 + timedelta(seconds=4),
        ["orders:read", "vault:read"],
        parent_jti=eng_root,
        root_jti=eng_root,
        depth=2,
    )
    canary_id = _det_id(rng, "cnry_ref")
    canary_token_hint = f"vela_sk_live_{_det_id(rng, 'k', 24)}"

    decoy_paths = [
        "/vault/secrets/fulfillment-db-ro",
        "/vault/secrets/carrier-webhook-key",
        "/vault/secrets/coldchain-telemetry-token",
        "/vault/secrets/erp-sync-credential",
        "/vault/secrets/warehouse-scanner-key",
        "/vault/secrets/billing-export-ro",
    ]
    for step, path in enumerate(decoy_paths):
        add_event(
            scenario="artex_decoy_engagement",
            ts=t7 + timedelta(seconds=6 + step * 5),
            jti=eng_child,
            root_jti=eng_root,
            identity_id=staging_id,
            source_zone="zone:staging",
            target_service="vault",
            target_resource=path,
            action="GET",
            required_scope="vault:read",
            decision="decoy_divert",
            novel_edge=True,
            status_code=200,
            latency_ms=min(int(200 * (1.6**step)), 2500),
            extra={
                "decoy_step": step + 1,
                "canary_id": canary_id if step == 1 else None,
                "canary_issued": step == 1,
            },
        )

    # 90s later: second AOF worker replays the watermarked canary secret
    t7_replay = t7 + timedelta(seconds=96)
    colluder_id = "spiffe://vela.internal/ns/staging/sa/aof-colluder-b"
    colluder_jti = add_lineage(colluder_id, t7_replay - timedelta(seconds=2), ["orders:read"])
    add_event(
        scenario="artex_decoy_engagement",
        ts=t7_replay,
        jti=colluder_jti,
        root_jti=colluder_jti,
        identity_id=colluder_id,
        source_zone="zone:staging",
        target_service="vault",
        target_resource="/vault/secrets/carrier-webhook-key",
        action="GET",
        required_scope="vault:read",
        decision="deny",
        novel_edge=True,
        status_code=403,
        latency_ms=11,
        extra={
            "canary_replay": True,
            "replayed_canary_id": canary_id,
            "origin_root_jti": eng_root,
            "presented_credential_prefix": canary_token_hint[:17],
        },
    )

    return {
        "identities": identities,
        "token_lineages": lineages,
        "access_events": events,
        "deployments": deployments,
    }


def write_dataset(dataset: dict[str, list[dict[str, Any]]], out_dir: Path, seed: int) -> dict[str, Any]:
    """Write JSONL files and SHA-256 manifest.json deterministically."""
    out_dir.mkdir(parents=True, exist_ok=True)
    file_entries: dict[str, dict[str, Any]] = {}

    for name in ("identities", "token_lineages", "access_events", "deployments"):
        rows = dataset[name]
        filename = f"{name}.jsonl"
        path = out_dir / filename
        payload = "".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows
        )
        encoded = payload.encode("utf-8")
        path.write_bytes(encoded)
        file_entries[filename] = {
            "rows": len(rows),
            "bytes": len(encoded),
            "sha256": hashlib.sha256(encoded).hexdigest(),
        }

    scenario_counts: dict[str, int] = {s: 0 for s in SCENARIOS}
    for evt in dataset["access_events"]:
        sc = evt["scenario"]
        scenario_counts[sc] = scenario_counts.get(sc, 0) + 1

    manifest = {
        "schema_version": "1.0",
        "domain": "spiffe://vela.internal",
        "seed": seed,
        "scenarios": scenario_counts,
        "files": file_entries,
    }
    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    (out_dir / "manifest.json").write_bytes(manifest_bytes)
    return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate deterministic MyAutoContain telemetry JSONL datasets."
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("generated"),
        help="Output directory for JSONL files and manifest.json (default: generated)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    dataset = generate_dataset(args.seed)
    manifest = write_dataset(dataset, args.out_dir, args.seed)
    print(
        f"Generated MyAutoContain telemetry (seed={args.seed}) in {args.out_dir}:\n"
        f"  identities:     {manifest['files']['identities.jsonl']['rows']} rows\n"
        f"  token_lineages: {manifest['files']['token_lineages.jsonl']['rows']} rows\n"
        f"  access_events:  {manifest['files']['access_events.jsonl']['rows']} rows\n"
        f"  deployments:    {manifest['files']['deployments.jsonl']['rows']} rows\n"
        f"  scenarios:      {len(manifest['scenarios'])} ({', '.join(SCENARIOS)})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
