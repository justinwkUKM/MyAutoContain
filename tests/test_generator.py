"""Pure-Python tests for scripts/generate_telemetry.py."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_telemetry as gt  # noqa: E402


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_generator_determinism_and_manifest_hashes(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    assert gt.main(["--seed", "42", "--out-dir", str(out_a)]) == 0
    assert gt.main(["--seed", "42", "--out-dir", str(out_b)]) == 0

    manifest_a = json.loads((out_a / "manifest.json").read_text(encoding="utf-8"))
    manifest_b = json.loads((out_b / "manifest.json").read_text(encoding="utf-8"))
    assert manifest_a == manifest_b
    assert manifest_a["seed"] == 42

    for filename, meta in manifest_a["files"].items():
        data = (out_a / filename).read_bytes()
        assert hashlib.sha256(data).hexdigest() == meta["sha256"]
        assert len(data) == meta["bytes"]
        rows = _read_jsonl(out_a / filename)
        assert len(rows) == meta["rows"]


def test_all_seven_scenarios_and_domain_invariants(tmp_path: Path) -> None:
    out = tmp_path / "gen"
    assert gt.main(["--seed", "42", "--out-dir", str(out)]) == 0

    identities = _read_jsonl(out / "identities.jsonl")
    lineages = _read_jsonl(out / "token_lineages.jsonl")
    events = _read_jsonl(out / "access_events.jsonl")
    deployments = _read_jsonl(out / "deployments.jsonl")
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))

    # All 7 scenarios present and non-empty
    expected_scenarios = {
        "normal_ops",
        "noisy_deploy_retry_storm",
        "artex_burst_pivot",
        "multi_worker_slow_drip",
        "decoy_flood_budget_exhaust",
        "rogue_internal_agent_loop",
        "artex_decoy_engagement",
    }
    assert set(manifest["scenarios"].keys()) == expected_scenarios
    assert all(count > 0 for count in manifest["scenarios"].values())

    # svc-billing is critical_tier=true
    by_id = {row["identity_id"]: row for row in identities}
    assert by_id["spiffe://vela.internal/ns/prod/sa/svc-billing"]["critical_tier"] is True
    assert by_id["spiffe://vela.internal/ns/staging/sa/staging-worker"]["critical_tier"] is False

    # noisy_deploy_retry_storm: 180 reqs, 96 502s, 0 novel edges, matching deploy record
    storm = [e for e in events if e["scenario"] == "noisy_deploy_retry_storm"]
    assert len(storm) == 180
    assert sum(1 for e in storm if e["status_code"] >= 500) == 96
    assert sum(1 for e in storm if e["novel_edge"]) == 0
    assert any(d["scenario"] == "noisy_deploy_retry_storm" for d in deployments)

    # artex_burst_pivot: depth=3 chain on staging-worker
    artex_evts = [e for e in events if e["scenario"] == "artex_burst_pivot"]
    artex_roots = {e["root_jti"] for e in artex_evts}
    assert len(artex_roots) == 1
    artex_root = next(iter(artex_roots))
    chain = [l for l in lineages if l["root_jti"] == artex_root]
    assert {l["depth"] for l in chain} == {1, 2, 3}

    # multi_worker_slow_drip: 50 distinct ephemeral AOF workers targeting customer-export
    drip = [e for e in events if e["scenario"] == "multi_worker_slow_drip"]
    assert len({e["identity_id"] for e in drip}) == 50
    assert all(e["target_resource"] == "/vault/secrets/customer-export" for e in drip)
    # Mixes novel-edge and allowed-scope fan-in
    assert any(e["novel_edge"] for e in drip)
    assert any(not e["novel_edge"] for e in drip)

    # rogue_internal_agent_loop: 40 calls from agent-refund-bot
    rogue = [e for e in events if e["scenario"] == "rogue_internal_agent_loop"]
    assert len(rogue) == 40

    # artex_decoy_engagement: decoy steps + cross-worker canary replay
    eng = [e for e in events if e["scenario"] == "artex_decoy_engagement"]
    replays = [e for e in eng if e.get("canary_replay")]
    assert len(replays) == 1
    assert replays[0]["root_jti"] != replays[0]["origin_root_jti"]
