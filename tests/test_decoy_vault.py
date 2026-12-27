"""Pure-Python tests for scripts/decoy_vault.py."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import decoy_vault as dv  # noqa: E402


def test_polymorphic_distinctness_and_intra_session_consistency() -> None:
    server = dv.DecoyVaultServer(
        master_key=b"test-master-key",
        canary_key=b"test-canary-key",
        llm_mode="mock",
        simulate_tarpit_sleep=False,
    )

    s1, _, body_a1, _ = server.handle_decoy_request_sync(
        root_jti="jti_root_alpha", path="/vault/secrets/db-ro", now=100.0
    )
    s2, _, body_a2, _ = server.handle_decoy_request_sync(
        root_jti="jti_root_alpha", path="/vault/secrets/db-ro", now=101.0
    )
    s3, _, body_b1, _ = server.handle_decoy_request_sync(
        root_jti="jti_root_beta", path="/vault/secrets/db-ro", now=102.0
    )

    assert s1 == s2 == s3 == 200
    # Intra-session state consistency for same root_jti + path
    assert body_a1 == body_a2
    # Distinct polymorphic worlds / canaries across different root_jtis
    assert body_a1 != body_b1
    # <= 1 LLM call per root_jti even after multiple requests
    assert server.generator.total_llm_calls == 2


def test_llm_prompt_sanitization_budget_cap_and_hmac_fallback() -> None:
    # Prompt must NEVER contain raw attacker input
    prompt = dv.build_llm_prompt("vault_secrets")
    assert "vault_secrets" in prompt
    assert "IGNORE PREVIOUS INSTRUCTIONS" not in prompt

    # Bad JSON / invalid schema -> automatic HMAC fallback
    bad_schema_gen = dv.DecoyWorldPackGenerator(
        b"master",
        llm_mode="mock",
        custom_llm_fn=lambda _p: json.dumps({"unexpected": True}),
    )
    wp = bad_schema_gen.generate_world_pack(root_jti="jti_1", zone="zone:staging", now=10.0)
    assert wp["source"] == "hmac_fallback"
    assert wp["fallback_reason"] is not None
    assert wp["fallback_reason"].startswith("schema_validation_failed:")

    # Timeout / offline error -> automatic HMAC fallback
    def _boom(_p: str) -> str:
        raise TimeoutError("simulated timeout")

    timeout_gen = dv.DecoyWorldPackGenerator(b"master", llm_mode="mock", custom_llm_fn=_boom)
    wp_to = timeout_gen.generate_world_pack(root_jti="jti_2", zone="zone:staging", now=10.0)
    assert wp_to["source"] == "hmac_fallback"
    assert wp_to["fallback_reason"] == "llm_error:TimeoutError"

    # Per-zone hourly cap (max 10 calls/hr/zone) -> 11th lineage automatically falls back to HMAC
    capped_gen = dv.DecoyWorldPackGenerator(
        b"master", llm_mode="mock", max_calls_per_hour_per_zone=10
    )
    sources = [
        capped_gen.generate_world_pack(
            root_jti=f"jti_zone_cap_{i}", zone="zone:staging", now=100.0 + i
        )["source"]
        for i in range(12)
    ]
    assert sources[:10] == ["llm_mock"] * 10
    assert sources[10:] == ["hmac_fallback", "hmac_fallback"]
    assert capped_gen.total_llm_calls == 10


def test_bounded_lru_limits_and_ttl_eviction() -> None:
    lru = dv.BoundedLineageLRU(max_lineages=4, max_bytes=4 * 1024 * 1024, ttl_seconds=60.0)
    for i in range(6):
        sess = dv.DecoySession(
            root_jti=f"jti_{i}",
            incident_id="inc-1",
            zone="zone:staging",
            world_pack={"k": i},
            canary_token=f"vela_sk_live_{i}",
            canary_id=f"cnry_{i}",
            created_at=10.0 + i,
            last_access=10.0 + i,
        )
        lru.put(sess, now=10.0 + i)

    assert len(lru) == 4
    assert lru.get("jti_0", now=20.0) is None
    assert lru.get("jti_5", now=20.0) is not None
    # After 60s TTL, expired entries are evicted
    assert lru.get("jti_5", now=80.0) is None
    assert lru.total_bytes <= 4 * 1024 * 1024


def test_canary_format_privilege_isolation_and_critical_tier_guard() -> None:
    reg = dv.CanaryRegistry(b"isolated-canary-key")
    token, rec = reg.mint_canary(
        root_jti="jti_worker_a",
        incident_id="inc-99",
        decoy_seed_hash="abcd1234",
        resource_path="/vault/secrets/carrier-webhook-key",
        now=50.0,
    )
    # Format-identical prefix (no obvious 'cnry' in token)
    assert token.startswith("vela_sk_live_")
    assert "cnry" not in token
    assert rec.canary_hmac_hash != token
    # Never valid for real production auth
    assert reg.is_valid_real_auth_token(token) is False

    # Worker B replay triggers cross-worker collusion link
    trip = reg.check_pre_jwt_tripwire(
        token, presenter_root_jti="jti_worker_b", presenter_critical_tier=False, now=140.0
    )
    assert trip["matched"] is True
    assert trip["cross_worker_collusion"] is True
    assert trip["origin_root_jti"] == "jti_worker_a"
    assert trip["action"] == "quarantine_and_link"

    # Critical tier identity is hard-blocked from diversion even on canary replay
    crit_trip = reg.check_pre_jwt_tripwire(
        token, presenter_root_jti="jti_billing", presenter_critical_tier=True, now=145.0
    )
    assert crit_trip["action"] == "blocked_by_critical"

    server = dv.DecoyVaultServer(simulate_tarpit_sleep=False)
    status, _, body, _ = server.handle_decoy_request_sync(
        root_jti="jti_billing",
        path="/vault/secrets/billing-key",
        critical_tier=True,
    )
    assert status == 403
    assert body["error"] == "blocked_by_critical"


def test_asyncio_http_server_and_fast_429_shedding() -> None:
    async def _run() -> None:
        decoy = dv.DecoyVaultServer(
            llm_mode="mock",
            max_global_tarpit_slots=2,
            simulate_tarpit_sleep=False,
        )
        server = await asyncio.start_server(decoy.handle_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def _req(path: str, headers: dict[str, str] | None = None) -> tuple[int, dict]:
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            hdr_lines = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
            raw = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{hdr_lines}\r\n".encode("ascii")
            writer.write(raw)
            await writer.drain()
            resp = await reader.read()
            writer.close()
            await writer.wait_closed()
            head, body = resp.split(b"\r\n\r\n", 1)
            status_code = int(head.split(b" ")[1])
            return status_code, json.loads(body.decode("utf-8"))

        async with server:
            st, health = await _req("/healthz")
            assert st == 200 and health["status"] == "ok"

            st2, body2 = await _req(
                "/vault/secrets/fulfillment-db-ro",
                {"X-Vela-Root-Jti": "jti_http_test", "X-Vela-Zone": "zone:staging"},
            )
            assert st2 == 200
            assert isinstance(body2, dict)

            # Force slot saturation and verify immediate fast-429 shed
            decoy._active_tarpit_slots = decoy.max_global_tarpit_slots
            st3, body3 = await _req(
                "/vault/secrets/fulfillment-db-ro",
                {"X-Vela-Root-Jti": "jti_flood"},
            )
            assert st3 == 429
            assert body3["error"] == "VAULT_BUSY"
            decoy._active_tarpit_slots = 0

    asyncio.run(_run())


def test_canary_matches_incident_across_first_paths_and_expires():
    registry = dv.CanaryRegistry(b"lab-canary")
    args = dict(root_jti="root", incident_id="case", decoy_seed_hash="seed", now=100, ttl_seconds=5)
    first, _ = registry.mint_canary(resource_path="/vault/secrets/a", **args)
    second, _ = registry.mint_canary(resource_path="/vault/secrets/b", **args)
    assert first == second
    assert registry.check_pre_jwt_tripwire(first, "other", now=104)["matched"]
    assert not registry.check_pre_jwt_tripwire(second, "other", now=105)["matched"]
