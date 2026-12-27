"""Vela Fulfillment Policy Enforcement Point (PEP) Gateway.

Implements:
- Cold-start invariant on `/readyz`: returns 503 if initial snapshot cannot be
  loaded from PostgreSQL; once warm, serves from last-known-good snapshot of
  BOTH `baseline_targets` and active revocations during DB outages.
- Dual CAEP sync modes via `CAEP_MODE=listen|poll`:
  - `listen` (9A local Compose): PostgreSQL `LISTEN caep_revocations` push.
  - `poll` (9B Cloud Run): `<=2s` TTL request-path snapshot refresh.
- Pre-JWT canary tripwire (`X-Vela-Secret` and `Authorization: Bearer vela_sk_live_*`)
  evaluated *before* JWT signature rejection.
- Explicit 4-Row Fail-Mode Matrix during DB outage (`vault`, `svc-billing`,
  `svc-orders`; `token-issuer` enforces Row 1 itself).
- `CONTAIN_KILL_SWITCH=1` pauses new control-plane actions only.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import ssl
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp
import psycopg
from aiohttp import web
from cryptography.hazmat.primitives import serialization
from policy import authorize, decide_scope
from runtime import CLOUD, connect
from tokens import verify

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
REPLICA_ID = os.environ.get("REPLICA_ID", "pep-1")
logger = logging.getLogger(f"pep.{REPLICA_ID}")

PORT = int(os.environ.get("PORT", "8080"))
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://pep_reader:pep_reader_local_dev@postgres:5432/myautocontain",
)
CAEP_MODE = os.environ.get("CAEP_MODE", "listen").strip().lower()
CAEP_POLL_TTL_SECONDS = float(os.environ.get("CAEP_POLL_TTL_SECONDS", "2.0"))
JWT_PUBLIC_KEY_PATH = os.environ.get("JWT_PUBLIC_KEY_PATH", "/certs/jwt_es256.pub")
TLS_CERT = os.environ.get("TLS_CERT", "")
TLS_KEY = os.environ.get("TLS_KEY", "")
TLS_CA = os.environ.get("TLS_CA", "")
DECOY_CANARY_KEY = os.environ.get(
    "DECOY_CANARY_KEY", "vela-local-decoy-canary-key"
).encode("utf-8")

UPSTREAMS: dict[str, str] = {
    "svc-orders": os.environ.get("UPSTREAM_SVC_ORDERS", "https://svc-orders:8080"),
    "svc-billing": os.environ.get("UPSTREAM_SVC_BILLING", "https://svc-billing:8080"),
    "vault": os.environ.get("UPSTREAM_VAULT", "https://vault:8080"),
    "decoy-vault": os.environ.get("UPSTREAM_DECOY_VAULT", "http://decoy-vault:8080"),
}


def kill_switch_enabled() -> bool:
    return os.environ.get("CONTAIN_KILL_SWITCH", "0").strip().lower() in {
        "1",
        "true",
        "yes",
    }


PUBLIC_KEY = serialization.load_pem_public_key(
    (
        os.environ["JWT_PUBLIC_PEM"].encode()
        if os.getenv("JWT_PUBLIC_PEM")
        else Path(JWT_PUBLIC_KEY_PATH).read_bytes()
    )
)
_refresh_lock = asyncio.Lock()


@dataclass
class PolicySnapshot:
    """Last-known-good in-memory snapshot for outage continuity & fast PEP checks."""

    loaded: bool = False
    db_healthy: bool = False
    last_refresh_ts: float = 0.0
    baseline_targets: dict[str, set[str]] = field(default_factory=dict)
    critical_identities: set[str] = field(default_factory=set)
    revoked_root_jtis: set[str] = field(default_factory=set)
    degraded_effective_scopes: dict[str, set[str]] = field(default_factory=dict)
    decoy_divert_root_jtis: dict[str, str] = field(default_factory=dict)
    killed_identities: set[str] = field(default_factory=set)
    zones: dict[str, str] = field(default_factory=dict)
    grants: dict[str, set[str]] = field(default_factory=dict)
    active_canary_hashes: dict[str, str] = field(
        default_factory=dict
    )  # hmac_hash -> root_jti


SNAPSHOT = PolicySnapshot()


def _refresh_snapshot_sync() -> PolicySnapshot:
    """Load identities, active revocations/degradations, and decoy canaries from PG."""
    with connect(DATABASE_URL, connect_timeout=2) as conn:
        with conn.cursor() as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            cur.execute(
                "SELECT identity_id, critical_tier, baseline_targets, blast_zone, allowed_scopes FROM identities"
            )
            zones = {}
            grants = {}
            baselines: dict[str, set[str]] = {}
            criticals: set[str] = set()
            for ident_id, crit, targets, zone, scopes in cur.fetchall():
                zones[ident_id] = zone
                grants[ident_id] = set(scopes)
                baselines[ident_id] = set(targets or [])
                if crit:
                    criticals.add(ident_id)

            cur.execute(
                """
                SELECT root_jti, status, effective_scopes, jti
                FROM token_lineages
                WHERE status IN ('degraded', 'quarantined', 'revoked')
                """
            )
            revoked: set[str] = set()
            degraded: dict[str, set[str]] = {}
            for root_jti, status, eff_scopes, jti in cur.fetchall():
                if status in {"quarantined", "revoked"}:
                    revoked.add(root_jti)
                elif status == "degraded":
                    degraded[jti] = set(eff_scopes or [])

            cur.execute(
                """
                SELECT target_id, rung, mode, incident_id, target_type
                FROM containment_actions
                WHERE status IN ('active', 'human_approved') AND expires_at > now()
                ORDER BY created_at, action_id
                """
            )
            diverts = {}
            kills = set()
            enforced = set()
            for target_id, rung, mode, incident, typ in cur.fetchall():
                if typ == "identity" and rung == "4_hard_kill":
                    kills.add(target_id)
                elif typ == "lineage" and rung in {
                    "3_quarantine_lineage",
                    "4_hard_kill",
                }:
                    revoked.add(target_id)
                    if mode == "decoy_divert" and rung == "3_quarantine_lineage":
                        diverts[target_id] = incident
                    else:
                        enforced.add(target_id)
            for root in enforced:
                diverts.pop(root, None)

            cur.execute(
                """
                SELECT canary_hmac_hash, root_jti
                FROM decoy_canaries
                WHERE status IN ('active', 'replayed')
                  AND expires_at > now()
                """
            )
            canaries = {row[0]: row[1] for row in cur.fetchall()}

    return PolicySnapshot(
        loaded=True,
        db_healthy=True,
        last_refresh_ts=time.monotonic(),
        baseline_targets=baselines,
        critical_identities=criticals,
        revoked_root_jtis=revoked,
        degraded_effective_scopes=degraded,
        decoy_divert_root_jtis=diverts,
        active_canary_hashes=canaries,
        killed_identities=kills,
        zones=zones,
        grants=grants,
    )


async def refresh_snapshot(force=True) -> bool:
    global SNAPSHOT
    async with _refresh_lock:
        if (
            not force
            and time.monotonic() - SNAPSHOT.last_refresh_ts < CAEP_POLL_TTL_SECONDS
        ):
            return SNAPSHOT.db_healthy
        try:
            SNAPSHOT = await asyncio.to_thread(_refresh_snapshot_sync)
            return True
        except Exception as exc:
            SNAPSHOT.db_healthy = False
            logger.warning("Snapshot unavailable: %s", exc)
            return False


def _record_access_event_sync(event: dict[str, Any]) -> None:
    try:
        with connect(DATABASE_URL, connect_timeout=1) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO access_events (
                        event_id, jti, root_jti, identity_id, source_zone,
                        target_service, target_resource, action, required_scope,
                        decision, novel_edge, status_code, latency_ms, caep_cache_hit
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        event["event_id"],
                        event.get("jti"),
                        event["root_jti"],
                        event["identity_id"],
                        event["source_zone"],
                        event["target_service"],
                        event["target_resource"],
                        event["action"],
                        event.get("required_scope"),
                        event["decision"],
                        event["novel_edge"],
                        event["status_code"],
                        event["latency_ms"],
                        event["caep_cache_hit"],
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.warning("Access event write failed: %s", exc)


def _log_canary_audit_sync(
    canary_hash: str, source_root_jti: str, replayed_by: str
) -> None:
    try:
        with connect(DATABASE_URL, connect_timeout=2) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        f"pep:{REPLICA_ID}",
                        "canary_replay_detected",
                        source_root_jti,
                        json.dumps(
                            {
                                "canary_hmac_hash": canary_hash,
                                "source_root_jti": source_root_jti,
                                "replayed_by_root_jti": replayed_by,
                            }
                        ),
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.warning("Failed to record canary_replay_detected audit entry: %s", exc)


def _extract_candidate_canary(request: web.Request) -> str | None:
    x_secret = request.headers.get("X-Vela-Secret", "").strip()
    if x_secret.startswith("vela_sk_live_"):
        return x_secret
    auth = request.headers.get("Authorization", "").strip()
    if auth.startswith("Bearer vela_sk_live_"):
        return auth.removeprefix("Bearer ").strip()
    return None


async def _check_pre_jwt_canary(request: web.Request) -> web.Response | None:
    """Pre-JWT canary tripwire evaluated BEFORE JWT signature rejection."""
    candidate = _extract_candidate_canary(request)
    if not candidate:
        return None
    candidate_hmac = hmac.new(
        DECOY_CANARY_KEY,
        candidate.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    source_root_jti = SNAPSHOT.active_canary_hashes.get(candidate_hmac)
    if not source_root_jti:
        return None

    replayed_by = "unknown_worker"
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        try:
            replayed_by = verify(auth[7:], PUBLIC_KEY)["root_jti"]
        except ValueError:
            pass
    logger.warning(
        "CANARY TRIPWIRE: source_root_jti=%s replayed_by=%s",
        source_root_jti,
        replayed_by,
    )
    await asyncio.to_thread(
        _log_canary_audit_sync, candidate_hmac, source_root_jti, replayed_by
    )
    return web.json_response(
        {
            "error": "invalid_credential",
            "tripwire": "canary_collusion_logged",
        },
        status=403,
    )


def _evaluate_fail_mode(
    service: str,
    method: str,
    novel_edge: bool,
    identity_id: str,
) -> tuple[bool, str]:
    """Apply the 4-Row Fail-Mode Matrix when DB is unreachable (>30s outage).

    Returns (allow, decision_label).
    """
    is_write_or_admin = method.upper() not in {"GET", "HEAD", "OPTIONS"}

    if service == "vault":
        # Row 2: vault — fail-closed on write, admin, and novel edges
        if is_write_or_admin or novel_edge:
            return False, "outage_fail_closed_vault"
        return True, "outage_allow_vault_baseline_read"

    if service == "svc-billing" or identity_id in SNAPSHOT.critical_identities:
        # Row 3: svc-billing (critical_tier=true) — fail-degraded:
        # baseline allowlisted edges for valid unexpired SVIDs only; block novel edges.
        if novel_edge:
            return False, "outage_fail_degraded_block_novel"
        return True, "outage_fail_degraded_allow_baseline"

    # Row 4: svc-orders (standard) — fail-closed on novel edges; fail-open on baseline reads
    if novel_edge:
        return False, "outage_fail_closed_novel"
    if not is_write_or_admin:
        return True, "outage_fail_open_baseline_read"
    return False, "outage_fail_closed_standard_write"


async def healthz(_request: web.Request) -> web.Response:
    return web.json_response(
        {
            "status": "ok",
            "replica": REPLICA_ID,
            "caep_mode": CAEP_MODE,
            "kill_switch": kill_switch_enabled(),
        }
    )


async def readyz(_request: web.Request) -> web.Response:
    # Cold-start invariant: fail /readyz (503) if initial DB snapshot never loaded.
    if not SNAPSHOT.loaded:
        ok = await refresh_snapshot()
        if not ok:
            return web.json_response(
                {"status": "unready", "reason": "cold_start_db_unreachable"},
                status=503,
            )
    return web.json_response(
        {
            "status": "ready",
            "replica": REPLICA_ID,
            "db_healthy": SNAPSHOT.db_healthy,
            "revoked_count": len(SNAPSHOT.revoked_root_jtis),
        }
    )


async def proxy_handler(request: web.Request) -> web.Response:
    start_ts = time.monotonic()
    service = request.match_info["service"]
    tail = request.match_info.get("tail", "")
    target_resource = f"{service}:/{tail}"

    if any(segment in {".", ".."} for segment in tail.split("/")) or any(
        c in tail for c in "?#\\"
    ):
        raise web.HTTPBadRequest()
    if service not in UPSTREAMS or service == "decoy-vault":
        return web.json_response({"error": "unknown_upstream_service"}, status=404)

    # In poll mode (Cloud Run 9B), refresh snapshot if TTL exceeded (<=2s)
    # Also bound staleness after a missed NOTIFY or a silent partition.
    if time.monotonic() - SNAPSHOT.last_refresh_ts >= CAEP_POLL_TTL_SECONDS:
        await refresh_snapshot(force=False)

    # 1. Pre-JWT Canary Tripwire (checked BEFORE JWT signature validation)
    canary_resp = await _check_pre_jwt_canary(request)
    if canary_resp is not None:
        return canary_resp

    # 2. Verify ES256 JWT-SVID
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return web.json_response({"error": "missing_bearer_svid"}, status=401)
    token = auth_header.removeprefix("Bearer ").strip()
    try:
        claims = verify(token, PUBLIC_KEY)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=401)

    jti = claims["jti"]
    root_jti = claims.get("root_jti", jti)
    identity_id = claims["sub"]
    token_scopes = set(claims.get("scopes") or [])
    required_scope = decide_scope(service, request.method, "/" + tail)
    snapshot = SNAPSHOT

    if not snapshot.loaded:
        return web.json_response({"error": "pep_not_warm_fail_closed"}, status=503)
    novel_edge = target_resource not in snapshot.baseline_targets.get(
        identity_id, set()
    )
    effective = token_scopes & snapshot.grants.get(identity_id, set())
    effective &= snapshot.degraded_effective_scopes.get(jti, token_scopes)
    status = "active"
    if identity_id in snapshot.killed_identities:
        status = "revoked"
    elif root_jti in snapshot.revoked_root_jtis:
        status = "quarantined"
    incident = snapshot.decoy_divert_root_jtis.get(root_jti)
    decision = authorize(
        status,
        required_scope,
        token_scopes,
        effective,
        divert=bool(incident)
        and service == "vault"
        and request.method == "GET"
        and tail.startswith("vault/secrets/"),
        critical=identity_id in snapshot.critical_identities,
    )
    divert_to_decoy = decision == "decoy_divert"
    status_code = 403 if decision.startswith("deny_") else 200
    if status_code == 200 and not divert_to_decoy and not snapshot.db_healthy:
        allow, decision = _evaluate_fail_mode(
            service, request.method, novel_edge, identity_id
        )
        if not allow:
            status_code = 403

    if status_code != 200:
        latency_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
        await asyncio.to_thread(
            _record_access_event_sync,
            {
                "event_id": f"evt-{uuid.uuid4().hex[:14]}",
                "jti": jti,
                "root_jti": root_jti,
                "identity_id": identity_id,
                "source_zone": snapshot.zones.get(identity_id, "unknown"),
                "target_service": service,
                "target_resource": target_resource,
                "action": request.method,
                "required_scope": required_scope or None,
                "decision": decision,
                "novel_edge": novel_edge,
                "status_code": status_code,
                "latency_ms": latency_ms,
                "caep_cache_hit": True,
            },
        )
        return web.json_response(
            {
                "error": decision,
                "root_jti": root_jti,
                "replica": REPLICA_ID,
                "db_healthy": SNAPSHOT.db_healthy,
            },
            status=status_code,
        )

    # 4. Forward to real upstream or decoy-vault
    target_service = "decoy-vault" if divert_to_decoy else service
    upstream_base = UPSTREAMS[target_service].rstrip("/")
    upstream_url = f"{upstream_base}/{tail}"

    client_session: aiohttp.ClientSession = request.app["http_client"]
    forward_headers = {
        "X-Vela-Identity": identity_id,
        "X-Vela-Root-Jti": root_jti,
        "X-Vela-Scopes": ",".join(sorted(effective)),
        "X-Vela-PEP-Replica": REPLICA_ID,
    }
    if divert_to_decoy:
        forward_headers = {"X-Vela-Root-Jti": root_jti, "X-Vela-Incident-Id": incident}
    if CLOUD:
        if not upstream_base.startswith("https://") or not upstream_base.endswith(
            ".run.app"
        ):
            raise web.HTTPServiceUnavailable()
        from google.auth.transport.requests import Request
        from google.oauth2.id_token import fetch_id_token

        upstream_token = await asyncio.to_thread(
            fetch_id_token, Request(), upstream_base
        )
        forward_headers["Authorization"] = "Bearer " + upstream_token
    body_bytes = await request.read()
    try:
        async with client_session.request(
            request.method,
            upstream_url,
            headers=forward_headers,
            allow_redirects=False,
            data=body_bytes if body_bytes else None,
            timeout=aiohttp.ClientTimeout(total=5),
        ) as upstream_resp:
            resp_body = await upstream_resp.read()
            resp_status = upstream_resp.status
            resp_content_type = upstream_resp.headers.get(
                "Content-Type", "application/json"
            )
    except Exception as exc:
        logger.warning("Upstream call to %s failed: %s", target_service, exc)
        resp_body = b'{"error":"upstream_unavailable"}'
        resp_status = 502
        resp_content_type = "application/json"

    latency_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
    await asyncio.to_thread(
        _record_access_event_sync,
        {
            "event_id": f"evt-{uuid.uuid4().hex[:14]}",
            "jti": jti,
            "root_jti": root_jti,
            "identity_id": identity_id,
            "source_zone": snapshot.zones.get(identity_id, "unknown"),
            "target_service": target_service,
            "target_resource": target_resource,
            "action": request.method,
            "required_scope": required_scope or None,
            "decision": decision,
            "novel_edge": novel_edge,
            "status_code": resp_status,
            "latency_ms": latency_ms,
            "caep_cache_hit": True,
        },
    )
    return web.Response(
        body=resp_body,
        status=resp_status,
        content_type=resp_content_type.split(";")[0],
        headers={"X-Vela-PEP-Replica": REPLICA_ID, "X-Vela-Decision": decision},
    )


async def _caep_listener_loop(app: web.Application) -> None:
    """Subscribe to PostgreSQL `LISTEN caep_revocations` for sub-second push."""
    while True:
        try:
            async with await psycopg.AsyncConnection.connect(
                DATABASE_URL, autocommit=True, connect_timeout=3
            ) as aconn:
                await aconn.execute("LISTEN caep_revocations")
                logger.info("Subscribed to PostgreSQL LISTEN caep_revocations")
                await refresh_snapshot()
                async for notify in aconn.notifies():
                    logger.info(
                        "CAEP NOTIFY received on %s: %s",
                        REPLICA_ID,
                        notify.payload[:160],
                    )
                    await refresh_snapshot()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            SNAPSHOT.db_healthy = False
            logger.warning(
                "LISTEN caep_revocations disconnected (retrying in 2s): %s", exc
            )
            await asyncio.sleep(2)


async def _start_bg(app: web.Application) -> None:
    # Build mTLS client context for talking to internal backends
    client_ssl: ssl.SSLContext | bool = True
    if TLS_CA:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=TLS_CA)
        if TLS_CERT and TLS_KEY:
            ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
        client_ssl = ctx

    connector = aiohttp.TCPConnector(ssl=client_ssl, limit=64)
    app["http_client"] = aiohttp.ClientSession(connector=connector)

    # Attempt warm load at startup
    await refresh_snapshot()

    if CAEP_MODE == "listen":
        app["caep_task"] = asyncio.create_task(_caep_listener_loop(app))


async def _stop_bg(app: web.Application) -> None:
    task = app.get("caep_task")
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    client: aiohttp.ClientSession | None = app.get("http_client")
    if client:
        await client.close()


def _build_server_ssl() -> ssl.SSLContext | None:
    if not (TLS_CERT and TLS_KEY):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    if TLS_CA:
        ctx.load_verify_locations(cafile=TLS_CA)
        ctx.verify_mode = ssl.CERT_OPTIONAL
    return ctx


def create_app() -> web.Application:
    app = web.Application()
    app.on_startup.append(_start_bg)
    app.on_cleanup.append(_stop_bg)
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/readyz", readyz)
    app.router.add_route("*", "/{service}/{tail:.*}", proxy_handler)
    return app


def main() -> None:
    app = create_app()
    ssl_ctx = _build_server_ssl()
    logger.info(
        "Starting pep-gateway replica=%s mode=%s port=%s", REPLICA_ID, CAEP_MODE, PORT
    )
    web.run_app(app, host="0.0.0.0", port=PORT, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
