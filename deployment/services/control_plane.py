"""Vela Fulfillment Control Plane (NIST SP 800-207 PE / PA).

Responsibilities:
- Startup & periodic expiry sweep using `SELECT ... FOR UPDATE SKIP LOCKED`
  + `UPDATE ... RETURNING`, restoring `token_lineages` only when no other
  active action covers `root_jti` and recording one audit entry per row.
- Bounded containment action creation with `critical_tier=true` guard,
  `blast_budgets` `SELECT ... FOR UPDATE` + `(lane_id, root_jti)` deduplication.
- Atomic stale-approval binding (`AND state_hash=%s AND version=%s AND
  approval_expires_at > now()`) inside a locked transaction.
- Signed RFC 8417 CAEP Security Event Token (SET) push via PostgreSQL
  `NOTIFY caep_revocations` (omitting `exp` per RFC 8417).
- Deterministic `decoy_canaries` HMAC derivation (never storing plaintext).
- Global `CONTAIN_KILL_SWITCH` emergency bypass.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("control-plane")

PORT = int(os.environ.get("PORT", "8080"))
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://engine_writer:engine_writer_local_dev@postgres:5432/myautocontain",
)
JWT_PRIVATE_KEY_PATH = os.environ.get("JWT_PRIVATE_KEY_PATH", "/certs/jwt_es256.key")
TLS_CERT = os.environ.get("TLS_CERT", "")
TLS_KEY = os.environ.get("TLS_KEY", "")
TLS_CA = os.environ.get("TLS_CA", "")
SWEEP_INTERVAL_SECONDS = int(os.environ.get("SWEEP_INTERVAL_SECONDS", "15"))
DECOY_MASTER_KEY = os.environ.get("DECOY_MASTER_KEY", "vela-local-decoy-master-key").encode("utf-8")
DECOY_CANARY_KEY = os.environ.get("DECOY_CANARY_KEY", "vela-local-decoy-canary-key").encode("utf-8")


def kill_switch_enabled() -> bool:
    return os.environ.get("CONTAIN_KILL_SWITCH", "0").strip().lower() in {"1", "true", "yes"}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_signing_key() -> ec.EllipticCurvePrivateKey:
    p = Path(JWT_PRIVATE_KEY_PATH)
    if p.exists():
        key = serialization.load_pem_private_key(p.read_bytes(), password=None)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return key
    return ec.generate_private_key(ec.SECP256R1())


SIGNING_KEY = _load_signing_key()


def sign_caep_set(event_type: str, root_jti: str, action_id: str, rung: str) -> str:
    """Sign an RFC 8417 Security Event Token (SET) using ES256.

    Per RFC 8417 Section 2.2, SETs MUST NOT include an `exp` claim; they use
    `iat` and a unique `jti` instead.
    """
    header = {"alg": "ES256", "typ": "secevent+jwt", "kid": "vela-es256-v1"}
    payload = {
        "iss": "spiffe://vela.internal/ns/prod/sa/control-plane",
        "iat": int(time.time()),
        "jti": f"set-{uuid.uuid4().hex[:16]}",
        "events": {
            event_type: {
                "subject": {"format": "opaque", "id": root_jti},
                "initiating_entity": "policy",
                "reason_admin": {"en": f"action={action_id} rung={rung}"},
                "event_timestamp": int(time.time()),
            }
        },
    }
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    der_sig = SIGNING_KEY.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{_b64url_encode(raw_sig)}"


def compute_live_state_hash(cur: psycopg.Cursor[Any], target_type: str, target_id: str) -> str:
    """Compute a deterministic SHA-256 fingerprint of live target state."""
    if target_type == "lineage":
        cur.execute(
            """
            SELECT jti, status, effective_scopes
            FROM token_lineages
            WHERE root_jti = %s
            ORDER BY jti
            """,
            (target_id,),
        )
        rows = [
            {"jti": r[0], "status": r[1], "effective_scopes": list(r[2] or [])}
            for r in cur.fetchall()
        ]
    elif target_type == "identity":
        cur.execute(
            """
            SELECT identity_id, critical_tier, allowed_scopes, baseline_targets
            FROM identities
            WHERE identity_id = %s
            """,
            (target_id,),
        )
        row = cur.fetchone()
        rows = (
            [
                {
                    "identity_id": row[0],
                    "critical_tier": row[1],
                    "allowed_scopes": list(row[2] or []),
                    "baseline_targets": list(row[3] or []),
                }
            ]
            if row
            else []
        )
    else:
        rows = [{"target_type": target_type, "target_id": target_id}]

    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def derive_decoy_canary(root_jti: str, incident_id: str) -> tuple[str, str, str]:
    """Deterministically derive (canary_secret, canary_hmac_hash, decoy_seed_hash).

    The plaintext `canary_secret` (`vela_sk_live_<base64url>`) is NEVER stored
    in PostgreSQL — only `canary_hmac_hash` is persisted in `decoy_canaries`.
    """
    raw_material = hmac.new(
        DECOY_CANARY_KEY,
        f"{root_jti}||{incident_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    canary_secret = f"vela_sk_live_{_b64url_encode(raw_material[:24])}"
    canary_hmac_hash = hmac.new(
        DECOY_CANARY_KEY,
        canary_secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    decoy_seed_hash = hmac.new(
        DECOY_MASTER_KEY,
        root_jti.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return canary_secret, canary_hmac_hash, decoy_seed_hash


def _db_connect() -> psycopg.Connection[Any]:
    return psycopg.connect(DATABASE_URL, connect_timeout=3)


def _notify_caep(cur: psycopg.Cursor[Any], payload: dict[str, Any]) -> None:
    cur.execute("SELECT pg_notify('caep_revocations', %s)", (json.dumps(payload),))


def run_expiry_sweep() -> list[dict[str, Any]]:
    """Sweep expired containment actions using FOR UPDATE SKIP LOCKED + RETURNING.

    Restores `token_lineages` ONLY when no other active/human_approved action
    covers the same `root_jti`, and records one audit entry per returned row.
    """
    expired_rows: list[dict[str, Any]] = []
    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                WITH due AS (
                    SELECT action_id
                    FROM containment_actions
                    WHERE status IN ('active', 'human_approved')
                      AND expires_at <= now()
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE containment_actions ca
                SET status = 'expired',
                    version = ca.version + 1
                FROM due
                WHERE ca.action_id = due.action_id
                RETURNING ca.action_id, ca.target_type, ca.target_id, ca.rung, ca.incident_id
                """
            )
            returned = cur.fetchall()
            for action_id, target_type, target_id, rung, incident_id in returned:
                restored = False
                if target_type == "lineage":
                    cur.execute(
                        """
                        SELECT 1
                        FROM containment_actions
                        WHERE target_type = 'lineage'
                          AND target_id = %s
                          AND status IN ('active', 'human_approved')
                          AND expires_at > now()
                        LIMIT 1
                        """,
                        (target_id,),
                    )
                    if cur.fetchone() is None:
                        cur.execute(
                            """
                            UPDATE token_lineages
                            SET status = 'active',
                                effective_scopes = issued_scopes,
                                revoked_at = NULL
                            WHERE root_jti = %s
                              AND status IN ('degraded', 'quarantined', 'revoked')
                            """,
                            (target_id,),
                        )
                        restored = True

                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        "control-plane",
                        "containment_expired_rollback",
                        target_id,
                        json.dumps(
                            {
                                "action_id": action_id,
                                "incident_id": incident_id,
                                "rung": rung,
                                "lineage_restored": restored,
                            }
                        ),
                    ),
                )
                _notify_caep(
                    cur,
                    {
                        "type": "containment_expired",
                        "action_id": action_id,
                        "target_type": target_type,
                        "target_id": target_id,
                        "lineage_restored": restored,
                    },
                )
                expired_rows.append(
                    {
                        "action_id": action_id,
                        "target_type": target_type,
                        "target_id": target_id,
                        "lineage_restored": restored,
                    }
                )
        conn.commit()
    return expired_rows


async def healthz(_request: web.Request) -> web.Response:
    return web.json_response(
        {
            "status": "ok",
            "service": "control-plane",
            "kill_switch": kill_switch_enabled(),
        }
    )


async def readyz(_request: web.Request) -> web.Response:
    try:
        with _db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        return web.json_response(
            {
                "status": "ready",
                "service": "control-plane",
                "kill_switch": kill_switch_enabled(),
            }
        )
    except Exception as exc:
        logger.error("Control-plane readiness DB check failed: %s", exc)
        return web.json_response({"status": "unready", "error": "db_unreachable"}, status=503)


async def create_action(request: web.Request) -> web.Response:
    body = await request.json()
    incident_id = body.get("incident_id", f"inc-{uuid.uuid4().hex[:10]}")
    target_type = body.get("target_type", "lineage")
    target_id = body.get("target_id")
    rung = body.get("rung", "2_shed_scope")
    mode = body.get("mode", "enforce")
    shed_scopes = list(body.get("shed_scopes") or [])
    budget_lane = body.get("budget_lane", "zone:staging")
    ttl_seconds = int(body.get("ttl_seconds", 900))
    reason_evidence = body.get("reason_evidence") or {}
    require_approval = bool(body.get("require_approval", False))
    approval_ttl_seconds = int(body.get("approval_ttl_seconds", 300))

    if not target_id:
        return web.json_response({"error": "target_id is required"}, status=400)

    if kill_switch_enabled():
        with _db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        "control-plane",
                        "kill_switch_bypass",
                        target_id,
                        json.dumps({"incident_id": incident_id, "rung": rung}),
                    ),
                )
            conn.commit()
        return web.json_response(
            {"status": "skipped", "reason": "CONTAIN_KILL_SWITCH_ACTIVE"},
            status=200,
        )

    action_id = f"act-{uuid.uuid4().hex[:12]}"
    now_dt = datetime.now(timezone.utc)
    expires_at = now_dt + timedelta(seconds=ttl_seconds)
    approval_expires_at = now_dt + timedelta(seconds=approval_ttl_seconds) if require_approval else None

    with _db_connect() as conn:
        with conn.cursor() as cur:
            # 1. Check critical_tier protection
            is_critical = False
            if target_type == "identity":
                cur.execute("SELECT critical_tier FROM identities WHERE identity_id = %s", (target_id,))
                r = cur.fetchone()
                is_critical = bool(r and r[0])
            elif target_type == "lineage":
                cur.execute(
                    """
                    SELECT i.critical_tier
                    FROM token_lineages tl
                    JOIN identities i ON i.identity_id = tl.identity_id
                    WHERE tl.root_jti = %s
                    LIMIT 1
                    """,
                    (target_id,),
                )
                r = cur.fetchone()
                is_critical = bool(r and r[0])

            state_hash = compute_live_state_hash(cur, target_type, target_id)

            if is_critical and (rung in {"3_quarantine_lineage", "4_hard_kill"} or mode == "decoy_divert"):
                status = "blocked_by_critical"
                cur.execute(
                    """
                    INSERT INTO containment_actions (
                        action_id, incident_id, target_type, target_id, rung, mode,
                        shed_scopes, budget_lane, reason_evidence, ttl_seconds,
                        expires_at, state_hash, version, approval_expires_at, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, 1, %s, %s)
                    """,
                    (
                        action_id, incident_id, target_type, target_id, rung, mode,
                        shed_scopes, budget_lane, json.dumps(reason_evidence), ttl_seconds,
                        expires_at, state_hash, approval_expires_at, status,
                    ),
                )
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        "control-plane",
                        "containment_blocked_by_critical",
                        target_id,
                        json.dumps({"action_id": action_id, "rung": rung, "mode": mode}),
                    ),
                )
                conn.commit()
                return web.json_response(
                    {"action_id": action_id, "status": status, "state_hash": state_hash},
                    status=200,
                )

            # 2. Emergency-lane anti-abuse cap (never blind 4_hard_kill)
            if budget_lane == "emergency" and rung == "4_hard_kill":
                rung = "2_shed_scope"

            # 3. Lock blast_budgets row + deduplicate by (budget_lane, target_id)
            cur.execute(
                """
                SELECT max_actions, current_actions, breaker_tripped, window_seconds, window_reset_at
                FROM blast_budgets
                WHERE lane_id = %s
                FOR UPDATE
                """,
                (budget_lane,),
            )
            budget_row = cur.fetchone()
            status = "pending_approval" if require_approval else "active"

            if budget_row:
                max_actions, current_actions, breaker_tripped, window_seconds, window_reset_at = budget_row
                if window_reset_at <= now_dt:
                    current_actions = 0
                    cur.execute(
                        """
                        UPDATE blast_budgets
                        SET current_actions = 0,
                            window_reset_at = now() + (%s || ' seconds')::interval
                        WHERE lane_id = %s
                        """,
                        (str(window_seconds), budget_lane),
                    )
                # Deduplicate within active window by (lane_id, target_id)
                cur.execute(
                    """
                    SELECT 1 FROM containment_actions
                    WHERE budget_lane = %s
                      AND target_id = %s
                      AND status IN ('active', 'human_approved')
                      AND created_at >= now() - (%s || ' seconds')::interval
                    LIMIT 1
                    """,
                    (budget_lane, target_id, str(window_seconds)),
                )
                already_counted = cur.fetchone() is not None

                if breaker_tripped or (not already_counted and current_actions >= max_actions):
                    status = "blocked_by_budget"
                elif not already_counted and status == "active":
                    cur.execute(
                        "UPDATE blast_budgets SET current_actions = current_actions + 1 WHERE lane_id = %s",
                        (budget_lane,),
                    )

            cur.execute(
                """
                INSERT INTO containment_actions (
                    action_id, incident_id, target_type, target_id, rung, mode,
                    shed_scopes, budget_lane, reason_evidence, ttl_seconds,
                    expires_at, state_hash, version, approval_expires_at, status
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, 1, %s, %s)
                """,
                (
                    action_id, incident_id, target_type, target_id, rung, mode,
                    shed_scopes, budget_lane, json.dumps(reason_evidence), ttl_seconds,
                    expires_at, state_hash, approval_expires_at, status,
                ),
            )

            caep_set_token: str | None = None
            canary_info: dict[str, str] | None = None

            if status == "active" and target_type == "lineage":
                if rung == "2_shed_scope":
                    cur.execute(
                        """
                        UPDATE token_lineages
                        SET status = 'degraded',
                            effective_scopes = ARRAY(
                                SELECT unnest(effective_scopes)
                                EXCEPT
                                SELECT unnest(%s::text[])
                            )
                        WHERE root_jti = %s AND status = 'active'
                        """,
                        (shed_scopes, target_id),
                    )
                elif rung in {"3_quarantine_lineage", "4_hard_kill"}:
                    new_lineage_status = "quarantined" if rung == "3_quarantine_lineage" else "revoked"
                    cur.execute(
                        """
                        UPDATE token_lineages
                        SET status = %s,
                            revoked_at = now()
                        WHERE root_jti = %s
                        """,
                        (new_lineage_status, target_id),
                    )

                # Derive deterministic decoy canary if mode='decoy_divert'
                if mode == "decoy_divert":
                    canary_secret, canary_hmac_hash, decoy_seed_hash = derive_decoy_canary(
                        target_id, incident_id
                    )
                    canary_id = f"cnry-{uuid.uuid4().hex[:10]}"
                    cur.execute(
                        """
                        INSERT INTO decoy_canaries (
                            canary_id, canary_hmac_hash, root_jti, incident_id,
                            decoy_seed_hash, resource_path, expires_at, status
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'active')
                        ON CONFLICT (canary_hmac_hash) DO NOTHING
                        """,
                        (
                            canary_id,
                            canary_hmac_hash,
                            target_id,
                            incident_id,
                            decoy_seed_hash,
                            "/vault/secrets/fulfillment-db-ro",
                            expires_at,
                        ),
                    )
                    canary_info = {
                        "canary_id": canary_id,
                        "canary_hmac_hash": canary_hmac_hash,
                        "decoy_seed_hash": decoy_seed_hash,
                        "canary_secret_for_decoy_pack": canary_secret,
                    }

                caep_set_token = sign_caep_set(
                    "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
                    target_id,
                    action_id,
                    rung,
                )
                _notify_caep(
                    cur,
                    {
                        "type": "caep_revocation",
                        "action_id": action_id,
                        "target_type": target_type,
                        "target_id": target_id,
                        "rung": rung,
                        "mode": mode,
                        "shed_scopes": shed_scopes,
                        "caep_set": caep_set_token,
                    },
                )

            cur.execute(
                "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                (
                    "control-plane",
                    f"containment_{status}",
                    target_id,
                    json.dumps(
                        {
                            "action_id": action_id,
                            "incident_id": incident_id,
                            "rung": rung,
                            "mode": mode,
                            "budget_lane": budget_lane,
                            "state_hash": state_hash,
                        }
                    ),
                ),
            )
        conn.commit()

    resp: dict[str, Any] = {
        "action_id": action_id,
        "status": status,
        "rung": rung,
        "mode": mode,
        "state_hash": state_hash,
        "version": 1,
        "expires_at": expires_at.isoformat(),
    }
    if caep_set_token:
        resp["caep_set"] = caep_set_token
    if canary_info:
        resp["decoy_canary"] = canary_info
    return web.json_response(resp, status=201 if status in {"active", "pending_approval"} else 200)


async def approve_action(request: web.Request) -> web.Response:
    """Atomic stale-approval binding (`AND state_hash=%s AND version=%s`)."""
    action_id = request.match_info["action_id"]
    body = await request.json()
    approved_by = body.get("approved_by")
    expected_state_hash = body.get("state_hash")
    expected_version = body.get("version")

    if not approved_by or not expected_state_hash or expected_version is None:
        return web.json_response(
            {"error": "approved_by, state_hash, and version are required"},
            status=400,
        )

    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT target_type, target_id, rung, shed_scopes
                FROM containment_actions
                WHERE action_id = %s
                FOR UPDATE
                """,
                (action_id,),
            )
            row = cur.fetchone()
            if not row:
                return web.json_response({"error": "action_not_found"}, status=404)

            target_type, target_id, rung, shed_scopes = row
            live_hash = compute_live_state_hash(cur, target_type, target_id)

            if live_hash != expected_state_hash:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        approved_by,
                        "approval_rejected_stale_state",
                        action_id,
                        json.dumps(
                            {
                                "expected_state_hash": expected_state_hash,
                                "live_state_hash": live_hash,
                                "expected_version": expected_version,
                            }
                        ),
                    ),
                )
                conn.commit()
                return web.json_response(
                    {
                        "error": "stale_state_hash",
                        "expected_state_hash": expected_state_hash,
                        "live_state_hash": live_hash,
                    },
                    status=409,
                )

            cur.execute(
                """
                UPDATE containment_actions
                SET status = 'human_approved',
                    approved_by = %s,
                    version = version + 1
                WHERE action_id = %s
                  AND status = 'pending_approval'
                  AND state_hash = %s
                  AND version = %s
                  AND approval_expires_at > now()
                RETURNING action_id, version
                """,
                (approved_by, action_id, expected_state_hash, int(expected_version)),
            )
            updated = cur.fetchone()
            if not updated:
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        approved_by,
                        "approval_rejected_version_or_expired",
                        action_id,
                        json.dumps(
                            {
                                "expected_state_hash": expected_state_hash,
                                "expected_version": expected_version,
                            }
                        ),
                    ),
                )
                conn.commit()
                return web.json_response(
                    {"error": "approval_conflict_or_expired"},
                    status=409,
                )

            new_version = updated[1]
            if target_type == "lineage":
                if rung == "2_shed_scope":
                    cur.execute(
                        """
                        UPDATE token_lineages
                        SET status = 'degraded',
                            effective_scopes = ARRAY(
                                SELECT unnest(effective_scopes)
                                EXCEPT
                                SELECT unnest(%s::text[])
                            )
                        WHERE root_jti = %s
                        """,
                        (list(shed_scopes or []), target_id),
                    )
                elif rung in {"3_quarantine_lineage", "4_hard_kill"}:
                    cur.execute(
                        "UPDATE token_lineages SET status = 'revoked', revoked_at = now() WHERE root_jti = %s",
                        (target_id,),
                    )

            cur.execute(
                "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                (
                    approved_by,
                    "containment_human_approved",
                    action_id,
                    json.dumps({"target_id": target_id, "rung": rung, "version": new_version}),
                ),
            )
            _notify_caep(
                cur,
                {
                    "type": "caep_revocation",
                    "action_id": action_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "rung": rung,
                },
            )
        conn.commit()

    return web.json_response(
        {
            "action_id": action_id,
            "status": "human_approved",
            "approved_by": approved_by,
            "version": new_version,
        }
    )


async def rollback_action(request: web.Request) -> web.Response:
    action_id = request.match_info["action_id"]
    body = await request.json() if request.can_read_body else {}
    actor = body.get("actor", "operator")

    with _db_connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE containment_actions
                SET status = 'rolled_back',
                    version = version + 1
                WHERE action_id = %s
                  AND status IN ('active', 'human_approved', 'pending_approval')
                RETURNING target_type, target_id, rung
                """,
                (action_id,),
            )
            row = cur.fetchone()
            if not row:
                return web.json_response({"error": "action_not_active"}, status=404)

            target_type, target_id, rung = row
            restored = False
            if target_type == "lineage":
                cur.execute(
                    """
                    SELECT 1 FROM containment_actions
                    WHERE target_type = 'lineage'
                      AND target_id = %s
                      AND status IN ('active', 'human_approved')
                      AND expires_at > now()
                    LIMIT 1
                    """,
                    (target_id,),
                )
                if cur.fetchone() is None:
                    cur.execute(
                        """
                        UPDATE token_lineages
                        SET status = 'active',
                            effective_scopes = issued_scopes,
                            revoked_at = NULL
                        WHERE root_jti = %s
                        """,
                        (target_id,),
                    )
                    restored = True

            cur.execute(
                "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                (
                    actor,
                    "containment_rolled_back",
                    target_id,
                    json.dumps({"action_id": action_id, "rung": rung, "lineage_restored": restored}),
                ),
            )
            _notify_caep(
                cur,
                {
                    "type": "containment_rolled_back",
                    "action_id": action_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "lineage_restored": restored,
                },
            )
        conn.commit()

    return web.json_response(
        {"action_id": action_id, "status": "rolled_back", "lineage_restored": restored}
    )


async def trigger_sweep(_request: web.Request) -> web.Response:
    swept = await asyncio.to_thread(run_expiry_sweep)
    return web.json_response({"swept_count": len(swept), "swept": swept})


async def _background_sweeper(app: web.Application) -> None:
    try:
        swept = await asyncio.to_thread(run_expiry_sweep)
        logger.info("Startup expiry sweep completed: %d action(s) expired", len(swept))
    except Exception as exc:
        logger.warning("Startup expiry sweep deferred (DB unavailable): %s", exc)

    while True:
        await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
        try:
            swept = await asyncio.to_thread(run_expiry_sweep)
            if swept:
                logger.info("Periodic expiry sweep expired %d action(s)", len(swept))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Periodic expiry sweep error: %s", exc)


async def _start_bg(app: web.Application) -> None:
    app["sweeper_task"] = asyncio.create_task(_background_sweeper(app))


async def _stop_bg(app: web.Application) -> None:
    task = app.get("sweeper_task")
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def _build_ssl_context() -> ssl.SSLContext | None:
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
    app.router.add_post("/containment/actions", create_action)
    app.router.add_post("/containment/actions/{action_id}/approve", approve_action)
    app.router.add_post("/containment/actions/{action_id}/rollback", rollback_action)
    app.router.add_post("/containment/sweep", trigger_sweep)
    return app


def main() -> None:
    app = create_app()
    ssl_ctx = _build_ssl_context()
    logger.info("Starting control-plane on port %s", PORT)
    web.run_app(app, host="0.0.0.0", port=PORT, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
