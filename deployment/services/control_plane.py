"""Lab policy administrator. Serialize transitions, debit budgets on activation,
reconcile all remaining actions and notify the gateway in one transaction.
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
from datetime import timedelta
from pathlib import Path

import psycopg
from aiohttp import web
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from policy import KILL, OBSERVE, QUARANTINE, SHED, Rule, budget_allows, reconcile
from runtime import APPROVER, OPERATOR, authenticated, connect, serialize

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
CAEP_PRIVATE_KEY_PATH = os.environ.get("CAEP_PRIVATE_KEY_PATH", "/certs/caep.key")
TLS_CERT = os.environ.get("TLS_CERT", "")
TLS_KEY = os.environ.get("TLS_KEY", "")
TLS_CA = os.environ.get("TLS_CA", "")
SWEEP_INTERVAL_SECONDS = int(os.environ.get("SWEEP_INTERVAL_SECONDS", "15"))
DECOY_MASTER_KEY = os.environ.get(
    "DECOY_MASTER_KEY", "vela-local-decoy-master-key"
).encode("utf-8")
DECOY_CANARY_KEY = os.environ.get(
    "DECOY_CANARY_KEY", "vela-local-decoy-canary-key"
).encode("utf-8")


def kill_switch_enabled() -> bool:
    return os.environ.get("CONTAIN_KILL_SWITCH", "0").strip().lower() in {
        "1",
        "true",
        "yes",
    }


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load_signing_key() -> ec.EllipticCurvePrivateKey:
    p = Path(CAEP_PRIVATE_KEY_PATH)
    if os.getenv("CAEP_PRIVATE_PEM") or p.exists():
        key = serialization.load_pem_private_key(
            os.environ["CAEP_PRIVATE_PEM"].encode()
            if os.getenv("CAEP_PRIVATE_PEM")
            else p.read_bytes(),
            password=None,
        )
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return key
    raise RuntimeError("Missing CAEP signing key")


SIGNING_KEY = _load_signing_key()


def sign_caep_set(event_type: str, root_jti: str, action_id: str, rung: str) -> str:
    """Sign an RFC 8417 Security Event Token (SET) using ES256.

    Per RFC 8417 Section 2.2, SETs MUST NOT include an `exp` claim; they use
    `iat` and a unique `jti` instead.
    """
    header = {"alg": "ES256", "typ": "secevent+jwt", "kid": "vela-caep-v1"}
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


def _db_connect():
    return connect(DATABASE_URL, row_factory=psycopg.rows.dict_row)


def audit(cur, actor, event, subject, **payload):
    cur.execute(
        "SELECT append_audit_log(%s,%s,%s,%s::jsonb)",
        (actor, event, subject, json.dumps(payload)),
    )


def resolve(cur, typ, target):
    if typ == "identity":
        cur.execute(
            "SELECT * FROM identities WHERE identity_id=%s FOR UPDATE", (target,)
        )
    else:
        cur.execute(
            """SELECT i.* FROM identities i JOIN token_lineages t USING(identity_id)
            WHERE t.jti=%s AND t.root_jti=t.jti FOR UPDATE OF i""",
            (target,),
        )
    identity = cur.fetchone()
    if not identity:
        raise web.HTTPNotFound(text="unknown_target")
    return identity


def fingerprint(cur, identity, typ, target):
    cur.execute(
        """SELECT jti,root_jti,status,effective_scopes,issued_scopes FROM token_lineages
        WHERE identity_id=%s AND (%s='identity' OR root_jti=%s) ORDER BY jti FOR UPDATE""",
        (identity["identity_id"], typ, target),
    )
    state = [identity, cur.fetchall()]
    return hashlib.sha256(
        json.dumps(state, sort_keys=True, default=str).encode()
    ).hexdigest()


def reconcile_identity(cur, identity, now, change):
    cur.execute(
        """SELECT * FROM containment_actions WHERE status IN ('active','human_approved')
        AND (expires_at IS NULL OR expires_at > %s) AND ((target_type='identity' AND target_id=%s)
        OR (target_type='lineage' AND target_id IN
          (SELECT root_jti FROM token_lineages WHERE identity_id=%s)))""",
        (now, identity, identity),
    )
    actions = cur.fetchall()
    cur.execute(
        """SELECT jti, root_jti, issued_scopes, status, effective_scopes,
                  prior_status, prior_scopes FROM token_lineages
           WHERE identity_id=%s AND (%s='identity' OR root_jti=%s) FOR UPDATE""",
        (identity, change["target_type"], change["target_id"]),
    )
    for token in cur.fetchall():
        rules = [
            Rule(a["rung"], a["shed_scopes"], a["mode"], a["expires_at"].timestamp())
            for a in actions
            if a["target_type"] == "identity" or a["target_id"] == token["root_jti"]
        ]
        # Preserve restrictions that predated this controller's first action.
        prior = token["prior_status"] or token["status"]
        original = (
            token["prior_scopes"]
            if token["prior_scopes"] is not None
            else token["effective_scopes"]
        )
        original = sorted(set(original) & set(token["issued_scopes"]))
        if prior != "active":
            rules.append(
                Rule(
                    {"quarantined": QUARANTINE, "revoked": KILL, "degraded": SHED}[
                        prior
                    ]
                )
            )
        managed = any(
            a["rung"] != OBSERVE
            and (a["target_type"] == "identity" or a["target_id"] == token["root_jti"])
            for a in actions
        )
        status, scopes = reconcile(original, rules, now.timestamp())
        cur.execute(
            """UPDATE token_lineages SET status=%s, effective_scopes=%s, prior_status=%s, prior_scopes=%s,
            revoked_at=CASE WHEN %s IN ('revoked','quarantined') THEN COALESCE(revoked_at,%s)
                            ELSE NULL END WHERE jti=%s""",
            (
                status,
                scopes,
                prior if managed else None,
                original if managed else None,
                status,
                now,
                token["jti"],
            ),
        )


def notify(cur, a, event):
    data = {
        "type": event,
        "action_id": a["action_id"],
        "target_type": a["target_type"],
        "target_id": a["target_id"],
        "rung": a["rung"],
    }
    if event == "caep_revocation":
        kind = (
            "session-revoked"
            if a["rung"] in {QUARANTINE, KILL}
            else "token-claims-change"
        )
        data["caep_set"] = sign_caep_set(
            "https://schemas.openid.net/secevent/caep/event-type/" + kind,
            a["target_id"],
            a["action_id"],
            a["rung"],
        )
    cur.execute("SELECT pg_notify('caep_revocations',%s)", (json.dumps(data),))
    return data.get("caep_set")


def retire(cur, a, now, status, actor):
    cur.execute(
        "UPDATE containment_actions SET status=%s,version=version+1 WHERE action_id=%s",
        (status, a["action_id"]),
    )
    ident = a["affected_identity"]
    if not ident:
        cur.execute(
            "SELECT identity_id FROM token_lineages WHERE root_jti=%s LIMIT 1",
            (a["target_id"],),
        )
        row = cur.fetchone()
        ident = (
            a["target_id"]
            if a["target_type"] == "identity"
            else (row or {}).get("identity_id")
        )
    if ident and a["status"] != "pending_approval" and a["rung"] != OBSERVE:
        reconcile_identity(cur, ident, now, a)
    event = "containment_" + status
    audit(cur, actor, event, a["target_id"], action_id=a["action_id"], rung=a["rung"])
    notify(cur, a, event)
    return {"action_id": a["action_id"], "status": status}


def sweep(cur, now):
    cur.execute(
        """SELECT * FROM containment_actions WHERE
        (status IN ('active','human_approved') AND expires_at<=%s)
        OR (status='pending_approval' AND LEAST(expires_at,approval_expires_at)<=%s)
        ORDER BY action_id FOR UPDATE SKIP LOCKED""",
        (now, now),
    )
    return [retire(cur, a, now, "expired", "control-plane") for a in cur.fetchall()]


def run_expiry_sweep():
    with _db_connect() as conn, conn.cursor() as cur:
        serialize(cur)
        return sweep(
            cur, cur.execute("SELECT clock_timestamp() AS ts").fetchone()["ts"]
        )


def charge(cur, action, now):
    lane = action["budget_lane"]
    cur.execute("SELECT * FROM blast_budgets WHERE lane_id=%s FOR UPDATE", (lane,))
    b = cur.fetchone()
    if not b:
        raise web.HTTPBadRequest(text="unknown_budget_lane")
    window = timedelta(seconds=b["window_seconds"])
    if b["window_reset_at"] <= now:
        b.update(current_actions=0, window_reset_at=now + window, breaker_tripped=False)
    cur.execute(
        """SELECT count(*) AS n,count(*) FILTER (WHERE status_code>=500) AS errors
        FROM access_events WHERE source_zone=%s AND ts>=%s AND ts<=%s""",
        (lane, now - window, now),
    )
    stats = cur.fetchone()
    tripped = b["breaker_tripped"] or (
        stats["n"] > 0
        and stats["errors"] / stats["n"] >= b["circuit_breaker_error_rate"]
    )
    cur.execute(
        """SELECT target_type,target_id,affected_identity FROM containment_actions
        WHERE budget_lane=%s AND charged_at>=%s""",
        (lane, b["window_reset_at"] - window),
    )
    receipts = cur.fetchall()
    duplicate = any(
        r["target_type"] == action["target_type"]
        and r["target_id"] == action["target_id"]
        for r in receipts
    )
    ok = budget_allows(
        used=b["current_actions"],
        max_actions=b["max_actions"],
        affected={r["affected_identity"] for r in receipts},
        max_identities=b["max_affected_identities"],
        identity=action["affected_identity"],
        duplicate=duplicate,
        tripped=tripped,
    )
    if lane == "emergency" and not duplicate:
        # No source zone may consume the entire shared emergency lane.
        cur.execute(
            """SELECT count(*) AS n FROM containment_actions a
            JOIN identities i ON a.affected_identity=i.identity_id
            WHERE a.budget_lane='emergency' AND a.charged_at>=%s
            AND i.blast_zone=(SELECT blast_zone FROM identities WHERE identity_id=%s)""",
            (b["window_reset_at"] - window, action["affected_identity"]),
        )
        ok = ok and cur.fetchone()["n"] < 2
    debit = ok and not duplicate
    cur.execute(
        """UPDATE blast_budgets SET current_actions=%s,window_reset_at=%s,breaker_tripped=%s
        WHERE lane_id=%s""",
        (b["current_actions"] + int(debit), b["window_reset_at"], tripped, lane),
    )
    if debit:
        cur.execute(
            "UPDATE containment_actions SET charged_at=%s WHERE action_id=%s",
            (now, action["action_id"]),
        )
    return ok


def register_canary(cur, a):
    root, incident = a["target_id"], a["incident_id"]
    material = f"{root}||{incident}".encode()
    token = "vela_sk_live_" + _b64url_encode(
        hmac.digest(DECOY_CANARY_KEY, material, "sha256")[:24]
    )
    digest = hmac.new(DECOY_CANARY_KEY, token.encode(), hashlib.sha256).hexdigest()
    seed = hmac.new(DECOY_MASTER_KEY, root.encode(), hashlib.sha256).hexdigest()
    cur.execute(
        """INSERT INTO decoy_canaries(canary_id,canary_hmac_hash,root_jti,incident_id,
        decoy_seed_hash,resource_path,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT(canary_hmac_hash) DO UPDATE SET expires_at=greatest(decoy_canaries.expires_at,excluded.expires_at),
        status='active'""",
        (
            "cnry-" + digest[:16],
            digest,
            root,
            incident,
            seed,
            "/vault/secrets/*",
            a["expires_at"],
        ),
    )


def apply_action(cur, a, identity, actor, now, *, approval=False):
    if identity["critical_tier"] and a["rung"] in {QUARANTINE, KILL}:
        status = "blocked_by_critical"
    elif not approval and a["approval_expires_at"]:
        status = "pending_approval"
    elif a["rung"] != OBSERVE and not charge(cur, a, now):
        status = "blocked_by_budget"
    else:
        status = "human_approved" if approval else "active"
    cur.execute(
        """UPDATE containment_actions SET status=%s,version=version+%s,approved_by=%s
        WHERE action_id=%s RETURNING version""",
        (
            status,
            int(approval),
            actor if status == "human_approved" else None,
            a["action_id"],
        ),
    )
    result = dict(
        action_id=a["action_id"],
        status=status,
        rung=a["rung"],
        mode=a["mode"],
        state_hash=a["state_hash"],
        version=cur.fetchone()["version"],
        expires_at=a["expires_at"].isoformat(),
    )
    if status in {"active", "human_approved"} and a["rung"] != OBSERVE:
        reconcile_identity(cur, identity["identity_id"], now, a)
        if a["mode"] == "decoy_divert":
            register_canary(cur, a)
        result["caep_set"] = notify(cur, a, "caep_revocation")
    audit(
        cur,
        actor,
        "containment_" + status,
        a["target_id"],
        action_id=a["action_id"],
        rung=a["rung"],
        incident_id=a["incident_id"],
        budget_lane=a["budget_lane"],
        mode=a["mode"],
        state_hash=a["state_hash"],
    )
    return result


def duration(body, key, default):
    value = body.get(key, default)
    if type(value) is not int or not 1 <= value <= 900:
        raise web.HTTPBadRequest(text="invalid_" + key)
    return timedelta(seconds=value)


def propose(cur, body, actor, now):
    typ, target = body.get("target_type", "lineage"), body.get("target_id")
    rung, mode = body.get("rung", SHED), body.get("mode", "enforce")
    scopes = body.get("shed_scopes", [])
    incident = body.get("incident_id", "inc-" + uuid.uuid4().hex)
    if (
        not isinstance(target, str)
        or not 1 <= len(target) <= 256
        or not isinstance(incident, str)
        or not 1 <= len(incident) <= 128
        or not incident.isascii()
        or not incident.isprintable()
        or incident.strip() != incident
        or typ not in ("lineage", "identity")
        or rung not in (OBSERVE, SHED, QUARANTINE, KILL)
        or (typ == "identity") != (rung == KILL)
        or mode not in ("enforce", "decoy_divert")
        or (mode == "decoy_divert" and rung != QUARANTINE)
        or not isinstance(scopes, list)
        or not all(isinstance(s, str) and s for s in scopes)
        or (rung == SHED) != bool(scopes)
        or type(body.get("require_approval", False)) is not bool
    ):
        raise web.HTTPBadRequest(text="invalid_action")
    identity = resolve(cur, typ, target)
    lane = body.get("budget_lane", identity["blast_zone"])
    if lane != identity["blast_zone"] and not (lane == "emergency" and rung == SHED):
        raise web.HTTPBadRequest(text="wrong_budget_lane")
    if not set(scopes) <= set(identity["allowed_scopes"]):
        raise web.HTTPBadRequest(text="invalid_shed_scope")
    ttl = duration(body, "ttl_seconds", 900)
    expires = now + ttl
    pending = rung == KILL or body.get("require_approval", False) or lane == "emergency"
    deadline = (
        min(expires, now + duration(body, "approval_ttl_seconds", 300))
        if pending
        else None
    )
    cur.execute(
        """INSERT INTO containment_actions(action_id,incident_id,target_type,target_id,rung,mode,
        shed_scopes,budget_lane,reason_evidence,ttl_seconds,expires_at,state_hash,approval_expires_at,
        status,affected_identity) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,'pending_approval',%s)
        RETURNING *""",
        (
            "act-" + uuid.uuid4().hex,
            incident,
            typ,
            target,
            rung,
            mode,
            scopes,
            lane,
            json.dumps(body.get("reason_evidence", {})),
            ttl.seconds,
            expires,
            fingerprint(cur, identity, typ, target),
            deadline,
            identity["identity_id"],
        ),
    )
    return apply_action(cur, cur.fetchone(), identity, actor, now)


def transact(operation, actor, body, action_id):
    with _db_connect() as conn, conn.cursor() as cur:
        serialize(cur)
        now = cur.execute("SELECT clock_timestamp() AS ts").fetchone()["ts"]
        sweep(cur, now)
        if operation != "rollback" and kill_switch_enabled():
            audit(cur, actor, "kill_switch_bypass", action_id or "new")
            return {"status": "skipped", "reason": "CONTAIN_KILL_SWITCH_ACTIVE"}, 200
        if operation == "create":
            result = propose(cur, body, actor, now)
            return result, 201 if result["status"] in {
                "pending_approval",
                "active",
            } else 200
        cur.execute(
            "SELECT * FROM containment_actions WHERE action_id=%s FOR UPDATE",
            (action_id,),
        )
        a = cur.fetchone()
        if not a:
            raise web.HTTPNotFound()
        if operation == "rollback":
            if a["status"] not in {"pending_approval", "active", "human_approved"}:
                return {"error": "action_not_active"}, 409
            return retire(cur, a, now, "rolled_back", actor), 200
        identity = resolve(cur, a["target_type"], a["target_id"])
        live = fingerprint(cur, identity, a["target_type"], a["target_id"])
        if (
            a["status"] != "pending_approval"
            or not a["approval_expires_at"]
            or min(a["approval_expires_at"], a["expires_at"]) <= now
            or a["state_hash"] != live
            or body.get("state_hash") != live
            or type(body.get("version")) is not int
            or body["version"] != a["version"]
            or identity["identity_id"] != a["affected_identity"]
        ):
            audit(cur, actor, "approval_rejected_stale_state", action_id)
            return {"error": "approval_conflict_or_expired"}, 409
        return apply_action(cur, a, identity, actor, now, approval=True), 200


async def mutate(request, operation):
    actor = request["principal"]
    if actor != (APPROVER if operation == "approve" else OPERATOR):
        raise web.HTTPForbidden()
    try:
        body = await request.json() if request.can_read_body else {}
    except (ValueError, TypeError):
        raise web.HTTPBadRequest()
    if not isinstance(body, dict):
        raise web.HTTPBadRequest()
    try:
        result, status = await asyncio.to_thread(
            transact, operation, actor, body, request.match_info.get("action_id")
        )
    except psycopg.Error:
        logger.exception("Policy transaction failed")
        raise web.HTTPServiceUnavailable()
    return web.json_response(result, status=status)


async def create_action(request):
    return await mutate(request, "create")


async def approve_action(request):
    return await mutate(request, "approve")


async def rollback_action(request):
    return await mutate(request, "rollback")


async def trigger_sweep(request):
    if request["principal"] != OPERATOR:
        raise web.HTTPForbidden()
    swept = await asyncio.to_thread(run_expiry_sweep)
    return web.json_response({"swept_count": len(swept), "swept": swept})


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
                cur.execute("SELECT 1 FROM containment_actions LIMIT 1")
        return web.json_response(
            {
                "status": "ready",
                "service": "control-plane",
                "db_healthy": True,
                "kill_switch": kill_switch_enabled(),
            }
        )
    except Exception as exc:
        logger.error("Control-plane readiness DB check failed: %s", exc)
        return web.json_response(
            {
                "status": "unready",
                "service": "control-plane",
                "db_healthy": False,
                "error": "db_unreachable",
            },
            status=503,
        )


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
    app = web.Application(middlewares=[authenticated])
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
