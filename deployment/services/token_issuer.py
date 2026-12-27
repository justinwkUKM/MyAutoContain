"""Issue short-lived, workload-bound lab tokens with serialized delegation."""

import asyncio
import json
import logging
import os
import ssl
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import jwt
import psycopg
from aiohttp import web
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from policy import AUDIENCE, ISSUER, KILL, QUARANTINE, SHED, Rule, exchange_allowed, reconcile
from runtime import authenticated, connect, serialize
from tokens import verify

DATABASE_URL = os.environ["DATABASE_URL"]
KEY = serialization.load_pem_private_key(
    (
        os.environ["JWT_PRIVATE_PEM"].encode()
        if os.getenv("JWT_PRIVATE_PEM")
        else Path(os.environ["JWT_PRIVATE_KEY_PATH"]).read_bytes()
    ),
    password=None,
)
if not isinstance(KEY, ec.EllipticCurvePrivateKey) or not isinstance(
    KEY.curve, ec.SECP256R1
):
    raise RuntimeError("Expected a P-256 workload key")
PUBLIC_KEY = KEY.public_key()
KID = "vela-es256-v1"


async def healthz(request):
    if request.path == "/readyz":
        try:
            with connect(DATABASE_URL) as conn:
                conn.execute("SELECT 1 FROM token_lineages LIMIT 1")
        except psycopg.Error:
            return web.json_response(
                {
                    "status": "unready",
                    "service": "token-issuer",
                    "db_healthy": False,
                },
                status=503,
            )
        return web.json_response(
            {"status": "ready", "service": "token-issuer", "db_healthy": True}
        )
    return web.json_response({"status": "ok", "service": "token-issuer"})


async def jwks(_request):
    key = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(PUBLIC_KEY))
    return web.json_response({"keys": [dict(key, kid=KID, use="sig", alg="ES256")]})


def issue(identity, body, exchange):
    if body.get("identity_id", identity) != identity:
        raise web.HTTPForbidden(text="identity_mismatch")
    ttl = body.get("ttl_seconds", 600 if exchange else 900)
    requested = body.get("scopes")
    if (
        type(ttl) is not int
        or not 1 <= ttl <= 900
        or body.get("audience", AUDIENCE) != AUDIENCE
        or "requested_scopes" in body
        or (
            requested is not None
            and (
                not isinstance(requested, list)
                or not all(isinstance(s, str) for s in requested)
            )
        )
    ):
        raise web.HTTPBadRequest(text="invalid_token_request")
    jti = "jti-" + uuid.uuid4().hex
    parent, root, depth = None, jti, 1
    with connect(DATABASE_URL) as conn, conn.cursor() as cur:
        serialize(cur)
        now = int(time.time())
        exp = now + ttl
        row = cur.execute(
            "SELECT allowed_scopes FROM identities WHERE identity_id=%s FOR UPDATE",
            (identity,),
        ).fetchone()
        if not row:
            raise web.HTTPForbidden(text="unknown_identity")
        allowed = set(row[0])
        if exchange:
            try:
                claims = verify(body.get("subject_token", ""), PUBLIC_KEY)
            except ValueError:
                raise web.HTTPUnauthorized(text="invalid_subject_token")
            if claims["sub"] != identity:
                raise web.HTTPForbidden(text="identity_mismatch")
            parent, root = claims["jti"], claims["root_jti"]
            record = cur.execute(
                """SELECT status,effective_scopes,depth,issued_scopes,prior_status,prior_scopes
                FROM token_lineages
                WHERE jti=%s AND root_jti=%s AND identity_id=%s AND expires_at>clock_timestamp()
                FOR UPDATE""",
                (parent, root, identity),
            ).fetchone()
            if not record:
                cur.execute(
                    "SELECT append_audit_log(%s,'exchange_blocked_lineage_revoked',%s,'{}')",
                    (identity, root),
                )
                return {"error": "lineage_quarantined_or_revoked"}, 403
            active_rows = cur.execute(
                """SELECT rung, shed_scopes, mode, EXTRACT(EPOCH FROM expires_at)
                FROM containment_actions
                WHERE status IN ('active','human_approved')
                  AND (expires_at IS NULL OR expires_at>clock_timestamp())
                  AND ((target_type='identity' AND target_id=%s)
                    OR (target_type='lineage' AND target_id=%s))""",
                (identity, root),
            ).fetchall()
            prior = record[4] or record[0]
            base_scopes = sorted(
                set(record[5] if record[5] is not None else record[1]) & set(record[3])
            )
            rules = [
                Rule(
                    r[0],
                    tuple(r[1] or ()),
                    r[2],
                    float(r[3]) if r[3] is not None else float("inf"),
                )
                for r in active_rows
            ]
            if prior != "active":
                rules.append(
                    Rule(
                        {"quarantined": QUARANTINE, "revoked": KILL, "degraded": SHED}[
                            prior
                        ]
                    )
                )
            eff_status, eff_scopes = reconcile(base_scopes, rules, time.time())
            if not exchange_allowed(eff_status):
                cur.execute(
                    "SELECT append_audit_log(%s,'exchange_blocked_lineage_revoked',%s,'{}')",
                    (identity, root),
                )
                return {"error": "lineage_quarantined_or_revoked"}, 403
            allowed.intersection_update(eff_scopes, claims["scopes"])
            exp = min(exp, claims["exp"])
            depth = record[2] + 1
        blocked = cur.execute(
            """SELECT 1 FROM containment_actions
            WHERE status IN ('active','human_approved') AND expires_at>clock_timestamp()
              AND ((target_type='identity' AND target_id=%s AND rung='4_hard_kill')
               OR (target_type='lineage' AND target_id=%s AND rung IN ('3_quarantine_lineage','4_hard_kill')))
            LIMIT 1""",
            (identity, root),
        ).fetchone()
        if blocked:
            cur.execute(
                "SELECT append_audit_log(%s,'issuance_blocked',%s,'{}')",
                (identity, root),
            )
            return {"error": "active_containment"}, 403
        granted = sorted(
            allowed if requested is None else allowed.intersection(requested)
        )
        cur.execute(
            """INSERT INTO token_lineages(jti,root_jti,parent_jti,identity_id,depth,
            issued_scopes,effective_scopes,expires_at) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                jti,
                root,
                parent,
                identity,
                depth,
                granted,
                granted,
                datetime.fromtimestamp(exp, timezone.utc),
            ),
        )
        cur.execute(
            "SELECT append_audit_log(%s,%s,%s,%s::jsonb)",
            (
                identity,
                "token_exchanged" if exchange else "token_minted",
                jti,
                json.dumps(dict(root_jti=root, parent_jti=parent, scopes=granted)),
            ),
        )
        lineage = dict(
            jti=jti, root_jti=root, parent_jti=parent, depth=depth, scopes=granted
        )
        token = jwt.encode(
            dict(lineage, iss=ISSUER, aud=AUDIENCE, sub=identity, iat=now, exp=exp),
            KEY,
            algorithm="ES256",
            headers={"kid": KID},
        )
    return dict(
        lineage,
        access_token=token,
        token_type="Bearer",
        expires_in=exp - now,
        issued_token_type="urn:ietf:params:oauth:token-type:access_token",
    ), 200


async def handle(request):
    try:
        body = await request.json()
    except ValueError:
        raise web.HTTPBadRequest()
    if not isinstance(body, dict):
        raise web.HTTPBadRequest()
    try:
        result, status = await asyncio.to_thread(
            issue, request["principal"], body, request.path == "/token/exchange"
        )
    except psycopg.Error:
        logging.exception("Lineage store unavailable")
        raise web.HTTPServiceUnavailable(text="lineage_store_unavailable_fail_closed")
    return web.json_response(result, status=status)


def create_app():
    app = web.Application(middlewares=[authenticated])
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/readyz", healthz)
    app.router.add_get("/.well-known/jwks.json", jwks)
    app.router.add_post("/token/mint", handle)
    app.router.add_post("/token/exchange", handle)
    return app


if __name__ == "__main__":
    ctx = None
    if os.getenv("TLS_CERT"):
        ctx = ssl.create_default_context(
            ssl.Purpose.CLIENT_AUTH, cafile=os.environ["TLS_CA"]
        )
        ctx.load_cert_chain(os.environ["TLS_CERT"], os.environ["TLS_KEY"])
        ctx.verify_mode = ssl.CERT_OPTIONAL
    web.run_app(
        create_app(),
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8080")),
        ssl_context=ctx,
    )
