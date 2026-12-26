"""Vela Fulfillment ES256 JWT-SVID Minter & RFC 8693 Token Exchange Service.

Enforces two critical security invariants:
1. Root-lineage guard on `/token/exchange`: rejects any quarantined or revoked
   `root_jti` or `parent_jti` *before* minting a child token, blocking
   sibling-minting races at the source.
2. Fail-closed under DB outage (4-Row Fail-Mode Matrix, Row 1): `/token/exchange`
   returns `503` if lineage revocation state cannot be verified from PostgreSQL.
"""

from __future__ import annotations

import base64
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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)
logger = logging.getLogger("token-issuer")

PORT = int(os.environ.get("PORT", "8080"))
DATABASE_URL = os.environ.get(
    "DATABASE_URL",
    "postgresql://engine_writer:engine_writer_local_dev@postgres:5432/myautocontain",
)
JWT_PRIVATE_KEY_PATH = os.environ.get("JWT_PRIVATE_KEY_PATH", "/certs/jwt_es256.key")
JWT_PUBLIC_KEY_PATH = os.environ.get("JWT_PUBLIC_KEY_PATH", "/certs/jwt_es256.pub")
TLS_CERT = os.environ.get("TLS_CERT", "")
TLS_KEY = os.environ.get("TLS_KEY", "")
TLS_CA = os.environ.get("TLS_CA", "")
DEFAULT_TTL_SECONDS = int(os.environ.get("TOKEN_TTL_SECONDS", "900"))
ISSUER_ID = os.environ.get("ISSUER_ID", "spiffe://vela.internal/ns/prod/sa/token-issuer")


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _load_or_generate_keys() -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    priv_path = Path(JWT_PRIVATE_KEY_PATH)
    if priv_path.exists():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise RuntimeError("JWT private key must be an ECDSA P-256 key")
        return priv, priv.public_key()
    logger.warning("JWT key not found at %s; generating ephemeral ES256 keypair", priv_path)
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


PRIVATE_KEY, PUBLIC_KEY = _load_or_generate_keys()


def sign_es256_jwt(claims: dict[str, Any]) -> str:
    header = {"alg": "ES256", "typ": "JWT", "kid": "vela-es256-v1"}
    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_encode(json.dumps(claims, separators=(',', ':')).encode('utf-8'))}"
    )
    der_sig = PRIVATE_KEY.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{_b64url_encode(raw_sig)}"


def verify_es256_jwt(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    raw_sig = _b64url_decode(parts[2])
    if len(raw_sig) != 64:
        raise ValueError("Invalid ES256 signature length")
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r, s)
    try:
        PUBLIC_KEY.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise ValueError("Invalid JWT signature") from exc
    claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if claims.get("exp", 0) <= int(time.time()):
        raise ValueError("Token expired")
    return claims


def _db_connect() -> psycopg.Connection[Any]:
    return psycopg.connect(DATABASE_URL, connect_timeout=3)


async def healthz(_request: web.Request) -> web.Response:
    return web.json_response({"status": "ok", "service": "token-issuer"})


async def readyz(_request: web.Request) -> web.Response:
    try:
        with _db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        return web.json_response({"status": "ready", "service": "token-issuer"})
    except Exception as exc:
        logger.error("Readiness DB check failed: %s", exc)
        return web.json_response({"status": "unready", "error": "db_unreachable"}, status=503)


async def jwks(_request: web.Request) -> web.Response:
    nums = PUBLIC_KEY.public_numbers()
    return web.json_response(
        {
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "alg": "ES256",
                    "use": "sig",
                    "kid": "vela-es256-v1",
                    "x": _b64url_encode(nums.x.to_bytes(32, "big")),
                    "y": _b64url_encode(nums.y.to_bytes(32, "big")),
                }
            ]
        }
    )


async def mint_root_token(request: web.Request) -> web.Response:
    body = await request.json()
    identity_id = body.get("identity_id")
    requested_scopes = body.get("scopes") or []
    ttl = int(body.get("ttl_seconds", DEFAULT_TTL_SECONDS))
    if not identity_id:
        return web.json_response({"error": "identity_id is required"}, status=400)

    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=ttl)
    jti = f"jti-{uuid.uuid4().hex[:16]}"

    try:
        with _db_connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT allowed_scopes FROM identities WHERE identity_id = %s",
                    (identity_id,),
                )
                row = cur.fetchone()
                if not row:
                    return web.json_response({"error": "unknown_identity"}, status=404)
                allowed_scopes = list(row[0] or [])
                granted = [s for s in requested_scopes if s in allowed_scopes] if requested_scopes else allowed_scopes

                cur.execute(
                    """
                    INSERT INTO token_lineages (
                        jti, root_jti, parent_jti, identity_id, depth,
                        issued_scopes, effective_scopes, issued_at, expires_at, status
                    ) VALUES (%s, %s, NULL, %s, 0, %s, %s, %s, %s, 'active')
                    """,
                    (jti, jti, identity_id, granted, granted, now_dt, exp_dt),
                )
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        "token-issuer",
                        "token_minted",
                        jti,
                        json.dumps({"identity_id": identity_id, "root_jti": jti, "scopes": granted}),
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.error("DB failure during /token/mint (fail-closed): %s", exc)
        return web.json_response({"error": "lineage_store_unavailable"}, status=503)

    claims = {
        "iss": ISSUER_ID,
        "sub": identity_id,
        "jti": jti,
        "root_jti": jti,
        "parent_jti": None,
        "depth": 0,
        "scopes": granted,
        "iat": int(now_dt.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    return web.json_response(
        {
            "access_token": sign_es256_jwt(claims),
            "token_type": "Bearer",
            "jti": jti,
            "root_jti": jti,
            "depth": 0,
            "scopes": granted,
            "expires_in": ttl,
        }
    )


async def exchange_token(request: web.Request) -> web.Response:
    """RFC 8693 OAuth 2.0 Token Exchange with fail-closed root-lineage guard."""
    body = await request.json()
    subject_token = body.get("subject_token")
    requested_scopes = body.get("scopes") or []
    audience = body.get("audience", "spiffe://vela.internal")
    ttl = int(body.get("ttl_seconds", min(DEFAULT_TTL_SECONDS, 600)))

    if not subject_token:
        return web.json_response({"error": "subject_token is required"}, status=400)

    try:
        parent_claims = verify_es256_jwt(subject_token)
    except ValueError as exc:
        return web.json_response({"error": str(exc)}, status=401)

    parent_jti = parent_claims["jti"]
    root_jti = parent_claims.get("root_jti", parent_jti)
    identity_id = parent_claims["sub"]
    next_depth = int(parent_claims.get("depth", 0)) + 1

    # Fail-closed: if PostgreSQL is unreachable, NEVER mint a child token.
    try:
        with _db_connect() as conn:
            with conn.cursor() as cur:
                # 1. Check root_jti and parent_jti status in token_lineages
                cur.execute(
                    """
                    SELECT jti, status, effective_scopes
                    FROM token_lineages
                    WHERE jti IN (%s, %s) OR root_jti = %s
                    """,
                    (parent_jti, root_jti, root_jti),
                )
                rows = cur.fetchall()
                if not rows:
                    return web.json_response({"error": "lineage_not_found"}, status=403)

                blocked_statuses = {"quarantined", "revoked"}
                parent_effective_scopes: list[str] = []
                for row_jti, row_status, row_eff_scopes in rows:
                    if row_status in blocked_statuses:
                        cur.execute(
                            "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                            (
                                "token-issuer",
                                "exchange_blocked_lineage_revoked",
                                root_jti,
                                json.dumps(
                                    {
                                        "parent_jti": parent_jti,
                                        "blocked_jti": row_jti,
                                        "status": row_status,
                                        "identity_id": identity_id,
                                    }
                                ),
                            ),
                        )
                        conn.commit()
                        return web.json_response(
                            {
                                "error": "lineage_quarantined_or_revoked",
                                "root_jti": root_jti,
                                "blocked_jti": row_jti,
                            },
                            status=403,
                        )
                    if row_jti == parent_jti:
                        parent_effective_scopes = list(row_eff_scopes or [])

                # 2. Check active containment_actions covering this root_jti
                cur.execute(
                    """
                    SELECT action_id, rung
                    FROM containment_actions
                    WHERE target_type = 'lineage'
                      AND target_id = %s
                      AND status IN ('active', 'human_approved')
                      AND expires_at > now()
                      AND rung IN ('3_quarantine_lineage', '4_hard_kill')
                    LIMIT 1
                    """,
                    (root_jti,),
                )
                active_block = cur.fetchone()
                if active_block:
                    cur.execute(
                        "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                        (
                            "token-issuer",
                            "exchange_blocked_containment",
                            root_jti,
                            json.dumps(
                                {
                                    "action_id": active_block[0],
                                    "rung": active_block[1],
                                    "parent_jti": parent_jti,
                                }
                            ),
                        ),
                    )
                    conn.commit()
                    return web.json_response(
                        {
                            "error": "lineage_under_containment",
                            "action_id": active_block[0],
                            "rung": active_block[1],
                        },
                        status=403,
                    )

                # Narrow scopes to intersection of parent's current effective_scopes
                if requested_scopes:
                    child_scopes = [s for s in requested_scopes if s in parent_effective_scopes]
                else:
                    child_scopes = list(parent_effective_scopes)

                now_dt = datetime.now(timezone.utc)
                exp_dt = now_dt + timedelta(seconds=ttl)
                child_jti = f"jti-{uuid.uuid4().hex[:16]}"

                cur.execute(
                    """
                    INSERT INTO token_lineages (
                        jti, root_jti, parent_jti, identity_id, depth,
                        issued_scopes, effective_scopes, issued_at, expires_at, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'active')
                    """,
                    (
                        child_jti,
                        root_jti,
                        parent_jti,
                        identity_id,
                        next_depth,
                        child_scopes,
                        child_scopes,
                        now_dt,
                        exp_dt,
                    ),
                )
                cur.execute(
                    "SELECT append_audit_log(%s, %s, %s, %s::jsonb)",
                    (
                        "token-issuer",
                        "token_exchanged",
                        child_jti,
                        json.dumps(
                            {
                                "root_jti": root_jti,
                                "parent_jti": parent_jti,
                                "depth": next_depth,
                                "scopes": child_scopes,
                            }
                        ),
                    ),
                )
            conn.commit()
    except Exception as exc:
        logger.error("DB failure during /token/exchange (fail-closed): %s", exc)
        return web.json_response(
            {"error": "lineage_store_unavailable_fail_closed"},
            status=503,
        )

    child_claims = {
        "iss": ISSUER_ID,
        "sub": identity_id,
        "aud": audience,
        "jti": child_jti,
        "root_jti": root_jti,
        "parent_jti": parent_jti,
        "depth": next_depth,
        "scopes": child_scopes,
        "iat": int(now_dt.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    return web.json_response(
        {
            "access_token": sign_es256_jwt(child_claims),
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": "Bearer",
            "jti": child_jti,
            "root_jti": root_jti,
            "parent_jti": parent_jti,
            "depth": next_depth,
            "scopes": child_scopes,
            "expires_in": ttl,
        }
    )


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
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/readyz", readyz)
    app.router.add_get("/.well-known/jwks.json", jwks)
    app.router.add_post("/token/mint", mint_root_token)
    app.router.add_post("/token/exchange", exchange_token)
    return app


def main() -> None:
    app = create_app()
    ssl_ctx = _build_ssl_context()
    logger.info("Starting token-issuer on port %s", PORT)
    web.run_app(app, host="0.0.0.0", port=PORT, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
