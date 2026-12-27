"""Bindings for the local mTLS mesh and the optional Cloud Run lab."""

import asyncio
import json
import os
import threading
from functools import lru_cache

import psycopg
from aiohttp import web

PREFIX = "spiffe://vela.internal/ns/"
PEP = PREFIX + "prod/sa/pep-gateway"
OPERATOR = PREFIX + "ops/sa/operator"
APPROVER = PREFIX + "ops/sa/approver"
CLOUD = bool(os.getenv("K_SERVICE"))


def peer(request):
    transport = request.transport
    cert = transport.get_extra_info("peercert") if transport else None
    names = [v for k, v in (cert or {}).get("subjectAltName", []) if k == "URI"]
    return names[0] if len(names) == 1 else None


async def principal(request):
    if not CLOUD:
        return peer(request)
    # Cloud Run terminates TLS. Independently verify the application's ID token.
    from google.auth.transport.requests import Request
    from google.oauth2 import id_token

    token = request.headers.get("X-Vela-Identity-Token")
    if not token:
        return None
    try:
        claims = await asyncio.to_thread(
            id_token.verify_oauth2_token,
            token,
            Request(),
            audience=os.environ["VELA_AUDIENCE"],
        )
    except (ValueError, KeyError):
        return None
    return json.loads(os.environ["VELA_SUBJECTS"]).get(claims["sub"])


@web.middleware
async def authenticated(request, handler):
    if request.method in {"GET", "HEAD"} and request.path in {
        "/healthz",
        "/readyz",
        "/.well-known/jwks.json",
    }:
        return await handler(request)
    identity = await principal(request)
    if not identity:
        raise web.HTTPUnauthorized()
    request["principal"] = identity
    return await handler(request)


@lru_cache
def _credentials():
    import google.auth

    return google.auth.default(
        scopes=["https://www.googleapis.com/auth/sqlservice.login"]
    )[0]


_lock = threading.Lock()


def connect(dsn, connect_timeout=3, **kwargs):
    if CLOUD:
        from google.auth.transport.requests import Request

        with _lock:
            creds = _credentials()
            if not creds.valid:
                creds.refresh(Request())
            kwargs.update(user=os.environ["PGUSER"], password=creds.token)
    return psycopg.connect(dsn, connect_timeout=connect_timeout, **kwargs)


def serialize(cur):
    # One transaction-wide writer lock for this small lab. Taken before reading
    # policy, including in the issuer, to serialize exchange and revocation.
    cur.execute("SELECT pg_advisory_xact_lock(hashtext('vela.policy.writer'))")
