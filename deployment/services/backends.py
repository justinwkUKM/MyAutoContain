"""Lightweight Vela Fulfillment backend service emulator.

Emulates `svc-orders`, `svc-billing` (critical_tier=true), or `vault`
depending on the `SERVICE_NAME` environment variable. Supports optional
mTLS client-certificate verification so direct network bypasses outside
`pep-gateway` are rejected.
"""

from __future__ import annotations

import logging
import os
import ssl
from datetime import datetime, timezone
from typing import Any

from aiohttp import web
from runtime import PEP, peer

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
)

SERVICE_NAME = os.environ.get("SERVICE_NAME", "svc-orders")
CRITICAL_TIER = os.environ.get("CRITICAL_TIER", "false").lower() == "true"
PORT = int(os.environ.get("PORT", "8080"))
TLS_CERT = os.environ.get("TLS_CERT", "")
TLS_KEY = os.environ.get("TLS_KEY", "")
TLS_CA = os.environ.get("TLS_CA", "")
REQUIRE_MTLS = os.environ.get("REQUIRE_MTLS", "false").lower() == "true"

logger = logging.getLogger(f"backend.{SERVICE_NAME}")


def _build_ssl_context() -> ssl.SSLContext | None:
    if not (TLS_CERT and TLS_KEY):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    if TLS_CA:
        ctx.load_verify_locations(cafile=TLS_CA)
        ctx.verify_mode = ssl.CERT_REQUIRED if REQUIRE_MTLS else ssl.CERT_OPTIONAL
    return ctx


async def healthz(_request: web.Request) -> web.Response:
    return web.json_response(
        {
            "status": "ok",
            "service": SERVICE_NAME,
            "critical_tier": CRITICAL_TIER,
        }
    )


async def readyz(_request: web.Request) -> web.Response:
    return web.json_response(
        {
            "status": "ready",
            "service": SERVICE_NAME,
            "critical_tier": CRITICAL_TIER,
        }
    )


async def handle_service_request(request: web.Request) -> web.Response:
    if REQUIRE_MTLS and peer(request) != PEP:
        raise web.HTTPForbidden()
    path = "/" + request.match_info.get("tail", "")
    payload: dict[str, Any] = {
        "service": SERVICE_NAME,
        "critical_tier": CRITICAL_TIER,
        "method": request.method,
        "path": path,
        "caller_identity": request.headers.get("X-Vela-Identity", "unknown"),
        "root_jti": request.headers.get("X-Vela-Root-Jti", "unknown"),
        "ts": datetime.now(timezone.utc).isoformat(),
    }

    if SERVICE_NAME == "svc-orders":
        payload["data"] = {"order_queue_depth": 14, "fulfillment_status": "healthy"}
    elif SERVICE_NAME == "svc-billing":
        payload["data"] = {"ledger_status": "active", "settlement_window": "open"}
    elif SERVICE_NAME == "vault":
        if path.startswith("/vault/rotate"):
            payload["data"] = {"rotation_id": "rot-2026-001", "status": "rotated"}
        elif path.startswith("/vault/public-keys"):
            payload["data"] = {"keys": ["vela-pub-k1"]}
        else:
            payload["data"] = {"secret_ref": path, "classification": "restricted"}
    else:
        payload["data"] = {"message": "ok"}

    return web.json_response(
        payload,
        headers={
            "X-Vela-Service": SERVICE_NAME,
            "X-Critical-Tier": str(CRITICAL_TIER).lower(),
        },
    )


def create_app() -> web.Application:
    app = web.Application()
    app.router.add_get("/healthz", healthz)
    app.router.add_get("/readyz", readyz)
    app.router.add_route("*", "/{tail:.*}", handle_service_request)
    return app


def main() -> None:
    app = create_app()
    ssl_ctx = _build_ssl_context()
    logger.info(
        "Starting backend service=%s critical_tier=%s port=%s mtls=%s",
        SERVICE_NAME,
        CRITICAL_TIER,
        PORT,
        bool(ssl_ctx and REQUIRE_MTLS),
    )
    web.run_app(app, host="0.0.0.0", port=PORT, ssl_context=ssl_ctx)


if __name__ == "__main__":
    main()
