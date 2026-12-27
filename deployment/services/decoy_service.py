"""mTLS / Cloud Run adapter for the standalone decoy engine. No DB access."""

import asyncio
import os
import ssl

from aiohttp import web
from decoy_vault import DecoyVaultServer
from runtime import CLOUD, PEP, peer

vault = DecoyVaultServer(llm_mode="mock")


async def respond(request):
    if not CLOUD and peer(request) != PEP:
        raise web.HTTPForbidden()
    if not vault.acquire_slot():
        return web.json_response({"error": "VAULT_BUSY"}, status=429)
    try:
        status, _, body, delay = vault.handle_decoy_request_sync(
            root_jti=request.headers["X-Vela-Root-Jti"],
            incident_id=request.headers["X-Vela-Incident-Id"],
            path=request.path,
        )
        await asyncio.sleep(delay / 1000)
        return web.json_response(body, status=status)
    finally:
        vault.release_slot()


if __name__ == "__main__":
    ctx = None
    if not CLOUD:
        ctx = ssl.create_default_context(
            ssl.Purpose.CLIENT_AUTH, cafile=os.environ["TLS_CA"]
        )
        ctx.load_cert_chain(os.environ["TLS_CERT"], os.environ["TLS_KEY"])
        ctx.verify_mode = ssl.CERT_REQUIRED
    app = web.Application(client_max_size=16384)
    app.router.add_get("/vault/secrets/{name}", respond)
    web.run_app(
        app, host="0.0.0.0", port=int(os.getenv("PORT", "8080")), ssl_context=ctx
    )
