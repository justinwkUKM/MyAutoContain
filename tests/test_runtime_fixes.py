"""Unit tests for control-plane readiness, independent TTL expiry, and strict TLS certs."""

from __future__ import annotations

import asyncio
import importlib
import json
import socket
import ssl
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVICES_DIR = REPO_ROOT / "deployment" / "services"


def _ensure_service_stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install minimal aiohttp/jwt stubs only when running in a slim local venv."""
    if str(SERVICES_DIR) not in sys.path:
        sys.path.insert(0, str(SERVICES_DIR))

    if "aiohttp" not in sys.modules:
        try:
            importlib.import_module("aiohttp")
        except ImportError:
            aiohttp_mod = types.ModuleType("aiohttp")
            web_mod = types.ModuleType("aiohttp.web")

            class _Response:
                def __init__(
                    self,
                    *,
                    body: bytes = b"",
                    status: int = 200,
                    content_type: str = "application/json",
                    headers: dict[str, str] | None = None,
                ) -> None:
                    self.body = body
                    self.status = status
                    self.content_type = content_type
                    self.headers = headers or {}

            def _json_response(data, status: int = 200, headers=None) -> _Response:
                return _Response(
                    body=json.dumps(data).encode("utf-8"),
                    status=status,
                    content_type="application/json",
                    headers=headers,
                )

            class _HTTPException(Exception):
                def __init__(self, text: str = "") -> None:
                    super().__init__(text)
                    self.text = text

            class _ClientTimeout:
                def __init__(self, total: float = 5) -> None:
                    self.total = total

            web_mod.Response = _Response
            web_mod.Request = object
            web_mod.Application = object
            web_mod.json_response = _json_response
            web_mod.HTTPBadRequest = type("HTTPBadRequest", (_HTTPException,), {})
            web_mod.HTTPUnauthorized = type("HTTPUnauthorized", (_HTTPException,), {})
            web_mod.HTTPForbidden = type("HTTPForbidden", (_HTTPException,), {})
            web_mod.HTTPNotFound = type("HTTPNotFound", (_HTTPException,), {})
            web_mod.HTTPServiceUnavailable = type(
                "HTTPServiceUnavailable", (_HTTPException,), {}
            )
            web_mod.middleware = lambda fn: fn
            aiohttp_mod.web = web_mod
            aiohttp_mod.ClientSession = object
            aiohttp_mod.ClientTimeout = _ClientTimeout
            aiohttp_mod.TCPConnector = object
            monkeypatch.setitem(sys.modules, "aiohttp", aiohttp_mod)
            monkeypatch.setitem(sys.modules, "aiohttp.web", web_mod)

    if "jwt" not in sys.modules:
        try:
            importlib.import_module("jwt")
        except ImportError:
            jwt_mod = types.ModuleType("jwt")
            jwt_mod.InvalidTokenError = type("InvalidTokenError", (Exception,), {})
            jwt_mod.decode = lambda *a, **kw: {}
            jwt_mod.encode = lambda *a, **kw: "stub.jwt.token"
            monkeypatch.setitem(sys.modules, "jwt", jwt_mod)


def _generate_ec_pem_pair() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def _load_service(monkeypatch: pytest.MonkeyPatch, name: str):
    _ensure_service_stubs(monkeypatch)
    priv_pem, pub_pem = _generate_ec_pem_pair()
    monkeypatch.setenv("CAEP_PRIVATE_PEM", priv_pem)
    monkeypatch.setenv("JWT_PRIVATE_PEM", priv_pem)
    monkeypatch.setenv("JWT_PUBLIC_PEM", pub_pem)
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql://test:test@127.0.0.1:5432/myautocontain"
    )
    sys.modules.pop(name, None)
    return importlib.import_module(name)


def test_control_plane_and_issuer_readyz_report_db_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cp = _load_service(monkeypatch, "control_plane")
    iss = _load_service(monkeypatch, "token_issuer")

    class _FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, *_args, **_kwargs):
            return self

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return _FakeCursor()

        def execute(self, *_args, **_kwargs):
            return self

    # Control plane readyz: healthy DB -> 200 with db_healthy=True
    monkeypatch.setattr(cp, "_db_connect", lambda: _FakeConn())
    ok_resp = asyncio.run(cp.readyz(None))
    ok_body = json.loads(ok_resp.body)
    assert ok_resp.status == 200
    assert ok_body["status"] == "ready"
    assert ok_body["db_healthy"] is True

    # Control plane readyz: DB unreachable -> 503 with db_healthy=False
    def _fail_db():
        raise RuntimeError("db unreachable")

    monkeypatch.setattr(cp, "_db_connect", _fail_db)
    bad_resp = asyncio.run(cp.readyz(None))
    bad_body = json.loads(bad_resp.body)
    assert bad_resp.status == 503
    assert bad_body["status"] == "unready"
    assert bad_body["db_healthy"] is False

    # Token issuer readyz: healthy DB -> 200 with db_healthy=True
    monkeypatch.setattr(iss, "connect", lambda *_a, **_kw: _FakeConn())
    iss_ok = asyncio.run(iss.healthz(types.SimpleNamespace(path="/readyz")))
    iss_ok_body = json.loads(iss_ok.body)
    assert iss_ok.status == 200
    assert iss_ok_body["db_healthy"] is True

    # Token issuer readyz: DB unreachable -> 503 with db_healthy=False
    def _fail_pg(*_a, **_kw):
        raise iss.psycopg.OperationalError("down")

    monkeypatch.setattr(iss, "connect", _fail_pg)
    iss_bad = asyncio.run(iss.healthz(types.SimpleNamespace(path="/readyz")))
    iss_bad_body = json.loads(iss_bad.body)
    assert iss_bad.status == 503
    assert iss_bad_body["db_healthy"] is False

    # Verify deployment/gcp/verify.py checks db_healthy consistently
    verify_src = (REPO_ROOT / "deployment" / "gcp" / "verify.py").read_text(
        encoding="utf-8"
    )
    assert 'cp_ready.get("db_healthy") is True' in verify_src
    assert 'pep_ready.get("db_healthy") is True' in verify_src
    assert 'iss_ready.get("db_healthy") is True' in verify_src


def test_pep_enforces_expiry_independently_without_control_plane_sweeper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pep = _load_service(monkeypatch, "pep_gateway")

    identity = "spiffe://vela.internal/ns/staging/sa/staging-worker"
    root_jti = "jti-root-expiry-test"
    t0 = 1_750_000_000.0

    # Short-TTL (5s) quarantine in PEP snapshot; control plane is stopped so
    # no sweeper runs and no CAEP NOTIFY arrives.
    snapshot = pep.PolicySnapshot(
        loaded=True,
        db_healthy=True,
        last_refresh_ts=time.monotonic(),
        baseline_targets={identity: {"svc-orders:/orders/status"}},
        critical_identities=set(),
        base_revoked_root_jtis=set(),
        base_degraded_scopes={},
        lineage_actions={
            root_jti: [
                pep.ActiveAction(
                    target_type="lineage",
                    target_id=root_jti,
                    rung="3_quarantine_lineage",
                    mode="enforce",
                    shed_scopes=(),
                    incident_id="inc-expiry",
                    expires_at=t0 + 5.0,
                )
            ]
        },
        identity_actions={},
        zones={identity: "zone:staging"},
        grants={identity: {"orders:read"}},
        active_canary_hashes={},
    )
    monkeypatch.setattr(pep, "SNAPSHOT", snapshot)
    monkeypatch.setattr(pep, "_record_access_event_sync", lambda _evt: None)
    monkeypatch.setattr(
        pep,
        "verify",
        lambda _tok, _pk: {
            "jti": root_jti,
            "root_jti": root_jti,
            "sub": identity,
            "scopes": ["orders:read"],
        },
    )

    class _FakeUpstreamResp:
        status = 200
        headers = {"Content-Type": "application/json"}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def read(self):
            return b'{"orders":"ok"}'

    class _FakeClient:
        def request(self, *_args, **_kwargs):
            return _FakeUpstreamResp()

    class _FakeRequest:
        method = "GET"
        match_info = {"service": "svc-orders", "tail": "orders/status"}
        headers = {"Authorization": "Bearer fake.jwt.token"}
        app = {"http_client": _FakeClient()}

        async def read(self):
            return b""

    # Before expiry (t0 + 1s): gateway MUST deny with 403
    with mock.patch.object(pep.time, "time", return_value=t0 + 1.0):
        denied = asyncio.run(pep.proxy_handler(_FakeRequest()))
    assert denied.status == 403
    assert json.loads(denied.body)["error"] == "deny_caep_revoked"
    assert snapshot.active_revoked_count(now=t0 + 1.0) == 1

    # After expiry (t0 + 6s) with NO sweeper / NO control plane: gateway MUST allow with 200
    with mock.patch.object(pep.time, "time", return_value=t0 + 6.0):
        allowed = asyncio.run(pep.proxy_handler(_FakeRequest()))
    assert allowed.status == 200
    assert json.loads(allowed.body) == {"orders": "ok"}
    assert snapshot.active_revoked_count(now=t0 + 6.0) == 0


def test_pep_snapshot_refresh_ignores_stale_materialized_lineage_when_action_expired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even when token_lineages still says status='quarantined' (prior_status='active')
    because control-plane stopped before sweeping, refreshing from Postgres MUST
    produce an active (200) policy once containment_actions has expired."""
    pep = _load_service(monkeypatch, "pep_gateway")
    identity = "spiffe://vela.internal/ns/staging/sa/staging-worker"
    root_jti = "jti-stale-lineage"

    queries: list[str] = []

    class _FakeCursor:
        def __init__(self) -> None:
            self._rows: list[tuple] = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, sql: str, *_args):
            queries.append(sql)
            if "FROM identities" in sql:
                self._rows = [
                    (
                        identity,
                        False,
                        ["svc-orders:/orders/status"],
                        "zone:staging",
                        ["orders:read"],
                    )
                ]
            elif "FROM token_lineages" in sql:
                # Query filters on COALESCE(prior_status, status), so a managed
                # row with status='quarantined' and prior_status='active' is NOT
                # returned as a permanent restriction.
                assert "COALESCE(prior_status, status)" in sql
                self._rows = []
            elif "FROM containment_actions" in sql:
                assert "expires_at > clock_timestamp()" in sql
                self._rows = []  # expired row filtered out by DB
            elif "FROM decoy_canaries" in sql:
                assert "expires_at > clock_timestamp()" in sql
                self._rows = []
            return self

        def fetchall(self):
            return self._rows

    class _FakeConn:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def cursor(self):
            return _FakeCursor()

    monkeypatch.setattr(pep, "connect", lambda *_a, **_kw: _FakeConn())
    refreshed = pep._refresh_snapshot_sync()

    assert refreshed.loaded is True
    assert refreshed.db_healthy is True
    assert refreshed.base_revoked_root_jtis == set()
    assert refreshed.active_revoked_count() == 0

    status, effective, divert = pep.evaluate_snapshot(
        refreshed,
        identity_id=identity,
        root_jti=root_jti,
        jti=root_jti,
        token_scopes={"orders:read"},
    )
    assert status == "active"
    assert effective == {"orders:read"}
    assert divert is None


def test_generated_certs_have_ski_aki_and_pass_strict_tls_handshake(
    tmp_path: Path,
) -> None:
    cert_dir = tmp_path / "certs"
    script = REPO_ROOT / "deployment" / "generate_certs.sh"
    res = subprocess.run(
        ["bash", str(script)],
        env={"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "CERT_DIR": str(cert_dir)},
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[certs] Done." in res.stdout

    ca_cert = x509.load_pem_x509_certificate((cert_dir / "ca.crt").read_bytes())
    ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    ca_aki = ca_cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ca_bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints)
    assert ca_bc.critical is True and ca_bc.value.ca is True
    assert ca_aki.key_identifier == ca_ski.digest

    for leaf_name in (
        "control-plane",
        "pep-1",
        "pep-2",
        "token-issuer",
        "svc-orders",
        "svc-billing",
        "vault",
        "staging-worker",
        "operator",
        "approver",
    ):
        leaf = x509.load_pem_x509_certificate(
            (cert_dir / f"{leaf_name}.crt").read_bytes()
        )
        leaf_ski = leaf.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier
        ).value
        leaf_aki = leaf.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier
        ).value
        leaf_bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        assert leaf_bc.ca is False
        assert leaf_ski.digest == x509.SubjectKeyIdentifier.from_public_key(
            leaf.public_key()
        ).digest
        assert leaf_aki.key_identifier == ca_ski.digest

    # Verify an actual strict TLS / mTLS handshake using the host Python + OpenSSL
    server_ctx = ssl.create_default_context(
        ssl.Purpose.CLIENT_AUTH, cafile=str(cert_dir / "ca.crt")
    )
    server_ctx.load_cert_chain(
        certfile=str(cert_dir / "pep-1.crt"), keyfile=str(cert_dir / "pep-1.key")
    )
    server_ctx.verify_mode = ssl.CERT_REQUIRED

    client_ctx = ssl.create_default_context(
        ssl.Purpose.SERVER_AUTH, cafile=str(cert_dir / "ca.crt")
    )
    client_ctx.load_cert_chain(
        certfile=str(cert_dir / "staging-worker.crt"),
        keyfile=str(cert_dir / "staging-worker.key"),
    )

    server_err: list[BaseException] = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
        srv_sock.bind(("127.0.0.1", 0))
        port = srv_sock.getsockname()[1]
        srv_sock.listen(1)

        def _serve() -> None:
            try:
                conn, _ = srv_sock.accept()
                with conn, server_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                    assert tls_conn.recv(4) == b"ping"
                    tls_conn.sendall(b"pong")
            except BaseException as exc:  # pragma: no cover
                server_err.append(exc)

        thread = threading.Thread(target=_serve, daemon=True)
        thread.start()

        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw_cli:
            with client_ctx.wrap_socket(raw_cli, server_hostname="localhost") as tls_cli:
                tls_cli.sendall(b"ping")
                assert tls_cli.recv(4) == b"pong"

        thread.join(timeout=5)
        assert not server_err, f"Strict mTLS server handshake failed: {server_err[0]!r}"
