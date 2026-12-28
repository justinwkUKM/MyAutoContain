"""Exercise the deployed disposable GCP lab end-to-end without printing credentials."""

import json
import os
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

project = os.environ["GCP_PROJECT_ID"]
region = os.getenv("GCP_REGION", "us-central1")
here = Path(__file__).resolve().parent
IDENTITY = "spiffe://vela.internal/ns/staging/sa/staging-worker"
BILLING_ID = "spiffe://vela.internal/ns/prod/sa/svc-billing"


def cli(*args):
    return subprocess.check_output(args, cwd=here, text=True).strip()


def revision():
    return cli(
        "gcloud",
        "run",
        "services",
        "describe",
        "vela-svc-billing",
        "--project",
        project,
        "--region",
        region,
        "--format=value(status.latestReadyRevisionName)",
    )


def app_token(role, aud):
    account = f"vela-lab-{role}@{project}.iam.gserviceaccount.com"
    return cli(
        "gcloud",
        "auth",
        "print-identity-token",
        "--impersonate-service-account=" + account,
        "--audiences=https://vela.internal/" + project + "/" + aud,
    )


def call(url, headers, data=None, expected=(200,)):
    request = Request(
        url,
        headers={"Content-Type": "application/json", **headers},
        data=None if data is None else json.dumps(data).encode(),
    )
    try:
        response = urlopen(request, timeout=45)
    except HTTPError as exc:
        response = exc
    with response:
        body = response.read()
        if response.status not in expected:
            raise RuntimeError(
                f"{url} returned {response.status} ({body[:200]!r}), expected {expected}"
            )
        ctype = response.headers.get_content_type()
        return response.status, json.loads(body) if (body and ctype == "application/json") else {}


def main():
    outputs = json.loads(cli("terraform", "output", "-json"))
    urls = {k: v["value"] for k, v in outputs.items() if k.endswith("_url")}
    before = revision()

    # 1. Direct internal-only backend isolation
    direct_billing, _ = call(urls["svc_billing_url"] + "/healthz", {}, expected=(403, 404))
    direct_orders, _ = call(urls["svc_orders_url"] + "/healthz", {}, expected=(403, 404))

    headers = {
        "X-Serverless-Authorization": "Bearer "
        + cli("gcloud", "auth", "print-identity-token")
    }

    # 2. Readiness, DB health, and JWKS (retry briefly on Cloud Run cold start)
    _, cp_ready = call(urls["control_plane_url"] + "/readyz", headers)
    for attempt in range(5):
        st, pep_ready = call(
            urls["pep_gateway_url"] + "/readyz", headers, expected=(200, 503)
        )
        if st == 200 and pep_ready.get("db_healthy") is True:
            break
        if attempt == 4:
            logs = cli(
                "gcloud",
                "logging",
                "read",
                'resource.type="cloud_run_revision" AND resource.labels.service_name="vela-pep-gateway"',
                "--project",
                project,
                "--limit=15",
                "--format=value(textPayload)",
            )
            raise RuntimeError(
                f"pep-gateway /readyz stayed {st} ({pep_ready}); logs:\n{logs}"
            )
        time.sleep(3)
    _, iss_ready = call(urls["issuer_url"] + "/readyz", headers)
    _, jwks = call(urls["issuer_url"] + "/.well-known/jwks.json", headers)
    assert (
        cp_ready.get("db_healthy") is True
        and pep_ready.get("db_healthy") is True
        and iss_ready.get("db_healthy") is True
    )
    assert len(jwks.get("keys", [])) >= 1

    worker = {"X-Vela-Identity-Token": app_token("worker", "issuer"), **headers}
    operator = {"X-Vela-Identity-Token": app_token("operator", "control"), **headers}
    approver = {"X-Vela-Identity-Token": app_token("approver", "control"), **headers}
    actions = urls["control_plane_url"] + "/containment/actions"
    orders = urls["pep_gateway_url"] + "/svc-orders/orders/status"
    vault = urls["pep_gateway_url"] + "/vault/vault/secrets/fulfillment-db-ro"

    # 3. Live token issuance, RFC 8693 exchange, and baseline gateway traffic
    _, root = call(
        urls["issuer_url"] + "/token/mint", worker, {"scopes": ["orders:read"]}
    )
    _, child = call(
        urls["issuer_url"] + "/token/exchange",
        worker,
        {"subject_token": root["access_token"], "scopes": ["orders:read"]},
    )
    assert root["depth"] == 1 and child["depth"] == 2
    auth = {"Authorization": "Bearer " + root["access_token"], **headers}
    child_auth = {"Authorization": "Bearer " + child["access_token"], **headers}
    baseline, _ = call(orders, auth)
    child_ok, _ = call(orders, child_auth)
    vault_denied, _ = call(vault, auth, expected=(403,))

    # 4. Live scope shedding, lineage quarantine, issuer exchange guard & rollback
    _, shed = call(
        actions,
        operator,
        {
            "target_id": root["jti"],
            "rung": "2_shed_scope",
            "shed_scopes": ["orders:read"],
            "ttl_seconds": 180,
        },
        expected=(201,),
    )
    quarantine = None
    try:
        time.sleep(2.4)
        blocked_shed, _ = call(orders, auth, expected=(403,))
        _, quarantine = call(
            actions,
            operator,
            {"target_id": root["jti"], "rung": "3_quarantine_lineage", "ttl_seconds": 180},
            expected=(201,),
        )
        exchange_blocked, _ = call(
            urls["issuer_url"] + "/token/exchange",
            worker,
            {"subject_token": root["access_token"], "scopes": ["orders:read"]},
            expected=(403,),
        )
    finally:
        if quarantine:
            call(actions + "/" + quarantine["action_id"] + "/rollback", operator, {})
        call(actions + "/" + shed["action_id"] + "/rollback", operator, {})
    time.sleep(2.4)
    restored, _ = call(orders, auth)

    # 5. Two-person atomic approval, separation of duties & critical_tier guard
    _, kill = call(
        actions,
        operator,
        {"target_id": IDENTITY, "target_type": "identity", "rung": "4_hard_kill", "ttl_seconds": 180},
        expected=(201,),
    )
    assert kill["status"] == "pending_approval"
    try:
        self_approve_denied, _ = call(
            actions + "/" + kill["action_id"] + "/approve",
            operator,
            {"state_hash": kill["state_hash"], "version": kill["version"]},
            expected=(403,),
        )
        _, approved = call(
            actions + "/" + kill["action_id"] + "/approve",
            approver,
            {"state_hash": kill["state_hash"], "version": kill["version"]},
        )
        assert approved["status"] == "human_approved"
        stale_approve_denied, _ = call(
            actions + "/" + kill["action_id"] + "/approve",
            approver,
            {"state_hash": kill["state_hash"], "version": kill["version"]},
            expected=(409,),
        )
        time.sleep(2.4)
        kill_mint_blocked, _ = call(
            urls["issuer_url"] + "/token/mint", worker, {"scopes": ["orders:read"]}, expected=(403,)
        )
    finally:
        call(actions + "/" + kill["action_id"] + "/rollback", operator, {})
    time.sleep(2.4)
    _, crit = call(
        actions,
        operator,
        {"target_id": BILLING_ID, "target_type": "identity", "rung": "4_hard_kill"},
        expected=(200,),
    )
    assert crit["status"] == "blocked_by_critical"

    # 6. Live polymorphic decoy diversion & cross-worker canary tripwire
    decoy_canary_prefix_ok = False
    canary_bearer_tripwire = None
    canary_header_tripwire = None
    if urls.get("decoy_vault_url"):
        _, diversion = call(
            actions,
            operator,
            {
                "target_id": root["jti"],
                "rung": "3_quarantine_lineage",
                "mode": "decoy_divert",
                "ttl_seconds": 180,
            },
            expected=(201,),
        )
        try:
            time.sleep(2.4)
            _, decoy_resp = call(vault, auth)
            canary = (
                decoy_resp.get("token")
                or decoy_resp.get("credential")
                or decoy_resp.get("data", {}).get("value", "")
            )
            decoy_canary_prefix_ok = canary.startswith("vela_sk_live_")
            assert decoy_canary_prefix_ok
            canary_bearer_tripwire, trip_body = call(
                orders, {"Authorization": "Bearer " + canary, **headers}, expected=(403,)
            )
            assert trip_body.get("tripwire") == "canary_collusion_logged"
            _, other = call(
                urls["issuer_url"] + "/token/mint", worker, {"scopes": ["orders:read"]}
            )
            canary_header_tripwire, _ = call(
                orders,
                {
                    "Authorization": "Bearer " + other["access_token"],
                    "X-Vela-Secret": canary,
                    **headers,
                },
                expected=(403,),
            )
        finally:
            call(actions + "/" + diversion["action_id"] + "/rollback", operator, {})
        time.sleep(2.4)

    # 7. Live expiry sweep endpoint & unchanged svc-billing revision proof
    sweep_status, _ = call(urls["control_plane_url"] + "/containment/sweep", operator, {})
    after = revision()
    if before != after:
        raise RuntimeError("Billing revision changed during the drill")

    report = dict(
        direct_isolation={"billing": direct_billing, "orders": direct_orders},
        readyz={
            "control_plane": cp_ready.get("db_healthy"),
            "pep_gateway": pep_ready.get("db_healthy"),
            "issuer": iss_ready.get("db_healthy"),
        },
        traffic={"baseline": baseline, "child_exchange_ok": child_ok, "vault_denied": vault_denied},
        containment={"shed_blocked": blocked_shed, "exchange_blocked": exchange_blocked, "restored": restored},
        approvals={
            "self_approve_denied": self_approve_denied,
            "stale_approve_denied": stale_approve_denied,
            "kill_mint_blocked": kill_mint_blocked,
            "critical_tier_status": crit["status"],
        },
        decoy={
            "canary_format_ok": decoy_canary_prefix_ok,
            "bearer_tripwire": canary_bearer_tripwire,
            "header_tripwire": canary_header_tripwire,
        },
        sweep_status=sweep_status,
        before=before,
        after=after,
    )
    path = here.parents[1] / "practice/lesson-09b/cloud-containment-proof.json"
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
