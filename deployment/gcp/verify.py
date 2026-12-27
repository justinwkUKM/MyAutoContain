"""Exercise only the deployed disposable lab, without printing credentials."""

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
        if response.status not in expected:
            raise RuntimeError(f"{url} returned {response.status}, expected {expected}")
        return response.status, json.load(response) if response.status in (
            200,
            201,
        ) else {}


def main():
    outputs = json.loads(cli("terraform", "output", "-json"))
    urls = {k: v["value"] for k, v in outputs.items() if k.endswith("_url")}
    before = revision()
    direct, _ = call(urls["svc_billing_url"] + "/healthz", {}, expected=(403, 404))
    headers = {
        "X-Serverless-Authorization": "Bearer "
        + cli("gcloud", "auth", "print-identity-token")
    }
    worker = {"X-Vela-Identity-Token": app_token("worker", "issuer"), **headers}
    operator = {"X-Vela-Identity-Token": app_token("operator", "control"), **headers}
    _, root = call(
        urls["issuer_url"] + "/token/mint", worker, {"scopes": ["orders:read"]}
    )
    orders = urls["pep_gateway_url"] + "/svc-orders/orders/status"
    auth = {"Authorization": "Bearer " + root["access_token"], **headers}
    baseline, _ = call(orders, auth)
    actions = urls["control_plane_url"] + "/containment/actions"
    _, action = call(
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
    try:
        time.sleep(2.2)
        blocked, _ = call(orders, auth, expected=(403,))
    finally:
        call(actions + "/" + action["action_id"] + "/rollback", operator, {})
    time.sleep(2.2)
    restored, _ = call(orders, auth)
    after = revision()
    if before != after:
        raise RuntimeError("Billing revision changed during the drill")
    report = dict(
        direct_billing=direct,
        orders=[baseline, blocked, restored],
        before=before,
        after=after,
    )
    path = here.parents[1] / "practice/lesson-09b/cloud-containment-proof.json"
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(report)


if __name__ == "__main__":
    main()
