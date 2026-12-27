"""Run on a fresh disposable Compose project with the decoy profile enabled."""

import json
import os
import ssl
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

CERTS = Path(os.getenv("CERT_DIR", "deployment/certs"))
COMPOSE = [
    "docker",
    "compose",
    "-f",
    os.getenv("COMPOSE_FILE", "deployment/docker-compose.yml"),
]
SERVICES = ("control-plane", "token-issuer", "pep-1", "pep-2")
URL = {
    s: "https://"
    + subprocess.check_output(COMPOSE + ["port", s, "8080"], text=True).strip()
    for s in SERVICES
}
CP, ISS, *GATES = SERVICES
WORKER = "staging-worker"
IDENTITY = "spiffe://vela.internal/ns/staging/sa/staging-worker"
ACTIONS = "/containment/actions"
ORDERS = "/svc-orders/orders/status"
VAULT = "/vault/vault/secrets/fulfillment-db-ro"


def request(s, path, data=None, cert=None, token=None, expect=200, **headers):
    ctx = ssl.create_default_context(cafile=str(CERTS / "ca.crt"))
    if cert:
        ctx.load_cert_chain(CERTS / (cert + ".crt"), CERTS / (cert + ".key"))
    if token:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(
        URL[s] + path,
        headers=headers,
        data=json.dumps(data).encode() if data is not None else None,
    )
    try:
        result = urlopen(req, context=ctx, timeout=10)
    except HTTPError as exc:
        result = exc
    with result:
        body = result.read()
        assert result.status == expect, (s, path, result.status, expect)
        return (
            json.loads(body)
            if result.headers.get_content_type() == "application/json"
            else {}
        )


def sql(statement):
    return subprocess.check_output(
        COMPOSE
        + [
            "exec",
            "-T",
            "postgres",
            "psql",
            "-XAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "myautocontain",
            "-c",
            statement,
        ],
        text=True,
    ).strip()


def both(token, status, path=ORDERS):
    end = time.monotonic() + 2
    while True:
        try:
            for gateway in GATES:
                request(gateway, path, token=token, expect=status)
            return
        except AssertionError:
            if time.monotonic() >= end:
                raise
            time.sleep(0.04)


def create(target, rung, expect=201, **kw):
    return request(
        CP, ACTIONS, dict(target_id=target, rung=rung, **kw), "operator", expect=expect
    )


def rollback(a):
    return request(CP, ACTIONS + "/" + a["action_id"] + "/rollback", {}, "operator")


def approve(a, expect=200, who="approver"):
    return request(
        CP,
        ACTIONS + "/" + a["action_id"] + "/approve",
        dict(state_hash=a["state_hash"], version=a["version"]),
        who,
        expect=expect,
    )


def run():
    for s in SERVICES:
        request(s, "/readyz")
    assert sql("SELECT has_table_privilege('pep_reader','audit_log','INSERT')") == "f"
    assert (
        sql(
            "SELECT has_function_privilege('pep_reader','append_audit_log(text,text,text,jsonb)','EXECUTE')"
        )
        == "t"
    )
    request(ISS, "/token/mint", {}, expect=401)
    request(CP, ACTIONS, {}, expect=401)
    request(CP, ACTIONS, {}, WORKER, expect=403)
    request(
        ISS, "/token/mint", dict(identity_id=IDENTITY), "agent-refund-bot", expect=403
    )
    root = request(ISS, "/token/mint", dict(identity_id=IDENTITY), WORKER)
    token = root["access_token"]
    exchange = dict(subject_token=token, scopes=["orders:read"])
    child = request(ISS, "/token/exchange", exchange, WORKER)
    assert root["depth"] == 1 and child["depth"] == 2
    both(child["access_token"], 200)
    both(token, 403, VAULT)
    request(
        "pep-1", VAULT, token=token, expect=403, **{"X-Required-Scope": "orders:read"}
    )
    limited = request(
        ISS, "/token/exchange", dict(subject_token=token, scopes=[]), WORKER
    )
    both(limited["access_token"], 403)
    request(ISS, "/token/exchange", exchange, "agent-refund-bot", expect=403)
    create(root["jti"], "3_quarantine_lineage", expect=400, budget_lane="unknown")
    shed = create(root["jti"], "2_shed_scope", shed_scopes=["orders:read"])
    both(token, 403)
    q = create(root["jti"], "3_quarantine_lineage")
    request(ISS, "/token/exchange", exchange, WORKER, expect=403)
    rollback(q)
    assert (
        sql(f"SELECT status FROM token_lineages WHERE jti='{root['jti']}'")
        == "degraded"
    )
    both(token, 403)
    assert request(ISS, "/token/exchange", exchange, WORKER)["scopes"] == []
    rollback(shed)
    both(token, 200)
    assert (
        sql("SELECT current_actions FROM blast_budgets WHERE lane_id='zone:staging'")
        == "1"
    )
    print(
        "PASS issuer binding, both replicas, scope attenuation, overlapping rollback and dedup"
    )
    pending = create(
        IDENTITY, "4_hard_kill", target_type="identity", require_approval=False
    )
    assert pending["status"] == "pending_approval"
    approve(pending, 403, "operator")
    request(ISS, "/token/exchange", exchange, WORKER)
    approve(pending, 409)
    rollback(pending)
    kill = create(IDENTITY, "4_hard_kill", target_type="identity")
    assert approve(kill)["status"] == "human_approved"
    approve(kill, 409)
    both(token, 403)
    request(ISS, "/token/mint", {}, WORKER, expect=403)
    rollback(kill)
    both(token, 200)
    crit = create(
        "spiffe://vela.internal/ns/prod/sa/svc-billing",
        "4_hard_kill",
        expect=200,
        target_type="identity",
    )
    assert crit["status"] == "blocked_by_critical"
    print(
        "PASS role separation, stale approval, identity containment and critical-tier guard"
    )
    diversion = create(root["jti"], "3_quarantine_lineage", mode="decoy_divert")
    both(token, 403)
    data = request("pep-1", VAULT, token=token)
    canary = data.get("token") or data.get("credential") or data["data"]["value"]
    assert canary.startswith("vela_sk_live_")
    assert (
        request("pep-2", ORDERS, token=canary, expect=403)["tripwire"]
        == "canary_collusion_logged"
    )
    assert (
        sql(
            "SELECT count(*)>0 FROM audit_log WHERE event_type='canary_replay_detected'"
        )
        == "t"
    )
    other = request(ISS, "/token/mint", {}, WORKER)
    request(
        "pep-1",
        ORDERS,
        token=other["access_token"],
        expect=403,
        **{"X-Vela-Secret": canary},
    )
    assert (
        sql(
            "SELECT payload->>'replayed_by_root_jti' FROM audit_log WHERE event_type='canary_replay_detected' ORDER BY seq DESC LIMIT 1"
        )
        == other["jti"]
    )
    rollback(diversion)
    both(token, 200)
    print("PASS deployed decoy issuance and cross-replica canary tripwire")
    agent = request(ISS, "/token/mint", {}, "agent-refund-bot")
    agent_token = agent["access_token"]
    both(agent_token, 200, VAULT)
    shed = create(agent["jti"], "2_shed_scope", shed_scopes=["vault:read"])
    both(agent_token, 403, VAULT)
    both(agent_token, 200, "/svc-billing/billing/refunds")
    q = create(agent["jti"], "3_quarantine_lineage", ttl_seconds=2)
    both(agent_token, 403, "/svc-billing/billing/refunds")
    subprocess.run(COMPOSE + ["stop", CP], check=True)
    time.sleep(2.1)
    # Expiry must take effect at both PEPs even while control-plane is stopped
    both(agent_token, 200, "/svc-billing/billing/refunds")
    both(agent_token, 403, VAULT)
    subprocess.run(COMPOSE + ["start", CP], check=True)
    URL[CP] = (
        "https://"
        + subprocess.check_output(COMPOSE + ["port", CP, "8080"], text=True).strip()
    )
    for _ in range(50):
        if (
            sql(
                f"SELECT status FROM containment_actions WHERE action_id='{q['action_id']}'"
            )
            == "expired"
        ):
            break
        time.sleep(0.2)
    both(agent_token, 200, "/svc-billing/billing/refunds")
    both(agent_token, 403, VAULT)
    rollback(shed)
    both(agent_token, 200, VAULT)
    print("PASS real restart, expiry, residual restrictions and selective restoration")
    # Dedicated disposable lab only. Restore test inputs even on failure.
    try:
        sql(
            "UPDATE blast_budgets SET max_actions=current_actions WHERE lane_id='zone:staging'"
        )
        fresh = request(ISS, "/token/mint", {}, WORKER)
        pending = create(fresh["jti"], "3_quarantine_lineage", require_approval=True)
        assert approve(pending)["status"] == "blocked_by_budget"
        sql("UPDATE blast_budgets SET max_actions=5 WHERE lane_id='zone:staging'")
        sql("""INSERT INTO access_events(event_id,root_jti,identity_id,source_zone,target_service,
            target_resource,action,decision,status_code)
            SELECT 'smoke-'||i,'sample','sample','zone:staging','svc-orders','/orders/status','GET','allow',503
            FROM generate_series(1,100) i""")
        assert (
            create(fresh["jti"], "3_quarantine_lineage", expect=200)["status"]
            == "blocked_by_budget"
        )
        assert (
            sql(
                "SELECT breaker_tripped FROM blast_budgets WHERE lane_id='zone:staging'"
            )
            == "t"
        )
    finally:
        sql("DELETE FROM access_events WHERE event_id LIKE 'smoke-%'")
        sql(
            "UPDATE blast_budgets SET max_actions=5,breaker_tripped=false WHERE lane_id='zone:staging'"
        )
    print("PASS approval-time budget cap and telemetry-driven breaker")
    assert (
        sql("""WITH ordered AS (
        SELECT *,lag(entry_hash,1,repeat('0',64)) OVER (ORDER BY seq) AS expected
        FROM audit_log)
        SELECT bool_and(prev_hash=expected AND entry_hash=encode(digest(
          prev_hash || '|' || to_char(ts AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
          || '|' || actor || '|' || event_type || '|' || subject_id || '|' || payload::text,
          'sha256'),'hex')) FROM ordered""")
        == "t"
    )
    print("PASS intact audit chain across all transitions")


if __name__ == "__main__":
    run()
