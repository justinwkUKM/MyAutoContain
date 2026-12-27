"""Lesson 9C. Run only on the disposable local Compose database."""

import json
import subprocess
import time
from pathlib import Path

from mesh_smoke import (
    COMPOSE,
    GATES,
    ISS,
    ORDERS,
    VAULT,
    WORKER,
    both,
    create,
    request,
    rollback,
)


def run():
    root = request(ISS, "/token/mint", {}, WORKER)
    clean = request(ISS, "/token/mint", {}, WORKER)["access_token"]
    billing = request(ISS, "/token/mint", {}, "svc-billing")["access_token"]
    agent = request(ISS, "/token/mint", {}, "agent-refund-bot")["access_token"]
    observed = create(root["jti"], "1_observe", ttl_seconds=180)
    both(root["access_token"], 200)
    q = create(root["jti"], "3_quarantine_lineage", ttl_seconds=180)
    both(root["access_token"], 403)
    checks = {}
    try:
        subprocess.run(COMPOSE + ["pause", "postgres"], check=True)
        time.sleep(32)
        request(ISS, "/token/exchange", {"subject_token": clean}, WORKER, expect=503)
        checks["issuer"] = 503
        for gate in GATES:
            results = {}
            for label, tok, path, expected in [
                ("cached_revocation", root["access_token"], ORDERS, 403),
                ("orders_baseline", clean, ORDERS, 200),
                ("orders_novel", clean, "/svc-orders/orders/list", 403),
                ("billing_baseline", billing, ORDERS, 200),
                ("billing_novel", billing, "/svc-orders/orders/list", 403),
                ("vault_novel", agent, VAULT, 403),
            ]:
                request(gate, path, token=tok, expect=expected)
                results[label] = expected
            assert request(gate, "/readyz")["db_healthy"] is False
            checks[gate] = results
    finally:
        subprocess.run(COMPOSE + ["unpause", "postgres"], check=True)
        time.sleep(3)
        rollback(q)
        rollback(observed)
    both(root["access_token"], 200)
    dest = Path("practice/lesson-09c/outage-results.json")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(checks, indent=2) + "\n")
    print(dest, checks)


if __name__ == "__main__":
    run()
