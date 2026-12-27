# 9A. Local Enterprise-Pattern Mesh

Advanced · Enterprise Deployment Track · Local Docker Compose  · [MyAutoContain learning project](../README.md)

**Goal** — Promote your Core Track Python modules into a live, multi-replica local microservice mesh with mTLS network isolation, cross-replica PostgreSQL `LISTEN/NOTIFY` revocation push, least-privilege database roles, an emergency kill switch, and a restart expiry sweep.

---

## Before you start · The big picture

In Lessons 1–8, every piece of **Vela Fulfillment** (`spiffe://vela.internal`) ran inside a single Python process talking to one local Postgres database. That is ideal for learning the algorithms, but real production fleets do not live inside one process.

Think of moving from a single-room security desk to a real fulfillment warehouse with **two separate badge-reader turnstiles (`pep-1` and `pep-2`)** guarding three locked rooms (`svc-orders`, `svc-billing`, and `vault`). Three things change the moment you split into real network services:

1. **No side doors:** The three backend rooms sit behind an `internal: true` network and require **mutual TLS (mTLS)** certificates carrying SPIFFE URIs (`URI:spiffe://vela.internal/...`). Nobody on the outside can walk past the turnstiles to hit `vault` directly.
2. **Instant cross-turnstile cancellation:** If `control-plane` cancels a stolen root badge (`root_jti`), **both** `pep-1` and `pep-2` must learn about it in under 2 seconds—otherwise an attacker bounced at Door 1 simply walks through Door 2 using a stale cache. Here, PostgreSQL `LISTEN/NOTIFY` on channel `caep_revocations` broadcasts the RFC 8417 CAEP revocation (`D3-ANCI`) to every replica simultaneously.
3. **Strict separation of powers in the database:** The turnstiles (`pep_reader`) can read policy and log `access_events`, but cannot alter `containment_actions` or forge `audit_log` rows. Even `engine_writer` cannot `UPDATE` or `DELETE` `audit_log`—every audit record must pass through the `SECURITY DEFINER` function `append_audit_log(...)`.

```mermaid
flowchart LR
    Client["Client / Workload"] -->|"JWT-SVID"| PEP1["pep-1 (pep_reader)"]
    Client -->|"JWT-SVID"| PEP2["pep-2 (pep_reader)"]
    Client -.->|"Direct bypass blocked"| Vault
    PEP1 -->|"mTLS (internal: true)"| Orders["svc-orders"]
    PEP1 -->|"mTLS (internal: true)"| Billing["svc-billing (critical_tier)"]
    PEP2 -->|"mTLS (internal: true)"| Vault["vault"]
    Issuer["token-issuer (root_jti guard)"] --> PG[("PostgreSQL 17")]
    CP["control-plane (engine_writer)"] -->|"NOTIFY caep_revocations"| PG
    PG -->|"LISTEN push (<2s)"| PEP1
    PG -->|"LISTEN push (<2s)"| PEP2
```

---

## What you need

- **Docker** (running) with Docker Compose v2 (`docker compose version`)
- **OpenSSL CLI** (`openssl version`) and **`curl`**
- **Python 3.12+** (only if inspecting JSON outputs with `python3 -m json.tool`)
- Completed **Lessons 1–8** (you already know SPIFFE JWT-SVIDs, RFC 8693 exchange, CAEP revocations, least-privilege roles, and `append_audit_log(...)`)
- Repository root open in your terminal, with [`deployment/docker-compose.yml`](../deployment/docker-compose.yml), [`deployment/init.sql`](../deployment/init.sql), and [`deployment/generate_certs.sh`](../deployment/generate_certs.sh) ready

> **Tip:** Save your mini-project output in `practice/lesson-09a/`. All local certificates generated in `deployment/certs/` are gitignored and stay strictly on your laptop.

---

## Step 1 · Generate local SPIFFE-SAN mTLS certificates

Before booting the mesh, mint a local root Certificate Authority (CA) and leaf certificates containing SPIFFE Subject Alternative Names (`URI:spiffe://vela.internal/...`) for `pep-gateway`, `control-plane`, `token-issuer`, `svc-orders`, `svc-billing`, and `vault`.

**Predict:** If a curl client connects directly to an internal backend without a client certificate signed by this local CA, what should happen? *(The TLS handshake fails before an HTTP request is even parsed.)*

**Run:**

```bash
bash deployment/generate_certs.sh
ls -la deployment/certs/
```

**Check:** Verify that the generated `pep-gateway` leaf certificate embeds the expected SPIFFE URI SAN:

```bash
openssl x509 -in deployment/certs/pep-1.crt -noout -subject -ext subjectAltName
```

**Expected output (similar to):**

```text
subject=CN=pep-1, O=Vela Fulfillment
X509v3 Subject Alternative Name:
    DNS:pep-1, DNS:pep-gateway, DNS:localhost, IP Address:127.0.0.1, URI:spiffe://vela.internal/ns/prod/sa/pep-gateway
```

**Why this matters:** Every hop between `pep-gateway` and the internal backends authenticates *both* sides cryptographically using workload identity rather than trusting a shared network IP.

---

## Step 2 · Boot the 9A HA mesh and check `/healthz` and `/readyz`

Start the full local enterprise mesh (`postgres`, `token-issuer`, `control-plane`, `pep-1`, `pep-2`, `svc-orders`, `svc-billing`, and `vault`).

**Run:**

```bash
make up-9a
# Or equivalently:
# docker compose -f deployment/docker-compose.yml up -d --build --wait
docker compose -f deployment/docker-compose.yml ps
```

Now verify liveness (`/healthz`) and readiness (`/readyz`) across `control-plane`, `token-issuer`, and both PEP replicas:

```bash
for url in \
  https://127.0.0.1:8080/readyz \
  https://127.0.0.1:8081/readyz \
  https://127.0.0.1:8082/readyz \
  https://127.0.0.1:8083/readyz; do
  echo "=== $url ==="
  curl --cacert deployment/certs/ca.crt -fsS "$url" && echo
done
```

**Check:**
- All eight services are running. Inspect the configured health checks with `docker compose -f deployment/docker-compose.yml ps`.
- Every `/readyz` endpoint returns HTTP `200`. Remember the **Cold-Start Invariant**: if `postgres` is unreachable at boot, `pep-1` and `pep-2` must return `503` on `/readyz` rather than serving unverified traffic.

---

## Step 3 · Verify network isolation (no direct backend bypass)

Notice in [`deployment/docker-compose.yml`](../deployment/docker-compose.yml) that `svc-orders`, `svc-billing`, and `vault` sit exclusively on the `internal: true` backend network and publish **zero** host ports.

**Predict** what happens when a gateway connects to the correct backend port but omits its client certificate.

```bash
docker compose -f deployment/docker-compose.yml exec -T pep-1 python3 - <<'PY'
import ssl, urllib.request
ctx=ssl.create_default_context(cafile="/certs/ca.crt")
try:
    urllib.request.urlopen("https://vault:8080/healthz", context=ctx, timeout=3)
except OSError as exc:
    print("No client certificate", type(exc).__name__)
else:
    raise AssertionError("Backend accepted an unauthenticated connection")
ctx.load_cert_chain("/certs/pep-1.crt","/certs/pep-1.key")
assert urllib.request.urlopen("https://vault:8080/healthz",context=ctx,timeout=3).status==200
PY
```

The second connection confirms that the backend is reachable. Each service sees only its own certificate bundle. The CA private key stays on the host.

## Step 4 · Trigger a live cross-replica CAEP revocation (`LISTEN/NOTIFY`)

Now prove that a single revocation at `control-plane` immediately cancels a compromised `root_jti` across **both** `pep-1` and `pep-2` at the one-second sample—and blocks `token-issuer` from minting sibling tokens.

**Predict:**
1. Mint a `staging-worker` root JWT-SVID from `token-issuer`, exchange it via `/token/exchange` to get a child token, and warm **both** `pep-1` and `pep-2` caches with a valid request.
2. Quarantine the `root_jti` at `control-plane`.
3. Immediately send requests with the cached child token to **both** `pep-1` and `pep-2`, and attempt a new `/token/exchange` at `token-issuer`.
4. What HTTP status should all three return? *(403 / revoked — the sample checks propagation without assuming that delivery is instantaneous.)*

**Run:**

```bash
# 1. Mint root token for staging-worker
ROOT_RESP=$(curl --cacert deployment/certs/ca.crt -fsS --cert deployment/certs/staging-worker.crt --key deployment/certs/staging-worker.key -X POST https://127.0.0.1:8083/token/mint \
  -H 'Content-Type: application/json' \
  -d '{"identity_id":"spiffe://vela.internal/ns/staging/sa/staging-worker","scopes":["orders:read"]}')
ROOT_TOKEN=$(echo "$ROOT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")
ROOT_JTI=$(echo "$ROOT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['jti'])")

# 2. Exchange for a child token (RFC 8693)
CHILD_RESP=$(curl --cacert deployment/certs/ca.crt -fsS --cert deployment/certs/staging-worker.crt --key deployment/certs/staging-worker.key -X POST https://127.0.0.1:8083/token/exchange \
  -H 'Content-Type: application/json' \
  -d "{\"subject_token\":\"$ROOT_TOKEN\",\"scopes\":[\"orders:read\"]}")
CHILD_TOKEN=$(echo "$CHILD_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# 3. Warm BOTH PEP caches
curl --cacert deployment/certs/ca.crt -s -o /dev/null -w "pep-1 warm: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" https://127.0.0.1:8081/svc-orders/orders/status
curl --cacert deployment/certs/ca.crt -s -o /dev/null -w "pep-2 warm: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" https://127.0.0.1:8082/svc-orders/orders/status

# 4. Quarantine root_jti at control-plane (broadcasts NOTIFY caep_revocations)
curl --cacert deployment/certs/ca.crt -fsS --cert deployment/certs/operator.crt --key deployment/certs/operator.key -X POST https://127.0.0.1:8080/containment/actions \
  -H 'Content-Type: application/json' \
  -d "{\"incident_id\":\"inc-9a-live\",\"target_type\":\"lineage\",\"target_id\":\"$ROOT_JTI\",\"rung\":\"3_quarantine_lineage\",\"budget_lane\":\"zone:staging\",\"ttl_seconds\":60}" | python3 -m json.tool

# 5. Wait 1 second, then test BOTH replicas + token-issuer exchange guard
sleep 1
curl --cacert deployment/certs/ca.crt -s -o /dev/null -w "pep-1 after CAEP: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" https://127.0.0.1:8081/svc-orders/orders/status
curl --cacert deployment/certs/ca.crt -s -o /dev/null -w "pep-2 after CAEP: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" https://127.0.0.1:8082/svc-orders/orders/status
curl --cacert deployment/certs/ca.crt -s -o /dev/null -w "token-issuer sibling mint: %{http_code}\n" --cert deployment/certs/staging-worker.crt --key deployment/certs/staging-worker.key -X POST https://127.0.0.1:8083/token/exchange \
  -H 'Content-Type: application/json' \
  -d "{\"subject_token\":\"$ROOT_TOKEN\",\"scopes\":[\"orders:read\"]}"
```

**Check:**
- `pep-1 warm` and `pep-2 warm`: `200`
- `pep-1 after CAEP` and `pep-2 after CAEP`: `403` (both replicas evicted the lineage via PostgreSQL `LISTEN/NOTIFY` in `<2s`)
- `token-issuer sibling mint`: `403` (the root-lineage exchange guard blocked sibling minting at the source)

---

## Step 5 · Prove least-privilege DB roles & `append_audit_log(...)` immutability

Verify that PostgreSQL itself enforces separation of powers—not just application code.

**Predict:** If someone connects as `pep_reader` or `engine_writer` and tries to `INSERT`, `UPDATE`, or `DELETE` a row directly in `audit_log`, will PostgreSQL allow it? *(No — direct DML on `audit_log` is revoked from all runtime roles.)*

**Run:**

```bash
docker compose -f deployment/docker-compose.yml exec -T postgres \
  psql -U pep_reader -d myautocontain \
  -c "INSERT INTO audit_log(actor, event_type, subject_id, payload, prev_hash, entry_hash) VALUES ('rogue','fake','x','{}','0','0');" 2>&1 || true

docker compose -f deployment/docker-compose.yml exec -T postgres \
  psql -U engine_writer -d myautocontain \
  -c "DELETE FROM audit_log;" 2>&1 || true

docker compose -f deployment/docker-compose.yml exec -T postgres \
  psql -U auditor_ro -d myautocontain \
  -c "SELECT seq, actor, event_type, subject_id, left(entry_hash, 12) AS hash_prefix FROM audit_log ORDER BY seq DESC LIMIT 5;"
```

**Check:**
- The `pep_reader` `INSERT` fails with `ERROR: permission denied for table audit_log`.
- The `engine_writer` `DELETE` fails with `ERROR: permission denied for table audit_log`.
- The `auditor_ro` `SELECT` succeeds and displays the hash-chained entries written exclusively via `append_audit_log(...)`.

---

## Step 6 · Recovery and approval drill

The [live regression suite](../tests/mesh_smoke.py) checks restart expiry while a scope restriction remains, stale approvals, identity-wide kills, both gateways, decoy replay, budget caps and a telemetry-driven circuit breaker. Use a **fresh disposable** mesh. The suite stops and starts the lab control plane and inserts synthetic telemetry.

```bash
# This removes the existing Lesson 9A lab containers and anonymous data volumes.
make down-9a
docker compose -f deployment/docker-compose.yml --profile decoy up -d --build --wait --wait-timeout 90
mkdir -p practice/lesson-09a
python3 tests/mesh_smoke.py > practice/lesson-09a/live-checks.txt
cat practice/lesson-09a/live-checks.txt
```

The operator proposes `4_hard_kill` with `target_type=identity` and a full SPIFFE URI. A separate certificate, `approver.crt`, submits the returned `state_hash` and `version` to `/containment/actions/{action_id}/approve`. The server derives both roles from certificates. The emergency lane accepts approval-gated scope shedding only.

Set `CONTAIN_KILL_SWITCH=1` on the control plane. New proposals and approvals return `skipped`. Existing restrictions, token checks, expiry and explicit rollback remain in effect.

```bash
CONTAIN_KILL_SWITCH=1 docker compose -f deployment/docker-compose.yml up -d --wait control-plane
curl --cacert deployment/certs/ca.crt -fsS https://127.0.0.1:8080/healthz
CONTAIN_KILL_SWITCH=0 docker compose -f deployment/docker-compose.yml up -d --wait control-plane
```

## Mini-project

Use the test output and audit rows to explain why rolling back a quarantine can leave a lineage degraded. Record observed results and any failing stage. When finished, remove the disposable mesh with `make down-9a`. The separate Lesson 1 database is unaffected.

---

[← Lesson 8 · Simulate Bounded Containment](08-bounded-containment-simulation.md) | [Course Map](../README.md) | [Lesson 9B · Independent Cloud Containment on GCP →](09b-gcp-independent-containment.md)
