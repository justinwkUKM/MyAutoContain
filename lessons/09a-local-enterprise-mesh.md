# 9A. Local Enterprise-Pattern Mesh

Advanced · Enterprise Deployment Track · Local Docker Compose (`<420 MB` RAM, `<10s` boot) · [MyAutoContain learning project](../README.md)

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
openssl x509 -in deployment/certs/pep-gateway.crt -noout -subject -ext subjectAltName
```

**Expected output (similar to):**

```text
subject=CN=pep-gateway.vela.internal
X509v3 Subject Alternative Name:
    URI:spiffe://vela.internal/ns/prod/sa/pep-gateway, DNS:pep-gateway, DNS:pep-1, DNS:pep-2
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
  http://127.0.0.1:8080/readyz \
  http://127.0.0.1:8081/readyz \
  http://127.0.0.1:8082/readyz \
  http://127.0.0.1:8083/readyz; do
  echo "=== $url ==="
  curl -fsS "$url" && echo
done
```

**Check:**
- All services report `healthy` in `docker compose ps`, using `<420 MB` total RAM (`docker stats --no-stream`).
- Every `/readyz` endpoint returns HTTP `200`. Remember the **Cold-Start Invariant**: if `postgres` is unreachable at boot, `pep-1` and `pep-2` must return `503` on `/readyz` rather than serving unverified traffic.

---

## Step 3 · Verify network isolation (no direct backend bypass)

Notice in [`deployment/docker-compose.yml`](../deployment/docker-compose.yml) that `svc-orders`, `svc-billing`, and `vault` sit exclusively on the `internal: true` backend network and publish **zero** host ports.

**Predict:** What happens if a rogue container on the public edge network tries to reach `vault` directly without going through `pep-1` or `pep-2`?

**Run:**

```bash
docker compose -f deployment/docker-compose.yml exec -T pep-1 \
  python3 -c "import urllib.request; print(urllib.request.urlopen('http://vault:9000/healthz', timeout=2).status)" 2>&1 || true
```

**Check:** Expect either a connection refusal / TLS handshake error (if mTLS is enforced on `vault`) or a network isolation failure from any container not attached to the `internal` network. Backends are only reachable via the mTLS-authenticated PEP gateways.

---

## Step 4 · Trigger a live cross-replica CAEP revocation (`LISTEN/NOTIFY`)

Now prove that a single revocation at `control-plane` immediately cancels a compromised `root_jti` across **both** `pep-1` and `pep-2` in `<2s` with `0` cache-lag hits—and blocks `token-issuer` from minting sibling tokens.

**Predict:**
1. Mint a `staging-worker` root JWT-SVID from `token-issuer`, exchange it via `/token/exchange` to get a child token, and warm **both** `pep-1` and `pep-2` caches with a valid request.
2. Quarantine the `root_jti` at `control-plane`.
3. Immediately send requests with the cached child token to **both** `pep-1` and `pep-2`, and attempt a new `/token/exchange` at `token-issuer`.
4. What HTTP status should all three return? *(403 / revoked — zero cache-lag hits and zero post-revocation sibling mints!)*

**Run:**

```bash
# 1. Mint root token for staging-worker
ROOT_RESP=$(curl -fsS -X POST http://127.0.0.1:8083/token/issue \
  -H 'Content-Type: application/json' \
  -d '{"identity_id":"spiffe://vela.internal/ns/staging/sa/staging-worker","scopes":["orders:read"]}')
ROOT_TOKEN=$(echo "$ROOT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
ROOT_JTI=$(echo "$ROOT_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['jti'])")

# 2. Exchange for a child token (RFC 8693)
CHILD_RESP=$(curl -fsS -X POST http://127.0.0.1:8083/token/exchange \
  -H 'Content-Type: application/json' \
  -d "{\"subject_token\":\"$ROOT_TOKEN\",\"requested_scopes\":[\"orders:read\"]}")
CHILD_TOKEN=$(echo "$CHILD_RESP" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# 3. Warm BOTH PEP caches
curl -s -o /dev/null -w "pep-1 warm: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" http://127.0.0.1:8081/svc-orders/items
curl -s -o /dev/null -w "pep-2 warm: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" http://127.0.0.1:8082/svc-orders/items

# 4. Quarantine root_jti at control-plane (broadcasts NOTIFY caep_revocations)
curl -fsS -X POST http://127.0.0.1:8080/contain \
  -H 'Content-Type: application/json' \
  -d "{\"incident_id\":\"inc-9a-live\",\"target_type\":\"lineage\",\"target_id\":\"$ROOT_JTI\",\"rung\":\"3_quarantine_lineage\",\"budget_lane\":\"zone:staging\",\"ttl_seconds\":60}" | python3 -m json.tool

# 5. Wait 1 second, then test BOTH replicas + token-issuer exchange guard
sleep 1
curl -s -o /dev/null -w "pep-1 after CAEP: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" http://127.0.0.1:8081/svc-orders/items
curl -s -o /dev/null -w "pep-2 after CAEP: %{http_code}\n" -H "Authorization: Bearer $CHILD_TOKEN" http://127.0.0.1:8082/svc-orders/items
curl -s -o /dev/null -w "token-issuer sibling mint: %{http_code}\n" -X POST http://127.0.0.1:8083/token/exchange \
  -H 'Content-Type: application/json' \
  -d "{\"subject_token\":\"$ROOT_TOKEN\",\"requested_scopes\":[\"orders:read\"]}"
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

## Step 6 · Test `CONTAIN_KILL_SWITCH=1` and restart expiry sweep

Every autonomous containment system needs a physical emergency stop and a clean recovery path after a control-plane crash.

**Run (restart & downtime expiry sweep):**

1. Create a short-TTL (`ttl_seconds=3`) containment action at `control-plane`.
2. Stop `control-plane` for 5 seconds while the TTL expires during downtime.
3. Restart `control-plane`. On startup, `control-plane` runs its transactional expiry sweep (`SELECT ... FOR UPDATE SKIP LOCKED` + `UPDATE ... RETURNING`), restores `token_lineages` if no other active action covers that `root_jti`, and logs one rollback entry per swept row via `append_audit_log(...)`.

```bash
docker compose -f deployment/docker-compose.yml stop control-plane
sleep 5
docker compose -f deployment/docker-compose.yml start control-plane
docker compose -f deployment/docker-compose.yml logs --tail=20 control-plane
```

**Run (`CONTAIN_KILL_SWITCH=1`):**

```bash
CONTAIN_KILL_SWITCH=1 docker compose -f deployment/docker-compose.yml up -d pep-1 pep-2 control-plane
curl -fsS http://127.0.0.1:8080/healthz && echo
# Restore normal enforcement when finished:
CONTAIN_KILL_SWITCH=0 docker compose -f deployment/docker-compose.yml up -d pep-1 pep-2 control-plane
```

**Check:**
- When `CONTAIN_KILL_SWITCH=1` is active, enforcement pauses cleanly (observe-only) and logs the kill-switch transition.
- After `control-plane` restarts, expired containment actions transition to `status='expired'` and emit rollback entries in `audit_log`.

<details>
<summary>Optional Bonus: Run with real SPIRE Workload API (<code>--profile spire</code>)</summary>

Outside the core pass criteria, [`deployment/docker-compose.yml`](../deployment/docker-compose.yml) includes an optional `spire` profile (`--profile spire`) that swaps static OpenSSL-generated leaf certs for live SPIRE Server + Agent X.509-SVID rotation. Start it with:

```bash
docker compose -f deployment/docker-compose.yml --profile spire up -d
```

Because SPIRE adds extra containers and boot time, keep the default OpenSSL CA profile for fast daily labs and CI.

</details>

---

## Step 7 · Mini-project: capture your live containment receipt

Create `practice/lesson-09a/live-containment-receipt.json` summarizing your live run across all four checks:

```bash
mkdir -p practice/lesson-09a
cat <<'JSON' > practice/lesson-09a/live-containment-receipt.json
{
  "lesson": "09a",
  "replicas_evicted_under_2s": ["pep-1", "pep-2"],
  "cache_lag_hits": 0,
  "post_revocation_sibling_mints": 0,
  "direct_backend_bypass_blocked": true,
  "audit_log_direct_dml_denied": true,
  "restart_expiry_sweep_verified": true,
  "kill_switch_verified": true
}
JSON
```

**Pass criterion:**
- Pivot quarantined across **both** `pep-1` and `pep-2` in `<2s` (`cache_lag_hits == 0`, `post_revocation_sibling_mints == 0`).
- Direct backend bypass blocked by mTLS and `internal: true` network isolation.
- PostgreSQL denies direct `INSERT`/`UPDATE`/`DELETE` on `audit_log` for `pep_reader` and `engine_writer`.
- `control-plane` restart reloads active state and sweeps expired actions cleanly.

When finished, shut down the mesh cleanly with:

```bash
make down-9a
```

---

<details>
<summary>Second-pass build spec (architecture & service contract)</summary>

- **Services:** `postgres:17-alpine`, `token-issuer`, `control-plane`, `pep-1`, `pep-2`, `svc-orders`, `svc-billing` (`critical_tier=true`), `vault`.
- **Network:** Edge network for `pep-1`/`pep-2`/`control-plane`/`token-issuer`; `internal: true` backend network for `svc-orders`/`svc-billing`/`vault`.
- **DB Roles (`deployment/init.sql`):** `pep_reader`, `engine_writer`, `auditor_ro`; `append_audit_log(...)` `SECURITY DEFINER` with `pg_advisory_xact_lock`.
- **CAEP Push:** `NOTIFY caep_revocations` from `control-plane`, `LISTEN caep_revocations` in both PEP replicas.

</details>

---

[← Lesson 8 · Simulate Bounded Containment](08-bounded-containment-simulation.md) | [Course Map](../README.md) | [Lesson 9B · Independent Cloud Containment on GCP →](09b-gcp-independent-containment.md)
