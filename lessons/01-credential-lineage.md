# 1. Mint & Trace a Credential Lineage

Easy · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Start a local PostgreSQL 17 database with the `MyAutoContain` schema, mint a 3-hop **ES256 SPIFFE JWT-SVID** chain using **RFC 8693** token exchange, load the `seed=42` synthetic telemetry into PostgreSQL, and reconstruct a `depth=3` credential chain from leaf to `root_jti` using `WITH RECURSIVE`.

---

## What you need

- **Docker** (running) with Docker Compose
- **Python 3.12+** and **OpenSSL**
- **Port `55432`** free on your machine (or pick another local port if `55432` is busy)
- A terminal open in the `MyAutoContain` repository root

> **Tip:** Copy each `bash` block as a whole. Save your mini-project output in `practice/lesson-01/`.

---

## Before you start · The big picture

Inside **Vela Fulfillment** (`spiffe://vela.internal`), every service badge carries a cryptographic family tree. When `staging-worker` starts a shift, the badge desk (`token-issuer`) prints a **root badge** (`depth = 1`, `parent_jti = NULL`, `root_jti = jti`). If that worker hands off a sub-task to another service, it exchanges its badge for a **child badge** (`depth = 2`) with equal or narrower scopes, and that service can exchange again for a **leaf badge** (`depth = 3`).

```mermaid
flowchart LR
    R["Root Badge (depth=1)\njti = root_jti\nscope: orders:read"] --> C["Child Badge (depth=2)\nparent_jti = root_jti\nscope: orders:read"]
    C --> L["Leaf Badge (depth=3)\nparent_jti = child_jti\nscope: orders:read"]
    L --> DB[("PostgreSQL 17\ntoken_lineages\nWITH RECURSIVE")]
```

In real systems, **SPIFFE** (*Secure Production Identity Framework for Everyone*) gives each workload a cryptographic URI (`spiffe://vela.internal/...`), and **OAuth 2.0 Token Exchange (RFC 8693)** records the handoff. Storing each badge in PostgreSQL's `token_lineages` table lets you walk backward from any suspicious leaf request to the exact `root_jti` that started the chain—in a single SQL query.

---

## Step 1 · Set up your Python environment and local PostgreSQL 17 database

Create a virtual environment and install `psycopg[binary]`, `cryptography`, and `pytest`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Start a single local **PostgreSQL 17** container and load `deployment/init.sql` (which creates all 7 tables, 3 least-privilege roles, and the `append_audit_log(...)` function):

```bash
docker run -d --name myautocontain-db \
  -e POSTGRES_DB=myautocontain \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=vela_local_dev \
  -p 127.0.0.1:55432:5432 \
  postgres:17-alpine

# Wait ~3 seconds for Postgres to accept connections, then apply init.sql
until docker exec myautocontain-db pg_isready -U postgres -d myautocontain >/dev/null 2>&1; do sleep 1; done
docker exec -i myautocontain-db psql -v ON_ERROR_STOP=1 -U postgres -d myautocontain < deployment/init.sql
```

**Verify Step 1:** List the 7 tables created by `deployment/init.sql`:

```bash
docker exec myautocontain-db psql -U postgres -d myautocontain -c '\dt'
```

**Expected output:** You should see 7 tables: `access_events`, `audit_log`, `blast_budgets`, `containment_actions`, `decoy_canaries`, `identities`, and `token_lineages`.

> **Pausing the lab later:** Stop the container anytime with `docker stop myautocontain-db` and resume with `docker start myautocontain-db`. Your data stays intact.

---

## Step 2 · Mint and verify a 3-hop ES256 SPIFFE JWT-SVID chain

Before loading the full synthetic dataset, mint a real **ES256** (ECDSA P-256 + SHA-256) signed 3-hop chain in Python and verify every signature.

**Predict:** If we tamper with `depth` or `root_jti` in the leaf JWT payload without the private key, will ES256 signature verification pass or fail?

Run this script to mint `root → child → leaf` badges and save the receipt to `practice/lesson-01/lineage-receipt.json`:

```bash
mkdir -p practice/lesson-01
python3 - <<'PY'
import base64, json, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def sign_es256(priv_key, payload: dict) -> str:
    header = {"alg": "ES256", "typ": "JWT", "kid": "vela-issuer-key-1"}
    signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(payload, separators=(',', ':')).encode())}"
    sig = priv_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig)
    return f"{signing_input}.{b64u(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"

def verify_es256(pub_key, token: str) -> dict:
    h, p, s = token.split(".")
    pad = lambda x: x + "=" * (-len(x) % 4)
    raw = base64.urlsafe_b64decode(pad(s))
    assert len(raw) == 64
    signature = encode_dss_signature(int.from_bytes(raw[:32],"big"),int.from_bytes(raw[32:],"big"))
    pub_key.verify(signature, f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256()))
    return json.loads(base64.urlsafe_b64decode(pad(p)))

priv = ec.generate_private_key(ec.SECP256R1())
pub = priv.public_key()
now = int(time.time())

# Hop 1: Root JWT-SVID
root_payload = {
    "iss": "spiffe://vela.internal/issuer",
    "aud": "spiffe://vela.internal/ns/prod/sa/pep-gateway",
    "sub": "spiffe://vela.internal/ns/staging/sa/staging-worker",
    "jti": "jti-demo-root-001",
    "root_jti": "jti-demo-root-001",
    "parent_jti": None,
    "depth": 1,
    "scope": ["orders:read"],
    "iat": now,
    "exp": now + 900,
}
# Hop 2: RFC 8693 Token Exchange (child)
child_payload = {
    **root_payload,
    "jti": "jti-demo-child-002",
    "parent_jti": "jti-demo-root-001",
    "depth": 2,
    "act": {"sub": "spiffe://vela.internal/ns/prod/sa/svc-orders"},
    "scope": ["orders:read"],
}
# Hop 3: RFC 8693 Token Exchange (leaf)
leaf_payload = {
    **root_payload,
    "jti": "jti-demo-leaf-003",
    "parent_jti": "jti-demo-child-002",
    "depth": 3,
    "act": {"sub": "spiffe://vela.internal/ns/prod/sa/svc-billing"},
    "scope": ["orders:read"],
}

chain = []
for payload in (root_payload, child_payload, leaf_payload):
    tok = sign_es256(priv, payload)
    verified = verify_es256(pub, tok)
    chain.append({"jti": verified["jti"], "parent_jti": verified["parent_jti"], "root_jti": verified["root_jti"], "depth": verified["depth"], "signature_valid": True})

with open("practice/lesson-01/lineage-receipt.json", "w") as f:
    json.dump({"alg": "ES256", "chain": chain}, f, indent=2)

print(json.dumps(chain, indent=2))
PY
```

**Expected output:** A 3-element JSON array showing `jti-demo-root-001` (`depth: 1`), `jti-demo-child-002` (`depth: 2`), and `jti-demo-leaf-003` (`depth: 3`), all with `"signature_valid": true`.

---

## Step 3 · Generate `seed=42` telemetry and load it into PostgreSQL

The synthetic incident deliberately includes overprivileged descendants. The live issuer narrows scopes, so it will refuse those extra grants. Generate the deterministic synthetic dataset and import `identities.jsonl`, `token_lineages.jsonl`, and `access_events.jsonl` into your local PostgreSQL 17 database:

```bash
python3 scripts/generate_telemetry.py --seed 42 --out-dir generated

python3 - <<'PY'
import json
import psycopg

conn = psycopg.connect("postgresql://postgres:vela_local_dev@127.0.0.1:55432/myautocontain")
with conn, conn.cursor() as cur:
    with open("generated/identities.jsonl") as f:
        for line in f:
            r = json.loads(line)
            cur.execute("""
                INSERT INTO identities (identity_id, workload_type, blast_zone, critical_tier, allowed_scopes, baseline_targets)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (identity_id) DO NOTHING
            """, (r["identity_id"], r["workload_type"], r["blast_zone"], r["critical_tier"], r["allowed_scopes"], r["baseline_targets"]))

    with open("generated/token_lineages.jsonl") as f:
        for line in f:
            r = json.loads(line)
            cur.execute("""
                INSERT INTO token_lineages (jti, root_jti, parent_jti, identity_id, depth, issued_scopes, effective_scopes, issued_at, expires_at, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (jti) DO NOTHING
            """, (r["jti"], r["root_jti"], r["parent_jti"], r["identity_id"], r["depth"], r["issued_scopes"], r["effective_scopes"], r["issued_at"], r["expires_at"], r["status"]))

    with open("generated/access_events.jsonl") as f:
        for line in f:
            r = json.loads(line)
            cur.execute("""
                INSERT INTO access_events (event_id, ts, jti, root_jti, identity_id, source_zone, target_service, target_resource, action, required_scope, decision, novel_edge, status_code, latency_ms, caep_cache_hit)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (event_id) DO NOTHING
            """, (r["event_id"], r["ts"], r["jti"], r["root_jti"], r["identity_id"], r["source_zone"], r["target_service"], r["target_resource"], r["action"], r["required_scope"], r["decision"], r["novel_edge"], r["status_code"], r["latency_ms"], r.get("caep_cache_hit", False)))

    for tbl in ("identities", "token_lineages", "access_events"):
        cur.execute(f"SELECT count(*) FROM {tbl}")
        print(f"{tbl:16s}: {cur.fetchone()[0]} rows")
PY
```

**Check:** Re-running the import script prints the exact same row counts thanks to `ON CONFLICT (...) DO NOTHING`—making telemetry loading safely idempotent.

---

## Step 4 · Trace a `depth=3` chain from leaf to `root_jti` with `WITH RECURSIVE`

Now ask PostgreSQL to start from a `depth = 3` leaf badge (from the `artex_burst_pivot` scenario) and walk backward through `parent_jti` all the way to `root_jti`:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
WITH RECURSIVE lineage_walk AS (
    -- Anchor: pick one depth=3 leaf badge
    (SELECT jti, parent_jti, root_jti, identity_id, depth, issued_scopes, status
    FROM token_lineages
    WHERE depth = 3
    ORDER BY issued_at ASC
    LIMIT 1)

    UNION ALL

    -- Recursive step: walk to parent_jti until parent_jti IS NULL
    SELECT p.jti, p.parent_jti, p.root_jti, p.identity_id, p.depth, p.issued_scopes, p.status
    FROM token_lineages p
    JOIN lineage_walk c ON p.jti = c.parent_jti
)
SELECT depth, jti, parent_jti, root_jti, identity_id, issued_scopes, status
FROM lineage_walk
ORDER BY depth ASC;
SQL
```

**Expected output:** 3 rows ordered by `depth` (`1 → 2 → 3`), all sharing the exact same `root_jti`, with `depth = 1` having `parent_jti = NULL` and `jti = root_jti`.

---

## Step 5 · Mini-project & self-check

Append your `WITH RECURSIVE` trace result to `practice/lesson-01/lineage-receipt.json` (or save a second key `"postgres_recursive_trace"` inside `practice/lesson-01/lineage-receipt.json`) showing:
1. The 3-hop ES256-verified chain from Step 2.
2. The `root_jti`, `parent_jti`, `jti`, and `depth` of the `depth = 3` chain reconstructed from PostgreSQL in Step 4.

> **Pass:** `WITH RECURSIVE` reconstructs the full `depth=3` chain from leaf to `root_jti` with valid ES256 signatures.

### Quick self-check

1. Why does `token_lineages` store **both** `parent_jti` and `root_jti`?
2. What happens if you run the loader script from Step 3 twice in a row?
3. Why does RFC 8693 token exchange matter more for containment than a single flat JWT?

<details>
<summary>Check your answers</summary>

1. `parent_jti` preserves the exact hop-by-hop graph for forensics (`WITH RECURSIVE`), while indexed `root_jti` lets the Policy Enforcement Point (`PEP`) quarantine the entire family tree in O(1) lookup time without running a recursive join on every request.
2. Row counts remain identical because every insert uses `ON CONFLICT (...) DO NOTHING`.
3. A flat JWT hides who delegated authority to whom. RFC 8693 lineage exposes multi-hop escalation (`depth=3`) and gives containment a single ancestor (`root_jti`) to revoke.

</details>

<details>
<summary>Optional GCP Production Mapping (Workload Identity Federation & Delegation)</summary>

- **Verified GCP Primitives:** **Workload Identity Federation** (`sts.googleapis.com`) exchanges external OIDC/SPIFFE tokens for short-lived Google tokens, and **`iamcredentials.googleapis.com` `generateAccessToken`** supports `delegates[]` with `lifetime=300s` (5 minutes).
- **Honest Boundary:** GCP logs `delegates[]` inside Cloud Audit Logs (`serviceAccountDelegationInfo`), **not** as verifiable claims embedded inside the opaque OAuth2 access token itself. Because downstream services cannot read `delegates[]` from a Google OAuth2 bearer token alone, `pep-gateway` still carries an application-level ES256-signed `root_jti` lineage header/token when enforcing hop-depth and lineage quarantine.
- **Solo-Account Fallback:** You can test `generateAccessToken` with `lifetime=300s` inside a single personal GCP project using two service accounts (`sa-orders` impersonating `sa-billing`) at `$0` cost.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A the issuer exposes `POST /token/mint` and `POST /token/exchange`. Exchange validates the signed parent, matches the authenticated workload, narrows permissions and checks the recorded lineage inside a serialized transaction.

</details>

---

[← Lesson 0: Standing Keys vs. Smart Badges](00-standing-keys-vs-smart-badges.md) · [Course Map](../README.md) · [Next: Lesson 2 — Map Normal Trust Edges & Deployment Context →](02-trust-edges-and-deploy-context.md)
