# 5. Revoke Mid-Flight with CAEP, Lineage Eviction & Issuer Guard

Moderate · Core Track · [MyAutoContain learning project](../README.md)

**Goal** — Sign and verify an **RFC 8417 Security Event Token (SET)** carrying a **CAEP** (*Continuous Access Evaluation Profile*) revocation event (`D3-CR` / `D3-ANCI`), cascade quarantine across an entire `root_jti` lineage in PostgreSQL, enforce the **`token-issuer` `/token/exchange` root-lineage guard**, and prove that active PEP cache eviction eliminates both **cache-lag races** and **post-revocation sibling mints**.

---

## What you need

- Completed [Lesson 4](04-degrade-before-kill-ladder.md) with `myautocontain-db` running on `127.0.0.1:55432`
- Python 3.12+ virtual environment activated (`source .venv/bin/activate`) with `cryptography` and `psycopg[binary]`

---

## Before you start · The big picture

Remember the two gaps you uncovered in [Lesson 0](00-standing-keys-vs-smart-badges.md)? Even a short 15-minute smart badge still leaves two escape hatches for an automated attacker:

1. **The Cache-Lag Race:** Door readers (`pep-gateway`) cache valid badge checks for a few seconds to stay fast. If `control-plane` marks a badge revoked in PostgreSQL *without* pushing a cancel bulletin, the attacker squeezes extra requests through the stale PEP cache.
2. **The Sibling-Minting Race:** If you revoke only `jti-leaf-03`—or if `token-issuer` doesn't check `root_jti` status before minting—the attacker calls `/token/exchange` with `jti-root-01` and prints a brand-new sibling badge (`jti-leaf-04`) two seconds later.

In Vela Fulfillment's **Live Door-Reader Cancel Bulletins**, `control-plane` emits a signed **OpenID SSF / CAEP** signal formatted as an **RFC 8417 Security Event Token (SET)**—note that by spec, **RFC 8417 SETs omit `exp`** and rely on `iat` and a unique `jti`—broadcasting `root_jti` revocation to **both** every `pep-gateway` cache (`D3-ANCI`: Authentication Cache Invalidation) and `token-issuer` (`D3-CR`: Credential Revocation).

```mermaid
flowchart LR
    CP["control-plane (PA)\nSign RFC 8417 CAEP SET\n(no exp, uses iat + jti)"] --> DB[("PostgreSQL\nUPDATE token_lineages\nWHERE root_jti = $1")]
    CP -- "CAEP Push (evict root_jti)" --> PEP["pep-gateway cache\n0 cache-lag hits"]
    CP -- "CAEP Push (block root_jti)" --> ISS["token-issuer /token/exchange\n0 sibling mints"]
```

---

## Step 1 · Sign and verify an RFC 8417 CAEP SET in Python

Notice two RFC 8417 rules that trip up many engineers:
- The JOSE header uses `"typ": "secevent+jwt"`.
- The payload **must NOT contain `exp`** (a security event is a historical fact that does not expire; replay protection uses `jti` + `iat`).

Run this script to emit an ES256-signed CAEP `credential-change` / `token-claims-change` SET for a compromised `root_jti` and verify its signature and RFC 8417 invariants:

```bash
mkdir -p practice/lesson-05
python3 - <<'PY'
import base64, json, time, uuid
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def pad(s: str) -> str:
    return s + "=" * (-len(s) % 4)

priv = ec.generate_private_key(ec.SECP256R1())
pub = priv.public_key()

header = {"alg": "ES256", "typ": "secevent+jwt", "kid": "vela-caep-key-1"}
set_payload = {
    "iss": "spiffe://vela.internal/control-plane",
    "iat": int(time.time()),
    "jti": f"set-{uuid.uuid4().hex[:12]}",
    "aud": ["spiffe://vela.internal/pep-gateway", "spiffe://vela.internal/token-issuer"],
    "events": {
        "https://schemas.openid.net/secevent/caep/event-type/token-claims-change": {
            "subject": {
                "format": "opaque",
                "id": "jti-demo-root-001",
            },
            "event_timestamp": int(time.time()),
            "claims": {"status": "quarantined", "root_jti": "jti-demo-root-001"},
            "initiating_entity": "policy",
            "reason_admin": {"en": "ARTEX depth=3 lateral pivot to /vault/secrets/*"},
        }
    },
}

assert "exp" not in set_payload, "RFC 8417 SETs must omit exp!"

signing_input = f"{b64u(json.dumps(header, separators=(',', ':')).encode())}.{b64u(json.dumps(set_payload, separators=(',', ':')).encode())}"
sig = priv.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
r, s = decode_dss_signature(sig)
raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
set_jwt = f"{signing_input}.{b64u(raw)}"

# Verify signature at PEP / token-issuer
h_b64, p_b64, s_b64 = set_jwt.split(".")
raw = base64.urlsafe_b64decode(pad(s_b64))
assert len(raw) == 64
signature = encode_dss_signature(int.from_bytes(raw[:32],"big"),int.from_bytes(raw[32:],"big"))
pub.verify(signature, f"{h_b64}.{p_b64}".encode(), ec.ECDSA(hashes.SHA256()))
verified = json.loads(base64.urlsafe_b64decode(pad(p_b64)))
print("Verified RFC 8417 CAEP SET:", json.dumps(verified, indent=2))
PY
```

**Check:** Confirm `"typ": "secevent+jwt"`, `"exp"` is absent, and signature verification succeeds.

---

## Step 2 · Simulate the cache-lag race & sibling-mint race—then defeat both

**Predict before running the simulation:**
1. **Without active CAEP eviction** (PEP relies on a 30s TTL cache) and **without a `token-issuer` root-lineage guard**: how many post-revocation requests slip through the PEP cache, and can the attacker mint a fresh sibling badge?
2. **With active CAEP eviction + `token-issuer` root-lineage guard**: what should `post_revocation_cache_lag_hits` and `post_revocation_sibling_mints` be?

Run this in-process simulation and write your evidence log to `practice/lesson-05/caep-eviction-log.json`:

```bash
python3 - <<'PY'
import json, time

class PEPGateway:
    def __init__(self, cache_ttl_s: int = 30):
        self.cache_ttl_s = cache_ttl_s
        self.cache = {}           # jti -> (root_jti, valid_until)
        self.revoked_roots = set()

    def allow_request(self, jti: str, root_jti: str, now: float) -> tuple[bool, bool]:
        """Returns (allowed, caep_cache_hit)."""
        if root_jti in self.revoked_roots:
            return False, False
        cached = self.cache.get(jti)
        if cached and cached[1] > now:
            return True, True  # Stale cache hit!
        self.cache[jti] = (root_jti, now + self.cache_ttl_s)
        return True, False

    def receive_caep_revoke(self, root_jti: str):
        self.revoked_roots.add(root_jti)
        # Active eviction (D3-ANCI): purge every cached jti belonging to root_jti
        self.cache = {j: v for j, v in self.cache.items() if v[0] != root_jti}

class TokenIssuer:
    def __init__(self, enforce_root_guard: bool):
        self.enforce_root_guard = enforce_root_guard
        self.revoked_roots = set()
        self.revoked_jtis = set()

    def receive_caep_revoke(self, root_jti: str):
        self.revoked_roots.add(root_jti)

    def exchange(self, parent_jti: str, root_jti: str) -> tuple[bool, str]:
        if parent_jti in self.revoked_jtis:
            return False, "parent_revoked"
        if self.enforce_root_guard and root_jti in self.revoked_roots:
            return False, "root_lineage_quarantined"
        return True, "jti-sibling-004"

def run_trial(with_caep_and_guard: bool):
    now = 1000.0
    pep = PEPGateway(cache_ttl_s=30)
    issuer = TokenIssuer(enforce_root_guard=with_caep_and_guard)

    # Warm PEP cache with leaf token before detection
    pep.allow_request("jti-leaf-003", "jti-root-001", now)

    # Detection fires at t=1002s!
    now = 1002.0
    if with_caep_and_guard:
        pep.receive_caep_revoke("jti-root-001")
        issuer.receive_caep_revoke("jti-root-001")
    else:
        # Weak defense: only revokes leaf jti at issuer, no CAEP cache eviction
        issuer.revoked_jtis.add("jti-leaf-003")

    # Attacker tries 3 rapid cache-lag requests with jti-leaf-003 and 1 sibling mint from jti-root-001
    cache_lag_hits = 0
    for step in range(3):
        allowed, cache_hit = pep.allow_request("jti-leaf-003", "jti-root-001", now + step * 0.2)
        if allowed:
            cache_lag_hits += 1

    minted, detail = issuer.exchange(parent_jti="jti-root-001", root_jti="jti-root-001")
    sibling_mints = 1 if minted else 0
    return {
        "mode": "caep_eviction_and_issuer_guard" if with_caep_and_guard else "naive_leaf_revoke_only",
        "post_revocation_cache_lag_hits": cache_lag_hits,
        "post_revocation_sibling_mints": sibling_mints,
        "issuer_response": detail,
    }

log = {
    "before_hardening": run_trial(False),
    "after_hardening": run_trial(True),
}

with open("practice/lesson-05/caep-eviction-log.json", "w") as f:
    json.dump(log, f, indent=2)

print(json.dumps(log, indent=2))
PY
```

**Expected output:**
- `before_hardening`: `post_revocation_cache_lag_hits: 3`, `post_revocation_sibling_mints: 1` (`"jti-sibling-004"` minted!).
- `after_hardening`: **`post_revocation_cache_lag_hits: 0`**, **`post_revocation_sibling_mints: 0`** (`"root_lineage_quarantined"`).

---

## Step 3 · Cascade lineage quarantine in PostgreSQL

Run the lineage-wide `UPDATE` against `token_lineages` in PostgreSQL to verify that a single `WHERE root_jti = ...` statement quarantines every hop (`depth = 1, 2, 3`) atomically:

```bash
docker exec -i myautocontain-db psql -U postgres -d myautocontain <<'SQL'
WITH target AS (
    SELECT root_jti FROM token_lineages WHERE depth = 3 ORDER BY issued_at ASC LIMIT 1
)
UPDATE token_lineages
SET status = 'quarantined', revoked_at = now()
WHERE root_jti = (SELECT root_jti FROM target)
RETURNING depth, jti, root_jti, status, revoked_at IS NOT NULL AS has_revoked_at;
SQL
```

**Check:** All 3 hops (`depth = 1, 2, 3`) flip to `status = 'quarantined'` in one atomic transaction.

---

## Step 4 · Mini-project & self-check

Verify `practice/lesson-05/caep-eviction-log.json` shows the side-by-side comparison (`before_hardening` vs. `after_hardening`), proving that active CAEP eviction and the `token-issuer` exchange guard bring both failure counters to `0`.

> **Pass:** `0` post-revocation sibling mints at `token-issuer` and `0` cache-lag hits after CAEP eviction.

### Quick self-check

1. Why must an RFC 8417 Security Event Token (SET) omit the `exp` claim?
2. Why is revoking `root_jti` at `pep-gateway` alone still incomplete without the `token-issuer` `/token/exchange` guard?
3. What MITRE D3FEND techniques correspond to revoking a lineage and purging PEP caches?

<details>
<summary>Check your answers</summary>

1. A SET records a security event that happened at `iat` (not a bearer credential granting access). Replay protection uses `jti` + `iat`, so RFC 8417 specifies omitting `exp`.
2. Even if existing badges are blocked, an unguarded `token-issuer` could still allow a compromised parent token to mint fresh child tokens or log misleading active lineages. Blocking at the issuer stops sibling minting at the source.
3. **`D3-CR`** (Credential Revocation) and **`D3-ANCI`** (Authentication Cache Invalidation).

</details>

<details>
<summary>Optional GCP Production Mapping (Short-TTL Tokens & Cloud Run CAEP Delivery)</summary>

- **Verified GCP Primitives:** Short-TTL `iamcredentials.googleapis.com` `generateAccessToken` (`300s`) + IAM v2 Deny / SA disable + **PEP Data-Plane CAEP** via **`<=2s` TTL request-path polling** on Cloud Run (or `--no-cpu-throttling --min-instances=1 --max-instances=2` with `max_size=3` connection pools for PostgreSQL `LISTEN/NOTIFY`, staying `<=12` total connections) + optional Application Load Balancer Service Extensions (`ext_proc`).
- **Honest Boundaries:**
  1. **GCP cannot individually revoke a Service Account OAuth2 access token mid-flight:** disabling a SA takes ~1–5 minutes to propagate and IAM revocations take ~1–7 minutes. That is why an application-level `pep-gateway` enforcing CAEP revocations in `<2s` is essential for machine-speed containment.
  2. Default Cloud Run `--cpu-throttling` **freezes background threads** between HTTP requests—so a background `LISTEN/NOTIFY` loop will stall unless you enable `--no-cpu-throttling` or use `<=2s` request-path polling.
  3. **Pub/Sub Push** delivers each message to only **one** Cloud Run replica (not fan-out to all replicas), and Cloud SQL `db-f1-micro` caps `max_connections = 25`. Keep `LISTEN/NOTIFY` as the primary push mechanism in Lesson 9A local Compose, and use `CAEP_MODE=poll` (`<=2s` TTL) on Cloud Run in Lesson 9B.

</details>

<details>
<summary>Second-pass build spec (architecture note)</summary>

In Lesson 9A the control plane sends a PostgreSQL notification after a state change. Each gateway treats the notification as a hint and reloads authoritative policy from the database. The issuer checks current database state on every exchange. This lab does not implement a full SSF event receiver.

</details>

---

[← Lesson 4: Degrade-Before-Kill Ladder & Blast-Radius Replay](04-degrade-before-kill-ladder.md) · [Course Map](../README.md) · [Next: Lesson 6 — Partition Blast Budgets & Error-Rate Circuit Breakers →](06-blast-budgets-and-breakers.md)
