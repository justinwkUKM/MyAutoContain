-- =============================================================================
-- MyAutoContain — PostgreSQL 17 Schema, Least-Privilege Roles & Audit Chain
-- Domain: Vela Fulfillment (spiffe://vela.internal)
-- =============================================================================
-- 7 tables:
--   1. identities
--   2. token_lineages
--   3. access_events
--   4. containment_actions
--   5. blast_budgets
--   6. audit_log (tamper-evident SHA-256 chain; direct writes revoked)
--   7. decoy_canaries (HMAC-hashed only; never plaintext secrets)
--
-- 3 least-privilege roles:
--   - pep_reader    : read policy/state, append access_events, call append_audit_log
--   - engine_writer : write containment/lineage/budget/canary state, call append_audit_log
--   - auditor_ro    : read-only SELECT on audit_log for offline chain verification
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. identities: SPIFFE workload identities & trust-edge baselines
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS identities (
    identity_id      TEXT PRIMARY KEY,
    workload_type    TEXT NOT NULL DEFAULT 'service',
    blast_zone       TEXT NOT NULL,
    critical_tier    BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_scopes   TEXT[] NOT NULL DEFAULT '{}',
    baseline_targets TEXT[] NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_identities_blast_zone ON identities (blast_zone);

-- -----------------------------------------------------------------------------
-- 2. token_lineages: RFC 8693 credential delegation graph (root_jti -> jti)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS token_lineages (
    jti              TEXT PRIMARY KEY,
    root_jti         TEXT NOT NULL,
    parent_jti       TEXT REFERENCES token_lineages (jti),
    identity_id      TEXT NOT NULL REFERENCES identities (identity_id),
    depth            INT NOT NULL DEFAULT 0 CHECK (depth >= 0),
    issued_scopes    TEXT[] NOT NULL DEFAULT '{}',
    effective_scopes TEXT[] NOT NULL DEFAULT '{}',
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    status           TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'degraded', 'quarantined', 'revoked')),
    revoked_at       TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_token_lineages_root_jti ON token_lineages (root_jti);
CREATE INDEX IF NOT EXISTS idx_token_lineages_parent_jti ON token_lineages (parent_jti);
CREATE INDEX IF NOT EXISTS idx_token_lineages_identity_id ON token_lineages (identity_id);
CREATE INDEX IF NOT EXISTS idx_token_lineages_status ON token_lineages (status);

-- -----------------------------------------------------------------------------
-- 3. access_events: high-volume PEP request telemetry (never stored in audit_log)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS access_events (
    event_id        TEXT PRIMARY KEY,
    ts              TIMESTAMPTZ NOT NULL DEFAULT now(),
    jti             TEXT REFERENCES token_lineages (jti),
    root_jti        TEXT NOT NULL,
    identity_id     TEXT NOT NULL,
    source_zone     TEXT NOT NULL,
    target_service  TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    action          TEXT NOT NULL,
    required_scope  TEXT,
    decision        TEXT NOT NULL,
    novel_edge      BOOLEAN NOT NULL DEFAULT FALSE,
    status_code     INT NOT NULL,
    latency_ms      DOUBLE PRECISION NOT NULL DEFAULT 0,
    caep_cache_hit  BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_access_events_ts ON access_events (ts);
CREATE INDEX IF NOT EXISTS idx_access_events_root_jti ON access_events (root_jti);
CREATE INDEX IF NOT EXISTS idx_access_events_identity_id ON access_events (identity_id);
CREATE INDEX IF NOT EXISTS idx_access_events_target_resource_ts
    ON access_events (target_resource, ts);

-- -----------------------------------------------------------------------------
-- 4. containment_actions: bounded, TTL-expiring, versioned containment state
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS containment_actions (
    action_id           TEXT PRIMARY KEY,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    incident_id         TEXT NOT NULL,
    target_type         TEXT NOT NULL
                        CHECK (target_type IN ('lineage', 'identity', 'target_resource')),
    target_id           TEXT NOT NULL,
    rung                TEXT NOT NULL
                        CHECK (rung IN (
                            '1_observe',
                            '2_shed_scope',
                            '3_quarantine_lineage',
                            '4_hard_kill'
                        )),
    mode                TEXT NOT NULL DEFAULT 'enforce'
                        CHECK (mode IN ('enforce', 'decoy_divert')),
    shed_scopes         TEXT[] NOT NULL DEFAULT '{}',
    budget_lane         TEXT NOT NULL,
    reason_evidence     JSONB NOT NULL DEFAULT '{}'::jsonb,
    ttl_seconds         INT NOT NULL CHECK (ttl_seconds > 0),
    expires_at          TIMESTAMPTZ NOT NULL,
    state_hash          TEXT NOT NULL,
    version             INT NOT NULL DEFAULT 1,
    approval_expires_at TIMESTAMPTZ,
    status              TEXT NOT NULL DEFAULT 'active'
                        CHECK (status IN (
                            'pending_approval',
                            'active',
                            'expired',
                            'rolled_back',
                            'human_approved',
                            'blocked_by_budget',
                            'blocked_by_critical'
                        )),
    approved_by         TEXT
);

CREATE INDEX IF NOT EXISTS idx_containment_actions_status_expires
    ON containment_actions (status, expires_at);
CREATE INDEX IF NOT EXISTS idx_containment_actions_target
    ON containment_actions (target_type, target_id, status);
CREATE INDEX IF NOT EXISTS idx_containment_actions_budget_lane
    ON containment_actions (budget_lane, created_at);

-- -----------------------------------------------------------------------------
-- 5. blast_budgets: partitioned per-zone containment caps & circuit breakers
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS blast_budgets (
    lane_id                    TEXT PRIMARY KEY
                               CHECK (lane_id IN (
                                   'zone:orders',
                                   'zone:billing',
                                   'zone:vault',
                                   'zone:staging',
                                   'emergency'
                               )),
    window_seconds             INT NOT NULL DEFAULT 300 CHECK (window_seconds > 0),
    max_actions                INT NOT NULL CHECK (max_actions > 0),
    max_affected_identities    INT NOT NULL CHECK (max_affected_identities > 0),
    circuit_breaker_error_rate DOUBLE PRECISION NOT NULL DEFAULT 0.15
                               CHECK (circuit_breaker_error_rate >= 0 AND circuit_breaker_error_rate <= 1),
    current_actions            INT NOT NULL DEFAULT 0 CHECK (current_actions >= 0),
    breaker_tripped            BOOLEAN NOT NULL DEFAULT FALSE,
    window_reset_at            TIMESTAMPTZ NOT NULL DEFAULT now() + INTERVAL '5 minutes'
);

-- -----------------------------------------------------------------------------
-- 6. audit_log: tamper-evident SHA-256 chain (security-state transitions only)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    seq        BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor      TEXT NOT NULL,
    event_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log (ts);
CREATE INDEX IF NOT EXISTS idx_audit_log_subject_id ON audit_log (subject_id);

-- -----------------------------------------------------------------------------
-- 7. decoy_canaries: HMAC-hashed watermarked canary tokens (never plaintext)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS decoy_canaries (
    canary_id            TEXT PRIMARY KEY,
    canary_hmac_hash     TEXT NOT NULL UNIQUE,
    root_jti             TEXT NOT NULL,
    incident_id          TEXT NOT NULL,
    decoy_seed_hash      TEXT NOT NULL,
    resource_path        TEXT NOT NULL,
    minted_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at           TIMESTAMPTZ NOT NULL,
    replayed_by_root_jti TEXT,
    replayed_at          TIMESTAMPTZ,
    status               TEXT NOT NULL DEFAULT 'active'
                         CHECK (status IN ('active', 'replayed', 'expired', 'revoked'))
);

CREATE INDEX IF NOT EXISTS idx_decoy_canaries_root_jti ON decoy_canaries (root_jti);
CREATE INDEX IF NOT EXISTS idx_decoy_canaries_status ON decoy_canaries (status);

-- -----------------------------------------------------------------------------
-- Concurrency-Safe, Tamper-Evident Audit Chain Writer (SECURITY DEFINER)
-- -----------------------------------------------------------------------------
-- Serializes writes across multi-replica callers using a transaction-scoped
-- advisory lock so concurrent inserts can never fork prev_hash.
CREATE OR REPLACE FUNCTION append_audit_log(
    p_actor      TEXT,
    p_event_type TEXT,
    p_subject_id TEXT,
    p_payload    JSONB DEFAULT '{}'::jsonb
) RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_prev_hash  TEXT;
    v_ts         TIMESTAMPTZ;
    v_payload    JSONB;
    v_canonical  TEXT;
    v_entry_hash TEXT;
    v_seq        BIGINT;
BEGIN
    -- Serialize chain-head read + insert across all replicas and sessions.
    PERFORM pg_advisory_xact_lock(hashtext('myautocontain_audit_log'));

    SELECT COALESCE(
        (SELECT entry_hash FROM public.audit_log ORDER BY seq DESC LIMIT 1),
        repeat('0', 64)
    ) INTO v_prev_hash;

    v_ts := clock_timestamp();
    v_payload := COALESCE(p_payload, '{}'::jsonb);

    v_canonical := v_prev_hash
        || '|' || to_char(v_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        || '|' || p_actor
        || '|' || p_event_type
        || '|' || p_subject_id
        || '|' || v_payload::text;

    v_entry_hash := encode(digest(v_canonical, 'sha256'), 'hex');

    INSERT INTO public.audit_log (ts, actor, event_type, subject_id, payload, prev_hash, entry_hash)
    VALUES (v_ts, p_actor, p_event_type, p_subject_id, v_payload, v_prev_hash, v_entry_hash)
    RETURNING seq INTO v_seq;

    RETURN v_seq;
END;
$$;

-- -----------------------------------------------------------------------------
-- Least-Privilege Roles (idempotent creation)
-- NOTE: Passwords below are strictly for local Docker/laptop labs.
-- In Google Cloud (Lesson 9B), use Cloud SQL IAM DB Auth with zero static keys.
-- -----------------------------------------------------------------------------
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pep_reader') THEN
        CREATE ROLE pep_reader LOGIN PASSWORD 'pep_reader_local_dev';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'engine_writer') THEN
        CREATE ROLE engine_writer LOGIN PASSWORD 'engine_writer_local_dev';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditor_ro') THEN
        CREATE ROLE auditor_ro LOGIN PASSWORD 'auditor_ro_local_dev';
    END IF;
END
$$;

-- Revoke broad PUBLIC privileges on schema tables and audit_log
REVOKE ALL ON audit_log FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_log FROM pep_reader, engine_writer, auditor_ro;
REVOKE ALL ON FUNCTION append_audit_log(TEXT, TEXT, TEXT, JSONB) FROM PUBLIC;

-- Allow schema usage for all three runtime roles
GRANT USAGE ON SCHEMA public TO pep_reader, engine_writer, auditor_ro;

-- pep_reader: read state/policy, append access_events, log security transitions via SECURITY DEFINER
GRANT SELECT ON identities, token_lineages, containment_actions, blast_budgets, decoy_canaries TO pep_reader;
GRANT INSERT ON access_events TO pep_reader;
GRANT EXECUTE ON FUNCTION append_audit_log(TEXT, TEXT, TEXT, JSONB) TO pep_reader;

-- engine_writer: read & mutate operational containment tables; audit_log ONLY via append_audit_log
GRANT SELECT ON identities, token_lineages, access_events, containment_actions, blast_budgets, decoy_canaries, audit_log TO engine_writer;
GRANT INSERT, UPDATE ON identities, token_lineages, containment_actions, blast_budgets, decoy_canaries TO engine_writer;
GRANT INSERT ON access_events TO engine_writer;
GRANT EXECUTE ON FUNCTION append_audit_log(TEXT, TEXT, TEXT, JSONB) TO engine_writer;

-- auditor_ro: strictly read-only audit chain verification
GRANT SELECT ON audit_log TO auditor_ro;

-- -----------------------------------------------------------------------------
-- Default Seed Rows: Partitioned Blast Budgets & Core Vela Fulfillment Identities
-- -----------------------------------------------------------------------------
INSERT INTO blast_budgets (
    lane_id, window_seconds, max_actions, max_affected_identities,
    circuit_breaker_error_rate, current_actions, breaker_tripped, window_reset_at
) VALUES
    ('zone:orders',  300, 4, 3, 0.15, 0, FALSE, now() + INTERVAL '5 minutes'),
    ('zone:billing', 300, 2, 1, 0.10, 0, FALSE, now() + INTERVAL '5 minutes'),
    ('zone:vault',   300, 3, 2, 0.15, 0, FALSE, now() + INTERVAL '5 minutes'),
    ('zone:staging', 300, 5, 4, 0.20, 0, FALSE, now() + INTERVAL '5 minutes'),
    ('emergency',    300, 3, 2, 0.25, 0, FALSE, now() + INTERVAL '5 minutes')
ON CONFLICT (lane_id) DO NOTHING;

INSERT INTO identities (
    identity_id, workload_type, blast_zone, critical_tier, allowed_scopes, baseline_targets
) VALUES
    (
        'spiffe://vela.internal/ns/prod/sa/svc-orders',
        'service', 'zone:orders', FALSE,
        ARRAY['orders:read', 'orders:write', 'billing:charge'],
        ARRAY['svc-billing:/billing/charge', 'svc-orders:/orders/status']
    ),
    (
        'spiffe://vela.internal/ns/prod/sa/svc-billing',
        'service', 'zone:billing', TRUE,
        ARRAY['billing:read', 'billing:write', 'orders:read', 'vault:rotate'],
        ARRAY['svc-orders:/orders/status', 'vault:/vault/rotate']
    ),
    (
        'spiffe://vela.internal/ns/prod/sa/vault',
        'vault', 'zone:vault', TRUE,
        ARRAY['vault:admin'],
        ARRAY['vault:/vault/health']
    ),
    (
        'spiffe://vela.internal/ns/staging/sa/staging-worker',
        'worker', 'zone:staging', FALSE,
        ARRAY['orders:read'],
        ARRAY['svc-orders:/orders/status']
    ),
    (
        'spiffe://vela.internal/ns/prod/sa/agent-refund-bot',
        'agent', 'zone:billing', FALSE,
        ARRAY['billing:read', 'billing:admin', 'vault:read'],
        ARRAY['svc-billing:/billing/refunds', 'vault:/vault/public-keys']
    )
ON CONFLICT (identity_id) DO NOTHING;

-- Fixed-window budget receipts survive action rollback and expiry.
ALTER TABLE containment_actions ADD COLUMN IF NOT EXISTS charged_at TIMESTAMPTZ;
ALTER TABLE containment_actions ADD COLUMN IF NOT EXISTS affected_identity TEXT;
CREATE INDEX IF NOT EXISTS idx_charges ON containment_actions(budget_lane, charged_at)
    WHERE charged_at IS NOT NULL;

-- Remember the restrictions in force before the first managed action.
ALTER TABLE token_lineages ADD COLUMN IF NOT EXISTS prior_status TEXT;
ALTER TABLE token_lineages ADD COLUMN IF NOT EXISTS prior_scopes TEXT[];
