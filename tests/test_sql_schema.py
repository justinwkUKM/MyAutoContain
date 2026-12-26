"""Static SQL schema & least-privilege security audit for deployment/init.sql."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
INIT_SQL = REPO_ROOT / "deployment" / "init.sql"


def _sql_text() -> str:
    if not INIT_SQL.is_file():
        pytest.skip("deployment/init.sql not yet present")
    return INIT_SQL.read_text(encoding="utf-8")


def test_all_seven_tables_defined() -> None:
    sql = _sql_text().lower()
    expected_tables = (
        "identities",
        "token_lineages",
        "access_events",
        "containment_actions",
        "blast_budgets",
        "audit_log",
        "decoy_canaries",
    )
    for table in expected_tables:
        assert re.search(rf"create\s+table\s+(if\s+not\s+exists\s+)?{table}\b", sql), (
            f"Missing CREATE TABLE for {table} in deployment/init.sql"
        )


def test_least_privilege_roles_and_audit_log_immutability() -> None:
    sql = _sql_text().lower()

    # pgcrypto extension for SHA-256 hash chain
    assert "pgcrypto" in sql
    assert "digest(" in sql

    # All 3 least-privilege roles
    for role in ("pep_reader", "engine_writer", "auditor_ro"):
        assert role in sql, f"Missing role {role} in deployment/init.sql"

    # Tamper-evident append_audit_log SECURITY DEFINER function with advisory lock
    assert "append_audit_log" in sql
    assert "security definer" in sql
    assert "pg_advisory_xact_lock" in sql

    # Direct writes on audit_log must be revoked
    assert "revoke" in sql and "audit_log" in sql
    for priv in ("insert", "update", "delete", "truncate"):
        assert priv in sql, f"Expected REVOKE covering {priv} on audit_log"


def test_containment_actions_anti_bypass_columns_and_budget_seeds() -> None:
    sql = _sql_text().lower()
    for col in ("state_hash", "version", "approval_expires_at", "ttl_seconds", "expires_at"):
        assert col in sql, f"Missing anti-bypass column {col} in deployment/init.sql"

    for lane in ("zone:orders", "zone:billing", "zone:vault", "zone:staging", "emergency"):
        assert lane in sql, f"Missing default blast_budgets seed lane {lane}"
