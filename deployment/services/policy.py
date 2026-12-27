"""Transport-independent decisions shared by the lab, services and replay."""

from dataclasses import dataclass

OBSERVE = "1_observe"
SHED = "2_shed_scope"
QUARANTINE = "3_quarantine_lineage"
KILL = "4_hard_kill"
BLOCKED = {"quarantined", "revoked"}
ISSUER = "spiffe://vela.internal/ns/prod/sa/token-issuer"
AUDIENCE = "spiffe://vela.internal/ns/prod/sa/pep-gateway"


@dataclass(frozen=True)
class Rule:
    rung: str
    shed: tuple[str, ...] = ()
    mode: str = "enforce"
    expires: float = float("inf")


def reconcile(issued, rules, now):
    """Rebuild state from original grants and the full set of unexpired actions."""
    scopes = set(issued)
    status = "active"
    for rule in rules:
        if rule.expires <= now:
            continue
        if rule.rung == SHED:
            scopes.difference_update(rule.shed)
            if status == "active":
                status = "degraded"
        elif rule.rung == QUARANTINE and status != "revoked":
            status = "quarantined"
        elif rule.rung == KILL:
            status = "revoked"
    return status, sorted(scopes)


def exchange_allowed(status):
    return status in {"active", "degraded"}


def budget_allows(
    *, used, max_actions, affected, max_identities, identity, duplicate, tripped
):
    return (
        not tripped
        and (duplicate or used < max_actions)
        and (identity in affected or len(affected) < max_identities)
    )


def decide_scope(service, method, path):
    """Only explicitly modeled routes can receive real application traffic."""
    if method == "HEAD":
        method = "GET"
    routes = {
        ("svc-orders", "GET", "/orders/status"): "orders:read",
        ("svc-orders", "GET", "/orders/list"): "orders:read",
        ("svc-orders", "GET", "/items"): "orders:read",
        ("svc-orders", "POST", "/orders"): "orders:write",
        ("svc-billing", "POST", "/billing/charge"): "billing:charge",
        ("svc-billing", "GET", "/billing/refunds"): "billing:read",
        ("svc-billing", "POST", "/billing/refunds"): "billing:admin",
        ("svc-billing", "GET", "/billing/accounts"): "billing:read",
        ("svc-billing", "GET", "/billing/tokens"): "billing:read",
        ("vault", "POST", "/vault/rotate/billing-signing-key"): "vault:rotate",
        ("vault", "POST", "/vault/rotate"): "vault:rotate",
        ("vault", "GET", "/vault/public-keys"): "vault:read",
        ("vault", "GET", "/vault/health"): "vault:admin",
        ("vault", "GET", "/vault/secrets/customer-export"): "vault:export_read",
    }
    key = service, method, path
    if key in routes:
        return routes[key]
    if service == "vault" and path.startswith("/vault/secrets/"):
        return {"GET": "vault:read", "POST": "vault:write"}.get(method)
    return None


def authorize(status, required, granted, effective, *, divert=False, critical=False):
    if status == "quarantined" and divert and not critical:
        return "decoy_divert"
    if status in BLOCKED:
        return "deny_caep_revoked"
    if not required or required not in granted:
        return "deny_scope"
    if required not in effective:
        return "deny_shed_scope"
    return "allow"


def workload_token_candidate(token):
    """Reject non-JWT credentials before decoding. This never grants access."""
    return (
        isinstance(token, str)
        and token.count(".") == 2
        and not token.startswith("vela_sk_live_")
    )
