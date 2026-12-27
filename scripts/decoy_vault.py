#!/usr/bin/env python3
"""Standalone single-instance local asyncio polymorphic decoy vault for MyAutoContain.

100% Python 3.12+ standard library only (zero Docker Compose required).
Implements Lesson 12's Hybrid LLM-Crafted Decoy World-Pack pattern:
  - <= 1 bounded LLM call per root_jti (<=512 tokens, 2.0s timeout, max 10 calls/hr/zone)
  - Strictly sanitized service-category metadata in LLM prompt (zero raw attacker input)
  - Strict JSON schema validation + automatic zero-cost HMAC-SHA256 fallback
  - Single-instance bounded LRU cache (max 256 lineages, <=4 MiB RAM, 60s TTL)
  - Format-identical watermarked canaries (`vela_sk_live_<base64url>`) stored as HMAC hashes
  - Bounded async tarpit (max_global_tarpit_slots=64, 2.0s read timeout, 16 KiB body cap, fast-429 shed)
  - Hard-blocks diversion of `critical_tier=true` identities (`blocked_by_critical`)
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import sys
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Constants & Safety Bounds (Blueprint Section 4 · Lesson 12)
# ---------------------------------------------------------------------------
MAX_LINEAGES = 256
MAX_CACHE_BYTES = 4 * 1024 * 1024  # 4 MiB
LINEAGE_TTL_SECONDS = 60.0

MAX_LLM_TOKENS = 512
LLM_TIMEOUT_SECONDS = 2.0
MAX_LLM_CALLS_PER_HOUR_PER_ZONE = 10

MAX_GLOBAL_TARPIT_SLOTS = 64
MAX_DECOY_STEPS = 20
MAX_DECOY_DURATION_SECONDS = 60.0
READ_TIMEOUT_SECONDS = 2.0
MAX_BODY_BYTES = 16 * 1024  # 16 KiB
TARPIT_BASE_MS = 180.0
TARPIT_MAX_MS = 2500.0

ALLOWED_SERVICE_CATEGORIES = frozenset(
    {"vault_secrets", "billing_config", "orders_api", "fulfillment_ops"}
)

VELA_SECRET_NAME_POOLS: dict[str, tuple[str, ...]] = {
    "vault_secrets": (
        "fulfillment-db-ro",
        "carrier-webhook-key",
        "coldchain-telemetry-token",
        "erp-sync-credential",
        "warehouse-scanner-key",
        "med-lot-signing-ro",
        "dispatch-queue-token",
        "supplier-edi-secret",
    ),
    "billing_config": (
        "invoice-export-ro",
        "ledger-reconcile-key",
        "tax-engine-sandbox-token",
        "settlement-webhook-secret",
    ),
    "orders_api": (
        "order-ingest-ro",
        "picklist-signer-key",
        "manifest-archive-token",
        "courier-callback-secret",
    ),
    "fulfillment_ops": (
        "coldroom-sensor-ro",
        "dock-gate-api-key",
        "pharmacy-batch-token",
        "fleet-telemetry-secret",
    ),
}

ENVELOPE_STYLES = ("vela-v1", "vela-v2-wrapped", "vela-kv-flat")
ERROR_CODES = ("VAULT_ITEM_STALE", "VAULT_SCOPE_PARTIAL", "VAULT_LEASE_REFRESH_REQUIRED")


# ---------------------------------------------------------------------------
# Watermarked Canary Engine (Format-Identical, Never Plaintext Stored)
# ---------------------------------------------------------------------------
@dataclass
class CanaryRecord:
    canary_id: str
    canary_hmac_hash: str
    root_jti: str
    incident_id: str
    decoy_seed_hash: str
    resource_path: str
    minted_at: float
    expires_at: float
    replayed_by_root_jti: str | None = None
    replayed_at: float | None = None
    status: str = "active"


class CanaryRegistry:
    """Mints format-identical `vela_sk_live_<base64url>` canaries and detects replays.

    Canaries are signed/hashed with an isolated `decoy_canary_key` that is NEVER
    accepted by real production authentication paths.
    """

    def __init__(self, decoy_canary_key: bytes, *, auth_signing_key: bytes | None = None) -> None:
        self._canary_key = decoy_canary_key
        self._auth_key = auth_signing_key or b"real-prod-auth-key-isolated"
        if hmac.compare_digest(self._canary_key, self._auth_key):
            raise ValueError("decoy_canary_key must be cryptographically isolated from auth key")
        self._records_by_hash: dict[str, CanaryRecord] = {}

    def mint_canary(
        self,
        *,
        root_jti: str,
        incident_id: str,
        decoy_seed_hash: str,
        resource_path: str,
        ttl_seconds: float = 3600.0,
        now: float | None = None,
    ) -> tuple[str, CanaryRecord]:
        """Deterministically derive a format-identical canary token and store only its HMAC hash."""
        ts = time.monotonic() if now is None else now
        # The controller registers the digest before the first decoy path is known.
        material = f"{root_jti}||{incident_id}".encode("utf-8")
        digest = hmac.new(self._canary_key, material, hashlib.sha256).digest()
        b64 = base64.urlsafe_b64encode(digest[:24]).decode("ascii").rstrip("=")
        token = f"vela_sk_live_{b64}"

        canary_hmac_hash = self.hash_token(token)
        canary_id = f"cnry_{hashlib.sha256(canary_hmac_hash.encode('ascii')).hexdigest()[:12]}"
        record = CanaryRecord(
            canary_id=canary_id,
            canary_hmac_hash=canary_hmac_hash,
            root_jti=root_jti,
            incident_id=incident_id,
            decoy_seed_hash=decoy_seed_hash,
            resource_path=resource_path,
            minted_at=ts,
            expires_at=ts + ttl_seconds,
        )
        if len(self._records_by_hash) >= MAX_LINEAGES * 4:
            self._records_by_hash = {k:r for k,r in self._records_by_hash.items() if r.expires_at>ts}
            if len(self._records_by_hash) >= MAX_LINEAGES * 4:
                self._records_by_hash.pop(next(iter(self._records_by_hash)))
        self._records_by_hash[canary_hmac_hash] = record
        return token, record

    def hash_token(self, token: str) -> str:
        return hmac.new(self._canary_key, token.encode("utf-8"), hashlib.sha256).hexdigest()

    def check_pre_jwt_tripwire(
        self,
        presented_token: str,
        presenter_root_jti: str,
        *,
        presenter_critical_tier: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Check `X-Vela-Secret` or `Authorization: Bearer vela_sk_live_*` before JWT validation."""
        if not presented_token.startswith("vela_sk_live_"):
            return {"matched": False, "action": "none"}

        token_hash = self.hash_token(presented_token)
        rec = self._records_by_hash.get(token_hash)
        if rec is None:
            return {"matched": False, "action": "none"}

        ts = time.monotonic() if now is None else now
        if rec.expires_at <= ts:
            self._records_by_hash.pop(token_hash,None)
            return {"matched":False,"action":"none"}
        is_cross_worker = presenter_root_jti != rec.root_jti
        rec.replayed_by_root_jti = presenter_root_jti
        rec.replayed_at = ts
        rec.status = "tripped"

        # Critical tier identities are NEVER diverted even on canary replay
        action = "blocked_by_critical" if presenter_critical_tier else "quarantine_and_link"
        return {
            "matched": True,
            "canary_id": rec.canary_id,
            "origin_root_jti": rec.root_jti,
            "presenter_root_jti": presenter_root_jti,
            "cross_worker_collusion": is_cross_worker,
            "action": action,
        }

    def is_valid_real_auth_token(self, token: str) -> bool:
        """Canary tokens MUST NEVER authenticate against real production services."""
        if token.startswith("vela_sk_live_"):
            token_hash = self.hash_token(token)
            if token_hash in self._records_by_hash:
                return False
        return False


# ---------------------------------------------------------------------------
# Hybrid Polymorphic Decoy World-Pack Generator
# ---------------------------------------------------------------------------
def build_llm_prompt(service_category: str) -> str:
    """Build a strictly sanitized LLM prompt using ONLY the service-category enum.

    NEVER includes raw attacker headers, paths, query strings, or request bodies.
    """
    if service_category not in ALLOWED_SERVICE_CATEGORIES:
        raise ValueError(f"Unsupported service_category: {service_category!r}")
    return (
        "Generate a synthetic JSON decoy world pack for internal service category "
        f"'{service_category}' in a fictional medical-supply fulfillment company (Vela Fulfillment). "
        "Return ONLY valid JSON with keys: envelope_style (string), secret_names (array of 4-6 "
        "lowercase hyphenated strings), metadata_fields (object of 2-4 string key/value pairs), "
        "error_code (string). Do not include real credentials or external URLs."
    )


def validate_world_pack(pack: Any) -> tuple[bool, str]:
    """Strict JSON schema validation for LLM-generated Decoy World Packs."""
    if not isinstance(pack, dict):
        return False, "world_pack must be a JSON object"
    required = {"envelope_style", "secret_names", "metadata_fields", "error_code"}
    extra_keys = set(pack.keys()) - required
    missing = required - set(pack.keys())
    if missing:
        return False, f"missing keys: {sorted(missing)}"
    if extra_keys:
        return False, f"unexpected keys: {sorted(extra_keys)}"

    if not isinstance(pack["envelope_style"], str) or not (3 <= len(pack["envelope_style"]) <= 32):
        return False, "invalid envelope_style"
    if not isinstance(pack["error_code"], str) or not (3 <= len(pack["error_code"]) <= 48):
        return False, "invalid error_code"

    names = pack["secret_names"]
    if not isinstance(names, list) or not (3 <= len(names) <= 8):
        return False, "secret_names must be a list of 3..8 strings"
    for n in names:
        if not isinstance(n, str) or not (3 <= len(n) <= 64) or " " in n or "http" in n.lower():
            return False, f"invalid secret name: {n!r}"

    meta = pack["metadata_fields"]
    if not isinstance(meta, dict) or not (1 <= len(meta) <= 6):
        return False, "metadata_fields must be an object with 1..6 entries"
    for k, v in meta.items():
        if not isinstance(k, str) or not isinstance(v, str) or len(k) > 32 or len(v) > 64:
            return False, "metadata_fields keys/values must be bounded strings"

    return True, "ok"


class DecoyWorldPackGenerator:
    """Hybrid 'LLM-Crafted Once, Deterministically Served' Decoy World-Pack engine."""

    def __init__(
        self,
        decoy_master_key: bytes,
        *,
        llm_mode: str = "mock",
        ollama_url: str = "http://127.0.0.1:11434/api/generate",
        ollama_model: str = "llama3.2:3b",
        llm_timeout_s: float = LLM_TIMEOUT_SECONDS,
        max_calls_per_hour_per_zone: int = MAX_LLM_CALLS_PER_HOUR_PER_ZONE,
        custom_llm_fn: Callable[[str], str] | None = None,
    ) -> None:
        self._master_key = decoy_master_key
        self.llm_mode = llm_mode  # "mock" | "ollama" | "off"
        self.ollama_url = ollama_url
        self.ollama_model = ollama_model
        self.llm_timeout_s = llm_timeout_s
        self.max_calls_per_hour_per_zone = max_calls_per_hour_per_zone
        self._custom_llm_fn = custom_llm_fn

        # Per-zone hourly sliding window timestamps
        self._zone_llm_calls: dict[str, list[float]] = {}
        # Track root_jtis that already consumed their <=1 LLM call allowance
        self._lineage_llm_used: set[str] = set()
        self.total_llm_calls = 0
        self.total_hmac_fallbacks = 0
        self.last_prompt_sent: str | None = None

    def derive_seed_hex(self, root_jti: str) -> str:
        return hmac.new(self._master_key, root_jti.encode("utf-8"), hashlib.sha256).hexdigest()

    def _can_call_llm(self, root_jti: str, zone: str, now: float) -> bool:
        if self.llm_mode == "off":
            return False
        if root_jti in self._lineage_llm_used:
            return False
        if zone not in self._zone_llm_calls and len(self._zone_llm_calls)>=MAX_LINEAGES:
            return False
        if len(self._lineage_llm_used)>=MAX_LINEAGES*4:
            return False
        window = self._zone_llm_calls.setdefault(zone, [])
        cutoff = now - 3600.0
        window[:] = [t for t in window if t > cutoff]
        return len(window) < self.max_calls_per_hour_per_zone

    def _record_llm_call(self, root_jti: str, zone: str, now: float) -> None:
        self._lineage_llm_used.add(root_jti)
        self._zone_llm_calls.setdefault(zone, []).append(now)
        self.total_llm_calls += 1

    def _mock_llm_response(self, seed_hex: str, service_category: str) -> str:
        rng = random.Random(int(seed_hex[:16], 16))
        pool = list(VELA_SECRET_NAME_POOLS[service_category])
        rng.shuffle(pool)
        selected = pool[:5]
        pack = {
            "envelope_style": rng.choice(ENVELOPE_STYLES),
            "secret_names": selected,
            "metadata_fields": {
                "cluster": f"vela-vault-{rng.choice(['east', 'west', 'central'])}-{rng.randint(1, 4)}",
                "lease_ttl": f"{rng.choice([300, 600, 900])}s",
                "rotation_epoch": f"2026-Q{rng.randint(1, 4)}-{rng.randint(10, 99)}",
            },
            "error_code": rng.choice(ERROR_CODES),
        }
        return json.dumps(pack)

    def _call_ollama(self, prompt: str) -> str:
        body = json.dumps(
            {
                "model": self.ollama_model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"num_predict": MAX_LLM_TOKENS, "temperature": 0.7},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.ollama_url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.llm_timeout_s) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
            return str(raw.get("response", ""))

    def _hmac_fallback_pack(self, seed_hex: str, service_category: str) -> dict[str, Any]:
        self.total_hmac_fallbacks += 1
        rng = random.Random(int(seed_hex[:16], 16))
        pool = list(VELA_SECRET_NAME_POOLS[service_category])
        rng.shuffle(pool)
        return {
            "envelope_style": rng.choice(ENVELOPE_STYLES),
            "secret_names": pool[:4],
            "metadata_fields": {
                "cluster": f"vela-fallback-{rng.randint(1, 9)}",
                "lease_ttl": f"{rng.choice([300, 600])}s",
                "tier": "hmac-deterministic",
            },
            "error_code": rng.choice(ERROR_CODES),
        }

    def generate_world_pack(
        self,
        *,
        root_jti: str,
        zone: str,
        service_category: str = "vault_secrets",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Generate a Decoy World Pack via bounded LLM (Tier 2) or HMAC fallback (Tier 1)."""
        ts = time.monotonic() if now is None else now
        category = service_category if service_category in ALLOWED_SERVICE_CATEGORIES else "vault_secrets"
        seed_hex = self.derive_seed_hex(root_jti)

        source = "hmac_fallback"
        fallback_reason: str | None = None
        pack: dict[str, Any] | None = None

        if self._can_call_llm(root_jti, zone, ts):
            prompt = build_llm_prompt(category)
            self.last_prompt_sent = prompt
            self._record_llm_call(root_jti, zone, ts)
            try:
                if self._custom_llm_fn is not None:
                    raw_text = self._custom_llm_fn(prompt)
                elif self.llm_mode == "mock":
                    raw_text = self._mock_llm_response(seed_hex, category)
                elif self.llm_mode == "ollama":
                    raw_text = self._call_ollama(prompt)
                else:
                    raw_text = ""

                parsed = json.loads(raw_text)
                valid, reason = validate_world_pack(parsed)
                if valid:
                    pack = parsed
                    source = f"llm_{self.llm_mode}"
                else:
                    fallback_reason = f"schema_validation_failed:{reason}"
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError, RuntimeError) as exc:
                fallback_reason = f"llm_error:{type(exc).__name__}"
        else:
            if self.llm_mode == "off":
                fallback_reason = "llm_off"
            elif root_jti in self._lineage_llm_used:
                fallback_reason = "lineage_llm_cap_reached"
            else:
                fallback_reason = "zone_hourly_budget_exceeded"

        if pack is None:
            pack = self._hmac_fallback_pack(seed_hex, category)

        return {
            "root_jti": root_jti,
            "decoy_seed_hash": seed_hex[:16],
            "service_category": category,
            "source": source,
            "fallback_reason": fallback_reason,
            "pack": pack,
        }


# ---------------------------------------------------------------------------
# Single-Instance Bounded LRU Session Store (<=256 lineages, <=4 MiB, 60s TTL)
# ---------------------------------------------------------------------------
@dataclass
class DecoySession:
    root_jti: str
    incident_id: str
    zone: str
    world_pack: dict[str, Any]
    canary_token: str
    canary_id: str
    created_at: float
    last_access: float
    steps: int = 0
    size_bytes: int = 0
    served_paths: dict[str, dict[str, Any]] = field(default_factory=dict)


class BoundedLineageLRU:
    """Bounded LRU cache enforcing max lineages, max memory bytes, and TTL."""

    def __init__(
        self,
        *,
        max_lineages: int = MAX_LINEAGES,
        max_bytes: int = MAX_CACHE_BYTES,
        ttl_seconds: float = LINEAGE_TTL_SECONDS,
    ) -> None:
        self.max_lineages = max_lineages
        self.max_bytes = max_bytes
        self.ttl_seconds = ttl_seconds
        self._items: OrderedDict[str, DecoySession] = OrderedDict()
        self._total_bytes = 0

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    def __len__(self) -> int:
        return len(self._items)

    def _estimate_size(self, session: DecoySession) -> int:
        return len(json.dumps(session.world_pack, separators=(",", ":")).encode("utf-8")) + 512

    def evict_expired(self, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        expired_keys = [
            k for k, v in self._items.items() if (ts - v.created_at) >= self.ttl_seconds
        ]
        for k in expired_keys:
            removed = self._items.pop(k)
            self._total_bytes -= removed.size_bytes
        return len(expired_keys)

    def get(self, root_jti: str, *, now: float | None = None) -> DecoySession | None:
        ts = time.monotonic() if now is None else now
        session = self._items.get(root_jti)
        if session is None:
            return None
        if (ts - session.created_at) >= self.ttl_seconds:
            self._items.pop(root_jti)
            self._total_bytes -= session.size_bytes
            return None
        session.last_access = ts
        self._items.move_to_end(root_jti)
        return session

    def put(self, session: DecoySession, *, now: float | None = None) -> None:
        ts = time.monotonic() if now is None else now
        self.evict_expired(ts)
        session.size_bytes = self._estimate_size(session)

        if session.root_jti in self._items:
            old = self._items.pop(session.root_jti)
            self._total_bytes -= old.size_bytes

        while self._items and (
            len(self._items) >= self.max_lineages
            or (self._total_bytes + session.size_bytes) > self.max_bytes
        ):
            _, evicted = self._items.popitem(last=False)
            self._total_bytes -= evicted.size_bytes

        self._items[session.root_jti] = session
        self._total_bytes += session.size_bytes


# ---------------------------------------------------------------------------
# Bounded Asyncio Polymorphic Decoy HTTP Server
# ---------------------------------------------------------------------------
def compute_tarpit_delay_ms(step: int, seed_hex: str) -> float:
    """Deterministic jittered exponential ramp capped at 2500ms."""
    rng = random.Random(int(seed_hex[:12], 16) + step)
    jitter = rng.uniform(15.0, 95.0)
    return min(TARPIT_BASE_MS * (1.6 ** max(step - 1, 0)) + jitter, TARPIT_MAX_MS)


class DecoyVaultServer:
    """Standalone single-instance asyncio HTTP/1.1 decoy vault server."""

    def __init__(
        self,
        *,
        master_key: bytes | None = None,
        canary_key: bytes | None = None,
        llm_mode: str = "mock",
        ollama_url: str = "http://127.0.0.1:11434/api/generate",
        max_global_tarpit_slots: int = MAX_GLOBAL_TARPIT_SLOTS,
        simulate_tarpit_sleep: bool = True,
        read_timeout_s: float = READ_TIMEOUT_SECONDS,
        max_body_bytes: int = MAX_BODY_BYTES,
    ) -> None:
        m_key = master_key or os.environ.get("DECOY_MASTER_KEY", "vela-local-decoy-master-key").encode("utf-8")
        c_key = canary_key or os.environ.get("DECOY_CANARY_KEY", "vela-local-decoy-canary-key").encode("utf-8")
        self.generator = DecoyWorldPackGenerator(
            m_key, llm_mode=llm_mode, ollama_url=ollama_url
        )
        self.canaries = CanaryRegistry(c_key)
        self.lru = BoundedLineageLRU()
        self.max_global_tarpit_slots = max_global_tarpit_slots
        self.simulate_tarpit_sleep = simulate_tarpit_sleep
        self.read_timeout_s = read_timeout_s
        self.max_body_bytes = max_body_bytes

        self._active_tarpit_slots = 0
        self.shed_429_count = 0
        self.served_requests = 0
        self.critical_tier_blocked = 0

    def handle_decoy_request_sync(
        self,
        *,
        root_jti: str,
        path: str,
        zone: str = "zone:staging",
        incident_id: str = "inc-local",
        critical_tier: bool = False,
        service_category: str = "vault_secrets",
        now: float | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any], float]:
        """Core decoy decision & response builder (returns status, headers, body, delay_ms)."""
        ts = time.monotonic() if now is None else now
        base_headers = {
            "Content-Type": "application/json",
            "Server": "vela-vault/1.4",
            "X-Vela-Service": "vault",
        }

        # Enterprise Safety Invariant: critical_tier=true is NEVER diverted
        if critical_tier:
            self.critical_tier_blocked += 1
            return (
                403,
                base_headers,
                {
                    "error": "blocked_by_critical",
                    "detail": "critical_tier identities cannot be diverted to decoy-vault",
                },
                0.0,
            )

        session = self.lru.get(root_jti, now=ts)
        if session is None or session.incident_id != incident_id:
            world_pack = self.generator.generate_world_pack(
                root_jti=root_jti,
                zone=zone,
                service_category=service_category,
                now=ts,
            )
            canary_token, canary_rec = self.canaries.mint_canary(
                root_jti=root_jti,
                incident_id=incident_id,
                decoy_seed_hash=world_pack["decoy_seed_hash"],
                resource_path=path,
                now=ts,
            )
            session = DecoySession(
                root_jti=root_jti,
                incident_id=incident_id,
                zone=zone,
                world_pack=world_pack,
                canary_token=canary_token,
                canary_id=canary_rec.canary_id,
                created_at=ts,
                last_access=ts,
            )
            self.lru.put(session, now=ts)

        # Enforce per-session step & duration caps
        if session.steps >= MAX_DECOY_STEPS or (ts - session.created_at) >= MAX_DECOY_DURATION_SECONDS:
            return (
                429,
                base_headers,
                {"error": "VAULT_RATE_LIMITED", "retry_after_seconds": 30},
                0.0,
            )

        session.steps += 1
        delay_ms = compute_tarpit_delay_ms(session.steps, session.world_pack["decoy_seed_hash"])

        # State-consistent response per (root_jti, path)
        if path in session.served_paths:
            body = session.served_paths[path]
        else:
            pack = session.world_pack["pack"]
            secret_names = pack["secret_names"]
            style = pack["envelope_style"]
            secret_name = path.rsplit("/", 1)[-1] or secret_names[0]
            # Place the watermarked canary inside a realistic secret response
            secret_value = (
                session.canary_token
                if session.steps <= 2 or secret_name in secret_names
                else f"vela_sk_live_{hashlib.sha256((session.root_jti + path).encode()).hexdigest()[:32]}"
            )
            if style == "vela-v2-wrapped":
                body = {
                    "data": {
                        "secret": secret_name,
                        "value": secret_value,
                        "available_keys": secret_names,
                    },
                    "meta": pack["metadata_fields"],
                }
            elif style == "vela-kv-flat":
                body = {
                    "key": secret_name,
                    "credential": secret_value,
                    "catalog": secret_names,
                    "cluster": pack["metadata_fields"].get("cluster", "vela-vault-1"),
                }
            else:
                body = {
                    "secret_id": secret_name,
                    "token": secret_value,
                    "items": secret_names,
                    "metadata": pack["metadata_fields"],
                }
            session.served_paths[path] = body

        self.served_requests += 1
        return 200, base_headers, body, delay_ms

    def acquire_slot(self) -> bool:
        if self._active_tarpit_slots >= self.max_global_tarpit_slots:
            self.shed_429_count += 1
            return False
        self._active_tarpit_slots += 1
        return True

    def release_slot(self) -> None:
        self._active_tarpit_slots -= 1

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Asyncio HTTP/1.1 connection handler with read timeout, 16 KiB cap, and fast-429 shed."""
        try:
            raw_head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=self.read_timeout_s
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            await self._send_json(writer, 408, {"error": "REQUEST_TIMEOUT"})
            return

        lines = raw_head.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines or len(lines[0].split()) < 2:
            await self._send_json(writer, 400, {"error": "BAD_REQUEST"})
            return

        method, path = lines[0].split()[0], lines[0].split()[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        content_length = int(headers.get("content-length", "0") or "0")
        if content_length > self.max_body_bytes:
            await self._send_json(writer, 413, {"error": "PAYLOAD_TOO_LARGE"})
            return
        if content_length > 0:
            try:
                await asyncio.wait_for(
                    reader.readexactly(content_length), timeout=self.read_timeout_s
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
                await self._send_json(writer, 408, {"error": "BODY_TIMEOUT"})
                return

        if path == "/healthz":
            await self._send_json(
                writer,
                200,
                {
                    "status": "ok",
                    "active_lineages": len(self.lru),
                    "active_tarpit_slots": self._active_tarpit_slots,
                    "shed_429_count": self.shed_429_count,
                },
            )
            return

        # Fast-429 shed when global tarpit slots are saturated
        if not self.acquire_slot():
            await self._send_json(
                writer, 429, {"error": "VAULT_BUSY", "retry_after_seconds": 5}
            )
            return

        root_jti = headers.get("x-vela-root-jti", "jti_unknown_lineage")
        zone = headers.get("x-vela-zone", "zone:staging")
        incident_id = headers.get("x-vela-incident-id", "inc-local")
        critical_tier = headers.get("x-vela-critical-tier", "false").lower() == "true"

        try:
            status, resp_headers, body, delay_ms = self.handle_decoy_request_sync(
                root_jti=root_jti,
                path=path,
                zone=zone,
                incident_id=incident_id,
                critical_tier=critical_tier,
            )
            if self.simulate_tarpit_sleep and delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000.0)
            await self._send_json(writer, status, body, extra_headers=resp_headers)
        finally:
            self.release_slot()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        reasons = {
            200: "OK",
            400: "Bad Request",
            403: "Forbidden",
            408: "Request Timeout",
            413: "Payload Too Large",
            429: "Too Many Requests",
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        hdrs = {
            "Content-Type": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
            "Server": "vela-vault/1.4",
        }
        if extra_headers:
            hdrs.update(extra_headers)
        head = f"HTTP/1.1 {status} {reasons.get(status, 'OK')}\r\n" + "".join(
            f"{k}: {v}\r\n" for k, v in hdrs.items()
        ) + "\r\n"
        try:
            writer.write(head.encode("iso-8859-1") + body)
            await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def run_server(args: argparse.Namespace) -> None:
    decoy = DecoyVaultServer(
        llm_mode=args.llm_mode,
        ollama_url=args.ollama_url,
        max_global_tarpit_slots=args.max_tarpit_slots,
    )
    server = await asyncio.start_server(decoy.handle_client, args.host, args.port)
    addrs = ", ".join(str(sock.getsockname()) for sock in (server.sockets or []))
    print(
        f"MyAutoContain decoy-vault listening on {addrs} "
        f"(llm_mode={args.llm_mode}, max_tarpit_slots={args.max_tarpit_slots})"
    )
    async with server:
        await server.serve_forever()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Standalone local asyncio polymorphic decoy vault server (Lesson 12)."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8089, help="Bind port (default: 8089)")
    parser.add_argument(
        "--llm-mode",
        choices=("mock", "ollama", "off"),
        default="mock",
        help="Decoy World-Pack generator mode (default: mock)",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434/api/generate"),
        help="Optional local Ollama generate URL",
    )
    parser.add_argument(
        "--max-tarpit-slots",
        type=int,
        default=MAX_GLOBAL_TARPIT_SLOTS,
        help=f"Global concurrent tarpit slot cap (default: {MAX_GLOBAL_TARPIT_SLOTS})",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        asyncio.run(run_server(args))
    except KeyboardInterrupt:
        print("\ndecoy-vault stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
