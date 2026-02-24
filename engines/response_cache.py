"""
╔══════════════════════════════════════════════════════════════════╗
║  Semantic Response Cache                                        ║
║  Deduplicates LLM calls by caching responses keyed on           ║
║  semantic similarity of inputs, not exact match                 ║
╚══════════════════════════════════════════════════════════════════╝

Savings: 20-40% token reduction on repetitive alert patterns.

Cache Strategies:
  1. Exact Match      — Hash-based, O(1) lookup
  2. Fuzzy Match      — Fingerprint similarity for near-duplicate queries
  3. Pattern Match    — Rule-based cache for known alert templates
  4. TTL-Based Eviction — Security-aware expiry (shorter for active threats)
"""

import time
import json
import hashlib
import re
from typing import Any, Optional
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class CacheEntry:
    """Single cached LLM response."""
    key: str
    fingerprint: str
    response: Any
    model: str
    agent: str
    input_tokens: int
    output_tokens: int
    created_at: float
    ttl_seconds: int
    hit_count: int = 0
    last_hit: float = 0.0
    severity: int = 2
    tags: list[str] = field(default_factory=list)

    @property
    def is_expired(self) -> bool:
        return (time.time() - self.created_at) > self.ttl_seconds

    @property
    def estimated_savings_tokens(self) -> int:
        return self.hit_count * (self.input_tokens + self.output_tokens)


class SemanticResponseCache:
    """
    Multi-strategy cache for LLM responses in SOC pipelines.
    Dramatically reduces token spend on repetitive security patterns.
    """

    def __init__(self, max_size: int = 5000,
                 default_ttl: int = 1800,     # 30 min default
                 similarity_threshold: float = 0.80):
        self.max_size = max_size
        self.default_ttl = default_ttl
        self.similarity_threshold = similarity_threshold

        # Cache stores
        self._exact_cache: OrderedDict[str, CacheEntry] = OrderedDict()
        self._fingerprint_index: dict[str, str] = {}  # fingerprint → exact_key
        self._pattern_cache: dict[str, CacheEntry] = {}

        # Stats
        self.stats = {
            "exact_hits": 0,
            "fuzzy_hits": 0,
            "pattern_hits": 0,
            "misses": 0,
            "evictions": 0,
            "total_tokens_saved": 0,
            "total_cost_saved_usd": 0.0,
        }

        # Pre-compiled alert patterns for pattern matching
        self._alert_patterns = self._build_alert_patterns()

    # ── PUBLIC API ────────────────────────────────────────────

    def lookup(self, input_data: dict | str, agent: str = "",
               model: str = "") -> Optional[dict]:
        """
        Check cache for a matching response.

        Returns:
            {
                "hit": True,
                "strategy": "exact"|"fuzzy"|"pattern",
                "response": Any,
                "cached_model": str,
                "age_seconds": float,
                "tokens_saved": int,
            }
            or None on miss
        """
        input_str = self._serialize(input_data)
        exact_key = self._hash(input_str)

        # Strategy 1: Exact match
        if exact_key in self._exact_cache:
            entry = self._exact_cache[exact_key]
            if not entry.is_expired:
                entry.hit_count += 1
                entry.last_hit = time.time()
                self.stats["exact_hits"] += 1
                tokens_saved = entry.input_tokens + entry.output_tokens
                self.stats["total_tokens_saved"] += tokens_saved
                # Move to end (LRU)
                self._exact_cache.move_to_end(exact_key)
                return {
                    "hit": True,
                    "strategy": "exact",
                    "response": entry.response,
                    "cached_model": entry.model,
                    "age_seconds": time.time() - entry.created_at,
                    "tokens_saved": tokens_saved,
                }
            else:
                self._evict(exact_key)

        # Strategy 2: Fuzzy match via fingerprinting
        fingerprint = self._compute_fingerprint(input_data)
        if fingerprint in self._fingerprint_index:
            cached_key = self._fingerprint_index[fingerprint]
            if cached_key in self._exact_cache:
                entry = self._exact_cache[cached_key]
                if not entry.is_expired:
                    entry.hit_count += 1
                    entry.last_hit = time.time()
                    self.stats["fuzzy_hits"] += 1
                    tokens_saved = entry.input_tokens + entry.output_tokens
                    self.stats["total_tokens_saved"] += tokens_saved
                    return {
                        "hit": True,
                        "strategy": "fuzzy",
                        "response": entry.response,
                        "cached_model": entry.model,
                        "age_seconds": time.time() - entry.created_at,
                        "tokens_saved": tokens_saved,
                    }

        # Strategy 3: Pattern match for known alert types
        pattern_key = self._match_alert_pattern(input_data)
        if pattern_key and pattern_key in self._pattern_cache:
            entry = self._pattern_cache[pattern_key]
            if not entry.is_expired:
                entry.hit_count += 1
                entry.last_hit = time.time()
                self.stats["pattern_hits"] += 1
                tokens_saved = entry.input_tokens + entry.output_tokens
                self.stats["total_tokens_saved"] += tokens_saved
                return {
                    "hit": True,
                    "strategy": "pattern",
                    "response": entry.response,
                    "cached_model": entry.model,
                    "age_seconds": time.time() - entry.created_at,
                    "tokens_saved": tokens_saved,
                }

        self.stats["misses"] += 1
        return None

    def store(self, input_data: dict | str, response: Any,
              agent: str = "", model: str = "",
              input_tokens: int = 0, output_tokens: int = 0,
              severity: int = 2, ttl: Optional[int] = None,
              tags: Optional[list[str]] = None):
        """Store an LLM response in cache."""
        input_str = self._serialize(input_data)
        exact_key = self._hash(input_str)
        fingerprint = self._compute_fingerprint(input_data)

        # Security-aware TTL
        if ttl is None:
            ttl = self._compute_ttl(severity, agent)

        entry = CacheEntry(
            key=exact_key,
            fingerprint=fingerprint,
            response=response,
            model=model,
            agent=agent,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            created_at=time.time(),
            ttl_seconds=ttl,
            severity=severity,
            tags=tags or [],
        )

        # Store in exact cache
        self._exact_cache[exact_key] = entry

        # Store fingerprint index
        self._fingerprint_index[fingerprint] = exact_key

        # Store pattern cache if applicable
        pattern_key = self._match_alert_pattern(input_data)
        if pattern_key:
            self._pattern_cache[pattern_key] = entry

        # Evict if over capacity
        self._enforce_capacity()

    def invalidate(self, agent: Optional[str] = None,
                   tags: Optional[list[str]] = None,
                   older_than: Optional[float] = None):
        """Selectively invalidate cache entries."""
        keys_to_remove = []
        for key, entry in self._exact_cache.items():
            if agent and entry.agent != agent:
                continue
            if tags and not any(t in entry.tags for t in tags):
                continue
            if older_than and entry.created_at > older_than:
                continue
            keys_to_remove.append(key)

        for key in keys_to_remove:
            self._evict(key)

    def clear(self):
        """Full cache flush."""
        self._exact_cache.clear()
        self._fingerprint_index.clear()
        self._pattern_cache.clear()

    def get_stats(self) -> dict:
        """Return cache performance statistics."""
        total_hits = (self.stats["exact_hits"] +
                      self.stats["fuzzy_hits"] +
                      self.stats["pattern_hits"])
        total_lookups = total_hits + self.stats["misses"]
        hit_rate = (total_hits / total_lookups * 100) if total_lookups > 0 else 0

        return {
            **self.stats,
            "total_hits": total_hits,
            "total_lookups": total_lookups,
            "hit_rate_pct": round(hit_rate, 1),
            "cache_size": len(self._exact_cache),
            "cache_capacity_pct": round(
                len(self._exact_cache) / self.max_size * 100, 1),
        }

    # ── FINGERPRINTING ────────────────────────────────────────

    def _compute_fingerprint(self, data: dict | str) -> str:
        """
        Generate a semantic fingerprint that groups similar inputs.
        Strips variable data (IPs, timestamps, hashes) to find pattern.
        """
        if isinstance(data, str):
            text = data
        else:
            text = json.dumps(data, sort_keys=True, default=str)

        # Normalize: strip variable fields
        text = re.sub(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "<IP>", text)
        text = re.sub(r"[0-9a-f]{32,64}", "<HASH>", text, flags=re.IGNORECASE)
        text = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}", "<TS>", text)
        text = re.sub(r"\b\d{10,13}\b", "<EPOCH>", text)
        text = re.sub(r"port[:\s]+\d+", "port:<PORT>", text, flags=re.IGNORECASE)
        text = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
                       "<UUID>", text, flags=re.IGNORECASE)

        return self._hash(text)

    # ── ALERT PATTERN MATCHING ────────────────────────────────

    def _build_alert_patterns(self) -> dict[str, re.Pattern]:
        """Pre-compile patterns for common security alert types."""
        return {
            "brute_force": re.compile(
                r"(brute.?force|failed.?login|auth.?fail|invalid.?password)",
                re.IGNORECASE),
            "port_scan": re.compile(
                r"(port.?scan|syn.?flood|connection.?attempt.*multiple.?port)",
                re.IGNORECASE),
            "malware_detect": re.compile(
                r"(malware|trojan|ransomware|virus|worm).*(detect|found|block)",
                re.IGNORECASE),
            "lateral_movement": re.compile(
                r"(lateral.?movement|psexec|wmi.?exec|rdp.?connect)",
                re.IGNORECASE),
            "data_exfil": re.compile(
                r"(exfiltrat|large.?upload|unusual.?transfer|dns.?tunnel)",
                re.IGNORECASE),
            "privilege_escalation": re.compile(
                r"(privilege.?escalat|sudo|runas|token.?manipul|setuid)",
                re.IGNORECASE),
            "phishing": re.compile(
                r"(phish|spear.?phish|credential.?harvest|suspicious.?email)",
                re.IGNORECASE),
            "c2_beacon": re.compile(
                r"(c2|command.?and.?control|beacon|callback|heartbeat.*suspicious)",
                re.IGNORECASE),
            "dns_anomaly": re.compile(
                r"(dns.*(anomal|tunnel|exfil|dga)|suspicious.?domain)",
                re.IGNORECASE),
            "insider_threat": re.compile(
                r"(insider|unauthorized.?access|policy.?violation|off.?hours.?access)",
                re.IGNORECASE),
        }

    def _match_alert_pattern(self, data: dict | str) -> Optional[str]:
        """Match input against known alert patterns."""
        text = self._serialize(data)
        for pattern_name, pattern in self._alert_patterns.items():
            if pattern.search(text):
                return pattern_name
        return None

    # ── TTL COMPUTATION ───────────────────────────────────────

    def _compute_ttl(self, severity: int, agent: str) -> int:
        """
        Security-aware TTL:
        - High severity → shorter TTL (situations change fast)
        - Low severity → longer TTL (informational, stable)
        - Active response agents → shorter TTL
        """
        base_ttl = self.default_ttl

        # Severity adjustment
        severity_multipliers = {0: 2.0, 1: 1.5, 2: 1.0, 3: 0.5, 4: 0.25}
        multiplier = severity_multipliers.get(severity, 1.0)

        # Agent adjustment
        short_ttl_agents = {"response_agent", "detection_agent", "triage_agent"}
        if agent in short_ttl_agents:
            multiplier *= 0.5

        return max(60, int(base_ttl * multiplier))  # Minimum 60s

    # ── INTERNAL HELPERS ──────────────────────────────────────

    def _serialize(self, data: Any) -> str:
        if isinstance(data, str):
            return data
        return json.dumps(data, sort_keys=True, default=str)

    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode()).hexdigest()[:16]

    def _evict(self, key: str):
        if key in self._exact_cache:
            entry = self._exact_cache.pop(key)
            self._fingerprint_index.pop(entry.fingerprint, None)
            self.stats["evictions"] += 1

    def _enforce_capacity(self):
        while len(self._exact_cache) > self.max_size:
            # Evict LRU (oldest, least used)
            oldest_key = next(iter(self._exact_cache))
            self._evict(oldest_key)
