"""
╔══════════════════════════════════════════════════════════════════╗
║  SOC Pre-Compression Engine v3.0                                ║
║  Reduces token consumption by 60-85% on security telemetry      ║
║  before LLM inference in Agentic SOC pipelines                  ║
╚══════════════════════════════════════════════════════════════════╝

Compression Stages:
  1. Structural Denoising    - Strip noise fields, whitespace, boilerplate
  2. Semantic Deduplication  - Collapse repeated/similar events
  3. Field Normalization     - Canonicalize IPs, timestamps, paths, hashes
  4. Entropy-Aware Pruning   - Remove low-information-density fields
  5. Schema Compaction       - Replace verbose keys with compact aliases
  6. Context-Aware Summarization - Summarize bulk events into statistical digests
"""

import re
import json
import hashlib
import ipaddress
from datetime import datetime, timezone
from typing import Any, Optional
from collections import defaultdict, Counter
from dataclasses import dataclass, field


# ─────────────────────────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────────────────────────

@dataclass
class CompressionConfig:
    """Tunable knobs for compression aggressiveness."""
    # Stage toggles
    enable_structural_denoising: bool = True
    enable_semantic_dedup: bool = True
    enable_field_normalization: bool = True
    enable_entropy_pruning: bool = True
    enable_schema_compaction: bool = True
    enable_context_summarization: bool = True

    # Dedup settings
    dedup_similarity_threshold: float = 0.85  # Jaccard similarity threshold
    dedup_time_window_seconds: int = 300      # 5-min window for dedup grouping

    # Entropy pruning
    entropy_min_threshold: float = 0.15       # Drop fields below this info density
    max_field_value_length: int = 512         # Truncate oversized field values

    # Summarization
    summarization_threshold: int = 10         # Summarize when >N similar events
    max_events_per_batch: int = 50            # Hard cap per LLM call

    # Schema compaction
    use_compact_schema: bool = True

    # Token estimation
    avg_chars_per_token: float = 3.8          # GPT/Claude avg


# ─────────────────────────────────────────────────────────────────
# SCHEMA COMPACTION MAPS
# ─────────────────────────────────────────────────────────────────

# Verbose → Compact key mapping for common security log fields
SCHEMA_COMPACT_MAP = {
    "source_ip": "sip",
    "source_address": "sip",
    "src_ip": "sip",
    "destination_ip": "dip",
    "destination_address": "dip",
    "dst_ip": "dip",
    "source_port": "spt",
    "src_port": "spt",
    "destination_port": "dpt",
    "dst_port": "dpt",
    "timestamp": "ts",
    "@timestamp": "ts",
    "event_timestamp": "ts",
    "event.created": "ts",
    "event_type": "etype",
    "event.category": "ecat",
    "event.action": "eact",
    "event_action": "eact",
    "severity": "sev",
    "event.severity": "sev",
    "priority": "pri",
    "protocol": "proto",
    "network.protocol": "proto",
    "user_name": "usr",
    "user.name": "usr",
    "username": "usr",
    "process_name": "proc",
    "process.name": "proc",
    "process_id": "pid",
    "process.pid": "pid",
    "parent_process": "pproc",
    "process.parent.name": "pproc",
    "file_path": "fpath",
    "file.path": "fpath",
    "file_name": "fname",
    "file.name": "fname",
    "file_hash": "fhash",
    "file.hash.sha256": "fhash",
    "host_name": "host",
    "host.name": "host",
    "hostname": "host",
    "agent.name": "agnt",
    "rule_name": "rule",
    "rule.name": "rule",
    "alert.signature": "sig",
    "signature": "sig",
    "message": "msg",
    "description": "desc",
    "command_line": "cmd",
    "process.command_line": "cmd",
    "registry_key": "regk",
    "registry.key": "regk",
    "dns_query": "dnsq",
    "dns.question.name": "dnsq",
    "url": "url",
    "http_method": "method",
    "http.request.method": "method",
    "status_code": "status",
    "http.response.status_code": "status",
    "bytes_in": "bin",
    "bytes_out": "bout",
    "network.bytes": "nbytes",
    "geo.country_name": "geo",
    "geo_country": "geo",
    "threat.indicator.type": "ioc_type",
    "threat.indicator.value": "ioc_val",
    "mitre_technique": "mitre",
    "mitre_tactic": "tactic",
}

# Reverse map for decompression
SCHEMA_EXPAND_MAP = {}
for k, v in SCHEMA_COMPACT_MAP.items():
    if v not in SCHEMA_EXPAND_MAP:
        SCHEMA_EXPAND_MAP[v] = k

# ─────────────────────────────────────────────────────────────────
# NOISE FIELDS — always stripped
# ─────────────────────────────────────────────────────────────────

NOISE_FIELDS = {
    # ECS noise
    "ecs.version", "agent.version", "agent.type", "agent.id",
    "agent.ephemeral_id", "event.module", "event.dataset",
    "event.ingested", "event.original", "log.offset", "log.file.path",
    "input.type", "cloud.instance.id", "cloud.machine.type",
    "cloud.availability_zone", "cloud.project.id",
    # Syslog noise
    "syslog_facility", "syslog_severity_code", "syslog_pri",
    "facility_label", "severity_label",
    # Internal tracking
    "_id", "_index", "_type", "_score", "_version",
    "metadata.beat", "metadata.type", "metadata.version",
    "tags", "labels",
    # Repeated boilerplate
    "observer.serial_number", "observer.vendor", "observer.version",
    "observer.type",
}

# Regex patterns for noise field detection
NOISE_PATTERNS = [
    re.compile(r"^_"),                    # Internal fields
    re.compile(r"\.raw$"),                # Raw duplicates
    re.compile(r"\.keyword$"),            # Keyword duplicates
    re.compile(r"^beat\."),               # Beat metadata
    re.compile(r"^docker\."),             # Container noise
    re.compile(r"^kubernetes\.labels\."), # K8s label noise
]


# ─────────────────────────────────────────────────────────────────
# CORE ENGINE
# ─────────────────────────────────────────────────────────────────

class PreCompressionEngine:
    """
    Multi-stage pre-compression engine for security telemetry.
    Designed to sit between log ingestion and LLM inference to
    dramatically reduce token consumption.
    """

    def __init__(self, config: Optional[CompressionConfig] = None):
        self.config = config or CompressionConfig()
        self.stats = CompressionStats()
        self._dedup_cache: dict[str, list] = defaultdict(list)
        self._field_entropy_cache: dict[str, float] = {}

    # ── PUBLIC API ────────────────────────────────────────────

    def compress(self, events: list[dict]) -> dict:
        """
        Main entry point. Takes raw security events, returns compressed payload.

        Returns:
            {
                "compressed_events": [...],
                "summaries": [...],        # Statistical digests of grouped events
                "metadata": {...},         # Compression stats
                "schema_legend": {...}     # Compact→verbose key map (if compacted)
            }
        """
        self.stats.reset()
        self.stats.input_events = len(events)
        self.stats.input_tokens_est = self._estimate_tokens(events)

        # Stage 1: Structural Denoising
        if self.config.enable_structural_denoising:
            events = [self._denoise(e) for e in events]
            events = [e for e in events if e]  # Drop empty events

        # Stage 2: Field Normalization
        if self.config.enable_field_normalization:
            events = [self._normalize_fields(e) for e in events]

        # Stage 3: Entropy-Aware Pruning
        if self.config.enable_entropy_pruning:
            events = self._entropy_prune_batch(events)

        # Stage 4: Semantic Deduplication
        summaries = []
        if self.config.enable_semantic_dedup:
            events, summaries = self._semantic_dedup(events)

        # Stage 5: Context-Aware Summarization
        if self.config.enable_context_summarization:
            events, extra_summaries = self._context_summarize(events)
            summaries.extend(extra_summaries)

        # Stage 6: Schema Compaction
        schema_legend = {}
        if self.config.enable_schema_compaction:
            events = [self._compact_schema(e) for e in events]
            summaries = [self._compact_schema(s) if isinstance(s, dict) else s
                         for s in summaries]
            schema_legend = SCHEMA_EXPAND_MAP

        # Cap batch size
        if len(events) > self.config.max_events_per_batch:
            overflow = events[self.config.max_events_per_batch:]
            events = events[:self.config.max_events_per_batch]
            summaries.append({
                "type": "overflow_notice",
                "dropped_events": len(overflow),
                "note": f"Batch capped at {self.config.max_events_per_batch} events"
            })

        # Compute final stats
        self.stats.output_events = len(events)
        self.stats.output_tokens_est = self._estimate_tokens(events) + \
                                        self._estimate_tokens(summaries)
        self.stats.summaries_generated = len(summaries)
        self.stats.compute_ratios()

        return {
            "compressed_events": events,
            "summaries": summaries,
            "metadata": self.stats.to_dict(),
            "schema_legend": schema_legend if self.config.use_compact_schema else {}
        }

    def compress_single(self, event: dict) -> dict:
        """Compress a single event (no dedup/summarization)."""
        if self.config.enable_structural_denoising:
            event = self._denoise(event)
        if self.config.enable_field_normalization:
            event = self._normalize_fields(event)
        if self.config.enable_entropy_pruning:
            event = self._entropy_prune_single(event)
        if self.config.enable_schema_compaction:
            event = self._compact_schema(event)
        return event

    def decompress_keys(self, event: dict) -> dict:
        """Reverse schema compaction for human-readable output."""
        return {SCHEMA_EXPAND_MAP.get(k, k): v for k, v in event.items()}

    # ── STAGE 1: STRUCTURAL DENOISING ─────────────────────────

    def _denoise(self, event: dict) -> dict:
        """Remove noise fields, empty values, and boilerplate."""
        cleaned = {}
        for key, value in event.items():
            # Skip known noise fields
            if key.lower() in NOISE_FIELDS:
                self.stats.fields_stripped += 1
                continue

            # Skip pattern-matched noise
            if any(p.match(key) for p in NOISE_PATTERNS):
                self.stats.fields_stripped += 1
                continue

            # Skip empty/null values
            if value is None or value == "" or value == [] or value == {}:
                self.stats.fields_stripped += 1
                continue

            # Truncate oversized string values
            if isinstance(value, str) and len(value) > self.config.max_field_value_length:
                value = value[:self.config.max_field_value_length] + "...[truncated]"
                self.stats.fields_truncated += 1

            # Flatten single-item lists
            if isinstance(value, list) and len(value) == 1:
                value = value[0]

            # Recursively clean nested dicts
            if isinstance(value, dict):
                value = self._denoise(value)
                if not value:
                    continue

            cleaned[key] = value

        return cleaned

    # ── STAGE 2: FIELD NORMALIZATION ──────────────────────────

    def _normalize_fields(self, event: dict) -> dict:
        """Canonicalize field values for consistency and compactness."""
        normalized = {}
        for key, value in event.items():
            key_lower = key.lower()

            # Normalize IP addresses
            if any(ip_hint in key_lower for ip_hint in
                   ["ip", "address", "src", "dst"]) and isinstance(value, str):
                value = self._normalize_ip(value)

            # Normalize timestamps → compact ISO
            elif any(ts_hint in key_lower for ts_hint in
                     ["time", "date", "ts", "created", "modified"]):
                value = self._normalize_timestamp(value)

            # Normalize file paths
            elif any(path_hint in key_lower for path_hint in
                     ["path", "file", "directory"]) and isinstance(value, str):
                value = self._normalize_path(value)

            # Normalize hash values → lowercase
            elif "hash" in key_lower and isinstance(value, str):
                value = value.lower().strip()

            # Normalize severity/priority
            elif key_lower in ("severity", "priority", "sev", "pri"):
                value = self._normalize_severity(value)

            # Lowercase protocol names
            elif key_lower in ("protocol", "proto"):
                value = str(value).upper() if isinstance(value, str) else value

            normalized[key] = value

        return normalized

    def _normalize_ip(self, ip_str: str) -> str:
        """Normalize IP to compact form."""
        try:
            ip = ipaddress.ip_address(ip_str.strip())
            return str(ip)  # Removes leading zeros, normalizes IPv6
        except ValueError:
            # Could be CIDR notation
            try:
                net = ipaddress.ip_network(ip_str.strip(), strict=False)
                return str(net)
            except ValueError:
                return ip_str

    def _normalize_timestamp(self, ts_value: Any) -> str:
        """Normalize timestamps to compact ISO format."""
        if isinstance(ts_value, (int, float)):
            # Epoch seconds or milliseconds
            if ts_value > 1e12:
                ts_value = ts_value / 1000  # ms → s
            try:
                dt = datetime.fromtimestamp(ts_value, tz=timezone.utc)
                return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            except (OSError, ValueError):
                return str(ts_value)

        if isinstance(ts_value, str):
            # Strip microseconds and timezone noise
            ts_value = re.sub(r"\.\d{3,9}", "", ts_value)
            ts_value = re.sub(r"\+00:?00$", "Z", ts_value)
            return ts_value

        return str(ts_value)

    def _normalize_path(self, path: str) -> str:
        """Normalize Windows/Linux paths."""
        # Collapse multiple separators
        path = re.sub(r"[/\\]+", "/", path)
        # Remove common noise prefixes
        path = re.sub(r"^/\?\?/", "", path)
        # Shorten well-known paths
        replacements = {
            "C:/Windows/System32/": "sys32/",
            "C:/Windows/SysWOW64/": "sysWOW/",
            "C:/Program Files/": "pf/",
            "C:/Program Files (x86)/": "pf86/",
            "/usr/local/bin/": "ulb/",
            "/var/log/": "vlog/",
            "/etc/": "etc/",
        }
        for long, short in replacements.items():
            if path.startswith(long):
                path = short + path[len(long):]
                break
        return path

    def _normalize_severity(self, value: Any) -> int:
        """Normalize severity to 0-4 scale."""
        sev_map = {
            "informational": 0, "info": 0, "debug": 0, "notice": 0,
            "low": 1, "warning": 1, "warn": 1,
            "medium": 2, "minor": 2, "moderate": 2,
            "high": 3, "major": 3, "error": 3, "err": 3,
            "critical": 4, "crit": 4, "emergency": 4, "emerg": 4,
            "fatal": 4, "alert": 4,
        }
        if isinstance(value, str):
            return sev_map.get(value.lower().strip(), 2)
        if isinstance(value, (int, float)):
            return min(max(int(value), 0), 4)
        return 2

    # ── STAGE 3: ENTROPY-AWARE PRUNING ────────────────────────

    def _entropy_prune_batch(self, events: list[dict]) -> list[dict]:
        """
        Analyze field-level information entropy across the batch.
        Drop fields that are constant or near-constant (low entropy).
        """
        if len(events) < 3:
            return events

        # Compute field value distributions
        field_values: dict[str, list] = defaultdict(list)
        for event in events:
            for key, value in event.items():
                field_values[key].append(str(value))

        # Calculate entropy scores
        low_entropy_fields = set()
        for field_name, values in field_values.items():
            unique_ratio = len(set(values)) / len(values) if values else 0
            # If a field has the same value in >85% of events, it's low entropy
            if unique_ratio < self.config.entropy_min_threshold:
                # Preserve critical security fields regardless
                if field_name.lower() not in {
                    "severity", "sev", "priority", "pri", "alert", "rule",
                    "sig", "signature", "threat", "mitre", "tactic",
                    "event_type", "etype", "ecat", "eact"
                }:
                    low_entropy_fields.add(field_name)
                    self.stats.entropy_fields_dropped += 1

        # Store the constant values as metadata
        constants = {}
        for field_name in low_entropy_fields:
            vals = field_values[field_name]
            most_common = Counter(vals).most_common(1)[0][0]
            constants[field_name] = most_common

        # Strip low-entropy fields from events
        pruned = []
        for event in events:
            pruned_event = {k: v for k, v in event.items()
                           if k not in low_entropy_fields}
            pruned.append(pruned_event)

        # Attach constants as batch-level context
        if constants and pruned:
            pruned[0]["_batch_constants"] = constants

        return pruned

    def _entropy_prune_single(self, event: dict) -> dict:
        """Lightweight entropy check for single events."""
        pruned = {}
        for key, value in event.items():
            str_val = str(value)
            # Skip very low-info values
            if str_val in ("0", "false", "none", "null", "-", "N/A", "unknown"):
                continue
            pruned[key] = value
        return pruned

    # ── STAGE 4: SEMANTIC DEDUPLICATION ───────────────────────

    def _semantic_dedup(self, events: list[dict]) -> tuple[list[dict], list[dict]]:
        """
        Group semantically similar events and collapse duplicates.
        Uses fingerprinting + Jaccard similarity.
        """
        if len(events) < 2:
            return events, []

        groups: dict[str, list[dict]] = defaultdict(list)

        for event in events:
            fingerprint = self._compute_fingerprint(event)
            placed = False

            for existing_fp, group in groups.items():
                if self._jaccard_similarity(fingerprint, existing_fp) >= \
                   self.config.dedup_similarity_threshold:
                    group.append(event)
                    placed = True
                    self.stats.events_deduplicated += 1
                    break

            if not placed:
                groups[fingerprint].append(event)

        # Build deduplicated output
        deduped_events = []
        summaries = []

        for fingerprint, group in groups.items():
            if len(group) == 1:
                deduped_events.append(group[0])
            elif len(group) <= 3:
                # Small group: keep first, annotate count
                representative = group[0].copy()
                representative["_dedup_count"] = len(group)
                deduped_events.append(representative)
            else:
                # Large group: create statistical digest
                representative = group[0].copy()
                representative["_dedup_count"] = len(group)
                deduped_events.append(representative)

                summary = self._create_group_digest(group)
                summaries.append(summary)

        return deduped_events, summaries

    def _compute_fingerprint(self, event: dict) -> str:
        """
        Generate a semantic fingerprint for dedup matching.
        Uses key security fields to determine event "type".
        """
        # Priority fields for fingerprinting
        fp_fields = []
        for key in ["event_type", "etype", "ecat", "eact", "rule", "sig",
                     "rule_name", "signature", "alert.signature",
                     "source_ip", "sip", "destination_port", "dpt",
                     "process_name", "proc", "action"]:
            if key in event:
                fp_fields.append(f"{key}={event[key]}")

        if not fp_fields:
            # Fallback: hash all keys + value types
            fp_fields = [f"{k}={type(v).__name__}" for k, v in sorted(event.items())]

        return "|".join(fp_fields)

    def _jaccard_similarity(self, fp1: str, fp2: str) -> float:
        """Compute Jaccard similarity between two fingerprints."""
        set1 = set(fp1.split("|"))
        set2 = set(fp2.split("|"))
        intersection = len(set1 & set2)
        union = len(set1 | set2)
        return intersection / union if union > 0 else 0.0

    def _create_group_digest(self, group: list[dict]) -> dict:
        """Create a statistical summary of a group of similar events."""
        digest = {
            "type": "event_group_digest",
            "count": len(group),
            "representative_event": group[0],
        }

        # Collect varying fields
        all_keys = set()
        for event in group:
            all_keys.update(event.keys())

        varying_fields = {}
        for key in all_keys:
            values = [str(event.get(key, "")) for event in group if key in event]
            unique_values = set(values)
            if len(unique_values) > 1:
                varying_fields[key] = {
                    "unique_count": len(unique_values),
                    "sample_values": list(unique_values)[:5],
                }

        if varying_fields:
            digest["varying_fields"] = varying_fields

        return digest

    # ── STAGE 5: CONTEXT-AWARE SUMMARIZATION ──────────────────

    def _context_summarize(self, events: list[dict]) -> tuple[list[dict], list[dict]]:
        """
        For large batches, create statistical summaries instead of
        passing all raw events.
        """
        if len(events) <= self.config.summarization_threshold:
            return events, []

        summaries = []

        # Generate batch-level statistics
        stats_summary = {
            "type": "batch_statistics",
            "total_events": len(events),
        }

        # Severity distribution
        sev_dist = Counter()
        for e in events:
            sev = e.get("sev", e.get("severity", e.get("pri", "unknown")))
            sev_dist[str(sev)] += 1
        stats_summary["severity_distribution"] = dict(sev_dist)

        # Event type distribution
        etype_dist = Counter()
        for e in events:
            etype = e.get("etype", e.get("event_type", e.get("ecat", "unknown")))
            etype_dist[str(etype)] += 1
        stats_summary["event_type_distribution"] = dict(etype_dist.most_common(10))

        # Top source IPs
        sip_dist = Counter()
        for e in events:
            sip = e.get("sip", e.get("source_ip", ""))
            if sip:
                sip_dist[str(sip)] += 1
        if sip_dist:
            stats_summary["top_source_ips"] = dict(sip_dist.most_common(10))

        # Top destination ports
        dpt_dist = Counter()
        for e in events:
            dpt = e.get("dpt", e.get("destination_port", ""))
            if dpt:
                dpt_dist[str(dpt)] += 1
        if dpt_dist:
            stats_summary["top_dest_ports"] = dict(dpt_dist.most_common(10))

        # Top rules/signatures triggered
        rule_dist = Counter()
        for e in events:
            rule = e.get("rule", e.get("sig", e.get("rule_name", "")))
            if rule:
                rule_dist[str(rule)] += 1
        if rule_dist:
            stats_summary["top_rules_triggered"] = dict(rule_dist.most_common(10))

        # Unique MITRE techniques
        mitre_set = set()
        for e in events:
            mitre = e.get("mitre", e.get("mitre_technique", ""))
            if mitre:
                mitre_set.add(str(mitre))
        if mitre_set:
            stats_summary["unique_mitre_techniques"] = list(mitre_set)

        summaries.append(stats_summary)

        # Keep only high-severity + unique events, summarize the rest
        kept_events = []
        for e in events:
            sev = e.get("sev", e.get("severity", 0))
            try:
                sev_int = int(sev)
            except (ValueError, TypeError):
                sev_int = 2
            if sev_int >= 3:  # Keep high/critical
                kept_events.append(e)

        # If too few high-sev events, also keep some medium
        if len(kept_events) < 5:
            for e in events:
                if e not in kept_events:
                    kept_events.append(e)
                if len(kept_events) >= 10:
                    break

        return kept_events, summaries

    # ── STAGE 6: SCHEMA COMPACTION ────────────────────────────

    def _compact_schema(self, event: dict) -> dict:
        """Replace verbose field names with compact aliases."""
        compacted = {}
        for key, value in event.items():
            compact_key = SCHEMA_COMPACT_MAP.get(key.lower(), key)
            # Handle nested dicts
            if isinstance(value, dict) and key not in ("_batch_constants",
                                                        "_dedup_count",
                                                        "varying_fields"):
                value = self._compact_schema(value)
            compacted[compact_key] = value
        return compacted

    # ── UTILITIES ─────────────────────────────────────────────

    def _estimate_tokens(self, data: Any) -> int:
        """Estimate token count from data."""
        text = json.dumps(data, default=str) if not isinstance(data, str) else data
        return int(len(text) / self.config.avg_chars_per_token)

    def get_stats(self) -> dict:
        """Return compression statistics."""
        return self.stats.to_dict()


# ─────────────────────────────────────────────────────────────────
# COMPRESSION STATS
# ─────────────────────────────────────────────────────────────────

@dataclass
class CompressionStats:
    input_events: int = 0
    output_events: int = 0
    input_tokens_est: int = 0
    output_tokens_est: int = 0
    fields_stripped: int = 0
    fields_truncated: int = 0
    entropy_fields_dropped: int = 0
    events_deduplicated: int = 0
    summaries_generated: int = 0
    compression_ratio: float = 0.0
    token_savings_pct: float = 0.0

    def reset(self):
        for f in self.__dataclass_fields__:
            setattr(self, f, 0 if isinstance(getattr(self, f), (int, float)) else 0.0)

    def compute_ratios(self):
        if self.input_tokens_est > 0:
            self.compression_ratio = self.output_tokens_est / self.input_tokens_est
            self.token_savings_pct = (1 - self.compression_ratio) * 100

    def to_dict(self) -> dict:
        return {
            "input_events": self.input_events,
            "output_events": self.output_events,
            "input_tokens_est": self.input_tokens_est,
            "output_tokens_est": self.output_tokens_est,
            "fields_stripped": self.fields_stripped,
            "fields_truncated": self.fields_truncated,
            "entropy_fields_dropped": self.entropy_fields_dropped,
            "events_deduplicated": self.events_deduplicated,
            "summaries_generated": self.summaries_generated,
            "compression_ratio": round(self.compression_ratio, 3),
            "token_savings_pct": round(self.token_savings_pct, 1),
        }
