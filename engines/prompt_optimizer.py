"""
╔══════════════════════════════════════════════════════════════════╗
║  Prompt Optimizer for Agentic SOC                               ║
║  Minimizes prompt tokens while maintaining detection quality     ║
╚══════════════════════════════════════════════════════════════════╝

Strategies:
  1. Template Compaction       — Shorter system prompts with same semantics
  2. Dynamic Few-Shot Selection — Only include relevant examples
  3. Progressive Detail Levels — Low-detail first, escalate if needed
  4. Shared Context Extraction — Factor common context across agents
  5. Instruction Caching       — Leverage prompt caching APIs
"""

import json
import re
from typing import Any, Optional
from dataclasses import dataclass, field
from enum import Enum


class DetailLevel(Enum):
    """Progressive detail levels for analysis depth."""
    MINIMAL = "minimal"    # Quick triage: ~200 tokens
    STANDARD = "standard"  # Normal analysis: ~500 tokens
    DETAILED = "detailed"  # Deep investigation: ~1000 tokens
    FORENSIC = "forensic"  # Full forensic: ~2000 tokens


# ─────────────────────────────────────────────────────────────────
# COMPACT SYSTEM PROMPTS (vs verbose originals)
# ─────────────────────────────────────────────────────────────────

COMPACT_SYSTEM_PROMPTS = {
    "detection_agent": {
        DetailLevel.MINIMAL: (
            "SOC detection agent. Classify event: true_positive/false_positive/"
            "needs_triage. Return JSON {verdict, confidence, reason}."
        ),
        DetailLevel.STANDARD: (
            "SOC L1 detection agent. Analyze security event(s).\n"
            "Tasks: 1) Classify TP/FP/suspicious 2) Map MITRE ATT&CK 3) Assign severity 0-4\n"
            "Return JSON {verdict, confidence, mitre_technique, severity, reason, recommended_action}."
        ),
        DetailLevel.DETAILED: (
            "SOC L2 detection agent with deep analysis capability.\n"
            "Analyze the security event(s) below and provide:\n"
            "1. Classification: true_positive / false_positive / suspicious\n"
            "2. MITRE ATT&CK mapping (technique + tactic)\n"
            "3. Severity (0=info, 1=low, 2=med, 3=high, 4=critical)\n"
            "4. Kill chain stage assessment\n"
            "5. IOCs extracted\n"
            "6. Recommended response actions\n"
            "7. Similar known attack patterns\n"
            "Return structured JSON."
        ),
    },
    "triage_agent": {
        DetailLevel.MINIMAL: (
            "SOC triage agent. Prioritize alert: P1-P4. Return JSON {priority, queue, reason}."
        ),
        DetailLevel.STANDARD: (
            "SOC triage agent. Prioritize and route alert.\n"
            "Assess: impact, urgency, asset_criticality, threat_context\n"
            "Return JSON {priority(P1-P4), queue, sla_minutes, escalate(bool), reason}."
        ),
    },
    "threat_intel_agent": {
        DetailLevel.MINIMAL: (
            "TI agent. Enrich IOCs. Return JSON {ioc, type, reputation, associated_campaigns}."
        ),
        DetailLevel.STANDARD: (
            "Threat intelligence agent. Enrich provided IOC(s).\n"
            "Lookup: reputation, geolocation, associated malware families,\n"
            "known campaigns, MITRE mappings, first/last seen.\n"
            "Return structured JSON with confidence scores."
        ),
    },
    "investigation_agent": {
        DetailLevel.MINIMAL: (
            "SOC investigator. Analyze evidence. Return JSON {findings, timeline, verdict}."
        ),
        DetailLevel.STANDARD: (
            "SOC investigation agent. Deep-dive analysis.\n"
            "1. Reconstruct attack timeline\n"
            "2. Identify affected assets and scope\n"
            "3. Determine root cause\n"
            "4. Assess data impact\n"
            "5. Map complete MITRE chain\n"
            "Return structured investigation report as JSON."
        ),
    },
    "response_agent": {
        DetailLevel.MINIMAL: (
            "SOC response agent. Generate containment actions. "
            "Return JSON {actions[], urgency, automated(bool)}."
        ),
        DetailLevel.STANDARD: (
            "SOC response agent. Generate incident response playbook.\n"
            "Consider: containment, eradication, recovery phases.\n"
            "Return JSON {immediate_actions[], containment_actions[], "
            "eradication_steps[], recovery_steps[], communication_plan}."
        ),
    },
    "hunting_agent": {
        DetailLevel.MINIMAL: (
            "Threat hunter. Generate hypothesis and queries. "
            "Return JSON {hypothesis, queries[], data_sources[]}."
        ),
        DetailLevel.STANDARD: (
            "Proactive threat hunting agent.\n"
            "Based on provided context/intel:\n"
            "1. Formulate hunting hypothesis\n"
            "2. Generate detection queries (KQL/SPL/Sigma)\n"
            "3. Identify required data sources\n"
            "4. Define success criteria\n"
            "Return structured hunt plan as JSON."
        ),
    },
}


# ─────────────────────────────────────────────────────────────────
# FEW-SHOT EXAMPLE BANK
# ─────────────────────────────────────────────────────────────────

FEW_SHOT_BANK = {
    "detection_agent": {
        "brute_force": {
            "input": '{"etype":"auth_failure","sip":"10.0.1.50","usr":"admin","_dedup_count":47}',
            "output": '{"verdict":"true_positive","confidence":0.92,"mitre":"T1110.001","severity":3,"reason":"47 failed auth attempts from single IP targeting admin account"}',
        },
        "lateral_movement": {
            "input": '{"etype":"process_create","proc":"psexec.exe","usr":"svc_account","host":"DC01"}',
            "output": '{"verdict":"suspicious","confidence":0.78,"mitre":"T1021.002","severity":3,"reason":"PsExec execution on domain controller by service account"}',
        },
        "false_positive": {
            "input": '{"etype":"dns_query","dnsq":"update.microsoft.com","sip":"10.0.5.20"}',
            "output": '{"verdict":"false_positive","confidence":0.95,"mitre":"none","severity":0,"reason":"Legitimate Windows Update DNS query from internal workstation"}',
        },
    },
    "triage_agent": {
        "critical": {
            "input": '{"alert":"Ransomware detected","host":"FILE-SVR-01","sev":4}',
            "output": '{"priority":"P1","queue":"incident_response","sla_minutes":15,"escalate":true,"reason":"Active ransomware on critical file server"}',
        },
        "low": {
            "input": '{"alert":"Vulnerability scan detected","sip":"10.0.100.5","sev":1}',
            "output": '{"priority":"P4","queue":"security_ops","sla_minutes":480,"escalate":false,"reason":"Internal vulnerability scan, likely authorized"}',
        },
    },
}


# ─────────────────────────────────────────────────────────────────
# PROMPT OPTIMIZER
# ─────────────────────────────────────────────────────────────────

class PromptOptimizer:
    """
    Builds token-optimized prompts for SOC agents.
    Adapts detail level based on severity and budget pressure.
    """

    def __init__(self):
        self.stats = {
            "prompts_built": 0,
            "total_tokens_saved_vs_verbose": 0,
            "avg_prompt_tokens": 0,
        }
        self._prompt_token_history: list[int] = []

    def build_prompt(self, agent_name: str,
                     events: list[dict],
                     detail_level: DetailLevel = DetailLevel.STANDARD,
                     include_few_shot: bool = True,
                     max_few_shot: int = 2,
                     extra_context: Optional[str] = None,
                     schema_legend: Optional[dict] = None,
                     budget_status: str = "ok") -> dict:
        """
        Build an optimized prompt for an agent.

        Returns:
            {
                "system_prompt": str,
                "user_message": str,
                "estimated_tokens": int,
                "detail_level": str,
                "cache_breakpoints": list[int],  # For prompt caching
            }
        """
        # Auto-adjust detail level based on budget
        detail_level = self._adjust_detail_for_budget(
            detail_level, budget_status)

        # Build system prompt
        system_prompt = self._get_system_prompt(agent_name, detail_level)

        # Add schema legend if compacted
        if schema_legend:
            legend_str = self._compact_legend(schema_legend)
            system_prompt += f"\n\nField key legend: {legend_str}"

        # Select relevant few-shot examples
        few_shot_str = ""
        if include_few_shot and detail_level != DetailLevel.MINIMAL:
            few_shots = self._select_few_shots(
                agent_name, events, max_few_shot)
            if few_shots:
                few_shot_str = "\n\nExamples:\n" + "\n".join(few_shots)

        # Build user message with events
        events_str = self._format_events(events, detail_level)
        user_message = events_str
        if extra_context:
            user_message = f"Context: {extra_context}\n\n{user_message}"

        full_system = system_prompt + few_shot_str

        # Estimate tokens
        total_chars = len(full_system) + len(user_message)
        est_tokens = int(total_chars / 3.8)

        # Track stats
        self.stats["prompts_built"] += 1
        self._prompt_token_history.append(est_tokens)
        self.stats["avg_prompt_tokens"] = int(
            sum(self._prompt_token_history) / len(self._prompt_token_history))

        # Compute cache breakpoints (for Anthropic prompt caching)
        cache_breakpoints = self._compute_cache_breakpoints(
            full_system, user_message)

        return {
            "system_prompt": full_system,
            "user_message": user_message,
            "estimated_tokens": est_tokens,
            "detail_level": detail_level.value,
            "cache_breakpoints": cache_breakpoints,
        }

    def build_progressive_prompt(self, agent_name: str,
                                  events: list[dict],
                                  previous_result: Optional[dict] = None
                                  ) -> dict:
        """
        Progressive detail escalation:
        1. First call: MINIMAL detail
        2. If uncertain/suspicious → STANDARD
        3. If confirmed threat → DETAILED/FORENSIC

        This saves tokens by only going deep when needed.
        """
        if previous_result is None:
            # First pass: minimal
            return self.build_prompt(
                agent_name, events,
                detail_level=DetailLevel.MINIMAL,
                include_few_shot=False,
            )

        # Determine if escalation needed
        confidence = previous_result.get("confidence", 0)
        verdict = previous_result.get("verdict", "")
        severity = previous_result.get("severity", 0)

        if verdict == "false_positive" and confidence > 0.85:
            # High-confidence FP — no escalation needed
            return None

        if verdict in ("true_positive", "suspicious") or severity >= 3:
            # Escalate to detailed
            extra_ctx = (f"Initial assessment: {verdict} "
                         f"(confidence={confidence}, severity={severity}). "
                         f"Provide deep analysis.")
            return self.build_prompt(
                agent_name, events,
                detail_level=DetailLevel.DETAILED,
                include_few_shot=True,
                extra_context=extra_ctx,
            )

        # Medium confidence — standard detail
        return self.build_prompt(
            agent_name, events,
            detail_level=DetailLevel.STANDARD,
            include_few_shot=True,
        )

    # ── INTERNAL METHODS ──────────────────────────────────────

    def _get_system_prompt(self, agent_name: str,
                            detail_level: DetailLevel) -> str:
        agent_prompts = COMPACT_SYSTEM_PROMPTS.get(agent_name, {})
        if detail_level in agent_prompts:
            return agent_prompts[detail_level]
        # Fallback to nearest available detail level
        for dl in [DetailLevel.STANDARD, DetailLevel.MINIMAL,
                    DetailLevel.DETAILED]:
            if dl in agent_prompts:
                return agent_prompts[dl]
        return f"SOC {agent_name}. Analyze the security events and return structured JSON."

    def _select_few_shots(self, agent_name: str,
                           events: list[dict],
                           max_examples: int) -> list[str]:
        """Select most relevant few-shot examples based on event content."""
        examples = FEW_SHOT_BANK.get(agent_name, {})
        if not examples:
            return []

        # Score each example by relevance to input events
        event_text = json.dumps(events, default=str).lower()
        scored = []

        relevance_keywords = {
            "brute_force": ["auth_fail", "login", "password", "brute", "failed"],
            "lateral_movement": ["psexec", "wmi", "rdp", "lateral", "remote"],
            "false_positive": ["update", "microsoft", "google", "cdn", "apt"],
            "critical": ["ransomware", "malware", "encrypt", "critical"],
            "low": ["scan", "vulnerability", "info", "notice"],
        }

        for name, example in examples.items():
            score = 0
            keywords = relevance_keywords.get(name, [])
            for kw in keywords:
                if kw in event_text:
                    score += 1
            scored.append((score, name, example))

        # Sort by relevance, take top N
        scored.sort(reverse=True, key=lambda x: x[0])
        selected = []
        for score, name, example in scored[:max_examples]:
            selected.append(f"IN: {example['input']}\nOUT: {example['output']}")

        return selected

    def _format_events(self, events: list[dict],
                        detail_level: DetailLevel) -> str:
        """Format events based on detail level."""
        if detail_level == DetailLevel.MINIMAL:
            # Ultra-compact: one-line per event
            lines = []
            for e in events:
                compact = {k: v for k, v in e.items()
                           if k in {"etype", "ecat", "sip", "dip", "dpt",
                                    "usr", "proc", "sev", "rule", "sig",
                                    "msg", "host", "_dedup_count"}}
                lines.append(json.dumps(compact, separators=(",", ":")))
            return "Events:\n" + "\n".join(lines)

        elif detail_level == DetailLevel.STANDARD:
            return "Events:\n" + json.dumps(events, indent=1,
                                              default=str,
                                              separators=(",", ":"))
        else:
            return "Events:\n" + json.dumps(events, indent=2, default=str)

    def _compact_legend(self, schema_legend: dict) -> str:
        """Create ultra-compact schema legend."""
        return ",".join(f"{k}={v}" for k, v in
                        sorted(schema_legend.items()))

    def _adjust_detail_for_budget(self, level: DetailLevel,
                                    budget_status: str) -> DetailLevel:
        """Downgrade detail level under budget pressure."""
        if budget_status == "exceeded":
            return DetailLevel.MINIMAL
        elif budget_status == "critical":
            if level in (DetailLevel.FORENSIC, DetailLevel.DETAILED):
                return DetailLevel.STANDARD
        elif budget_status == "warning":
            if level == DetailLevel.FORENSIC:
                return DetailLevel.DETAILED
        return level

    def _compute_cache_breakpoints(self, system: str,
                                     user_msg: str) -> list[int]:
        """
        Compute breakpoints for Anthropic's prompt caching.
        System prompt should be cached (static across calls).
        """
        system_tokens = int(len(system) / 3.8)
        return [system_tokens]  # Cache the system prompt portion
