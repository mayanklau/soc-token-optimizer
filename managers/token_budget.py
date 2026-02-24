"""
╔══════════════════════════════════════════════════════════════════╗
║  Token Budget Manager                                           ║
║  Per-agent token tracking, budgeting, and cost optimization     ║
║  for multi-agent Agentic SOC architectures                      ║
╚══════════════════════════════════════════════════════════════════╝

Features:
  - Per-agent token budgets with alerts
  - Real-time cost tracking (supports Claude/GPT pricing)
  - Adaptive context window sizing
  - Priority-based token allocation
  - Budget overflow routing (downgrade model on budget breach)
"""

import time
import json
from typing import Optional
from dataclasses import dataclass, field
from collections import defaultdict
from enum import Enum


class ModelTier(Enum):
    """LLM tiers with descending capability/cost."""
    TIER_1 = "tier_1"  # Claude Opus / GPT-4o  (most capable, expensive)
    TIER_2 = "tier_2"  # Claude Sonnet / GPT-4o-mini (balanced)
    TIER_3 = "tier_3"  # Claude Haiku / GPT-3.5 (fast, cheap)
    LOCAL  = "local"   # Local SLM fallback (zero cost)


# ─────────────────────────────────────────────────────────────────
# PRICING CONFIG (per 1M tokens, as of 2025)
# ─────────────────────────────────────────────────────────────────

PRICING = {
    # Claude Models
    "claude-opus-4": {"input": 15.00, "output": 75.00, "tier": ModelTier.TIER_1},
    "claude-sonnet-4": {"input": 3.00, "output": 15.00, "tier": ModelTier.TIER_2},
    "claude-haiku-3.5": {"input": 0.80, "output": 4.00, "tier": ModelTier.TIER_3},
    # GPT Models
    "gpt-4o": {"input": 2.50, "output": 10.00, "tier": ModelTier.TIER_1},
    "gpt-4o-mini": {"input": 0.15, "output": 0.60, "tier": ModelTier.TIER_2},
    # Local models
    "local-slm": {"input": 0.0, "output": 0.0, "tier": ModelTier.LOCAL},
}


# ─────────────────────────────────────────────────────────────────
# AGENT TOKEN BUDGETS
# ─────────────────────────────────────────────────────────────────

@dataclass
class AgentBudget:
    """Token budget for a single SOC agent."""
    agent_name: str
    hourly_token_limit: int = 500_000        # Max tokens per hour
    daily_token_limit: int = 10_000_000      # Max tokens per day
    max_context_window: int = 32_000          # Max input tokens per call
    preferred_model: str = "claude-sonnet-4"  # Default model
    fallback_model: str = "claude-haiku-3.5"  # Budget breach fallback
    local_fallback: str = "local-slm"         # Emergency local fallback
    priority: int = 5                         # 1-10, higher = more important
    allow_overflow: bool = False              # Can exceed budget?

    # Runtime tracking
    tokens_used_hour: int = 0
    tokens_used_day: int = 0
    cost_usd_day: float = 0.0
    last_reset_hour: float = field(default_factory=time.time)
    last_reset_day: float = field(default_factory=time.time)
    calls_made: int = 0
    downgrades_triggered: int = 0


# Default budgets per SOC agent type
DEFAULT_AGENT_BUDGETS = {
    "detection_agent": AgentBudget(
        agent_name="detection_agent",
        hourly_token_limit=800_000,
        daily_token_limit=15_000_000,
        preferred_model="claude-sonnet-4",
        priority=8,  # High priority — core detection
    ),
    "triage_agent": AgentBudget(
        agent_name="triage_agent",
        hourly_token_limit=1_000_000,
        daily_token_limit=20_000_000,
        preferred_model="claude-sonnet-4",
        priority=9,  # Highest — triages everything
    ),
    "threat_intel_agent": AgentBudget(
        agent_name="threat_intel_agent",
        hourly_token_limit=300_000,
        daily_token_limit=5_000_000,
        preferred_model="claude-opus-4",  # Needs deep reasoning
        priority=6,
    ),
    "investigation_agent": AgentBudget(
        agent_name="investigation_agent",
        hourly_token_limit=500_000,
        daily_token_limit=10_000_000,
        preferred_model="claude-opus-4",
        priority=7,
    ),
    "response_agent": AgentBudget(
        agent_name="response_agent",
        hourly_token_limit=200_000,
        daily_token_limit=3_000_000,
        preferred_model="claude-sonnet-4",
        priority=8,
    ),
    "hunting_agent": AgentBudget(
        agent_name="hunting_agent",
        hourly_token_limit=400_000,
        daily_token_limit=8_000_000,
        preferred_model="claude-opus-4",
        priority=5,  # Proactive, not urgent
    ),
    "forensics_agent": AgentBudget(
        agent_name="forensics_agent",
        hourly_token_limit=600_000,
        daily_token_limit=12_000_000,
        preferred_model="claude-opus-4",
        priority=6,
    ),
    "compliance_agent": AgentBudget(
        agent_name="compliance_agent",
        hourly_token_limit=200_000,
        daily_token_limit=4_000_000,
        preferred_model="claude-sonnet-4",
        fallback_model="claude-haiku-3.5",
        priority=4,  # Lower urgency
    ),
}


# ─────────────────────────────────────────────────────────────────
# TOKEN BUDGET MANAGER
# ─────────────────────────────────────────────────────────────────

class TokenBudgetManager:
    """
    Central token budget manager for all SOC agents.
    Tracks usage, enforces limits, triggers model downgrades.
    """

    def __init__(self, daily_budget_usd: float = 50.0,
                 agent_budgets: Optional[dict[str, AgentBudget]] = None):
        self.daily_budget_usd = daily_budget_usd
        self.agents: dict[str, AgentBudget] = agent_budgets or {}
        self.total_cost_today: float = 0.0
        self.total_tokens_today: int = 0
        self._history: list[dict] = []

        # Initialize defaults for any missing agents
        for name, budget in DEFAULT_AGENT_BUDGETS.items():
            if name not in self.agents:
                self.agents[name] = budget

    # ── PRE-CALL: Determine optimal model ─────────────────────

    def get_model_for_call(self, agent_name: str,
                           estimated_input_tokens: int,
                           estimated_output_tokens: int,
                           severity: int = 2) -> dict:
        """
        Determine the best model to use given current budget state.

        Returns:
            {
                "model": str,
                "tier": ModelTier,
                "max_input_tokens": int,
                "budget_status": str,        # "ok", "warning", "critical", "exceeded"
                "estimated_cost_usd": float,
                "downgraded": bool,
            }
        """
        budget = self._get_or_create_budget(agent_name)
        self._maybe_reset_counters(budget)

        # Determine budget status
        hour_usage_pct = budget.tokens_used_hour / budget.hourly_token_limit
        day_usage_pct = budget.tokens_used_day / budget.daily_token_limit
        global_cost_pct = self.total_cost_today / self.daily_budget_usd

        budget_status = "ok"
        if hour_usage_pct > 0.95 or day_usage_pct > 0.95 or global_cost_pct > 0.95:
            budget_status = "exceeded"
        elif hour_usage_pct > 0.80 or day_usage_pct > 0.80 or global_cost_pct > 0.80:
            budget_status = "critical"
        elif hour_usage_pct > 0.60 or day_usage_pct > 0.60 or global_cost_pct > 0.60:
            budget_status = "warning"

        # Select model based on budget + severity
        selected_model = budget.preferred_model
        downgraded = False

        if budget_status == "exceeded" and not budget.allow_overflow:
            if severity >= 4:
                # Critical severity — allow with fallback model
                selected_model = budget.fallback_model
                downgraded = True
            elif severity >= 3:
                selected_model = budget.fallback_model
                downgraded = True
            else:
                selected_model = budget.local_fallback
                downgraded = True
        elif budget_status == "critical":
            if severity < 3:
                selected_model = budget.fallback_model
                downgraded = True
        elif budget_status == "warning":
            if severity < 2:
                selected_model = budget.fallback_model
                downgraded = True

        if downgraded:
            budget.downgrades_triggered += 1

        # Calculate estimated cost
        pricing = PRICING.get(selected_model, PRICING["claude-sonnet-4"])
        est_cost = (estimated_input_tokens * pricing["input"] / 1_000_000 +
                    estimated_output_tokens * pricing["output"] / 1_000_000)

        # Adapt context window
        max_input = min(
            estimated_input_tokens,
            budget.max_context_window,
            self._adaptive_context_limit(budget, budget_status)
        )

        return {
            "model": selected_model,
            "tier": pricing["tier"].value,
            "max_input_tokens": max_input,
            "budget_status": budget_status,
            "estimated_cost_usd": round(est_cost, 6),
            "downgraded": downgraded,
            "hour_usage_pct": round(hour_usage_pct * 100, 1),
            "day_usage_pct": round(day_usage_pct * 100, 1),
        }

    # ── POST-CALL: Record usage ───────────────────────────────

    def record_usage(self, agent_name: str, model: str,
                     input_tokens: int, output_tokens: int,
                     latency_ms: float = 0):
        """Record token usage after an LLM call."""
        budget = self._get_or_create_budget(agent_name)
        total_tokens = input_tokens + output_tokens

        # Update agent counters
        budget.tokens_used_hour += total_tokens
        budget.tokens_used_day += total_tokens
        budget.calls_made += 1

        # Calculate cost
        pricing = PRICING.get(model, PRICING["claude-sonnet-4"])
        cost = (input_tokens * pricing["input"] / 1_000_000 +
                output_tokens * pricing["output"] / 1_000_000)
        budget.cost_usd_day += cost
        self.total_cost_today += cost
        self.total_tokens_today += total_tokens

        # Log to history
        self._history.append({
            "timestamp": time.time(),
            "agent": agent_name,
            "model": model,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cost_usd": round(cost, 6),
            "latency_ms": latency_ms,
        })

    # ── REPORTING ─────────────────────────────────────────────

    def get_dashboard(self) -> dict:
        """Get a cost/usage dashboard for all agents."""
        dashboard = {
            "global": {
                "daily_budget_usd": self.daily_budget_usd,
                "total_cost_today_usd": round(self.total_cost_today, 4),
                "budget_remaining_usd": round(
                    self.daily_budget_usd - self.total_cost_today, 4),
                "budget_utilization_pct": round(
                    (self.total_cost_today / self.daily_budget_usd) * 100, 1),
                "total_tokens_today": self.total_tokens_today,
            },
            "agents": {},
        }

        for name, budget in self.agents.items():
            dashboard["agents"][name] = {
                "preferred_model": budget.preferred_model,
                "priority": budget.priority,
                "hourly_usage_pct": round(
                    (budget.tokens_used_hour / budget.hourly_token_limit) * 100, 1),
                "daily_usage_pct": round(
                    (budget.tokens_used_day / budget.daily_token_limit) * 100, 1),
                "cost_today_usd": round(budget.cost_usd_day, 4),
                "calls_made": budget.calls_made,
                "downgrades": budget.downgrades_triggered,
            }

        return dashboard

    def get_cost_forecast(self, hours_remaining: float = 24.0) -> dict:
        """Forecast remaining daily cost based on current burn rate."""
        elapsed_hours = max(1, len(self._history) / 100)  # rough estimate
        hourly_burn = self.total_cost_today / max(elapsed_hours, 0.1)

        return {
            "current_spend_usd": round(self.total_cost_today, 4),
            "hourly_burn_rate_usd": round(hourly_burn, 4),
            "projected_daily_cost_usd": round(hourly_burn * 24, 2),
            "budget_usd": self.daily_budget_usd,
            "will_exceed_budget": (hourly_burn * hours_remaining) > (
                self.daily_budget_usd - self.total_cost_today),
            "recommended_action": self._get_cost_recommendation(hourly_burn),
        }

    def get_optimization_suggestions(self) -> list[dict]:
        """Analyze usage patterns and suggest optimizations."""
        suggestions = []

        for name, budget in self.agents.items():
            day_pct = budget.tokens_used_day / budget.daily_token_limit

            if day_pct > 0.8:
                suggestions.append({
                    "agent": name,
                    "severity": "high",
                    "suggestion": f"Agent '{name}' at {day_pct*100:.0f}% daily budget. "
                                  f"Consider: (1) Increase compression aggressiveness, "
                                  f"(2) Batch more events, (3) Downgrade to {budget.fallback_model}",
                })

            if budget.downgrades_triggered > 5:
                suggestions.append({
                    "agent": name,
                    "severity": "medium",
                    "suggestion": f"Agent '{name}' has been downgraded {budget.downgrades_triggered} "
                                  f"times. Consider permanently using {budget.fallback_model} "
                                  f"or increasing budget.",
                })

            # Check if agent is using expensive model for low-priority work
            if budget.priority < 5 and budget.preferred_model in (
                "claude-opus-4", "gpt-4o"
            ):
                suggestions.append({
                    "agent": name,
                    "severity": "medium",
                    "suggestion": f"Low-priority agent '{name}' using expensive model "
                                  f"{budget.preferred_model}. Consider claude-sonnet-4 or haiku.",
                })

        if self.total_cost_today > self.daily_budget_usd * 0.5:
            suggestions.append({
                "agent": "global",
                "severity": "high",
                "suggestion": "Over 50% of daily budget consumed. Enable aggressive "
                              "compression and caching across all agents.",
            })

        return suggestions

    # ── INTERNAL HELPERS ──────────────────────────────────────

    def _get_or_create_budget(self, agent_name: str) -> AgentBudget:
        if agent_name not in self.agents:
            self.agents[agent_name] = AgentBudget(agent_name=agent_name)
        return self.agents[agent_name]

    def _maybe_reset_counters(self, budget: AgentBudget):
        now = time.time()
        if now - budget.last_reset_hour > 3600:
            budget.tokens_used_hour = 0
            budget.last_reset_hour = now
        if now - budget.last_reset_day > 86400:
            budget.tokens_used_day = 0
            budget.cost_usd_day = 0.0
            budget.last_reset_day = now
            budget.calls_made = 0
            budget.downgrades_triggered = 0

    def _adaptive_context_limit(self, budget: AgentBudget,
                                 status: str) -> int:
        """Shrink context window as budget pressure increases."""
        base = budget.max_context_window
        if status == "exceeded":
            return int(base * 0.25)
        elif status == "critical":
            return int(base * 0.50)
        elif status == "warning":
            return int(base * 0.75)
        return base

    def _get_cost_recommendation(self, hourly_burn: float) -> str:
        projected = hourly_burn * 24
        if projected > self.daily_budget_usd * 2:
            return "CRITICAL: Projected 2x over budget. Switch all non-critical agents to local SLM."
        elif projected > self.daily_budget_usd * 1.5:
            return "WARNING: Projected 1.5x over budget. Downgrade Tier 1 agents to Tier 2."
        elif projected > self.daily_budget_usd:
            return "CAUTION: On track to exceed budget. Enable aggressive compression."
        return "On track. Budget utilization healthy."
