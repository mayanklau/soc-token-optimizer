"""
╔══════════════════════════════════════════════════════════════════╗
║  SOC Token Optimization Orchestrator                            ║
║  Unified pipeline: Compress → Cache → Budget → Prompt → Call    ║
║  Integrates all cost-saving engines for Agentic SOC v3          ║
╚══════════════════════════════════════════════════════════════════╝
"""

import time
import json
from typing import Any, Optional, Callable
from dataclasses import dataclass

from engines.pre_compression import PreCompressionEngine, CompressionConfig
from engines.response_cache import SemanticResponseCache
from engines.prompt_optimizer import PromptOptimizer, DetailLevel
from managers.token_budget import TokenBudgetManager, AgentBudget
from managers.context_window import SmartContextManager


@dataclass
class LLMCallResult:
    """Result of an optimized LLM call."""
    response: Any
    model_used: str
    input_tokens: int
    output_tokens: int
    was_cached: bool
    was_downgraded: bool
    compression_ratio: float
    cost_usd: float
    latency_ms: float
    detail_level: str
    budget_status: str


class SOCTokenOrchestrator:
    """
    Orchestrates the full token-optimization pipeline for Agentic SOC.

    Pipeline:
    ┌──────────┐   ┌─────────┐   ┌────────┐   ┌──────────┐   ┌─────────┐
    │ Raw Logs │──▶│Compress │──▶│ Cache  │──▶│ Budget   │──▶│ Prompt  │──▶ LLM
    │          │   │ Engine  │   │ Lookup │   │ Manager  │   │Optimizer│
    └──────────┘   └─────────┘   └────────┘   └──────────┘   └─────────┘
         │              │             │             │              │
         ▼              ▼             ▼             ▼              ▼
    [raw tokens]  [60-85% less] [cache hit?] [model select] [min prompt]
    """

    def __init__(self,
                 daily_budget_usd: float = 50.0,
                 compression_config: Optional[CompressionConfig] = None,
                 cache_max_size: int = 5000,
                 cache_ttl: int = 1800):

        # Initialize all engines
        self.compressor = PreCompressionEngine(
            compression_config or CompressionConfig())
        self.cache = SemanticResponseCache(
            max_size=cache_max_size, default_ttl=cache_ttl)
        self.budget_mgr = TokenBudgetManager(
            daily_budget_usd=daily_budget_usd)
        self.prompt_optimizer = PromptOptimizer()
        self.context_mgr = SmartContextManager()

        # Pipeline stats
        self._call_history: list[dict] = []
        self.total_calls = 0
        self.total_cached = 0
        self.total_tokens_raw = 0
        self.total_tokens_actual = 0
        self.total_cost_saved = 0.0

    # ── MAIN PIPELINE ─────────────────────────────────────────

    def process(self, agent_name: str,
                raw_events: list[dict],
                severity: int = 2,
                llm_call_fn: Optional[Callable] = None,
                detail_level: DetailLevel = DetailLevel.STANDARD,
                extra_context: Optional[str] = None,
                use_progressive: bool = False,
                force_no_cache: bool = False) -> LLMCallResult:
        """
        Full optimization pipeline for an LLM call.

        Args:
            agent_name:    Name of the SOC agent making the call
            raw_events:    Raw security events/logs
            severity:      Alert severity (0-4)
            llm_call_fn:   Actual LLM API call function
                           Signature: fn(model, system_prompt, user_message) -> dict
            detail_level:  Analysis depth requested
            extra_context: Additional context string
            use_progressive: Enable progressive detail escalation
            force_no_cache: Skip cache lookup

        Returns:
            LLMCallResult with response and optimization metadata
        """
        start_time = time.time()

        # ── STAGE 1: Pre-Compression ────────────────────────
        raw_token_est = self._estimate_tokens(raw_events)
        self.total_tokens_raw += raw_token_est

        compressed = self.compressor.compress(raw_events)
        compressed_events = compressed["compressed_events"]
        summaries = compressed["summaries"]
        compression_meta = compressed["metadata"]
        schema_legend = compressed["schema_legend"]

        # ── STAGE 2: Cache Lookup ───────────────────────────
        cache_input = {
            "agent": agent_name,
            "events": compressed_events,
            "summaries": summaries,
        }

        if not force_no_cache:
            cache_result = self.cache.lookup(cache_input, agent=agent_name)
            if cache_result and cache_result["hit"]:
                self.total_cached += 1
                self.total_calls += 1
                latency = (time.time() - start_time) * 1000

                return LLMCallResult(
                    response=cache_result["response"],
                    model_used=cache_result["cached_model"],
                    input_tokens=0,
                    output_tokens=0,
                    was_cached=True,
                    was_downgraded=False,
                    compression_ratio=compression_meta["compression_ratio"],
                    cost_usd=0.0,
                    latency_ms=latency,
                    detail_level="cached",
                    budget_status="ok",
                )

        # ── STAGE 3: Budget Check & Model Selection ─────────
        compressed_token_est = self._estimate_tokens(compressed_events)
        output_token_est = min(compressed_token_est, 2000)  # Rough estimate

        budget_decision = self.budget_mgr.get_model_for_call(
            agent_name=agent_name,
            estimated_input_tokens=compressed_token_est,
            estimated_output_tokens=output_token_est,
            severity=severity,
        )

        selected_model = budget_decision["model"]
        max_input = budget_decision["max_input_tokens"]
        budget_status = budget_decision["budget_status"]

        # ── STAGE 4: Prompt Optimization ────────────────────
        # Combine compressed events + summaries for prompt
        prompt_events = compressed_events
        if summaries:
            prompt_events = compressed_events + [
                {"_summary": s} for s in summaries]

        # Get agent context
        agent_context = self.context_mgr.get_context(
            agent_name, max_tokens=int(max_input * 0.3))
        if agent_context:
            context_str = (extra_context or "") + \
                          f"\nPrior context: {json.dumps(agent_context[:3], default=str)}"
        else:
            context_str = extra_context

        if use_progressive:
            prompt = self.prompt_optimizer.build_progressive_prompt(
                agent_name, prompt_events)
        else:
            prompt = self.prompt_optimizer.build_prompt(
                agent_name=agent_name,
                events=prompt_events,
                detail_level=detail_level,
                schema_legend=schema_legend,
                budget_status=budget_status,
                extra_context=context_str,
            )

        # ── STAGE 5: LLM Call ───────────────────────────────
        if llm_call_fn:
            llm_response = llm_call_fn(
                selected_model,
                prompt["system_prompt"],
                prompt["user_message"],
            )
        else:
            # Dry run / simulation
            llm_response = {
                "content": "[DRY RUN - No LLM call made]",
                "input_tokens": prompt["estimated_tokens"],
                "output_tokens": int(prompt["estimated_tokens"] * 0.4),
                "model": selected_model,
            }

        actual_input_tokens = llm_response.get(
            "input_tokens", prompt["estimated_tokens"])
        actual_output_tokens = llm_response.get("output_tokens", 500)

        # ── STAGE 6: Post-Call Bookkeeping ──────────────────
        latency = (time.time() - start_time) * 1000

        # Record usage
        self.budget_mgr.record_usage(
            agent_name=agent_name,
            model=selected_model,
            input_tokens=actual_input_tokens,
            output_tokens=actual_output_tokens,
            latency_ms=latency,
        )

        # Cache the response
        self.cache.store(
            input_data=cache_input,
            response=llm_response.get("content", llm_response),
            agent=agent_name,
            model=selected_model,
            input_tokens=actual_input_tokens,
            output_tokens=actual_output_tokens,
            severity=severity,
        )

        # Update context
        self.context_mgr.add_context(
            agent_name=agent_name,
            content=llm_response.get("content", ""),
            severity=severity,
            share_cross_agent=(severity >= 3),
        )

        # Track totals
        self.total_calls += 1
        self.total_tokens_actual += actual_input_tokens + actual_output_tokens

        return LLMCallResult(
            response=llm_response.get("content", llm_response),
            model_used=selected_model,
            input_tokens=actual_input_tokens,
            output_tokens=actual_output_tokens,
            was_cached=False,
            was_downgraded=budget_decision["downgraded"],
            compression_ratio=compression_meta["compression_ratio"],
            cost_usd=budget_decision["estimated_cost_usd"],
            latency_ms=latency,
            detail_level=prompt["detail_level"],
            budget_status=budget_status,
        )

    # ── BATCH PROCESSING ──────────────────────────────────────

    def process_batch(self, agent_name: str,
                       event_batches: list[list[dict]],
                       severities: Optional[list[int]] = None,
                       llm_call_fn: Optional[Callable] = None) -> list[LLMCallResult]:
        """Process multiple event batches sequentially."""
        results = []
        for i, batch in enumerate(event_batches):
            sev = severities[i] if severities and i < len(severities) else 2
            result = self.process(
                agent_name=agent_name,
                raw_events=batch,
                severity=sev,
                llm_call_fn=llm_call_fn,
            )
            results.append(result)
        return results

    # ── DASHBOARD ─────────────────────────────────────────────

    def get_full_dashboard(self) -> dict:
        """Comprehensive optimization dashboard."""
        raw_vs_actual_savings = 0
        if self.total_tokens_raw > 0:
            raw_vs_actual_savings = (
                (1 - self.total_tokens_actual / self.total_tokens_raw) * 100)

        return {
            "pipeline_summary": {
                "total_calls": self.total_calls,
                "cache_hit_rate": (
                    round(self.total_cached / max(self.total_calls, 1) * 100, 1)),
                "total_tokens_raw": self.total_tokens_raw,
                "total_tokens_actual": self.total_tokens_actual,
                "overall_token_savings_pct": round(raw_vs_actual_savings, 1),
            },
            "compression": self.compressor.get_stats(),
            "cache": self.cache.get_stats(),
            "budget": self.budget_mgr.get_dashboard(),
            "context": self.context_mgr.get_stats(),
            "prompt_optimizer": self.prompt_optimizer.stats,
            "cost_forecast": self.budget_mgr.get_cost_forecast(),
            "optimization_suggestions": (
                self.budget_mgr.get_optimization_suggestions()),
        }

    # ── HELPERS ───────────────────────────────────────────────

    def _estimate_tokens(self, data: Any) -> int:
        text = json.dumps(data, default=str) if not isinstance(data, str) else data
        return int(len(text) / 3.8)
