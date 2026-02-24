"""
╔══════════════════════════════════════════════════════════════════╗
║  Smart Context Window Manager                                   ║
║  Adaptive context sizing, sliding windows, and priority-based   ║
║  context selection for multi-agent SOC pipelines                ║
╚══════════════════════════════════════════════════════════════════╝

Key Strategies:
  1. Priority-Based Context Selection — High-sev events get more context
  2. Sliding Window with Decay        — Recent events weighted more
  3. Cross-Agent Context Sharing       — Shared memory reduces redundancy
  4. Conversation Pruning              — Smart trimming of agent memory
"""

import time
import json
from typing import Any, Optional
from collections import deque
from dataclasses import dataclass, field


@dataclass
class ContextItem:
    """A single item in the context window."""
    content: Any
    source_agent: str
    timestamp: float
    severity: int = 2
    relevance_score: float = 1.0
    token_estimate: int = 0
    tags: list[str] = field(default_factory=list)
    is_pinned: bool = False  # Pinned items survive pruning

    def age_seconds(self) -> float:
        return time.time() - self.timestamp


class SmartContextManager:
    """
    Manages context windows for SOC agents with intelligent
    pruning, prioritization, and cross-agent sharing.
    """

    def __init__(self, max_context_tokens: int = 32000,
                 decay_half_life_seconds: float = 600.0):
        self.max_context_tokens = max_context_tokens
        self.decay_half_life = decay_half_life_seconds

        # Per-agent context windows
        self._agent_contexts: dict[str, deque[ContextItem]] = {}

        # Shared context pool (cross-agent intelligence)
        self._shared_pool: deque[ContextItem] = deque(maxlen=100)

        # Pinned context (always included)
        self._pinned_items: list[ContextItem] = []

        # Stats
        self.stats = {
            "items_pruned": 0,
            "tokens_saved_by_pruning": 0,
            "cross_agent_shares": 0,
        }

    # ── PUBLIC API ────────────────────────────────────────────

    def add_context(self, agent_name: str, content: Any,
                    severity: int = 2, tags: Optional[list[str]] = None,
                    pin: bool = False, share_cross_agent: bool = False):
        """Add an item to an agent's context window."""
        token_est = self._estimate_tokens(content)
        item = ContextItem(
            content=content,
            source_agent=agent_name,
            timestamp=time.time(),
            severity=severity,
            token_estimate=token_est,
            tags=tags or [],
            is_pinned=pin,
        )

        if agent_name not in self._agent_contexts:
            self._agent_contexts[agent_name] = deque(maxlen=500)

        self._agent_contexts[agent_name].append(item)

        if pin:
            self._pinned_items.append(item)

        if share_cross_agent:
            self._shared_pool.append(item)
            self.stats["cross_agent_shares"] += 1

    def get_context(self, agent_name: str,
                    max_tokens: Optional[int] = None,
                    include_shared: bool = True,
                    severity_min: int = 0,
                    recency_bias: float = 0.7) -> list[dict]:
        """
        Build an optimized context window for an agent.

        Args:
            agent_name: Target agent
            max_tokens: Override token limit
            include_shared: Include cross-agent intelligence
            severity_min: Minimum severity to include
            recency_bias: 0.0=no bias, 1.0=strongly prefer recent

        Returns:
            List of context items, sorted by priority, within token budget.
        """
        budget = max_tokens or self.max_context_tokens
        items: list[ContextItem] = []

        # 1. Always include pinned items
        for item in self._pinned_items:
            items.append(item)

        # 2. Add agent's own context
        if agent_name in self._agent_contexts:
            for item in self._agent_contexts[agent_name]:
                if item.severity >= severity_min and not item.is_pinned:
                    items.append(item)

        # 3. Add relevant shared context
        if include_shared:
            for item in self._shared_pool:
                if (item.source_agent != agent_name and
                        item.severity >= severity_min):
                    items.append(item)

        # 4. Score and rank items
        scored_items = []
        for item in items:
            score = self._compute_priority_score(
                item, recency_bias)
            scored_items.append((score, item))

        scored_items.sort(reverse=True, key=lambda x: x[0])

        # 5. Fill context window within budget
        selected = []
        tokens_used = 0
        tokens_pruned = 0

        for score, item in scored_items:
            if tokens_used + item.token_estimate <= budget:
                selected.append({
                    "content": item.content,
                    "source": item.source_agent,
                    "severity": item.severity,
                    "age_s": round(item.age_seconds()),
                    "score": round(score, 3),
                    "pinned": item.is_pinned,
                })
                tokens_used += item.token_estimate
            else:
                tokens_pruned += item.token_estimate
                self.stats["items_pruned"] += 1

        self.stats["tokens_saved_by_pruning"] += tokens_pruned

        return selected

    def get_conversation_history(self, agent_name: str,
                                  max_turns: int = 10,
                                  max_tokens: int = 4000) -> list[dict]:
        """
        Get pruned conversation history for multi-turn agent interactions.
        Keeps most recent + highest severity turns.
        """
        if agent_name not in self._agent_contexts:
            return []

        items = list(self._agent_contexts[agent_name])

        # Split into recent and older
        recent = items[-max_turns:] if len(items) > max_turns else items
        older = items[:-max_turns] if len(items) > max_turns else []

        # From older items, only keep high-severity
        important_older = [i for i in older if i.severity >= 3 or i.is_pinned]

        # Combine and fit within token budget
        combined = important_older + recent
        result = []
        tokens_used = 0

        for item in reversed(combined):
            if tokens_used + item.token_estimate > max_tokens:
                break
            result.insert(0, {
                "content": item.content,
                "source": item.source_agent,
                "severity": item.severity,
                "timestamp": item.timestamp,
            })
            tokens_used += item.token_estimate

        return result

    def prune_agent_context(self, agent_name: str,
                             keep_last_n: int = 50,
                             keep_severity_min: int = 3):
        """Manually prune an agent's context to save memory."""
        if agent_name not in self._agent_contexts:
            return

        ctx = self._agent_contexts[agent_name]
        new_ctx = deque(maxlen=500)

        items = list(ctx)
        # Keep: pinned + high severity + last N
        kept = set()

        # Keep last N
        for item in items[-keep_last_n:]:
            kept.add(id(item))
            new_ctx.append(item)

        # Keep high severity
        for item in items:
            if id(item) not in kept and (
                    item.severity >= keep_severity_min or item.is_pinned):
                new_ctx.append(item)

        pruned_count = len(ctx) - len(new_ctx)
        self._agent_contexts[agent_name] = new_ctx
        self.stats["items_pruned"] += pruned_count

    def clear_agent_context(self, agent_name: str):
        """Clear all context for an agent."""
        if agent_name in self._agent_contexts:
            self._agent_contexts[agent_name].clear()

    def get_stats(self) -> dict:
        context_sizes = {}
        for agent, ctx in self._agent_contexts.items():
            tokens = sum(i.token_estimate for i in ctx)
            context_sizes[agent] = {
                "items": len(ctx),
                "estimated_tokens": tokens,
            }
        return {
            **self.stats,
            "shared_pool_size": len(self._shared_pool),
            "pinned_items": len(self._pinned_items),
            "agent_contexts": context_sizes,
        }

    # ── SCORING ───────────────────────────────────────────────

    def _compute_priority_score(self, item: ContextItem,
                                  recency_bias: float) -> float:
        """
        Score context items for inclusion priority.

        Score = severity_weight * (1 - recency_bias) +
                recency_weight * recency_bias +
                pin_bonus
        """
        # Severity component (0-1)
        severity_weight = item.severity / 4.0

        # Recency component (exponential decay)
        age = item.age_seconds()
        recency_weight = 2 ** (-age / self.decay_half_life)

        # Pin bonus
        pin_bonus = 10.0 if item.is_pinned else 0.0

        score = (severity_weight * (1 - recency_bias) +
                 recency_weight * recency_bias +
                 pin_bonus)

        return score * item.relevance_score

    def _estimate_tokens(self, data: Any) -> int:
        text = json.dumps(data, default=str) if not isinstance(data, str) else data
        return int(len(text) / 3.8)
