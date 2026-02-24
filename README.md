# SOC Token Optimizer

**Pre-Compression Engine & Cost Optimization Suite for Agentic SOC v3**

A production-grade token optimization pipeline that reduces LLM inference costs by **60–85%** on security telemetry. Sits between log ingestion and LLM calls in multi-agent SOC architectures to dramatically cut token consumption without sacrificing detection quality.

---

## Architecture

```
┌──────────┐   ┌─────────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
│ Raw Logs │──▶│ Compression │──▶│  Cache   │──▶│  Budget  │──▶│  Prompt  │──▶ LLM
│          │   │   Engine    │   │  Lookup  │   │  Manager │   │ Optimizer│
└──────────┘   └─────────────┘   └──────────┘   └──────────┘   └──────────┘
     │               │                │               │              │
     ▼               ▼                ▼               ▼              ▼
[raw tokens]   [60-85% less]   [cache hit?]   [model select]  [min prompt]
```

All stages are orchestrated through a single entry point: `SOCTokenOrchestrator.process()`.

---

## Project Structure

```
soc_token_optimizer/
├── orchestrator.py                  # Unified pipeline orchestrator
├── engines/
│   ├── pre_compression.py           # 6-stage telemetry compression engine
│   ├── response_cache.py            # Semantic LLM response cache
│   └── prompt_optimizer.py          # Token-minimal prompt builder
├── managers/
│   ├── token_budget.py              # Per-agent budget tracking & model routing
│   └── context_window.py            # Adaptive context window manager
├── demo.py                          # Full pipeline demo with sample data
├── utils/
└── tests/
```

---

## Modules

### 1. Pre-Compression Engine (`engines/pre_compression.py`)

Six-stage compression pipeline for raw security logs:

| Stage | Description | Typical Savings |
|-------|-------------|-----------------|
| **Structural Denoising** | Strips noise fields (`agent.id`, `ecs.version`, `_id`, `log.offset`, etc.), empty values, and boilerplate metadata | 30–40% |
| **Field Normalization** | Canonicalizes IPs, timestamps (compact ISO), file paths (`C:\Windows\System32\` → `sys32/`), severities (text → 0-4 int), hashes (lowercase) | 5–10% |
| **Entropy-Aware Pruning** | Analyzes field-level information density across event batches; drops fields that are constant or near-constant (e.g., same `host_name` in all 50 events) and stores them as batch-level constants | 5–10% |
| **Semantic Deduplication** | Fingerprints events by key security fields, groups by Jaccard similarity, collapses duplicates with `_dedup_count` annotations | 15–25% |
| **Context-Aware Summarization** | For large batches (>10 events), generates statistical digests: severity distributions, top source IPs, top triggered rules, MITRE technique sets | 20–30% |
| **Schema Compaction** | Replaces verbose field names with compact aliases (`source_ip` → `sip`, `destination_port` → `dpt`, `timestamp` → `ts`) with a reversible legend | 10–15% |

**Usage:**

```python
from engines.pre_compression import PreCompressionEngine, CompressionConfig

engine = PreCompressionEngine(CompressionConfig(
    dedup_similarity_threshold=0.85,
    summarization_threshold=10,
    max_events_per_batch=50,
))

result = engine.compress(raw_events)
# result["compressed_events"]  → reduced event list
# result["summaries"]          → statistical digests
# result["metadata"]           → compression stats
# result["schema_legend"]      → compact→verbose key map
```

---

### 2. Semantic Response Cache (`engines/response_cache.py`)

Three-strategy cache that prevents redundant LLM calls for similar security patterns:

| Strategy | How It Works |
|----------|-------------|
| **Exact Match** | SHA-256 hash of serialized input → O(1) lookup |
| **Fuzzy Match** | Normalizes variable data (IPs → `<IP>`, timestamps → `<TS>`, hashes → `<HASH>`) to generate semantic fingerprints, then matches | 
| **Pattern Match** | Pre-compiled regex patterns for 10 common alert types: brute force, port scan, lateral movement, data exfil, C2 beacon, privilege escalation, phishing, DNS anomaly, insider threat, malware detection |

**Security-aware TTL:** High-severity alerts get shorter cache TTL (situations change fast), low-severity gets longer TTL. Response agents get shorter TTL than hunting agents.

**Usage:**

```python
from engines.response_cache import SemanticResponseCache

cache = SemanticResponseCache(max_size=5000, default_ttl=1800)

# Lookup before calling LLM
hit = cache.lookup(input_data, agent="detection_agent")
if hit:
    return hit["response"]  # Free! No tokens consumed.

# After LLM call, store the response
cache.store(input_data, llm_response, agent="detection_agent",
            model="claude-sonnet-4", input_tokens=500, output_tokens=200)
```

---

### 3. Token Budget Manager (`managers/token_budget.py`)

Per-agent token budgets with automatic model tier downgrading:

- **Model Tiers:** Tier 1 (Opus/GPT-4o) → Tier 2 (Sonnet/GPT-4o-mini) → Tier 3 (Haiku/GPT-3.5) → Local SLM
- **Budget States:** `ok` → `warning` (60%) → `critical` (80%) → `exceeded` (95%)
- **Severity-Aware Routing:** Critical alerts (sev 4) always get best available model; low-severity alerts get downgraded first under budget pressure
- **Adaptive Context Windows:** Automatically shrinks max input tokens as budget pressure increases (100% → 75% → 50% → 25%)
- **Default budgets** pre-configured for all 8 SOC agent types (detection, triage, threat intel, investigation, response, hunting, forensics, compliance)

**Pricing support:** Claude Opus 4, Claude Sonnet 4, Claude Haiku 3.5, GPT-4o, GPT-4o-mini, local SLMs.

**Usage:**

```python
from managers.token_budget import TokenBudgetManager

mgr = TokenBudgetManager(daily_budget_usd=50.0)

# Before LLM call: get model recommendation
decision = mgr.get_model_for_call("detection_agent", 
                                   estimated_input_tokens=3000,
                                   estimated_output_tokens=800,
                                   severity=3)
# decision["model"]          → "claude-sonnet-4"
# decision["budget_status"]  → "ok"
# decision["downgraded"]     → False

# After LLM call: record usage
mgr.record_usage("detection_agent", "claude-sonnet-4", 3000, 800)

# Get dashboard & suggestions
mgr.get_dashboard()
mgr.get_cost_forecast()
mgr.get_optimization_suggestions()
```

---

### 4. Prompt Optimizer (`engines/prompt_optimizer.py`)

Builds token-minimal prompts with four strategies:

| Strategy | Description |
|----------|-------------|
| **Template Compaction** | Pre-written compact system prompts for each agent × detail level (MINIMAL: ~200 tokens, STANDARD: ~500, DETAILED: ~1000, FORENSIC: ~2000) |
| **Dynamic Few-Shot Selection** | Selects only relevant examples from a bank based on input event content similarity (e.g., brute force events get brute force examples, not phishing) |
| **Progressive Detail Escalation** | Pass 1: MINIMAL prompt → if FP with high confidence, stop (save 100% of further tokens). If suspicious → escalate to STANDARD/DETAILED. Saves 30–50% on false positives. |
| **Budget-Aware Downgrade** | Automatically reduces detail level under budget pressure (FORENSIC → DETAILED → STANDARD → MINIMAL) |

**Prompt caching support:** Computes cache breakpoints compatible with Anthropic's prompt caching API, so the static system prompt portion is cached across calls.

**Usage:**

```python
from engines.prompt_optimizer import PromptOptimizer, DetailLevel

optimizer = PromptOptimizer()

# Standard prompt
prompt = optimizer.build_prompt("detection_agent", events,
                                 detail_level=DetailLevel.STANDARD)

# Progressive (auto-escalation)
p1 = optimizer.build_progressive_prompt("detection_agent", events)
# ... call LLM with p1, get result ...
p2 = optimizer.build_progressive_prompt("detection_agent", events,
                                          previous_result=llm_result)
# p2 is None if high-confidence FP → no second call needed!
```

---

### 5. Smart Context Window Manager (`managers/context_window.py`)

Adaptive context sizing for multi-agent conversations:

- **Priority-based selection:** Items scored by `severity × (1-recency_bias) + recency × recency_bias + pin_bonus`
- **Exponential decay:** Older context items naturally lose priority (configurable half-life)
- **Cross-agent sharing:** High-severity findings from one agent are shared to others via a shared pool
- **Pinned items:** Critical context survives all pruning
- **Conversation pruning:** Smart trimming of agent memory — keeps recent + high-severity, discards low-value history

---

### 6. Orchestrator (`orchestrator.py`)

Ties everything together in a single `process()` call:

```python
from orchestrator import SOCTokenOrchestrator

orch = SOCTokenOrchestrator(daily_budget_usd=50.0)

result = orch.process(
    agent_name="detection_agent",
    raw_events=raw_security_events,
    severity=3,
    llm_call_fn=my_llm_api_call,  # or None for dry-run
)

# result.response           → LLM response
# result.model_used         → actual model selected
# result.was_cached         → True if cache hit (zero cost)
# result.compression_ratio  → e.g. 0.019 (98% smaller)
# result.cost_usd           → actual cost of this call
# result.was_downgraded     → True if model was downgraded

# Full dashboard
orch.get_full_dashboard()
```

---

## Savings Breakdown

| Strategy | Token Savings | When It Applies |
|----------|:------------:|-----------------|
| Structural denoising | 30–40% | All events (strips ECS/beat/cloud noise) |
| Semantic deduplication | 15–25% | Repetitive alerts (brute force, scans) |
| Schema compaction | 10–15% | All events (shorter field names) |
| Entropy-aware pruning | 5–10% | Batches with constant fields |
| Response caching | 20–40% | Repeated alert patterns |
| Progressive prompting | 30–50% | False positive events |
| Prompt template optimization | 10–20% | All calls (compact system prompts) |
| Model tier downgrading | 60–80% | Non-critical, low-severity alerts |
| Context window management | 5–15% | Multi-turn agent conversations |
| Batch summarization | 20–30% | Large alert batches (>10 events) |

> **Note:** Savings are multiplicative across stages. Combined pipeline typically achieves **60–85% total reduction**.

---

## Demo

Run the full pipeline demo with realistic security telemetry:

```bash
cd soc_token_optimizer
python demo.py
```

The demo processes 50 brute force events + lateral movement events through all optimization stages and prints detailed metrics at each step.

**Sample output:**

```
Pipeline Summary:
  Total calls:          3
  Cache hit rate:       33.3%
  Raw tokens:           44,194
  Actual tokens:        1,827
  Overall savings:      95.9%
```

---

## Integration with Agentic SOC v3

### Minimal Integration

```python
from orchestrator import SOCTokenOrchestrator

# Initialize once
optimizer = SOCTokenOrchestrator(daily_budget_usd=100.0)

# In your agent's analyze() method:
def analyze(self, events: list[dict], severity: int):
    result = optimizer.process(
        agent_name=self.name,
        raw_events=events,
        severity=severity,
        llm_call_fn=self.call_llm,
    )
    return result.response
```

### Custom Compression Config

```python
from engines.pre_compression import CompressionConfig

config = CompressionConfig(
    dedup_similarity_threshold=0.90,   # Stricter dedup
    summarization_threshold=5,          # Summarize earlier
    max_events_per_batch=100,           # Larger batches
    entropy_min_threshold=0.10,         # More aggressive pruning
    max_field_value_length=256,         # Tighter truncation
)

optimizer = SOCTokenOrchestrator(compression_config=config)
```

### Custom Agent Budgets

```python
from managers.token_budget import AgentBudget

custom_budget = AgentBudget(
    agent_name="my_custom_agent",
    hourly_token_limit=1_000_000,
    daily_token_limit=20_000_000,
    preferred_model="claude-sonnet-4",
    fallback_model="claude-haiku-3.5",
    priority=7,
)
```

---

## Requirements

- Python 3.10+
- No external dependencies (stdlib only)

---

## License

Proprietary — Agentic SOC v3 internal module.
