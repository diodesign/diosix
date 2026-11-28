---
name: diosix-quotas-and-budgets
description: >-
  Physical RAM and pCPU subtree quotas vs child allocations, conserved :8081
  token and USD budgets, thinking tiers, and 429 quota_exceeded recovery.
license: MIT
allowed-tools: dsx-quota dsx-agent-quota dsx-agent-grant spawn_vm grant_quota
---
# Resource Quotas & Conserved LLM Budgets

Every physical and inference resource in Diosix is strictly conserved down the
VM tree. Children can never spend RAM, CPU, tokens, or USD they were not
explicitly granted.

## Physical Compute (`--ram`, `--ram-quota`, `--pcpu`)

- **VM RAM vs Subtree Quota:** `ram` is the child's own memory limit (default
  `192M`); `--ram-quota` (used on Stewards) caps the total RAM that child and
  its descendants can allocate combined.
- **Root RAM Reserve:** Root VM physical RAM cannot exceed the host's available
  pool, and Stewards must leave headroom for standby/failover replicas (`dsx
  host info --json` / `dsx quota` show remaining pages and free RAM).
- **Conserved Stake:** When `delegate_stake` is omitted (`--no-stake`), child
  spawns keep voting weight on the parent instead of splitting `VOTE_MISSION`
  stake across ephemeral workers. Dynamic `spawn_vm` leaves run zero-stake.

## Conserved Thinking Gateway Budgets (`:8081`)

- Every child defaults to **`0` tokens and `0` micro-USD** on its parent's
  `diosix0:8081` proxy.
- **Keep pure worker leaves at zero budget:** Plain service leaves (web, cache,
  KV) do not need an LLM budget—leave `tokens` and `budget_usd` empty so they
  receive `429 quota_exceeded` if compromised and cannot burn parent credit.
- **Grant budgets only to autonomous Steward/Agent children:** Grants transfer
  capacity monotonically from your remaining pool; expired or zero pools return
  HTTP `429`.

## Thinking Tiers (`minimal`, `low`, `medium`, `high`)

Select the lowest tier adequate for the task (`max_thinking` ceiling):

- `minimal` / `low`: Health checks, deterministic KV repair, status reports.
- `medium`: Multi-step service orchestration or unfamiliar error triage.
- `high`: Reserved strictly for high-stakes governance or complex diagnostics.

OpenRouter keys probe `GET /api/v1/models/user` into
`/var/lib/diosix/agent/resolved_models.toml` (keyed by SHA-256 `key_fp`),
remapping disallowed Gemini tiers across allowed key models or
`openrouter/auto`, settling exact `usage.cost`, and exposing selection reasons
via `dsx agent models` / `status`. Never retry immediately on
`429 quota_exceeded`; report exhaustion via `report_board` (`topic = "ops"`)
or request a top-up from `CID 0`.

## JSON Harness Actions

Grant additional conserved tokens and USD headroom to an authorized child
Steward (`+N` tops up relative to existing grant; unsigned adds exact ceiling):

```json
{
  "action": "grant_quota",
  "target": "app-steward",
  "tokens": "+50000",
  "budget_usd": "+0.25",
  "max_thinking": "medium"
}
```
