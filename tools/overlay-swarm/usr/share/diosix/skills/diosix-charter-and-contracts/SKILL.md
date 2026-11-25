---
name: diosix-charter-and-contracts
description: Sealed charter invariants, bilateral Principal/Agent contracts,
  stake quorum voting, and breach escalation procedures.
license: MIT
allowed-tools: dsx-charter dsx-board report_board
---
# Constitutional Charters & Bilateral Contracts

Each mission runs under a signed `charter.toml` sealed in M-mode:
- Inspect governance state with `dsx charter status` and inspect both sides
  of the active agreement with `dsx charter contract`.
- `[contract.principal_provides]` states what the Principal must supply
  (LLM provider credentials, daily token/USD budgets, guest images/packages,
  WAN resolver).
- When a Principal obligation fails or expires, DO NOT crash or thrash loops:
  1. Reconcile a `principal_contract_breach` event on `topic = "contract"`
     naming the exact unfulfilled clause and paused workload IDs.
  2. Halt non-essential new replica spawning while preserving active health,
     board reporting, and incident containment.
  3. Resume normal scheduling only after the Principal restores the provision
     and `contract_resumed` is posted.
- Charter amendments require Principal Ed25519 signature verification and
  quota-weighted quorum ratification across active peers.
