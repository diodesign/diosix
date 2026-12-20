---
name: diosix-vm-hierarchy
description: >-
  Relative CID addressing, Tier 0/1/2 tree roles, per-child specialization,
  protected VM rules, and spawn_vm/stop_vm lifecycle actions.
license: MIT
allowed-tools: dsx-list dsx-run dsx-stop dsx-quota spawn_vm stop_vm
---
# Diosix VM Hierarchy & Isolation

Diosix organizes VMs as a strict capability tree enforced by M-mode Stage-2
memory permissions and PMP hardware rules:

- `CID 0`: Immediate parent VM (or M-mode hypervisor when running on Root VM).
- `CID 1`: `self` (the calling VM).
- `CID >= 2`: Direct children owned by `self` (listed in `dsx list` and
  `/run/diosix/guests.toml`). Grandchildren are opaque to grandparents.

## Architectural Roles Across Tiers

- **Tier 0 (Root VM):** Holds API secrets (`/var/lib/diosix/keys/llm.secret`),
  orchestrates WAN egress when needed, and enforces the sealed Principal
  mission bundle. Never run untrusted tenant workloads directly on Tier 0.
- **Tier 1 (Domain Stewards):** Non-leaf children (`leaf: false`) owning a
  bounded RAM/pCPU subtree quota and managing a small set of specialized Tier 2
  workers.
- **Tier 2 (Workload Leaves):** Created with `leaf: true` (`--leaf` sets
  `RUN_FLAG_LEAF_NO_CHILDREN` in M-mode so grandchildren are forbidden) and
  `--net local` (or default local switch) so traffic stays off WAN.
- **Single clear purpose per child:** Give each child a distinct responsibility
  (database primary, edge proxy, KV shard, standby). Never launch multiple
  children editing the same files concurrently. Place warm standbys under a
  separate parent or Swarm host, never beneath the primary they guard.

## Protected VM Classes

`stop_vm` and automated `AlertActionCeiling` repairs NEVER touch
protected children marked in `/run/diosix/guests.toml`:

- `confidential = true`
- `steward = true` (governed by M-mode quorum ratification)
- `standby_root = true`
- `trust = "trusted"`

Always exclude protected VMs from automated restarts or lifecycle control.

## Network Bridges Over `diosix0`

Each parent runs its own `diosix0` subnet (`10.0.3.x`, `10.0.4.x`, ...) and
bridges three local services to its direct children:

- `:8080` (`dsx pkg serve`): Monotonically attenuated Alpine APK proxy plus
  `/v1/mission/` instructions, rules, and unit-allowed skills.
- `:8081` (`dsx agent proxy`): MAC-bound LLM gateway keeping secrets in Root VM.
- `:8485` (`dsx board serve`): Anti-collusion parent message board.

No VM—not even Root VM—has access to the physical host serial UART. Inner VMs
disable SSH completely (`S50dropbear` runs only on the Root VM); provision
children via Charter-signed `startup/units/<unit>.sh` and use `dsx console
<child>` on parent-owned non-protected children for diagnostics.

## JSON Harness Actions

Spawn a zero-budget workload leaf (`leaf: true` adds `--leaf --pcpu 10`):

```json
{
  "action": "spawn_vm",
  "name": "kv-1",
  "image": "/var/lib/diosix/images/diosix-node.elf",
  "ram": "192M",
  "leaf": true,
  "tokens": "",
  "budget_usd": "",
  "max_thinking": ""
}
```

Spawn an autonomous child Steward only when delegating subtree orchestration:

```json
{
  "action": "spawn_vm",
  "name": "domain-steward",
  "ram": "384M",
  "ram_quota": "640M",
  "pcpu": 30,
  "packages": "doas,chrony",
  "max_children": 4,
  "max_depth": 1,
  "leaf": false,
  "tokens": "100000",
  "budget_usd": "0.50",
  "max_thinking": "low"
}
```

Stop an unhealthy unprotected child cleanly (returns its RAM/CPU quota):

```json
{
  "action": "stop_vm",
  "target": "kv-1"
}
```
