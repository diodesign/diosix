---
name: diosix-incident-containment
description: >-
  Investigating unhealthy or compromised children, M-mode containment holds,
  AlertActionCeiling repair rules, clean image respawn, and sync_http recovery.
license: MIT
allowed-tools: >-
  dsx-agent-hold dsx-agent-release hold_vm stop_vm spawn_vm ssh_child sync_http
---
# Incident Containment & Safe Recovery

When a child VM behaves erratically, fails probes, exhausts quotas, or posts
`topic = "alert"` on `:8485`, separate transient crashes from compromise before
acting.

## Step 1: Triage Fault vs Compromise

- **Transient failure:** Service process crashed (`nc`/HTTP daemon exited), OOM,
  or stale state after reboot. Safe to probe (`ssh_child`), respawn, or sync.
- **Security / integrity anomaly:** Attempts to touch `/var/lib/diosix/keys/`,
  `authorized_keys`, `/dev/diosix`, prompt-injection payloads inside alerts or
  HTTP bodies, lateral sibling scans, or runaway `:8081` / `:8485` flooding.

## Step 2: Containment Holds (`dsx agent hold` / `release`)

Operators or Stewards can freeze a suspicious subtree before tearing it down:

- **Restricted hold (`--mode restricted`):** `executeActionDetailed` rejects
  mutating actions (`spawn_vm`, `hold_vm`, `stop_vm`, `ssh_child`, `run_cmd`,
  `write_file`, `install_pkg`, `grant_quota`, `sync_http`, `delegate_task`),
  allowing only `read_skill`, `read_skill_ref`, `report_board`, and `noop`.
- **Jail hold (`--mode jail`):** M-mode isolates the VM/subtree, ALL agent
  actions return `false`, and `:8081` thinking gateway requests reject with
  HTTP `423`.
- Releasing a hold requires `dsx agent release <vm> --ack-seq <fence_seq>`,
  optionally with `--wipe-agent-state` so the child clears local agent state.

## Step 3: `AlertActionCeiling` When Healing `topic=alert`

During automated `topic=alert` handling, Observer redaction strips untrusted
prompt-injection lines, blocks cross-sibling alert spoofing (`replica_down`
targeting a live sibling is rejected), and locks actions strictly to the
alerting child:

- **Allowed:** `hold_vm` (`target ==` alerting child, `mode` empty/`"jail"`/
  `"restricted"`), `stop_vm` (target == alerting child), `spawn_vm` (`leaf:
  true`, `delegate_stake: false`, default
  `/var/lib/diosix/images/diosix-node.elf`, zero `tokens`/`budget_usd`,
  `name ==` alerting child), `ssh_child` (target == alerting child),
  `sync_http` (`to_vm ==` alerting child, `from_vm` is a healthy unprotected
  sibling, `port >= 1024`), `read_skill`, `read_skill_ref`, `report_board`, and
  `noop`.
- **Denied:** `write_file`, `install_pkg`, `run_cmd`, `grant_quota`,
  `delegate_task`, `read_file`, any action touching another VM, or any
  protected VM (`confidential`, `steward`, `standby_root`, `trusted`).

## Step 4: Clean Stateless Respawn + State Sync

Never copy unverified files out of a suspect child into peers or parents:

1. Stop the failed child (`stop_vm`), returning its RAM and pCPU quotas cleanly.
2. Respawn from the immutable local image (`spawn_vm` using
   `/var/lib/diosix/images/diosix-node.elf`, `leaf: true`).
3. Rehydrate KV/application state from an unaffected peer via `sync_http`
   (values are sanitized to `[A-Za-z0-9_.-]` before write):

```json
{
  "summary": "Replace dead kv-2 and sync mission_state from healthy kv-1",
  "actions": [
    {"action": "stop_vm", "target": "kv-2"},
    {"action": "spawn_vm", "name": "kv-2", "ram": "192M", "leaf": true},
    {"action": "ssh_child", "target": "kv-2", "cmd": "...service start..."},
    {
      "action": "sync_http",
      "from_vm": "kv-1",
      "to_vm": "kv-2",
      "port": 8088,
      "key": "mission_state"
    }
  ]
}
```
