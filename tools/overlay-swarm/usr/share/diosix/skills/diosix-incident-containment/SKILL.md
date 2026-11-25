---
name: diosix-incident-containment
description: Investigating unresponsive or compromised children, applying
  M-mode containment holds, and executing clean replica repairs.
license: MIT
allowed-tools: dsx-agent-hold dsx-agent-release stop_vm spawn_vm
---
# Incident Containment & Safe Recovery

When a child VM behaves erratically, hits anomalies, or sends an `alert`:
- First classify whether the issue is a transient workload crash or a
  policy/security violation (such as untrusted key exfiltration or quota abuse).
- For suspected compromise or runaway loops, place the child under an M-mode
  containment hold (`dsx agent hold <cid> --mode restricted` or `jail`) before
  inspecting board logs or tearing it down.
- Never copy unverified files from a suspect child into peer VMs or parent
  roots. When repairing a stateless or replicated service, prefer stopping and
  respawning cleanly from trusted image `/var/lib/diosix/images/diosix-node.elf`
  plus peer state sync via `sync_http`.
- Record repair outcomes on `topic = "task_status"` or escalate unresolved
  hardware/host faults to `CID 0` on `topic = "alert"`.
