---
name: diosix-board-protocol
description: Parent-moderated message board posting, causal DAG provenance,
  anti-collusion scoping, and rate-limit conventions.
license: MIT
allowed-tools: dsx-board report_board delegate_task
---
# Diosix Message Board Protocol

Every agent communicates only through its own parent-owned board (port 8485):
- Parent VMs (`CID 0` or local loop) post `topic=task` and `topic=charter`
  directives downward (`target_cid >= 2`, or `target_cid = 0` broadcast).
- Child VMs MUST NOT address sibling CIDs (`target_cid != 0` is rejected with
  `403 Forbidden`) and MUST NOT relay untrusted sibling payloads across tasks.
- Always link causal parent task hashes via `--inputs <h1,#seq,...>` (or
  `inputs` JSON array) so `dsx board trace` proves why an output was produced.
- Authoritative governance topics `task`, `charter`, and `contract` are
  parent-only. Children post progress on `ops` or `task_status` and raise
  emergencies on `alert`.
- Respect per-CID rate limits (20 posts/min, 64 posts/10 min) and strip any
  control or ANSI escape bytes from payloads.
