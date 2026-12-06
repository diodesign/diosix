---
name: mesh-health-ops
description: Verify HA mesh workload readiness, Steward quorum, and host budget.
license: MIT
allowed-tools: report_board delegate_task run_cmd
---

# HA Mesh Health Runbook

1. Run `run_cmd` with `["/usr/sbin/dsx", "list"]` to confirm running units.
2. Verify Steward coordination by reporting operational status via
   `report_board` on topic `ops`.
