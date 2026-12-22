---
name: incident-triage
description: Triage FIM, honeytoken, and M-mode containment alerts.
license: MIT
allowed-tools: report_board hold_vm run_cmd
---

# Security Incident Triage Runbook

1. Inspect tripwire status via `run_cmd` using
   `["/usr/sbin/dsx", "tripwire", "status"]`.
2. Report verified posture or alert escalations via `report_board` on topic
   `ops`.
