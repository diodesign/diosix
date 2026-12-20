---
name: hello-tree-ops
description: Spawn hello-leaf under web-steward and serve hello world on 8088.
allowed-tools: spawn_vm run_cmd report_board
---

# Hello Tree Operations

Execute these turns in exact order (`"done": false` until Step 2 succeeds).
Inner VMs disable SSH; `hello-leaf` provisions itself automatically on boot
from its Principal-signed `startup/units/hello-leaf.sh` script.

1. Spawn leaf VM (skip `spawn_vm` if already spawned):
   - `{"action":"spawn_vm","name":"hello-leaf","ram":"128M","leaf":true}`
2. Verify leaf HTTP health and report completion (`"done": true`):
   - `{"action":"run_cmd","argv":["/usr/local/bin/hello-monitor"]}`
   - `{"action":"report_board","topic":"ops","body":"HELLO_TREE_READY"}`
