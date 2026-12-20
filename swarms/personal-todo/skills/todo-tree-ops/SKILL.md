---
name: todo-tree-ops
description: Deploy ext4-backed single-user todo server on todo-leaf:8088.
allowed-tools: spawn_vm run_cmd report_board
---

# Todo Tree Operations

Execute these turns in exact order (`"done": false` until Step 2 succeeds).
Inner VMs disable SSH; `todo-leaf` provisions itself automatically on boot
from its Principal-signed `startup/units/todo-leaf.sh` script.

1. Spawn leaf VM (skip `spawn_vm` if already spawned):
   - `{"action":"spawn_vm","name":"todo-leaf","ram":"192M","leaf":true}`
2. Verify leaf ext4 API health and report completion (`"done": true`):
   - `{"action":"run_cmd","argv":["/usr/local/bin/todo-monitor"]}`
   - `{"action":"report_board","topic":"ops","body":"TODO_TREE_READY"}`
