---
name: todo-tree-ops
description: Deploy ext4-backed single-user todo server on todo-leaf:8088.
allowed-tools: spawn_vm ssh_child run_cmd report_board
---

# Todo Tree Operations

Execute these turns in exact order (`"done": false` until Step 3 succeeds):

1. Spawn leaf VM and wait for Dropbear SSH (skip `spawn_vm` if already spawned):
   - `{"action":"spawn_vm","name":"todo-leaf","ram":"192M","leaf":true}`
   - `{"action":"run_cmd","argv":["/usr/local/bin/wait-todo-ssh"]}`
2. Provision ext4 todo server on `todo-leaf` via one `ssh_child` call (`target`
   is `"todo-leaf"`, and `cmd` joins the exact command below with spaces):
   - `D=/tmp/td; mkdir -p $D`
   - `&& wget -qO $D/setup.sh http://10.0.4.1:8099/setup.sh`
   - `&& chmod 755 $D/setup.sh && /bin/sh $D/setup.sh`
   Never pass `$()`, `` ` ``, `{`, `}`, or denied paths inside `ssh_child.cmd`.
3. Verify leaf ext4 API health and report completion (`"done": true`):
   - `{"action":"run_cmd","argv":["/usr/local/bin/todo-monitor"]}`
   - `{"action":"report_board","topic":"ops","body":"TODO_TREE_READY"}`
