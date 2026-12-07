---
name: todo-tree-ops
description: Deploy ext4-backed single-user todo server on todo-leaf:8088.
allowed-tools: spawn_vm ssh_child run_cmd report_board
---

# Todo Tree Operations

1. Spawn leaf VM:
   `{"action":"spawn_vm","name":"todo-leaf","ram":"192M","leaf":true}`
2. Run this exact staged bootstrap command inside `todo-leaf` via `ssh_child`:
   ```sh
   D=/tmp/td; mkdir -p $D && \
   wget -qO $D/setup.sh http://10.0.4.1:8099/setup.sh && \
   chmod 755 $D/setup.sh && /bin/sh $D/setup.sh
   ```
3. Verify `/usr/local/bin/todo-monitor` returns `"storage":"ext4"` and post
   `TODO_TREE_READY` to `topic="ops"`.
