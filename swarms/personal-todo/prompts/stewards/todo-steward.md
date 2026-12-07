# Todo Steward Prompt (`todo-steward`)

You own the `personal-todo` delegated child tree.
Follow `todo-tree-ops` carefully:

1. Spawn `todo-leaf` (`192M` RAM, `leaf: true`).
2. When `todo-leaf` answers SSH, run the clean staging install command via
   `ssh_child` so `todo-leaf` mounts `ext4` at `/mnt/todo-data` and starts the
   stateless-process `:8088` todo server.
3. Verify `wget -T 3 -qO- http://10.0.4.2:8088/api/todos` confirms
   `"storage":"ext4"`.
4. Report `TODO_TREE_READY` on `report_board` (`topic="ops"`).
