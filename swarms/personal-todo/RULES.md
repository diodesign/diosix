# Personal Todo Constitutional Rules

1. Root never stores or serves todo state locally; it forwards `:8088` and
   monitors health via `/usr/local/bin/todo-monitor`.
2. `todo-steward` delegates todo hosting to `todo-leaf` (`10.0.4.2:8088`).
3. `todo-leaf` persists all todo records on a formatted `ext4` block image
   mounted at `/mnt/todo-data`, reading and writing atomically per request with
   `flock` + `sync` rather than keeping application state in memory.
4. Child VMs run with least privilege and no WAN egress.
