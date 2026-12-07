---
name: hello-tree-ops
description: Spawn hello-leaf under web-steward and serve hello world on 8088.
allowed-tools: spawn_vm ssh_child run_cmd report_board
---

# Hello Tree Operations

Execute these turns in exact order (`"done": false` until Step 3 succeeds):

1. Spawn leaf VM and wait for Dropbear SSH (skip `spawn_vm` if already spawned):
   - `{"action":"spawn_vm","name":"hello-leaf","ram":"128M","leaf":true}`
   - `{"action":"run_cmd","argv":["/usr/local/bin/wait-hello-ssh"]}`
2. Provision HTTP responder on `hello-leaf` via one `ssh_child` call (`target`
   is `"hello-leaf"`, and `cmd` joins the exact command below with spaces):
   - `D=/tmp/hello; mkdir -p $D`
   - `&& wget -qO $D/setup.sh http://10.0.4.1:8099/setup.sh`
   - `&& chmod 755 $D/setup.sh && /bin/sh $D/setup.sh`
   Never pass `$()`, `` ` ``, `{`, `}`, or denied paths inside `ssh_child.cmd`.
3. Verify leaf HTTP health and report completion (`"done": true`):
   - `{"action":"run_cmd","argv":["/usr/local/bin/hello-monitor"]}`
   - `{"action":"report_board","topic":"ops","body":"HELLO_TREE_READY"}`
