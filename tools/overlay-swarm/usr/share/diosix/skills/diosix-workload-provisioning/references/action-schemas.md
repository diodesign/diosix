# Diosix Autonomy Action Schemas (`ActionKind`)

Top-level JSON returned on every `dsx agent step` inference call (`done`
defaults to `true`; set `done: false` to observe tool results next turn):

```json
{"summary": "Short receipt summary", "done": true, "actions": [ /* up to 8 */ ]}
```

Accepted type key in each item: `"action"` (or alias `"op"`). Body keys
checked in order for `report_board`/`delegate_task`: `body`, `reason`,
`content`. Target aliases: `target`, `name`.

---

## 1. `read_skill` (Non-Mutating, Advances Next Turn)
Loads `/usr/share/diosix/skills/<skill>/SKILL.md` or mission `SKILL.md`:
```json
{"action": "read_skill", "skill": "diosix-quotas-and-budgets"}
```

## 2. `read_skill_ref` (Non-Mutating, Advances Next Turn)
Loads a confined `references/`, `scripts/`, or `assets/` file (no `..`):
```json
{
  "action": "read_skill_ref",
  "skill": "diosix-workload-provisioning",
  "ref": "references/action-schemas.md"
}
```

## 3. `write_file`
Allowed paths: `/var/lib/diosix/agent/<rel>` or `/tmp/<rel>` (no `..`):
```json
{
  "action": "write_file",
  "path": "/var/lib/diosix/agent/health.txt",
  "content": "AUTONOMOUS_OK\n"
}
```

## 4. `install_pkg`
Installs one Alpine package name (`[A-Za-z0-9_.-+]`) via `:8080` proxy:
```json
{"action": "install_pkg", "package": "curl"}
```

## 5. `spawn_vm`
Spawns a direct child VM (`--no-stake` enforced on dynamic spawns; omit
`tokens`/`budget_usd`/`max_thinking` or leave `""` for zero-budget workers;
optional `ram_quota`, `pcpu`, `packages`, `max_children`, `max_depth`):
```json
{
  "action": "spawn_vm",
  "name": "worker-1",
  "image": "/var/lib/diosix/images/diosix-node.elf",
  "ram": "192M",
  "ram_quota": "192M",
  "pcpu": 10,
  "leaf": true,
  "tokens": "",
  "budget_usd": "",
  "max_thinking": ""
}
```

## 6. `stop_vm`
Stops a live unprotected child VM (`target` or `name` required):
```json
{"action": "stop_vm", "target": "worker-1"}
```

## 7. `run_cmd`
Executes local binary without a shell (`argv[0]` must be in `allowed_exec_bins`,
never `sh`/`ash`/`dash`/`bash`/`zsh`, max 24 args):
```json
{"action": "run_cmd", "argv": ["/sbin/ip", "addr", "show", "diosix0"]}
```

## 8. Child Workload Provisioning (Zero Inner-VM SSH)
Inner VMs disable Dropbear SSH completely; `ssh_child` is disabled. Provision
child workloads using Principal-signed `startup/units/<unit>.sh` (verified on
boot by `dsx swarm guest-init`) together with `spawn_vm`, `stop_vm`,
`delegate_task`, and `sync_http`.

## 9. `sync_http`
Copies one key-value (KV) entry between two unprotected running VMs
(`port >= 1024`):

* The agent reads with `GET http://<from_vm>:<port>/kv?key=<key>`.
* The agent writes the sanitized value with an authenticated
  `POST http://<to_vm>:<port>/kv?key=<key>&val=<val>` that carries an
  `X-Diosix-Kv-Token` header.
* The agent fetches the target's KV token over M-mode control RPC
  (`dsx ctrl` `status` or `kv_start`); the token never appears in your JSON.
* The KV service rejects `POST` writes without a matching token and refuses
  any write sent as `GET ...&val=...`.

You supply only the fields below:
```json
{
  "action": "sync_http",
  "from_vm": "kv-1",
  "to_vm": "kv-2",
  "port": 8088,
  "key": "mission_state"
}
```

## 10. `grant_quota`
Adjusts child LLM gateway ceiling (`tokens` / `budget_usd` may start with `+`):
```json
{
  "action": "grant_quota",
  "target": "app-steward",
  "tokens": "+25000",
  "budget_usd": "+0.10",
  "max_thinking": "low"
}
```

## 11. `delegate_task`
Posts a `topic="task"` directive to a registered direct child's CID on `:8485`:
```json
{
  "action": "delegate_task",
  "target": "app-steward",
  "body": "VERIFY_KV: confirm kv-1 and kv-2 serve mission_state"
}
```

## 12. `report_board`
Posts to `:8485` (child `target_cid` forced to `0`; parent topics `task`,
`charter`, `contract` forbidden to children):
```json
{
  "action": "report_board",
  "topic": "ops",
  "body": "kv-1 and kv-2 reconciled under active charter v1"
}
```

## 13. `noop`
Explicit no-op when telemetry shows desired state already holds:
```json
{"action": "noop"}
```

## 14. `read_file`
Reads up to 8 KiB of a regular non-symlink file inside confined agent/skill/log
directories (no `.secret`, `/keys/`, `.ssh`, or `..`):
```json
{"action": "read_file", "path": "/var/lib/diosix/agent/chat_summary.md"}
```

## 15. `hold_vm`
Places a non-protected child VM under an M-mode containment hold
(`mode`: `"jail"` or `"restricted"`, defaults to `"jail"`):
```json
{"action": "hold_vm", "target": "edge-web", "mode": "jail"}
```
