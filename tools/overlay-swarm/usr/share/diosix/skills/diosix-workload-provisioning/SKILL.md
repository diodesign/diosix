---
name: diosix-workload-provisioning
description: >-
  Multi-turn Observe-Act-Verify execution, attenuated :8080 APK and /v1/mission
  sync, shell-free run_cmd and ssh_child validators, write_file, and sync_http.
license: MIT
allowed-tools: >-
  dsx-pkg dsx-ssh write_file install_pkg run_cmd ssh_child sync_http
---
# Workload Provisioning & Action Execution

Autonomous `dsx agent step` runs up to **3 Observe-Act-Verify turns** per
board task or alert before posting a `task_receipt` (`repair_receipt` for
alerts). Read `references/action-schemas.md` whenever you need exact field names
or rejection rules for any JSON action.

## 3-Turn Progressive Skill Loading

- **Turn 1 (Observe):** If you are unsure of an action's exact fields or limits,
  emit ONLY `read_skill` and/or `read_skill_ref` actions and ZERO mutating
  actions. The harness appends the docs into `<loaded_skills>` and invokes Turn
  2 immediately.
- **Action Turn (Act):** Emit up to 8 grounded mutating actions (`spawn_vm`,
  `install_pkg`, `write_file`, `run_cmd`, `ssh_child`, `sync_http`, `stop_vm`,
  `grant_quota`, `delegate_task`, `report_board`). As soon as a turn runs any
  mutating action, the loop finishes and posts `task_receipt` with SHA-256 of
  the last written `/var/lib/diosix/agent/` or `/tmp/` artifact.

## Package & Mission Inheritance (`:8080`)

- Child VMs have no WAN access by default and fetch Alpine `.apk` packages via
  `install_pkg` solely through `http://diosix-parent:8080/v3.24/main` (`403` if
  omitted from parent/unit package allowlists or listed in a denylist).
- Before each step on a child VM (`HAS_PARENT`), the harness automatically syncs
  `INSTRUCTIONS.md`, `RULES.md`, and unit-allowed skills from parent `:8080`
  `/v1/mission/`. Local `/var/lib/diosix/charter/bundle/` holds your slice.

## Hard Sandbox Gates (Prevent Silent Action Rejections)

1. **`write_file`:** `path` MUST start with `/var/lib/diosix/agent/` or `/tmp/`
   and contain no `..`. Writing anywhere else (`/etc`, `/root`, `/usr`) fails.
2. **`run_cmd`:** Shell-free `execv` ONLY. First `argv` item must be an absolute
   path in `allowed_exec_bins` (default: `/usr/sbin/dsx`, `/usr/bin/dsx`,
   `/usr/sbin/diosix-ctl`, `/sbin/ip`, `/usr/sbin/iptables`, `/sbin/apk`,
   `/usr/bin/wget`). Shell binaries (`sh`, `ash`, `dash`, `bash`, `zsh`) are
   always rejected.
3. **`ssh_child`:** Blocked for protected VMs (`confidential`, `steward`,
   `standby_root`, `trusted`). Prefer `argv` array (validated identically to
   `run_cmd`, shell-escaped automatically). If using `cmd`, it MUST NOT mention
   denied paths (`/dev/diosix`, `/etc/diosix`, `/var/lib/diosix/`, `.ssh`,
   `authorized_keys`, `id_management`, `/etc/shadow`, `/etc/passwd`) or denied
   binaries (`ssh`, `dbclient`, `dsx`, `doas`, `sudo`, `su`, `eval`, `export`),
   backticks, `\r`, or arbitrary `$` variables (only `$PATH`, `$D`, `$F`, `$!`,
   and `$(cat $F)` with safe `PATH=...`, `D=/var/lib/diosix-kv` or `/tmp/...`,
   `F=$D/...` assignments are allowed).
4. **`sync_http`:** Requires `port >= 1024`, safe `key` (`[A-Za-z0-9_.-]`), and
   live unprotected `from_vm`/`to_vm` entries in `/run/diosix/guests.toml`.

## Load Complete Reference Examples

Emit on Turn 1 to inspect all 13 action schemas in detail:

```json
{
  "summary": "Load full JSON action schemas before provisioning",
  "actions": [
    {
      "action": "read_skill_ref",
      "skill": "diosix-workload-provisioning",
      "ref": "references/action-schemas.md"
    }
  ]
}
```
