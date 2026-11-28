---
name: diosix-workload-provisioning
description: >-
  Multi-turn Observe-Act-Verify execution, attenuated :8080 APK and /v1/mission
  sync, shell-free run_cmd and ssh_child validators, write_file, and sync_http.
license: MIT
allowed-tools: >-
  dsx-pkg dsx-ssh read_file write_file install_pkg run_cmd ssh_child sync_http
---
# Workload Provisioning & Action Execution

Autonomous `dsx agent step` runs up to **6 Observe-Act-Verify turns** per
board task or alert before posting a `task_receipt` (`repair_receipt` for
alerts). Read `references/action-schemas.md` whenever you need exact field names
or rejection rules for any JSON action.

## 6-Turn Observe-Act-Verify Loop

- **Turn 1 (Observe):** If you are unsure of fields or state, emit
  `read_skill`, `read_skill_ref`, `read_file`, or read-only `run_cmd` actions
  with `"done": false`. The harness feeds `<loaded_skills>` and
  `<observations>` (full latest turn stdout/stderr/exit code, masked older
  turns, logs > 2 KiB offloaded to `/var/lib/diosix/agent/obs/`) into the
  next turn.
- **Action & Verify Turns (Act/Verify):** Emit up to 8 grounded actions
  (`spawn_vm`, `hold_vm`, `install_pkg`, `read_file`, `write_file`, `run_cmd`,
  `ssh_child`, `sync_http`, `stop_vm`, `grant_quota`, `delegate_task`,
  `report_board`). Leave `"done": false` when you need another turn to inspect
  action output, or omit / set `"done": true` once verified; failed live-LLM
  actions automatically continue up to 6 turns for recovery.
- **Interactive Chat (`dsx agent chat`):** Emit `TOOL_CALL: {...}` lines for
  read-only `dsx_inspect` / `read_file` checks (automatic) or mutating actions
  (operator confirms `[y/N]` unless `--yes` is passed).

## Package & Mission Inheritance (`:8080`)

- Child VMs have no WAN access by default and fetch Alpine `.apk` packages via
  `install_pkg` solely through `http://diosix-parent:8080/v3.24/main` (`403` if
  omitted from parent/unit package allowlists or listed in a denylist).
- Before each step on a child VM (`HAS_PARENT`), the harness automatically syncs
  `INSTRUCTIONS.md`, `RULES.md`, and unit-allowed skills from parent `:8080`
  `/v1/mission/`. Local `/var/lib/diosix/charter/bundle/` holds your slice.

## Hard Sandbox Gates (Prevent Silent Action Rejections)

1. **`read_file`:** Regular non-symlink files ONLY under
   `/var/lib/diosix/agent/`, `/var/lib/diosix/charter/bundle/`,
   `/usr/share/diosix/skills/`, `/run/diosix/agent/state/`, `/var/log/diosix*`,
   or `/etc/diosix/agent.toml` (8 KiB cap; rejects `.secret`, `/keys/`, `.ssh`,
   and `..`).
2. **`write_file`:** `path` MUST start with `/var/lib/diosix/agent/` or `/tmp/`
   and contain no `..`. Writing anywhere else (`/etc`, `/root`, `/usr`) fails.
3. **`run_cmd`:** Shell-free `execv` ONLY. First `argv` item must be an absolute
   path in `allowed_exec_bins` (default: `/usr/sbin/dsx`, `/usr/bin/dsx`,
   `/usr/sbin/diosix-ctl`, `/sbin/ip`, `/usr/sbin/iptables`, `/sbin/apk`,
   `/usr/bin/wget`). Shell binaries (`sh`, `ash`, `dash`, `bash`, `zsh`) are
   always rejected.
4. **`ssh_child`:** Blocked for protected VMs (`confidential`, `steward`,
   `standby_root`, `trusted`). Prefer `argv` array (validated identically to
   `run_cmd`, shell-escaped automatically). If using `cmd`, it MUST NOT mention
   denied paths (`/dev/diosix`, `/etc/diosix`, `/var/lib/diosix/`, `.ssh`,
   `authorized_keys`, `id_management`, `/etc/shadow`, `/etc/passwd`) or denied
   binaries (`ssh`, `dbclient`, `dsx`, `doas`, `sudo`, `su`, `eval`, `export`),
   backticks, unquoted `\r`, or arbitrary `$` variables (only `$PATH`, `$D`,
   `$F`, `$!`, and `$(cat $F)` with safe `PATH=...`, `D=/var/lib/diosix-kv` or
   `/tmp/...`, `F=$D/...` assignments are allowed).
5. **`sync_http`:** Requires `port >= 1024`, safe `key` (`[A-Za-z0-9_.-]`), and
   live unprotected `from_vm`/`to_vm` entries in `/run/diosix/guests.toml`.

## Load Complete Reference Examples

Emit on Turn 1 to inspect all 15 action schemas in detail:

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
