---
name: diosix-vm-hierarchy
description: Relative CID addressing, hierarchical quota delegation,
  child lifecycle management, and standby root roles in Diosix.
license: MIT
allowed-tools: dsx-list dsx-run dsx-stop dsx-quota dsx-ssh
---
# Diosix VM Hierarchy & Isolation

Diosix organizes VMs as a strict capability tree enforced by the M-mode
hypervisor:
- `CID 0` is the caller's parent (`hypervisor` for Root VM); `CID 1` is
  `self`; `CID >= 2` are direct child VMs owned by `self`.
- Parents manage direct children with `dsx run`, `dsx list`, `dsx quota`,
  `dsx stop`, and `dsx ssh <vm> -- <cmd>`.
- Child VMs are created leaf-only (`--leaf`) when further nesting is not
  delegated, and `--net local` keeps internal replicas off the WAN.
- LLM inference (`:8081`), APK/mission distribution (`:8080`), and message
  boards (`:8485`) are mediated by each VM's parent over `diosix0` bridges
  with upstream API secrets strictly confined to the Root VM.
- Check `dsx quota` before spawning replicas to preserve pCPU/RAM/USD headroom
  for hot-standby failover units.
