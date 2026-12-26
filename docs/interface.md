# Diosix shared interface and ABI

The Diosix hypervisor defines a shared application binary interface (ABI) and
supervisor binary interface (SBI) for communication between machine mode
(M-mode), guest OS kernels, and userland tools. For the list of source files
implementing each interface layer, see the
[Feature support matrix](support-matrix.md).

---

## Calling convention and registers

Diosix follows the RISC-V SBI calling convention. Guest kernels execute an
`ecall` instruction from supervisor mode (S-mode) with arguments in `a0`
through `a5` and the extension and function selectors in `a7` and `a6`:

| Register | ABI role |
| :--- | :--- |
| `a7` (`x17`) | Extension ID (EID) |
| `a6` (`x16`) | Function ID (FID) |
| `a0` (`x10`) | Argument 0 / return error code |
| `a1` (`x11`) | Argument 1 / return value |
| `a2` (`x12`) | Argument 2 |
| `a3` (`x13`) | Argument 3 |
| `a4` (`x14`) | Argument 4 |
| `a5` (`x15`) | Argument 5 |

### SBI return error codes

| Constant | Value | Meaning |
| :--- | :--- | :--- |
| `SBI_SUCCESS` | `0` | Completed without error. |
| `SBI_ERR_FAILED` | `-1` | Operation failed. |
| `SBI_ERR_NOT_SUPPORTED` | `-2` | Extension or function not supported. |
| `SBI_ERR_INVALID_PARAM` | `-3` | Invalid parameter or size. |
| `SBI_ERR_DENIED` | `-4` | Permission or quota check failed. |
| `SBI_ERR_INVALID_ADDRESS` | `-5` | Invalid or unmapped guest physical address (GPA). |
| `SBI_ERR_ALREADY_AVAILABLE` | `-6` | Resource already active. |

---

## Relative context ID addressing

Guest virtual machines (VMs) never use global hypervisor IDs. Every inter-VM
hypercall addresses targets using relative context IDs (CIDs) scoped to the
calling VM:

| CID | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `CID_PARENT` | The caller's immediate parent VM. |
| `1` | `CID_SELF` | The calling VM itself. |
| `2..N` | `CID_FIRST_CHILD`+ | Direct child VMs created by the caller. |

A guest VM cannot address siblings, grandparents, or unrelated VM branches.

---

## Standard SBI extensions

Diosix implements seven RISC-V SBI v2.0 extensions alongside legacy SBI v0.1
(`0x00` through `0x08`). Standard SBI v2.0 dispatch enforces strict `a6` FID
validation and returns `SBI_ERR_NOT_SUPPORTED` for unknown or unimplemented
`a6` values on `TIME` (accepts only `SET_TIMER = 0`), `SRST` (accepts only
`SYSTEM_RESET = 0`), `IPI` (accepts only `SEND_IPI = 0`), and `RFENCE`
(accepts `REMOTE_FENCE_I = 0`, `REMOTE_SFENCE_VMA = 1`, and
`REMOTE_SFENCE_VMA_ASID = 2`; `REMOTE_HFENCE_*` FIDs `3` through `6` return
`SBI_ERR_NOT_SUPPORTED`), while preserving legacy SBI v0.1 calls (`0x00`
through `0x08`).

| Extension | EID | Purpose |
| :--- | :--- | :--- |
| `BASE` | `0x10` | Probes supported SBI extensions, reports the SBI specification version, and returns the Diosix implementation ID (`5`). |
| `TIME` | `0x54494d45` | Programs the guest timer comparator for timer interrupts (`a6 = 0` only). |
| `IPI` | `0x735049` | Sends inter-processor interrupts across guest virtual CPU (vCPU) cores (`a6 = 0` only). |
| `RFENCE` | `0x52464e43` | Executes remote instruction-cache and page-table fences across guest vCPUs (`a6 = 0..2`; `REMOTE_HFENCE_*` FIDs `3..6` return `SBI_ERR_NOT_SUPPORTED`). |
| `SRST` | `0x53525354` | Reboots or powers off the host (`a6 = 0` only; restricted to the top-level VM with no parent VM; triggers standby failover if that VM exits abnormally). |
| `HSM` | `0x48534d` | Starts, stops, and queries secondary vCPU cores via hart state management. |
| `DBCN` | `0x4442434e` | Reads and writes debug console bytes over M-mode console rings. |

---

## Diosix custom SBI extension

Extension `0x0a000005` provides VM lifecycle control, ELF and device tree blob
(DTB) loading, memory-mapped input/output (MMIO) trust management, subtree
quotas, inter-VM networking, console rings, and M-mode charter governance.
Legacy scanout and input forwarding functions (`FID 28`–`30`) remain reserved
for the optional `gui` branch and return `SBI_ERR_NOT_SUPPORTED` on mainline.

### Function summary

| Function | FID | Description |
| :--- | :--- | :--- |
| `TERMINATE` | `0` | Terminate self (`1`) or direct child (`>= 2`) |
| `YIELD` | `1` | Yield remaining vCPU time slice |
| `DROP_TRUST` | `3` | Permanently drop hardware trust and physical MMIO |
| `RUN` | `4` | Load guest ELF and DTB into child VM and start |
| `GET_INFO` | `5` | Query VM metadata, quotas, and child count |
| `SET_QUOTA` | `6` | Set or lower RAM, vCPU, and descendant quotas |
| `POLL_EVENT` | `9` | Pop oldest event from the caller's event queue |
| `GET_HV_INFO` | `10` | Query hypervisor version, ABI, and host hardware |
| `GET_MANIFEST` | `11` | Read staged capability manifest |
| `SET_MANIFEST` | `12` | Stage capability manifest for self or child VM |
| `MAP_CHILD_MEM` | `13` | Map child VM RAM into parent stage-2 GPA space |
| `UNMAP_CHILD_MEM` | `14` | Unmap foreign child RAM from parent GPA space |
| `START` | `15` | Boot child VM vCPUs at specified entry and DTB |
| `NET_SEND` | `16` | Send Ethernet frame to child, parent, or broadcast |
| `NET_RECV` | `17` | Read incoming Ethernet frame from RX ring |
| `NET_POLL` | `18` | Query queued incoming Ethernet frame count |
| `SEAL_CHARTER` | `19` | Seal or query charter hash and quorum in M-mode |
| `RATIFY_CHARTER` | `20` | Record steward quorum ratification vote in M-mode |
| `WHISPER_SEND` | `21` | Send steward whisper frame via M-mode ring |
| `WHISPER_RECV` | `22` | Read steward whisper frame from M-mode ring |
| `RESET_STEWARD` | `23` | Reset steward VM after steward quorum vote |
| `REQUEST_ROOT_FAILOVER` | `24` | Promote standby root VM after steward quorum vote |
| `CONSOLE_WRITE` | `25` | Write input bytes into child console RX ring |
| `CONSOLE_READ` | `26` | Read output bytes from VM console TX ring |
| `SET_NET_POLICY` | `27` | Configure child layer-2 (L2) isolation and router CID |
| `GPU_READ_SCANOUT` | `28` | Reserved for `gui` branch (returns `SBI_ERR_NOT_SUPPORTED`) |
| `INPUT_SEND_EVENT` | `29` | Reserved for `gui` branch (returns `SBI_ERR_NOT_SUPPORTED`) |
| `GPU_MAP_SCANOUT` | `30` | Reserved for `gui` branch (returns `SBI_ERR_NOT_SUPPORTED`) |
| `SEAL_MISSION` | `31` | Seal or amend Principal-signed Mission envelope (`MissionArgs`) |
| `VOTE_MISSION` | `32` | Cast conserved RAM quota-stake vote (`MissionVoteArgs`) |
| `MAP_CHILD_MMIO` | `33` | Map scoped host physical MMIO or query contiguous identity RAM |
| `DELEGATE_CHILD_IRQ` | `34` | Delegate or release a physical platform-level interrupt controller (PLIC) interrupt request (IRQ) to a child VM |
| `CONTAINMENT` | `35` | Query or update bidirectional subtree containment mode |
| `SNAPSHOT` | `36` | Pause, resume, save, or restore child vCPU and device state |
| `GET_ENTROPY` | `37` | Read fresh cryptographic bytes from M-mode SHA-384 deterministic random bit generator (DRBG) |
| `LIST_CHILDREN` | `38` | Enumerate active direct child VMs in paginated batches |
| `CTRL_SEND` | `39` | Send bounded typed control remote procedure call (RPC) message on parent-child edge |
| `CTRL_RECV` | `40` | Receive bounded typed control RPC message filtered by source CID |

---

### Function details

#### `TERMINATE` (`FID 0`)
Terminates the target VM and recursively tears down all of its descendants.
* `a0`: Target CID (`1` for self, `2..N` for a direct child).
* `a1`: Exit status code queued to the parent's event ring.

Does not return when terminating self (`1`). Returns `SBI_SUCCESS` when
terminating a child, or `SBI_ERR_DENIED` when targeting a protected steward or
standby root VM under a sealed charter without steward quorum ratification
(`CharterRatifyOp.root_terminate_steward`).

#### `YIELD` (`FID 1`) and `DROP_TRUST` (`FID 3`)
* `YIELD`: Gives up the current vCPU's remaining time slice so other runnable
  vCPUs can execute. Returns `SBI_SUCCESS`.
* `DROP_TRUST`: Permanently revokes hardware trust and
  `can_delegate_passthrough` for the calling VM, unmapping host physical MMIO,
  disabling direct hardware interrupt routing, and—on physical memory
  protection (PMP) fallback hosts—rebuilding PMP rules to remove
  `ALL_PHYSICAL_MEMORY` RWX and confine the VM to its own contiguous RAM block.
  Returns `SBI_SUCCESS`.

#### `RUN` (`FID 4`)
Loads an ELF image into a child VM and resets its primary vCPU to the entry
point, passing `dtb_ptr` in `a1`. Register `a0` holds the GPA of
`struct run_args` (`RunArgs`).

When `child_id` is `0`, the hypervisor allocates a new child VM; when
`child_id` is `2` or higher, it resets and reloads that existing child VM. The
`target_arch` field accepts `0` (64-bit RISC-V) and `1` (32-bit RISC-V); `2`
and `3` return `SBI_ERR_NOT_SUPPORTED`.

The `flags` bitmask in `struct run_args` accepts:
* `RUN_FLAG_TRUSTED` (`1 << 0`): Grants hardware MMIO trust if the caller
  itself holds hardware trust.
* `RUN_FLAG_STEWARD` (`1 << 1`): Marks the child as a steward VM protected by
  M-mode charter quorum rules.
* `RUN_FLAG_STANDBY_ROOT` (`1 << 2`): Marks the child as a warm standby root VM
  eligible for failover promotion.
* `RUN_FLAG_CONFIDENTIAL` (`1 << 3`): Blocks parent `MAP_CHILD_MEM` access,
  console reads, and checkpoints once any child virtual CPU starts, regardless
  of charter seal state.
* `RUN_FLAG_NET_ISOLATED` (`1 << 4`): Air-gaps the child VM in M-mode so all
  Ethernet and virtual socket (vsock) frames are rejected.
* `RUN_FLAG_DELEGATE_STAKE` (`1 << 5`): Delegates voting stake eligibility for
  `VOTE_MISSION` using prefix-closed attenuation (only a stake-holding parent
  can grant stake to direct children).
* `RUN_FLAG_LEAF_NO_CHILDREN` (`1 << 6`): Marks the child as a leaf VM whose
  `max_descendants` and `max_child_depth` default to zero, blocking nested child
  creation.
* `RUN_FLAG_DMA_TRUSTED` (`1 << 7`): Allocates contiguous identity-mapped
  (`GPA ==` host physical address (`HPA`)) child RAM so hardware direct memory
  access (DMA) writes without an input-output memory management unit (IOMMU)
  target valid guest physical memory cleanly.
* `RUN_FLAG_NET_UPSTREAM_SHIFT` (`16`, mask `0xffff`): Optional sibling router
  CID (`>= 2`) through which the child's L2 Ethernet network traffic flows
  (L2 network traffic only; VirtIO-vsock stays strictly parent-child-only).

Returns `SBI_SUCCESS` in `a0` and the child CID in `a1`, or a negative error
code.

#### `GET_INFO` (`FID 5`)
Queries runtime state, quotas, and child counts for the calling VM or a direct
child VM.
* `a0`: Target CID (`1` for self, `2..4097` for a direct child; `0` returns
  `SBI_ERR_DENIED`). Values `>= 4098` select the two-argument self-query form
  (`a0` = GPA of `struct guest_info`, `a1` = buffer size in bytes).
* `a1`: GPA pointer to `struct guest_info` (`GuestInfo`) when `a0 < 4098`.
* `a2`: Destination buffer size in bytes when `a0 < 4098`.

Returns `SBI_SUCCESS` on success, `SBI_ERR_DENIED` if `a0` is `0`,
`SBI_ERR_INVALID_PARAM` if the CID is invalid or buffer too small, or
`SBI_ERR_INVALID_ADDRESS` on an unmapped GPA.

#### `SET_QUOTA` (`FID 6`)
Updates physical or logical resource quotas on a target VM, taking a GPA
pointer to `struct quota_args` (`QuotaArgs`) in `a0`:

* A parent VM can update physical quotas (`pcpu_quota_pct` and `max_ram_pages`)
  on direct children (`>= 2`) at any time, or lower its own quotas (`CID_SELF`
  / `1`) to sandbox itself. On `CID_SELF`, `pcpu_quota_pct` updates are
  strictly monotonic self-lowering: raising `pcpu_quota_pct` above the caller's
  current ceiling or lowering it below the share needed to back already-
  delegated child quotas returns `SBI_ERR_DENIED`. Targeting `0` returns
  `SBI_ERR_DENIED`.
* A parent VM can delegate up to 90% (`MAX_CHILD_PCPU_QUOTA_PCT`) of its own
  physical CPU quota across all direct children combined, retaining at least
  10% for itself.
* On RISC-V hypervisor (H) extension hosts with Sv39x4 paging, physical RAM
  pages are allocated on demand from `max_ram_pages`. If faulted pages exceed
  `max_ram_pages`—or if a parent lowers `max_ram_pages` below a child's current
  usage—the hypervisor queues a memory-pressure event (`4`) and terminates the
  child. Under PMP fallback, RAM usage equals `logical_ram_pages` up front.
* Passing `0` leaves `max_child_depth` or `max_descendants` unchanged; passing
  `QUOTA_ZERO_SENTINEL` (`UINT64_MAX` / `DIOSIX_QUOTA_ZERO_SENTINEL`) locks
  either limit to `0` to prohibit nested children.

#### `POLL_EVENT` (`FID 9`)
Pops the oldest pending lifecycle event from the caller's event queue.
* `a0`: GPA pointer to `struct diosix_event` (`Event`).
* `a1`: Buffer size in bytes.
* `a2`: Child CID filter (`0` for any child, or `>= 2` for a specific child);
  raw SBI callers OR in `WAIT_EVENT_SECURITY_TRAP_FLAG` (`0x4000_0000`) to pop
  from `SecurityEventQueue`. Linux userspace callers using `IOCTL_WAIT_EVENT`
  must pass `DIOSIX_WAIT_EVENT_SECURITY_TRAP_FLAG` (`0x40000000`) strictly in
  `wargs.flags` because the driver rejects `wargs.target_cid >= 4098` with
  `-EINVAL`.

Returns `SBI_SUCCESS` in `a0`, with `1` in `a1` if the hypervisor popped an
event or `0` if no matching event was queued.

#### `GET_HV_INFO` (`FID 10`)
Reads hypervisor version numbers, ABI version, host core and RAM totals, and
capability flags.
* `a0`: GPA pointer to `struct hypervisor_info` (`HypervisorInfo`).
* `a1`: Buffer size in bytes.

Returns `SBI_SUCCESS` on success, or `SBI_ERR_DENIED` for `.jail`-contained
callers. For non-root VMs (`has_parent == 1`), M-mode zeroes
`host_total_ram_kb`, `host_free_ram_kb`, `hv_reserved_bytes`, and
`hv_heap_free_bytes` to close cross-sibling memory-delta covert channels, and
hides `CHARTER_SEALED` from non-stake leaf children. Release builds redact
`build_user` (`"release"`) and `build_hostname` (`"reproducible"`), and
`build_desc` omits `user@hostname`.

#### `GET_MANIFEST` (`FID 11`) and `SET_MANIFEST` (`FID 12`)
Read or stage a capability manifest buffer in hypervisor memory for self (`1`)
or a direct child (`>= 2`), taking a GPA pointer to `struct manifest_args`
(`ManifestArgs`) in `a0`.

`GET_MANIFEST` returns `SBI_SUCCESS` in `a0` and the copied byte count in `a1`
(populating `actual_len`). `SET_MANIFEST` returns `SBI_SUCCESS` on success,
`SBI_ERR_DENIED` if unauthorized, or `SBI_ERR_INVALID_PARAM` if empty or larger
than 64 KiB (`65,536` bytes; `MAX_MANIFEST_SIZE_BYTES` /
`DIOSIX_MAX_MANIFEST_SIZE`).

When a parent stages a manifest on a direct child (`target_cid >= 2`), M-mode
parses four parent-only network directives (ignored on `CID_SELF` writes):
`# diosix-net-ip:`, `# diosix-net-gateway:`, `# diosix-net-mode:` (`router`),
and `# diosix-net-gw-ports:`. M-mode enforces IP and gateway anti-spoofing from
these headers and restricts gateway-bound TCP/UDP traffic to the default port
allowlist `{53, 67, 8080, 8081, 8485}` for parent and standard routers, or
`{53, 67, 2222, 6379, 8080, 8081, 8088, 8485}` when staged via
`# diosix-net-gw-ports:` for registered decoy routers.

#### `MAP_CHILD_MEM` (`FID 13`) and `UNMAP_CHILD_MEM` (`FID 14`)
Map or unmap a direct child VM's physical RAM inside the parent VM's stage-2
GPA space for image loading, sparse snapshot reads, or shared-memory
inter-process communication (IPC):
* `MAP_CHILD_MEM`: `a0` points to `struct map_child_mem_args`
  (`MapChildMemArgs`), validating `MapChildMemFlags`:
  * `READ` (`1 << 0` / `DIOSIX_MAP_CHILD_READ`): Maps pages readable.
  * `WRITE` (`1 << 1` / `DIOSIX_MAP_CHILD_WRITE`): Maps pages writable.
  * `READ_ONLY_NO_ALLOC` (`1 << 2` / `DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC`):
    Maps unallocated child GPA holes read-only to a shared zero page without
    consuming child RAM quota (used for sparse snapshot capture).
  Mappings stay strictly within the child's RAM bounds while excluding
  read-only Stage-2 apertures such as `SCANOUT_MAP_GPA_BASE`. Returns
  `SBI_SUCCESS` and mapped byte count in `a1`, or `SBI_ERR_DENIED` if the
  caller is `.restricted`/`.jail`, or if the child is confidential (with any
  started vCPU), a sealed steward/standby root, or targets read-only pages when
  writable access is requested. When `START` starts a confidential vCPU or
  `SEAL_CHARTER`/`SEAL_MISSION` seals a charter, M-mode synchronously unmaps
  all pre-boot parent `DIOSIX_CHILD_MEM_BASE` foreign mappings across all
  parent harts with Stage-2 translation lookaside buffer (TLB) shootdowns
  (`tlb_ack_gen`).
* `UNMAP_CHILD_MEM`: `a0` points to `struct unmap_child_mem_args`
  (`UnmapChildMemArgs`). Returns `SBI_SUCCESS` on success.

#### `START` (`FID 15`)
Starts a child VM's vCPUs at a given entry GPA and DTB GPA, taking a GPA
pointer to `struct start_args` (`StartArgs`) in `a0`. Returns `SBI_SUCCESS` in
`a0` and the started child CID in `a1`.

#### `NET_SEND` (`FID 16`), `NET_RECV` (`FID 17`), and `NET_POLL` (`FID 18`)
Send, receive, and poll raw Ethernet frames (`14` to `1,536` bytes; minimum
`ETH_HEADER_LEN = 14`) across the M-mode virtual switch:
* `NET_SEND`: `a0` holds the frame GPA, `a1` the byte length (`14..1536`), and
  `a2` the destination CID (`0` for broadcast, `1` for parent, `>= 2` for a
  child).
* `NET_RECV`: `a0` holds the destination buffer GPA and `a1` the maximum byte
  length; returns copied bytes in `a1`.
* `NET_POLL`: Kernel-only M-mode SBI helper (with no `/dev/diosix` ioctl) that
  returns the queued incoming frame count in `a1` (the Linux `diosix0` driver
  drains frames directly via `NET_RECV`).

#### `SEAL_CHARTER` (`FID 19`) and `RATIFY_CHARTER` (`FID 20`)
* `SEAL_CHARTER`: Queries (`a1 = 0`) or seals (`a1 = 1`) the SHA-384 charter
  digest and steward quorum settings in `struct charter_args` (`a0`, `80`
  bytes). Returns `is_sealed` (`1` or `0`) in `a1`. Querying (`a1 = 0`) is
  denied (`SBI_ERR_DENIED`) to non-steward children and `.jail`-contained
  callers; sealing (`a1 = 1`) is also denied to `.restricted` callers.
* `RATIFY_CHARTER`: Records a steward VM's typed ratification vote encoded in
  packed 64-bit `a0` (`target_cid[31:0] | (CharterRatifyOp[7:0] << 32) |
  (aux_cid[15:0] << 40)`, with bits `56..63` zero). Only steward VMs (CIDs 2
  through 63) can call `RATIFY_CHARTER`; calls from CID 1 or `.jail` callers
  return `SBI_ERR_DENIED`. Returns the current vote count in `a1`. Raw
  `a0 = 1` (`op = 0`) is rejected for charter amendments, which require
  `amend_charter` (`1`).

| `CharterRatifyOp` | Value | Purpose |
| :--- | :--- | :--- |
| `steward_default` | `0` | Legacy default vote (not accepted for charter amendments). |
| `amend_charter` | `1` | Ratify charter amendment (`SEAL_CHARTER` or `SEAL_MISSION`). |
| `root_failover` | `2` | Ratify `REQUEST_ROOT_FAILOVER` (`aux_cid` selects standby CID or `0`). |
| `reset_steward` | `3` | Ratify `RESET_STEWARD` for `target_cid`. |
| `root_terminate_steward` | `4` | Ratify root `TERMINATE` of steward or standby root `target_cid`. |
| `root_quota_steward` | `5` | Ratify root `SET_QUOTA` on protected steward `target_cid`. |
| `root_contain_steward` | `6` | Ratify root `CONTAINMENT` update on steward or standby root `target_cid`. |
| `root_run_steward` | `7` | Ratify root `RUN` reload on protected steward or standby root `target_cid`. |
| `host_shutdown` | `8` | Ratify host reboot or poweroff under a sealed charter. |

#### `WHISPER_SEND` (`FID 21`) and `WHISPER_RECV` (`FID 22`)
Send and receive steward whisper consensus messages (`1` to `1,536` bytes)
through M-mode ring buffers connecting parents with direct child stewards:
* `WHISPER_SEND`: `a0` holds the message GPA, `a1` the byte length, and `a2`
  the destination CID (`0` sends upward to `CID_PARENT`, `>= 2` sends downward
  to a direct child steward or standby root; `1` or lateral sibling CIDs fail
  with `SBI_ERR_DENIED`). Every payload must start with the ASCII prefix
  `whisper:v1:<type>:<sender_cid>:` (malformed prefixes return
  `SBI_ERR_INVALID_PARAM`). M-mode verifies `<sender_cid>` against the caller's
  authoritative CID (`local_cid` upward from a steward; `0` or `1` downward
  from root) and denies spoofed sender CIDs or `.jail`-contained callers or
  targets with `SBI_ERR_DENIED`. Returns sent byte count in `a1`.
* `WHISPER_RECV`: `a0` holds the buffer GPA and `a1` the maximum length.
  Returns received byte count in `a1` (`0` when empty), or `SBI_ERR_DENIED` if
  the caller is `.jail`-contained.

#### `RESET_STEWARD` (`FID 23`) and `REQUEST_ROOT_FAILOVER` (`FID 24`)
* `RESET_STEWARD`: Verifies the steward's immutable M-mode SHA-384 golden-image
  digest (captured at pre-boot/seal time), securely wipes dirty guest RAM with
  synchronous Stage-2 TLB shootdowns, reloads the verified golden RAM pages,
  and resets steward VM `a0` (`>= 2`) virtual CPUs, timers, and rings to entry
  GPA `a1` (`0` for its golden entry point) once a quorum of stewards ratifies
  `reset_steward`. Under a sealed charter, only a steward caller with `a1 = 0`
  is permitted. Returns updated reset count in `a1`.
* `REQUEST_ROOT_FAILOVER`: Promotes standby root VM `a0` (`0` for first
  available, or `>= 2`) to active root VM after steward quorum ratification
  (`root_failover`), reparenting surviving child VMs without rebooting the
  host. Returns incremented `failover_epoch` in `a1`.

#### Console rings and network policy
* `CONSOLE_WRITE` (`FID 25`) and `CONSOLE_READ` (`FID 26`): Transfer serial
  console bytes between a parent VM and direct child VMs via per-guest M-mode
  rings (8 KiB transmit, 512-byte receive). `a0` points to
  `struct console_args` (`ConsoleArgs`); returns byte count in `a1`, or
  `SBI_ERR_DENIED` on confidential or steward VMs.
* `SET_NET_POLICY` (`FID 27`): Updates M-mode L2 isolation and router chaining
  for child `a0` (`>= 2`), with `a1` holding `NetPolicyFlags` (`1 << 0`
  isolates the VM) and `a2` holding the upstream sibling router CID (`0` for
  direct parent routing).
* `GPU_READ_SCANOUT` (`FID 28`), `INPUT_SEND_EVENT` (`FID 29`), and
  `GPU_MAP_SCANOUT` (`FID 30`): Reserved for the `gui` branch's optional
  VirtIO-GPU and VirtIO-Input scanout forwarding; mainline hypervisor builds
  return `SBI_ERR_NOT_SUPPORTED`. Their ABI structs (`GpuScanoutArgs`,
  `GpuMapScanoutArgs`, `InputEventArgs`) and `SCANOUT_MAP_GPA_BASE` remain
  defined in `hypervisor/interface/sbi.zig` strictly to preserve `gui`-branch
  ABI layout compatibility.

#### `SEAL_MISSION` (`FID 31`) and `VOTE_MISSION` (`FID 32`)
* `SEAL_MISSION`: Reads, verifies, seals, or amends a Principal-signed
  `MissionArgs` descriptor (`7,320` bytes at GPA `a0`). When `a1` is `1` (seal
  or amend), M-mode enforces a per-guest 100 ms (`1,000,000`-tick) failed-
  signature cooldown, verifies the module-lattice digital signature algorithm
  (ML-DSA-87) signature over the canonical 2,683-byte mission preimage
  (`diosix-mission-mldsa87-v2:`, including `quorum_required`, `quorum_total`,
  and `standby_replicas`), enforces monotonic anti-rollback version numbers,
  rejects anti-ransomware threshold violations (zero-replica step-downs or
  unratified volume encryption/wipe flags), snapshots each eligible child's
  conserved RAM stake into immutable `sealed_stake_pages`, and—when amending an
  existing sealed Mission—requires both a valid signature and eligible
  physical-RAM stake supermajority approval. When `a1` is `0`, root, steward,
  and voting-stake callers receive the full active Mission state, live
  quorum/standby counts, and vote tally (reading an optional proposal SHA-384
  hash from `a0->charter_hash` or falling back to the last voted proposal or
  active charter hash if zeroed). Non-jailed, non-steward, non-voting leaf VMs
  receive only a read-only public cryptographic anchor (`charter_hash`,
  `principal_pubkey`, `version`, `is_sealed`, and `has_pubkey`) with all
  governance, vote tally, and quorum fields zeroed, whereas `SEAL_CHARTER`
  still denies non-steward children and `.jail`-contained VMs are denied both.
  Returns `SBI_SUCCESS` or `SBI_ERR_DENIED` on policy, containment, or
  signature rejection.
* `VOTE_MISSION`: Records a VM's approval or rejection against a candidate
  `MissionVoteArgs` proposal (`88` bytes at GPA `a0`). Only stake-holding child
  VMs (`has_parent == 1` and `RUN_FLAG_DELEGATE_STAKE`) with
  `guest_id <= proposal_cutoff_guest_id` can vote (calls without stake return
  `SBI_ERR_DENIED`), weighted by retained committed physical RAM pages
  (`committed_ram_pages -| stake_delegated_pages`) frozen into
  `sealed_stake_pages` at seal time so post-seal quota edits cannot inflate
  quorum weight. RAM assigned to non-stake leaf or workload children remains in
  their parent's voting weight so plain workloads cannot dilute or hijack
  quorum. Updates running stake totals in the descriptor and returns
  `SBI_SUCCESS`.

#### Device passthrough hypercalls
Only callers holding physical hardware trust and unrevoked
`can_delegate_passthrough` (`DROP_TRUST` revokes both permanently) may invoke
`MAP_CHILD_MMIO` or `DELEGATE_CHILD_IRQ` on direct `riscv64` H-paging child VMs
(other callers receive `SBI_ERR_DENIED`). Because full per-stream-ID RISC-V
IOMMU DMA translation is not yet enabled (`hostHasHardwareIommu()` fails closed
to `false` today), M-mode mutually excludes `DMA_TRUSTED` creation and host
MMIO passthrough alongside confidential, steward, or standby VMs and sealed
charters or missions. M-mode automatically unmaps delegated MMIO and releases
delegated IRQs when a child VM exits or is terminated.
* `MAP_CHILD_MMIO` (`FID 33`): Reads a 40-byte `MapChildMmioArgs` descriptor at
  GPA `a0` and executes one of two modes based on `flags`:
  * `MMIO_PASS_QUERY_RAM` (`1 << 2`): Writes the child's base GPA (`child_gpa`),
    allocated RAM size (`size`), and HPA (`host_pa`, populated only when the
    child holds `RUN_FLAG_DMA_TRUSTED` and committed RAM) back into the
    descriptor.
  * Device MMIO mapping: Maps `[host_pa, host_pa + size)` (page-aligned,
    maximum 256 MiB) at `child_gpa` inside the child's stage-2 page table. When
    no hardware IOMMU is active (`!hostHasHardwareIommu()`), M-mode enforces
    `isDmaPassthroughPermitted` and `RUN_FLAG_DMA_TRUSTED` on the child for
    both writable and `MMIO_PASS_READ_ONLY` (`1 << 0`) mappings to guard
    against clear-on-read register side effects, waiving only the per-call
    `MMIO_PASS_DMA_TRUSTED` (`1 << 1`) bit when `MMIO_PASS_READ_ONLY` is set.
    M-mode enforces a flattened device tree (FDT)-derived assignable peripheral
    allowlist paired with a strict denylist blocking hypervisor code or data,
    system RAM, root VM RAM, physical core local interruptor (CLINT), PLIC,
    advanced interrupt architecture (AIA) controllers (`aplic`/`imsic`),
    universal asynchronous receiver-transmitter (UART), test/poweroff finisher,
    `syscon`, `reboot`, `poweroff`, `watchdog`/`wdt`, trusted platform module
    (TPM) 2.0 TIS (`0xfed40000`), RISC-V IOMMU and input-output physical memory
    protection (IOPMP) registers, or virtual child bus windows, and enforces
    exclusive ownership across guests for writable regions.
* `DELEGATE_CHILD_IRQ` (`FID 34`): Reads a 24-byte `DelegateChildIrqArgs`
  descriptor at GPA `a0` (physical PLIC source `1..1023`, virtual PLIC source
  `16..127` with `0` defaulting to `phys_irq`).
  * Without `IRQ_PASS_RELEASE` (`1 << 0`), reserves `phys_irq` exclusively,
    masks it across asymmetric FDT-discovered root S-mode PLIC contexts,
    enables it in M-mode, and routes claimed M-mode interrupts to the child's
    virtual PLIC via `HVIP.VSEIP`, completing physical PLIC end-of-interrupt
    (EOI) when the child writes EOI to its virtual PLIC. Returns the assigned
    virtual IRQ in `a1`.
  * With `IRQ_PASS_RELEASE` (`1 << 0`), disables M-mode routing and releases the
    delegation entry.

#### Subtree containment
`CONTAINMENT` (`FID 35`) enforces bidirectional subtree containment and exposes
per-child L2 flow counters:
* `a0`: Points to a 32-byte `ContainmentArgs` (`struct containment_args`) buffer
  for ops `0`–`1`, or a 48-byte `FlowStatsArgs` (`struct flow_stats_args`)
  buffer for op `2`.
* `a1`: Selects `ContainmentOp` (`0 = query`, `1 = set_mode`,
  `2 = query_flow`). Op `2` returns atomic TX/RX packet and byte totals,
  unauthorized lateral-probe counts, distinct sibling-CID count, spoof drops,
  and upward SYN probe totals for `target_cid`.
* Containment modes (`normal = 0`, `restricted = 1`, `jail = 2`) propagate down
  subtrees by ancestor maximum (`effective_mode`). Under `restricted` or `jail`,
  M-mode blocks child creation (`RUN`), child startup/mapping/passthrough
  (`START`, `MAP_CHILD_MEM`, `MAP_CHILD_MMIO`, `DELEGATE_CHILD_IRQ`),
  checkpoints (`SNAPSHOT`), and governance writes (`SEAL_CHARTER`,
  `SEAL_MISSION`); under `jail`, M-mode also drops all L2 and virtual socket
  traffic, blocks `VOTE_MISSION` and `WHISPER_SEND`/`WHISPER_RECV`, and
  excludes the VM from standby root failover. Calling on `CID 1` permits
  monotonic self-escalation, and modifying a sealed steward or standby root VM
  (`>= 2`) requires steward quorum ratification (`root_contain_steward`).

#### Live VM checkpoints
`SNAPSHOT` (`FID 36`) pauses, resumes, saves, or restores architectural CPU and
virtual device state for a direct `riscv64` child VM (`<= 8` vCPUs, taking a
GPA pointer to `struct snapshot_args` in `a0`):
* `op = 0` (`pause`): Quiesces all child vCPUs (`child.stop()`).
* `op = 1` (`save_arch`): Pauses the child and writes a 15,360-byte
  `SnapshotArchState` buffer (`vcpus`, VirtIO-net/blk/vsock rings, UART, CLINT,
  and PLIC contexts) to `data_ptr`.
* `op = 2` (`resume_guest`): Re-queues stopped child vCPUs with non-zero `mepc`.
* `op = 3` (`restore_arch`): Validates magic, version, and vCPU count, restores
  vCPU registers and virtual devices while clamping `mstatus.MPP` and `hgatp` to
  non-privileged guest execution inside the target Stage-2 space, flushes the
  TLB, and resumes runnable vCPUs.
* M-mode denies `SNAPSHOT` (`SBI_ERR_DENIED`) when the caller is under
  `.restricted` or `.jail`, or unconditionally for confidential, DMA-trusted,
  steward, and standby-root children. On `.jail`-contained children, M-mode
  allows forensic `pause` (`0`) and `save_arch` (`1`) while denying
  `resume_guest` (`2`) and `restore_arch` (`3`).

#### Entropy and direct child enumeration
* `GET_ENTROPY` (`FID 37`): Writes `a1` (`1..256`, `MAX_ENTROPY_BYTES`) fresh
  cryptographic bytes to destination GPA `a0` from M-mode's CNSA 2.0 SHA-384
  ratcheting DRBG. M-mode seeds the pool strictly from hardware RISC-V `Zkr`
  `seed` control and status register (CSR) samples and/or the host FDT
  `/chosen/rng-seed` (scrubbed after ingestion) and never synthesizes entropy
  from `rdtime` or predictable counters. Returns `SBI_SUCCESS` and the byte
  count in `a1`, `SBI_ERR_INVALID_PARAM` if `a1` is `0` or `> 256`,
  `SBI_ERR_INVALID_ADDRESS` on an unmapped GPA, or `SBI_ERR_FAILED` if no
  hardware entropy source has seeded the pool.
* `LIST_CHILDREN` (`FID 38`): Reads a 32-byte `ListChildrenArgs` descriptor at
  GPA `a0` and writes up to `min(max_entries, 64)` (`MAX_LIST_CHILDREN_BATCH`)
  48-byte `ChildSummary` records starting at `start_index` into `entries_ptr`,
  updating `returned_count` and `total_count`. Used by promoted standby root
  VMs and non-jailed parents to enumerate active direct children authoritatively
  from M-mode. Returns `SBI_ERR_DENIED` if the caller is `.jail`-contained, or
  `SBI_ERR_INVALID_ADDRESS` on an unmapped descriptor or output buffer.
* `CTRL_SEND` (`FID 39`): Reads `a1` bytes (`1..1536`) from GPA `a0` and
  delivers them to direct edge `a2` (`0` = parent, `>= 2` = direct child) with
  an unspoofable M-mode-stamped `src_cid`. Enforces per-sender fairness (`2`
  slots per sender across `16` queue entries) and denies confidential, trusted,
  Steward, standby root, network-isolated, and `.jail`-contained edges.
* `CTRL_RECV` (`FID 40`): Dequeues one message matching `filter_cid` (`a2`,
  `0` = any) into guest buffer `(a0, a1)` (clamped to `1536` bytes), returning
  the copied length (`0` if empty). Returns `SBI_ERR_DENIED` silently when the
  caller is `.jail`-contained.

---

## Data structure layouts

Structures crossing the 64-bit RISC-V hypercall boundary use standard C
alignment and explicit fixed-width integer types (`uint64_t`, `uint32_t`,
`uint16_t`, `uint8_t`).

### `GuestInfo`
```c
struct guest_info {
    uint64_t guest_id;            /* Context ID (1 for caller, or child CID) */
    uint64_t parent_id;           /* 0 for caller parent, or NO_PARENT_CID */
    uint8_t  is_trusted;          /* 1 if trusted for MMIO, 0 otherwise */
    uint8_t  has_parent;          /* 1 if parent VM exists, 0 for M-mode */
    uint8_t  target_arch;         /* 0=rv64, 1=rv32 (2..3 reserved) */
    uint8_t  _pad0;               /* Explicit alignment padding */
    uint32_t assigned_cid;        /* Self CID handle (1) or child CID */
    uint32_t cpu_khz_ticks;       /* Active vCPU runtime in 1,000-tick units */
    uint32_t _pad1;               /* Explicit alignment padding */
    uint64_t vcpus;               /* VM's own logical vCPUs */
    uint64_t self_ram_pages;      /* VM's own logical 4 KB RAM pages */
    uint64_t used_vcpus;          /* Total subtree vCPUs consumed */
    uint64_t max_vcpus;           /* Maximum vCPUs quota ceiling */
    uint64_t used_ram_pages;      /* Total subtree 4 KB RAM pages faulted in */
    uint64_t max_ram_pages;       /* Physical 4 KB RAM page quota pool */
    uint64_t child_count;         /* Direct child count (0 for child queries) */
    uint32_t pcpu_quota_pct;      /* Granted physical CPU time % (1..100) */
    uint32_t delegated_pcpu_pct;  /* Total pCPU % delegated to children */
    uint64_t delegated_ram_pages; /* Total 4 KB RAM pages granted to children */
    uint32_t runqueue_wait_khz_ticks; /* Runqueue wait in 1,000-tick units */
    uint32_t throttled_windows;   /* Rolling windows throttled by pCPU quota */
    uint64_t stage2_faults;       /* Stage-2 page faults handled in M-mode */
    uint64_t mmio_traps;          /* Emulated Stage-2 MMIO traps in M-mode */
};
```

### `HypervisorInfo`
```c
struct hypervisor_info {
    uint16_t abi_version_major;   /* e.g., 0 */
    uint16_t abi_version_minor;   /* e.g., 2 */
    uint16_t abi_version_patch;   /* e.g., 0 */
    uint16_t version_major;       /* Diosix release major (e.g., 26) */
    uint16_t version_minor;       /* Release minor (odd=beta, even=stable) */
    uint16_t version_patch;       /* Diosix release patch (e.g., 0, 1) */
    uint32_t _reserved1;
    char     build_commit[16];    /* Null-terminated Git commit revision */
    uint64_t features;            /* Feature capability bitmask */
    uint32_t host_physical_cores; /* Number of physical host harts */
    uint32_t host_timer_freq_hz;  /* Hardware timer frequency in Hz */
    uint64_t host_total_ram_kb;   /* Total physical host RAM in KB */
    uint64_t host_free_ram_kb;    /* Available physical host RAM in KB */
    uint64_t hv_reserved_bytes;   /* Reserved M-mode hypervisor footprint */
    uint64_t hv_heap_free_bytes;  /* Available M-mode hypervisor heap */
    char     host_cpu_isa[32];    /* Null-terminated host ISA string */
    char     build_desc[192];     /* Null-terminated full build description */
};
```

### Capability feature flags
* `HypervisorFeature.HARDWARE_VIRT` / `DIOSIX_FEAT_HARDWARE_VIRT` (`1 << 0`):
  Hardware RISC-V H-extension active.
* `HypervisorFeature.STAGE2_PAGING` / `DIOSIX_FEAT_STAGE2_PAGING` (`1 << 1`):
  Nested stage-2 Sv39x4 paging active.
* `HypervisorFeature.DYNAREC` / `DIOSIX_FEAT_DYNAREC` (`1 << 2`): Just-in-time
  (JIT) dynamic recompilation available.
* `HypervisorFeature.VIRTIO_VSOCK` / `DIOSIX_FEAT_VIRTIO_VSOCK` (`1 << 3`):
  In-hypervisor VirtIO-vsock active.
* `HypervisorFeature.IOMMU` / `DIOSIX_FEAT_IOMMU` (`1 << 4`): Hardware stage-2
  DMA and IOMMU protection active (currently clear because
  `hostHasHardwareIommu()` fails closed until per-stream-ID DMA translation is
  wired).
* `HypervisorFeature.RELEASE_STABLE` / `DIOSIX_FEAT_RELEASE_STABLE` (`1 << 5`):
  Stable channel build (`version_minor % 2 == 0`); clear on beta builds.
* `HypervisorFeature.CHARTER_SEALED` / `DIOSIX_FEAT_CHARTER_SEALED` (`1 << 6`):
  Charter hash sealed in M-mode (hidden from non-stake leaf children).

### Lifecycle, memory, manifest, and governance structures
```c
struct run_args {
    uint64_t child_id;    /* Target child CID (0 = new child, >= 2 = reload) */
    uint64_t elf_ptr;     /* GPA pointer to ELF binary buffer */
    uint64_t elf_size;    /* Size of ELF binary in bytes */
    uint64_t dtb_ptr;     /* GPA pointer to DTB buffer (or 0) */
    uint64_t dtb_size;    /* Size of DTB in bytes */
    uint64_t target_arch; /* Target architecture enum */
    uint64_t flags;       /* RunFlags bitmask (TRUSTED, STEWARD, etc.) */
};

struct terminate_args {
    uint64_t target_id; /* Target CID (1 for self, >= 2 for child) */
    uint64_t exit_code; /* Exit status code */
};

struct diosix_event {
    uint64_t cid;        /* Source child CID */
    uint32_t event_type; /* 0..4 lifecycle/oom, 5=child_security_trap */
    uint32_t exit_code;  /* Exit code, pressure pages, or trap code */
    uint64_t _reserved;  /* Trap GPA / diagnostic value when event_type==5 */
};

struct wait_event_args {
    uint64_t            target_cid; /* 0=any, >=2=CID (must be < 4098) */
    uint64_t            flags;      /* Bit 0: NOHANG; 0x40000000: traps */
    struct diosix_event event;      /* Populated event output */
};

struct quota_args {
    uint64_t target_cid;        /* 1 for self, >= 2 for child */
    uint64_t max_ram_pages;     /* Physical RAM quota in 4 KB pages */
    uint64_t max_vcpus;         /* Logical vCPU count (0 = unchanged) */
    uint64_t max_child_depth;   /* Max depth (0=keep, UINT64_MAX=lock to 0) */
    uint64_t max_descendants;   /* Max kids (0=keep, UINT64_MAX=lock to 0) */
    uint64_t pcpu_quota_pct;    /* CPU % (1..90 child, 1..100 self, 0=keep) */
    uint64_t logical_ram_pages; /* Logical DTB RAM in 4 KB pages (0 = quota) */
};

struct manifest_args {
    uint64_t target_cid; /* 1 for self, >= 2 for child */
    uint64_t data_ptr;   /* GPA pointer to manifest UTF-8 buffer */
    uint64_t max_len;    /* Buffer capacity or string length (<= 64 KiB) */
    uint64_t actual_len; /* Output: staged manifest length in bytes */
};

struct map_child_mem_args {
    uint64_t child_id;   /* Target child CID (>= 2) */
    uint64_t child_gpa;  /* Base GPA in child address space */
    uint64_t parent_gpa; /* Destination GPA in parent address space */
    uint64_t size;       /* Mapping size in bytes (page-aligned) */
    uint64_t flags;      /* Mapping permission flags */
};

struct unmap_child_mem_args {
    uint64_t parent_gpa; /* Parent GPA base address to unmap */
    uint64_t size;       /* Unmapping size in bytes (page-aligned) */
};

struct start_args {
    uint64_t child_id;    /* Target child CID (>= 2) */
    uint64_t entry_point; /* Initial entry point GPA */
    uint64_t dtb_ptr;     /* Initial DTB GPA */
};

struct charter_args {
    uint8_t  charter_hash[48];    /* SHA-384 digest of charter.toml */
    uint16_t quorum_required;     /* M required steward votes */
    uint16_t quorum_total;        /* N total steward nodes */
    uint16_t standby_replicas;    /* Standby root VM count */
    uint8_t  is_sealed;           /* Output: 1 if sealed in M-mode, else 0 */
    uint8_t  _reserved;
    uint64_t ratified_mask;       /* Output: bitmask of steward votes */
    uint64_t approved_target_cid; /* Output: target CID of latest vote */
    uint64_t failover_epoch;      /* Output: standby root failover epoch */
};

struct mission_args {
    uint8_t  charter_hash[48];       /* SHA-384 digest of canonical mission */
    uint8_t  principal_pubkey[2592]; /* ML-DSA-87 public key of principal */
    uint8_t  signature[4627];        /* ML-DSA-87 sig over 2683B preimage */
    uint8_t  _sig_pad;               /* Explicit alignment padding */
    uint32_t version;                /* Monotonic anti-rollback sequence */
    uint32_t min_total_replicas;     /* Constitutional minimum total replicas */
    uint32_t flags;                  /* PROTECT_REPLICAS|FORBID_UNRATIFIED.. */
    uint8_t  stake_quorum_pct;       /* Supermajority percentage (default 67) */
    uint8_t  max_stepdown_pct;       /* Max replica drop percentage per step */
    uint8_t  is_sealed;              /* Output: 1 if sealed in M-mode */
    uint8_t  has_pubkey;             /* Output: 1 if principal key pinned */
    uint8_t  quorum_required;        /* Custom steward quorum M (0=default) */
    uint8_t  quorum_total;           /* Custom steward quorum N (0=default) */
    uint8_t  standby_replicas;       /* Custom standby root replicas */
    uint8_t  _pad0;                  /* Explicit alignment padding */
    uint64_t eligible_stake_pages;   /* Snapshot of eligible RAM stake pages */
    uint64_t approved_stake_pages;   /* Accumulated approval stake pages */
    uint64_t rejected_stake_pages;   /* Accumulated rejection stake pages */
    uint32_t voter_count;            /* Count of distinct VMs that voted */
    uint32_t _reserved;
};

struct mission_vote_args {
    uint8_t  proposal_hash[48];    /* SHA-384 of candidate charter proposal */
    uint8_t  decision;             /* 1 = approve, 2 = reject */
    uint8_t  _reserved[7];
    uint64_t caller_stake_pages;   /* Output: voter's conserved RAM pages */
    uint64_t eligible_stake_pages; /* Output: proposal cutoff eligible stake */
    uint64_t approved_stake_pages; /* Output: cumulative approval stake */
    uint64_t rejected_stake_pages; /* Output: cumulative rejection stake */
};

struct console_args {
    uint64_t target_cid; /* 1 for self, >= 2 for direct child */
    uint64_t data_ptr;   /* GPA pointer to console I/O buffer */
    uint64_t max_len;    /* Bytes to write or buffer capacity (<= 4096) */
    uint64_t actual_len; /* Output: bytes actually read or written */
};

struct net_policy_args {
    uint64_t target_cid;   /* Target child CID (>= 2) */
    uint64_t flags;        /* Bit 0: NetPolicyFlags.ISOLATED */
    uint64_t upstream_cid; /* Sibling router CID (>= 2) or 0 for parent */
};

struct gpu_scanout_args {
    uint64_t target_cid;        /* Target child CID (>= 2) */
    uint64_t pixels_ptr;        /* User VA (ioctl) or GPA page-list (SBI) */
    uint32_t page_count;        /* Pinned 4 KB page count (<= 4096) */
    uint32_t first_page_offset; /* Byte offset into first pinned page */
    uint32_t max_pixels;        /* Destination buffer capacity in pixels */
    uint32_t width;             /* In (SET_SIZE) / Out: scanout width (px) */
    uint32_t height;            /* In (SET_SIZE) / Out: scanout height (px) */
    uint32_t flags;             /* In: bit 2 = SET_SIZE; Out: 0=ACTIVE, 1=UPD */
    uint64_t frame_seq;         /* In/Out: monotonic scanout sequence number */
};

struct gpu_map_scanout_args {
    uint64_t target_cid;        /* Target child CID (>= 2), or 0 for UNMAP */
    uint64_t cursor_pixels_ptr; /* Optional 64x64 ARGB cursor buffer (16 KB) */
    uint32_t slot_offset_bytes; /* Mapped offset inside scanout aperture */
    uint32_t mapped_bytes;      /* Mapped scanout backing byte length */
    uint32_t width;             /* Scanout width in pixels (in/out) */
    uint32_t height;            /* Scanout height in pixels (in/out) */
    uint32_t stride_pixels;     /* Scanout pitch in pixels */
    uint32_t format;            /* Pixel format (VirtIO-GPU XRGB8888) */
    uint32_t dirty_x;           /* Queued damage box left coordinate */
    uint32_t dirty_y;           /* Queued damage box top coordinate */
    uint32_t dirty_w;           /* Queued damage box width in pixels */
    uint32_t dirty_h;           /* Queued damage box height in pixels */
    int32_t  cursor_x;          /* Hardware cursor X position */
    int32_t  cursor_y;          /* Hardware cursor Y position */
    uint32_t cursor_hot_x;      /* Hardware cursor hotspot X */
    uint32_t cursor_hot_y;      /* Hardware cursor hotspot Y */
    uint32_t cursor_w;          /* Hardware cursor width (up to 64 px) */
    uint32_t cursor_h;          /* Hardware cursor height (up to 64 px) */
    uint32_t flags;             /* In: SET_SIZE/UNMAP; Out: ZC/ACTIVE/CUR */
    uint32_t _reserved;
    uint64_t frame_seq;         /* In/Out: scanout frame sequence number */
    uint64_t cursor_seq;        /* In/Out: cursor sprite sequence number */
};

struct input_event_item {
    uint16_t type;  /* Linux evdev type (EV_SYN, EV_KEY, EV_REL, EV_ABS) */
    uint16_t code;  /* Linux evdev key, button, or axis code */
    uint32_t value; /* Event value (0/1/2, wheel delta, or 0..32767) */
};

struct input_event_args {
    uint64_t                target_cid; /* Target child CID (>= 2) */
    uint32_t                count;      /* Number of events (1..32) */
    uint32_t                _reserved;
    struct input_event_item events[32]; /* Batched evdev events */
};

struct map_child_mmio_args {
    uint64_t child_id;  /* Target direct child CID (>= 2) */
    uint64_t host_pa;   /* Host physical MMIO address or out HPA */
    uint64_t child_gpa; /* Target child GPA or out RAM base GPA */
    uint64_t size;      /* Region bytes (<= 256 MiB) or out RAM bytes */
    uint64_t flags;     /* MmioPassFlags bitmask */
};

struct delegate_child_irq_args {
    uint64_t child_id; /* Target direct child CID (>= 2) */
    uint32_t phys_irq; /* Physical PLIC IRQ source (1..1023) */
    uint32_t virt_irq; /* Virtual PLIC IRQ (16..127, 0 = match phys) */
    uint64_t flags;    /* IrqPassFlags (bit 0 = RELEASE) */
};

struct containment_args {
    uint64_t target_cid;           /* 1 for self, >= 2 for direct child */
    uint8_t  mode;                 /* Own ContainmentMode (0..2) */
    uint8_t  effective_mode;       /* Output: ancestor-max mode (0..2) */
    uint16_t security_traps;       /* Output: saturated M-mode trap count */
    uint32_t flags;                /* Bit 0: inherited; 1..6: auto/traps */
    uint64_t containment_epoch;    /* Output: monotonic global epoch */
    uint64_t root_heartbeat_ticks; /* Output: monotonic root M-mode ticks */
};

struct flow_stats_args {
    uint64_t target_cid;           /* 1 for self, >= 2 for direct child */
    uint64_t tx_packets;           /* Transmitted L2 frames */
    uint64_t tx_bytes;             /* Transmitted L2 frame bytes */
    uint64_t rx_packets;           /* Received L2 frames */
    uint64_t rx_bytes;             /* Received L2 frame bytes */
    uint16_t lateral_probes;       /* Denied sibling-to-sibling L2 probes */
    uint16_t spoof_drops;          /* Dropped source MAC/IP/ARP/VLAN spoofs */
    uint16_t distinct_peers;       /* Saturated bitmask count of peers */
    uint16_t upward_syn_probes;    /* Upward SYN probes to root SSH/Swarm */
};

struct snapshot_args {
    uint64_t target_cid; /* Direct child CID (>= 2) */
    uint64_t op;         /* 0=pause, 1=save_arch, 2=resume, 3=restore_arch */
    uint64_t data_ptr;   /* User VA (ioctl) or GPA (SBI) to arch buffer */
    uint64_t data_len;   /* Must equal sizeof(SnapshotArchState) = 15,360 */
};

struct entropy_args {
    uint64_t data_ptr;   /* User VA (ioctl) for destination entropy buffer */
    uint64_t len;        /* Requested bytes (1..256) */
    uint64_t actual_len; /* Output: bytes written by M-mode DRBG */
};

struct child_summary {
    uint64_t cid;              /* Direct child relative CID (>= 2) */
    uint64_t vcpus;            /* Configured virtual CPUs */
    uint64_t ram_pages;        /* Effective 4 KB RAM pages */
    uint64_t upstream_cid;     /* Sibling router CID (>= 2) or 0 */
    uint32_t pcpu_quota_pct;   /* Granted physical CPU percentage */
    uint32_t flags;            /* ChildSummaryFlags bitmask */
    uint32_t assigned_ipv4;    /* Assigned network-order IPv4 address */
    uint8_t  target_arch;      /* TargetArch enum (0=rv64, 1=rv32) */
    uint8_t  containment_mode; /* Own ContainmentMode (0..2) */
    uint8_t  _reserved[2];
};

struct list_children_args {
    uint64_t entries_ptr;    /* User VA (ioctl) or GPA (SBI) summary array */
    uint32_t max_entries;    /* Capacity in entries (clamped to 64) */
    uint32_t start_index;    /* Zero-based pagination cursor */
    uint32_t returned_count; /* Output: entries written in this call */
    uint32_t total_count;    /* Output: total active direct children */
    uint64_t _reserved;
};
```

The reserved GUI scanout and input structures (`GpuScanoutArgs`,
`GpuMapScanoutArgs`, `InputEventItem`, and `InputEventArgs`) alongside
`SCANOUT_MAP_GPA_BASE` (`0x2_1000_0000`) remain defined in
`hypervisor/interface/sbi.zig` for `gui`-branch ABI compatibility while FIDs
`28` through `30` return `SBI_ERR_NOT_SUPPORTED` on headless mainline builds.

`MissionArgs.flags` (`MissionFlags` / `DIOSIX_MISSION_FLAG_*`) defines four
bits: `PROTECT_REPLICAS` (`1 << 0`), `FORBID_UNRATIFIED_ENCRYPT` (`1 << 1`),
`DESTRUCTIVE_ENCRYPT` (`1 << 2`), and `DESTRUCTIVE_WIPE` (`1 << 3`).

`ContainmentArgs.flags` (`ContainmentFlags` / `DIOSIX_CONTAINMENT_FLAG_*`)
defines bits `0..6`: `SUBTREE_INHERITED` (`1 << 0`), `AUTO_JAILED_ON_TRAP`
(`1 << 1`), `TRAP_SBI_VIOLATION` (`1 << 2`), `TRAP_STAGE2_GUARD` (`1 << 3`),
`TRAP_L2_SPOOF` (`1 << 4`), `TRAP_UPWARD_PROBE` (`1 << 5`), and
`TRAP_LATERAL_SCAN` (`1 << 6`, C macro `DIOSIX_CONTAINMENT_FLAG_TRAP_LATERAL`).

`ChildSummary.flags` (`ChildSummaryFlags`) defines bits `0..6`: `TRUSTED`
(`1 << 0`), `STEWARD` (`1 << 1`), `STANDBY_ROOT` (`1 << 2`), `CONFIDENTIAL`
(`1 << 3`), `NET_ISOLATED` (`1 << 4`), `NET_ROUTER` (`1 << 5`), and
`DMA_TRUSTED` (`1 << 6`).

---

## Linux kernel driver interface

Inside Linux guest VMs, the built-in Diosix kernel driver registers the
`diosix0` virtual Ethernet network interface controller (NIC) and the
`/dev/diosix` character device (requiring `CAP_SYS_ADMIN` on `open`, `ioctl`,
and `mmap`), mapping userspace input/output control (`ioctl`) calls onto SBI
hypercalls:

| ioctl name | Value | Description |
| :--- | :--- | :--- |
| `IOCTL_DROP_TRUST` | `0x1002` | Drops hardware trust |
| `IOCTL_RUN` | `0x1003` | Loads ELF and boots child VM |
| `IOCTL_GET_INFO` | `0x1004` | Queries current or child VM info |
| `IOCTL_SET_QUOTA` | `0x1005` | Updates resource quotas |
| `IOCTL_TERMINATE` | `0x1006` | Terminates self or child VM |
| `IOCTL_YIELD` | `0x1007` | Yields remaining vCPU time slice |
| `IOCTL_WAIT_EVENT` | `0x1008` | Polls or waits for VM lifecycle events |
| `IOCTL_GET_HV_INFO` | `0x100b` | Queries hypervisor and host info |
| `IOCTL_GET_MANIFEST` | `0x100c` | Reads staged manifest from M-mode |
| `IOCTL_SET_MANIFEST` | `0x100d` | Stages capability manifest for a VM |
| `IOCTL_MAP_CHILD_MEM` | `0x100e` | Maps child VM memory into parent GPA space |
| `IOCTL_UNMAP_CHILD_MEM` | `0x100f` | Unmaps foreign child memory region |
| `IOCTL_START` | `0x1010` | Starts child VM at given entry and DTB |
| `IOCTL_SEAL_CHARTER` | `0x1011` | Seals charter hash in M-mode |
| `IOCTL_GET_CHARTER` | `0x1012` | Queries sealed charter status from M-mode |
| `IOCTL_RATIFY_CHARTER` | `0x1013` | Casts steward ratification vote in M-mode |
| `IOCTL_RESET_STEWARD` | `0x1014` | Resets steward VM to initial entry after quorum |
| `IOCTL_REQUEST_ROOT_FAILOVER` | `0x1015` | Promotes standby root VM on failover |
| `IOCTL_CONSOLE_WRITE` | `0x1016` | Writes input bytes to child console RX ring |
| `IOCTL_CONSOLE_READ` | `0x1017` | Reads output bytes from VM console TX ring |
| `IOCTL_SET_NET_POLICY` | `0x1018` | Updates child VM M-mode L2 network policy |
| `IOCTL_WHISPER_SEND` | `0x1019` | Sends steward whisper frame (up to 1,536 bytes) |
| `IOCTL_WHISPER_RECV` | `0x101a` | Reads steward whisper frame (up to 1,536 bytes) |
| `IOCTL_SEAL_MISSION` | `0x101e` | Verifies ML-DSA-87 signature, anti-ransomware guards, and seals Mission (`SEAL_MISSION`) |
| `IOCTL_GET_MISSION` | `0x101f` | Reads active M-mode Mission state and stake tally (`SEAL_MISSION`) |
| `IOCTL_VOTE_MISSION` | `0x1020` | Casts caller VM's conserved RAM quota-stake vote (`VOTE_MISSION`) |
| `IOCTL_MAP_CHILD_MMIO` | `0x1021` | Maps scoped host MMIO or queries child identity RAM (`MAP_CHILD_MMIO`) |
| `IOCTL_DELEGATE_CHILD_IRQ` | `0x1022` | Delegates or releases a physical PLIC IRQ to a child (`DELEGATE_CHILD_IRQ`) |
| `IOCTL_GET_CONTAINMENT` | `0x1023` | Queries `ContainmentArgs` state and root heartbeat (`CONTAINMENT` op `0`) |
| `IOCTL_SET_CONTAINMENT` | `0x1024` | Updates containment mode (`normal`, `restricted`, `jail`) (`CONTAINMENT` op `1`) |
| `IOCTL_SNAPSHOT` | `0x1025` | Pauses, resumes, saves, or restores child vCPU and device state (`SNAPSHOT`) |
| `IOCTL_GET_FLOW_STATS` | `0x1026` | Reads per-child TX/RX and lateral-probe flow counters (`CONTAINMENT` op `2`) |
| `IOCTL_CTRL_SEND` | `0x1027` | Sends typed control RPC payload via `struct console_args` (max 1,536 bytes; `CTRL_SEND`) |
| `IOCTL_CTRL_RECV` | `0x1028` | Receives typed control RPC payload via `struct console_args` (max 1,536 bytes; `CTRL_RECV`) |
| `IOCTL_GET_ENTROPY` | `0x1029` | Reads 1..256 fresh DRBG bytes via `struct entropy_args` (`24` bytes; `GET_ENTROPY`, `FID 37`) |
| `IOCTL_LIST_CHILDREN` | `0x102a` | Enumerates up to 64 direct children via `struct list_children_args` (`32` bytes) and `struct child_summary` (`48` bytes; `LIST_CHILDREN`, `FID 38`) |

At the ioctl layer, `list_children_args.entries_ptr` (and
`entropy_args.data_ptr`) is a user virtual address; the Linux driver allocates
a temporary kernel bounce buffer, passes the kernel buffer's GPA to M-mode SBI,
copies results back to userspace, and zeroes the kernel buffer before freeing
it. `NET_POLL` (`FID 18`) remains a kernel-only M-mode SBI helper with no
`/dev/diosix` ioctl (`diosix0` drains frames directly via `NET_RECV`). Legacy
desktop scanout and input ioctls (`0x101b`–`0x101d`) remain reserved and return
`-ENOTTY` on mainline Linux guest kernels.

---

## Userland C and Zig library (libdiosix)

The `libdiosix` library wraps `/dev/diosix` ioctls behind a standalone C99
header ([`diosix.h`](../tools/libdiosix/include/diosix.h)), static and shared
libraries (`libdiosix.a` and `libdiosix.so`), a `pkg-config` manifest
(`diosix.pc`), and a reusable Zig module (`DiosixClient`).

### Thread safety and handle lifecycle
`libdiosix` uses generation-tagged opaque handles (`diosix_ctx_t *`) backed by
a fixed 64-slot pool with packed atomic state (`CTX_FREE`, `CTX_INIT`,
`CTX_READY`, `CTX_CLOSING`), in-flight borrow counters, and 16-bit slot
generations:

* Concurrent calls sharing a live `diosix_ctx_t *` borrow the slot atomically
  and are safe across threads.
* `diosix_close()` transitions the slot to `CTX_CLOSING`, waits for all
  in-flight borrows on that handle to release, closes the underlying file
  descriptor, and increments the slot generation before returning the slot to
  `CTX_FREE`.
* Double-close, stale handles from prior generations, or invalid pointers
  fail cleanly with `DIOSIX_ERR_INVALID_ARG` (or a no-op in `diosix_close()`)
  without use-after-free or ABA handle confusion.

Key C API functions:

| Category | Functions |
| :--- | :--- |
| Context lifecycle | `diosix_open()`, `diosix_open_path()`, `diosix_open_status()`, `diosix_close()`, `diosix_fd()`, `diosix_strerror()` |
| Telemetry and events | `diosix_get_hv_info()`, `diosix_get_guest_info()`, `diosix_wait_event()`, `diosix_yield()`, `diosix_drop_trust()`, `diosix_get_entropy()` |
| Child VM control | `diosix_run_guest()`, `diosix_start_guest()`, `diosix_terminate()`, `diosix_set_quota()`, `diosix_list_children()`, `diosix_get_manifest()`, `diosix_set_manifest()`, `diosix_console_read()`, `diosix_console_write()`, `diosix_ctrl_send()`, `diosix_ctrl_recv()`, `diosix_set_net_policy()`, `diosix_map_child_mem()`, `diosix_unmap_child_mem()`, `diosix_map_child_mmio()`, `diosix_query_child_ram()`, `diosix_delegate_child_irq()`, `diosix_get_flow_stats()`, `diosix_snapshot_op()` |
| Charter and missions | `diosix_seal_charter()`, `diosix_get_charter()`, `diosix_ratify_charter()`, `diosix_ratify_charter_op()`, `diosix_reset_steward()`, `diosix_request_root_failover()`, `diosix_seal_mission()`, `diosix_get_mission()`, `diosix_vote_mission()`, `diosix_whisper_send()`, `diosix_whisper_recv()`, `diosix_containment()` |

Key C constants and structs include `DIOSIX_MAX_CTRL_BYTES` (`1536`),
`DIOSIX_MAX_ENTROPY_BYTES` (`256`), `DIOSIX_MAX_LIST_CHILDREN_BATCH` (`64`),
`DIOSIX_SNAPSHOT_ARCH_BYTES` (`15360`), `DIOSIX_MAP_CHILD_READ`,
`DIOSIX_MAP_CHILD_WRITE`, `DIOSIX_MAP_CHILD_READ_ONLY_NO_ALLOC`,
`DIOSIX_RATIFY_OP_*` (`0` through `8`), `struct diosix_entropy_args`,
`struct diosix_child_summary`, and `struct diosix_list_children_args`. The Zig
module (`DiosixClient`) exposes matching `getEntropy()`, `listChildren()`,
`ctrlSend()`, `ctrlRecv()`, `ratifyCharterOp()`, and `MapChildMemFlags`
helpers.

See [`vm_info.c`](../tools/libdiosix/examples/vm_info.c) for a complete
example:

```c
diosix_ctx_t *ctx = diosix_open();
diosix_hv_info_t hv;
if (ctx && diosix_get_hv_info(ctx, &hv) == DIOSIX_OK) {
    printf("Cores: %u\n", hv.host_physical_cores);
}
diosix_close(ctx);
```

Compile userland programs inside `diosix-node.elf` with
`pkg-config --cflags --libs diosix`, or cross-compile against the SDK tarball
produced by `./scripts/build.sh sdk`.

---

## Emulated virtual MMIO bus

For native and dynamically recompiled VMs running without host hardware
passthrough, the hypervisor exposes a standard virtual MMIO bus (unused
VirtIO slots 1, 2, and 5–7 return `0` for `DEVICE_ID`):

| Base GPA | Size | IRQ | Device | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0x00101000` | `0x1000` | - | `GoldfishRtc` | Goldfish real-time clock (`google,goldfish-rtc`) |
| `0x02000000` | `0x10000` | - | `CLINT` | Core-local interruptor (`msip`, `mtimecmp`, `mtime`) |
| `0x0c000000` | `0x04000000` | - | `PLIC` | Platform-level interrupt controller (interrupts 1..127; delegatable IRQs 16..127) |
| `0x10000000` | `0x100` | - | `UART0` | Universal asynchronous receiver-transmitter (16550A, bidirectional RX/TX) |
| `0x10001000` | `0x1000` | `1` | `VirtioVsock` | VirtIO 1.1 socket device (`VIRTIO_ID_VSOCK = 19`) |
| `0x10002000` | `0x1000` | `2` | Reserved | Reserved slot (`VirtioGpu` on `gui` branch) |
| `0x10003000` | `0x1000` | `3` | Reserved | Reserved slot (`VirtioInput` on `gui` branch) |
| `0x10004000` | `0x1000` | `4` | `VirtioBlk` | VirtIO 1.1 volatile RAM-backed block device (`VIRTIO_ID_BLK = 2`; no host file writeback on stop) |
| `0x10005000` | `0x1000` | `5` | `VirtioNet` | VirtIO 1.1 Ethernet NIC (`VIRTIO_ID_NET = 1`) |

---

## Emulated guest CSRs and instructions

In addition to the virtual MMIO bus, M-mode traps and emulates selected RISC-V
CSRs and instructions for native guests:

| Extension or group | Emulated CSRs / instructions | Behavior |
| :--- | :--- | :--- |
| `Zkr` entropy | `CSR.SEED` (`0x015`) | Returns 16-bit entropy words from M-mode's SHA-384 DRBG; enforces the write-side-effect CSR encoding requirement (`csrrw`, `csrrwi`, or `csrrs`/`csrrc`/`csrrsi`/`csrrci` with non-zero `rs1`/`uimm`). |
| `Zawrs` | `wrs.nto`, `wrs.sto`, `pause` | Completes without reflecting illegal-instruction traps into the guest. |
| `Sstc` | `stimecmp` (`vstimecmp`) | Updates virtual timer comparator and arms physical/virtual timer interrupts. |
| Indirect and identity CSRs | `siselect`/`vsiselect`, `senvcfg`, `mhartid`, `mvendorid`, `marchid`, `mimpid`, `misa` | Emulates indirect selectors and sanitized `senvcfg` writes; allows read-only M-mode identity CSR reads while rejecting write encodings. |
