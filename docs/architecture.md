# Hypervisor architecture and design decisions

Diosix is a bare-metal type-1 hypervisor written in freestanding Zig for
multi-core 64-bit RISC-V systems. Instead of placing hardware drivers,
filesystems, or network protocol stacks inside machine mode (M-mode), Diosix
pairs a small M-mode hypervisor with a hierarchical tree of virtual machines
(VMs) headed by a privileged Linux root VM.

This document explains how the hypervisor works internally and why key design
choices were made. For a file-by-file map of every module, see the
[Feature support matrix](support-matrix.md); for exact hypercall numbers and
application binary interface (ABI) data structures, see
[Shared interface and ABI](interface.md).

---

## Core design philosophy and rationale

### Self-organizing, symmetric VM tree
Placing complex device drivers, storage parsers, and network stacks inside the
highest CPU privilege ring enlarges the trusted computing base (TCB)—the
privileged code where a single bug can compromise the whole machine.

Diosix restricts M-mode to four responsibilities:

* Partitioning physical RAM with a reference-counted buddy allocator and
  second-stage Sv39x4 page tables or physical memory protection (PMP).
* Scheduling virtual CPU (vCPU) cores across up to 4,096 physical harts using
  per-core and global red-black virtual-runtime trees that enforce proportional
  physical CPU share ceilings while remaining work-conserving when idle cycles
  exist.
* Trapping and emulating virtual peripherals for child guests, including
  VirtIO 1.1 block, network, and socket devices alongside the platform-level
  interrupt controller (PLIC), core-local interruptor (CLINT), Goldfish
  real-time clock (RTC), and 16550A universal asynchronous receiver-transmitter
  (UART).
* Dispatching supervisor binary interface (SBI) hypercalls, switching layer-2
  (L2) Ethernet and virtual socket (vsock) frames, and enforcing charter
  governance rules.

At boot, M-mode unpacks and starts the initial VM (the root VM) with hardware
passthrough and inheritable trust enabled, acting as its hypervisor parent. To
the hypervisor, every VM is structurally identical regardless of tree depth:
each inspects its device tree for available hardware and its manifest for its
role, and receives an explicit quota to use or share downward. To leave most
host RAM free for descendant subtrees on large systems, M-mode gives this first
VM one-quarter (25%) of host RAM—clamped between 128 MiB and 512 MiB—and 1 to
4 virtual CPUs, holding the remaining DRAM in the shared buddy pool.

### Hierarchical VM tree and relative CIDs
Rather than tracking guests in a flat list or special-casing a privileged
supervisor, Diosix organizes VMs into a symmetric, self-organizing tree where
every VM sees context ID (CID) 1 for itself and addresses only its immediate
neighborhood: CID 0 reaches its parent, CID 1 addresses itself, and CIDs 2 and
above address direct children it created. Child subtrees stay strictly opaque
to parents—info queries on a direct child mask nested child counts to
zero—while any VM can partition its quota, run management tools, and spawn
subtrees recursively.

This structure gives the hypervisor three properties:

* Guest VMs never see global hypervisor IDs, so a child VM has no way to
  address or enumerate siblings, ancestors, or unrelated subtrees.
* Each parent VM carves child allocations out of its own RAM and physical CPU
  quota pool, keeping global resource policy out of M-mode. `SET_QUOTA`
  enforces monotonic physical CPU self-lowering on `CID 1` (a VM cannot raise
  its own ceiling or lower it below already-delegated child shares) and caps
  total delegated child physical CPU shares at 90% (`MAX_CHILD_PCPU_QUOTA_PCT`),
  retaining at least 10% for the parent.
* When any VM exits or crashes, M-mode recursively terminates all of its
  descendants and returns their physical pages to the parent's pool, leaving no
  orphaned guests.
* M-mode supports bidirectional subtree containment (`normal`, `restricted`,
  and `jail`) with lock-free ancestor walks, halting child creation and
  filtering L2, virtual socket, passthrough, governance, and failover actions
  across contained subtrees without freezing sibling branches.
* Parents can pre-populate a stopped child's RAM from a module-lattice digital
  signature algorithm (ML-DSA-87) + SHA-384 authenticated checkpoint snapshot
  (`--init-from`; snapshots are authenticated with `0700`/`0600` permissions
  rather than encrypted at rest), re-attenuate network and package policies,
  stamp a fresh clone identifier and entropy seed before starting vCPUs, and
  save arbitrary-RAM checkpoints anchored to the guest base guest physical
  address (GPA).

### Single hypervisor binary and guest shim
External bootloaders add large pre-boot codebases and board-specific
configuration files. Diosix avoids external bootloaders with three in-tree
components:

* A position-independent M-mode hypervisor binary embeds the unified
  Alpine-based `diosix-node.elf` ELF image directly and discovers CPUs, memory
  banks, timers, and UARTs at runtime from the host flattened device tree
  (FDT). Supported host serial drivers cover SiFive (`sifive,uart0`),
  DesignWare APB (`snps,dw-apb-uart` with `reg-shift` and `reg-io-width`),
  Marvell PXA (`mrvl,pxa-uart`), and generic 16550A (`ns16550a`) UARTs (and
  recognizes `pl011` during FDT discovery and guest device tree blob (DTB)
  scrubbing). M-mode also recognizes advanced core-local interruptor (ACLINT)
  timers, strips advanced interrupt architecture (AIA) controller nodes
  (`aplic` and `imsic`) from guest DTBs, and adds critical host peripherals
  (`syscon`, `reboot`, `poweroff`, `watchdog`, `wdt`, `tpm`, and `iopmp`
  alongside CLINT, PLIC, UART, input-output memory management unit (IOMMU), and
  PCIe host bridges) to the passthrough denylist.
* M-mode sanitizes host-supplied `/chosen/bootargs` through a strict `diosix.*`
  allowlist (`mode` accepting `dev`, `live`, `install`, `diskless`,
  `persistent`, or `ephemeral`; `agent_mode` accepting `off`, `root`, `sudoer`,
  or `non-sudoer`; `demo` accepting `cli`; `swarm`, `swarm_ip`, `swarm_peers`,
  `mgmt_ip`, `mgmt_mac`, `boot_server`, `sums_digest`, `ssh_pubkey`,
  `dev_keys`, `agent`, `decoy`, and `allow_insecure_boot_server`), silently
  dropping all other tokens—including legacy `diosix.ui`—before launching the
  root VM.
* Every descendant VM uses the same `diosix-node.elf` baseline by default,
  shipping Alpine Package Keeper (`apk`), the `dsx` agent suite, and
  `/usr/sbin/diosix-agent-start` hygiene (`root`, `sudoer`, `non-sudoer`), while
  M-mode containment (`--leaf`, `--no-stake`) lets arbitrary OS images run
  safely as leaf workloads.
* A freestanding supervisor-mode (S-mode) guest bootloader shim runs inside
  untrusted child VMs to boot 64-bit RISC-V kernels from ISO9660 images, raw or
  ext2/ext3/ext4 disk images, and self-contained EFI binaries without exposing
  parsing logic in M-mode.

---

## Execution engines and memory virtualization

Every virtual core is represented by a unified vCPU state machine that lets the
red-black tree scheduler switch between native hardware-virtualized guests and
emulated guests through one dispatch path:

| Aspect | Native H-extension guest (64-bit) | Native PMP fallback (64-bit) | Recompiled guest (32-bit) |
| :--- | :--- | :--- | :--- |
| Execution mode | Runs directly in virtual supervisor and virtual user modes. | Runs directly in host S-mode and user mode (U-mode). | Just-in-time (JIT) 64-bit RISC-V blocks with a fallback interpreter. |
| Memory isolation | Second-stage Sv39x4 paging (2 MiB megapages and 4 KiB demand pages with hardware VMID-tagged translation lookaside buffers (TLBs) and synchronous `tlb_ack_gen` shootdowns). | Fail-closed per-guest PMP allowlist isolating each untrusted guest strictly to its contiguous RAM block while denying the contiguous M-mode carveout, host UART, and reserved memory. | 4,096-entry software TLB walking Sv32 page tables with 4 MiB superpage clamping and strict bare-mode RAM and registered memory-mapped input/output (MMIO) bounds. |
| MMIO | Stage-2 guest page-fault trap and emulate in M-mode; FDT-derived MMIO allowlist/denylist and asymmetric PLIC contexts for passthrough. | Direct physical MMIO for trusted root only (revoked on `DROP_TRUST`); untrusted guests denied host MMIO via NAPOT catch-all. | Routed by software TLB load and store helpers to the virtual bus. |
| Interrupt delivery | Hardware virtual external, timer, and software interrupt injection. | Delegated S-mode interrupts. | Checked at block boundaries via virtual CLINT and PLIC state. |

### Stage-2 megapages and contiguous transfers
To minimize Stage-2 translation walk depth and page-fault traps:

* Root VMs map static identity RAM regions using 2 MiB Level-1 megapages, and
  child VMs automatically allocate 2 MiB megapages for aligned ELF segments
  and anonymous Stage-2 demand faults whenever RAM quotas permit, falling back
  to 4 KiB pages on partial ranges or fragmented regions.
* Guest ELF loading and host-to-guest memory copies resolve contiguous Stage-2
  spans up to 2 MiB per translation while enforcing Stage-2 read-only/unmapped
  PTE permissions and hypervisor-shield bounds across every byte touched.
* When `START` starts a confidential vCPU or `SEAL_CHARTER`/`SEAL_MISSION`
  seals a charter, M-mode synchronously unmaps any pre-boot parent foreign
  `DIOSIX_CHILD_MEM_BASE` mappings across all parent harts with Stage-2 TLB
  shootdowns. Vector context switching gates guest `VS` state to `VLEN <= 256`
  and scrubs unsupported `zv*` multi-letter extensions from guest DTBs.
* Per-stream-ID RISC-V IOMMU direct memory access (DMA) translation is not yet
  enabled (`hostHasHardwareIommu()` fails closed), so M-mode mutually excludes
  `DMA_TRUSTED` passthrough guests alongside confidential, steward, or standby
  VMs and sealed charters or missions.

### Stage-2 MMIO trap-and-emulate
Mainline Linux and BSD kernels expect standard RISC-V virtual machine
peripherals at fixed GPA windows. For stage-2 VMs without hardware passthrough,
those GPA windows remain unmapped in Sv39x4 page tables. When a guest S-mode
driver executes a 32-bit or compressed 16-bit integer load or store to a
virtual peripheral address, M-mode handles the fault in four steps:

1. The processor traps to M-mode on a guest load or store page fault.
2. M-mode verifies that the fault originated from a stage-2 guest executing in
   S-mode, rejecting U-mode faults immediately.
3. Because the RISC-V guest-physical fault address register shifts out the low
   two bits of the faulting GPA, M-mode restores the sub-word byte offset from
   the guest virtual fault register so byte-sized accesses to UART and VirtIO
   configuration registers remain intact.
4. The instruction decoder decodes the load or store, dispatches it to the
   guest's virtual device bus, advances the program counter by 2 or 4 bytes,
   and synchronizes pending PLIC device interrupts into the guest's virtual
   external interrupt line.

M-mode also traps and emulates selected RISC-V supervisor control and status
registers (CSRs) and hint instructions for native guests:

* Entropy extension (`Zkr`) `CSR.SEED` (`0x015`) returns 16-bit hardware-seeded
  entropy words from the M-mode SHA-384 deterministic random bit generator
  (DRBG) while enforcing the RISC-V write-side-effect encoding requirement.
* Wait-on-reservation-set (`Zawrs`) instructions (`wrs.nto`, `wrs.sto`, and
  `pause`), supervisor timer compare (`Sstc`) `stimecmp` / `vstimecmp`
  programming, indirect CSR selectors (`siselect` / `vsiselect`), and sanitized
  `senvcfg` writes are emulated cleanly without reflecting illegal-instruction
  traps into the guest.

### Dynamic binary recompiler and interpreter
To run single-core 32-bit RISC-V guests on 64-bit hosts that lack hardware
32-bit execution mode, Diosix pairs a freestanding dynamic recompiler with a
software interpreter:

* The translator compiles blocks of up to 32 32-bit instructions
  (`MAX_BLOCK_INSNS`) into native 64-bit instructions inside an 8 MiB per-slot
  code cache, mapping guest registers 1:1 onto host general-purpose registers
  using 32-bit sign-extending instructions, wrapping 32-bit PC arithmetic,
  strict `OP-FP`/`FMA`/`rm==7` decoder traps, and instruction-fence flushes.
* Guest virtual addresses (GVAs) resolve through a 4,096-entry direct-mapped
  `SoftTlb` backed by a two-level Sv32 page-table walker and a per-guest
  load-reserved/store-conditional (LR/SC) reservation table. In bare mode
  (`satp.MODE == 0` or M-mode), `SoftTlb` enforces strict guest RAM
  (`[guest_gpa_base, guest_gpa_base + ram_size)`) and registered MMIO bounds,
  raising RISC-V instruction, load, or store access-fault causes on
  out-of-bounds accesses.
* RV32 emulation does not implement RV32V vector stubs: `misa.V` is `0`,
  `mstatus.VS` and `sstatus.VS` are hardwired `0`, and all `OPC_OP_V` and
  vector load/store encodings trap as illegal instructions.
* Privileged and CSR instructions (including virtualized
  `CYCLE`/`TIME`/`INSTRET` counters and JIT cache flushes on `sfence.vma`,
  `satp`, `sstatus`, self-`RFENCE`, and vCPU reset), cross-page or MMIO memory
  accesses, monotonic instruction-slice deadlines, and debugger single-steps
  exit the translated block cleanly into the software interpreter.

### Freestanding S-mode guest bootloader shim
When launching an ISO9660 installer, seeded disk image, or EFI stub (up to
2 GiB, bounded by assigned child RAM) in a 64-bit child VM, the management tool
stages the media into the upper half of child RAM alongside a small descriptor
header and boots the freestanding S-mode shim:

* For ISO9660 (including Rock Ridge `NM` long filenames), FAT32 (including long
  file name (LFN) directory entries), and ext2/ext3/ext4 volumes (supporting
  extents as well as direct, single-, double-, and triple-indirect block
  pointers), the shim performs structured filesystem parsing (no raw-sector
  kernel scanning) and locates an ELF (`PF_X` checked) or flat RISC-V kernel
  plus any initial RAM disk.
* Verified boot is mandatory and fail-closed: the shim halts unless `/chosen`
  provides either a `diosix,kernel-sha384` digest or an ML-DSA-87 signature
  pair (`diosix,kernel-pubkey` and `diosix,kernel-sig` over
  `"diosix-guest-kernel-sha384-v1:" || SHA-384(kernel)`). Whenever an ISO9660
  or disk image stages an initial RAM disk, the shim also enforces a mandatory
  `/chosen/diosix,initrd-sha384` digest before patching the ramdisk bounds and
  command line into the child DTB and jumping to S-mode.
* For self-contained portable executable (PE32+) EFI binaries, the shim maps
  each section and passes a minimal EFI system table header (full UEFI boot
  services callbacks are not yet populated).

---

## Virtual switch, VirtIO, and console rings

### Dual-path virtual networking
The M-mode virtual switch forwards Ethernet frames across two guest interfaces
over a shared routing path:

* Guests that include the Diosix Linux kernel driver send and receive frames
  directly through SBI hypercalls using zero-allocation single-page TX paths
  and burst RX polling.
* Unmodified 64-bit Linux and BSD guests use their built-in VirtIO 1.1 network
  driver backed by M-mode MMIO emulation with split-virtqueue interrupt and
  notification suppression (`VIRTQ_AVAIL_F_NO_INTERRUPT` and
  `VIRTQ_USED_F_NO_NOTIFY`) to avoid redundant MMIO traps under load.

M-mode stamps outgoing child frames with the sender's assigned media access
control (MAC) address to prevent spoofing, drops all traffic to and from
air-gapped VMs, and blocks direct sibling-to-sibling frames unless one sibling
is configured as the other's upstream router VM via
`RUN_FLAG_NET_UPSTREAM_SHIFT`. VirtIO-vsock enforces direct parent-child-only
isolation (`RUN_FLAG_NET_UPSTREAM_SHIFT` routes L2 Ethernet traffic only, never
sibling vsock), and M-mode whisper rings likewise enforce strict parent-child
tree edges so autonomous child agents cannot establish covert lateral channels.

Any parent VM serves as a local gateway over `diosix0` (`10.0.3.1/24` at depth
0, stepping to `10.0.<3+depth>.1/24` in nested subtrees) and local `SO_PEERCRED`
Unix domain sockets (UDS) at `/run/diosix/{llm,board,pkg,lifecycle}.sock`,
hosting a domain name system (DNS) canary guard (`diosix0:53`), a cloud
metadata decoy trap (`169.254.169.254:80`), an attenuating `apk` package proxy
(`diosix0:8080`), a large language model (LLM) inference proxy
(`diosix0:8081`), a hash-chained message board (`diosix0:8485`), and an
isolated non-network `diosix-watchdog` process for its direct children. A
privilege-separated root lifecycle broker (`/run/diosix/lifecycle.sock`,
UDS-only, mutual `SO_PEERCRED` verification, zero LLM secrets) mediates
privileged VM lifecycle, package, charter, and delegation operations for
`UID 1000` `non-sudoer` agents without granting direct `/dev/diosix` access.
Inner VMs disable Dropbear SSH (`HAS_PARENT=1`) and accept parent control only
via typed zero-shell M-mode `dsx ctrl` remote procedure calls (RPCs) and signed
startup scripts.

### VirtIO storage and socket devices
* The VirtIO block device exposes a **volatile RAM-backed** virtual disk
  attached to the guest's staged disk image (read-write in volatile guest RAM
  with **no automatic writeback** to host files on `dsx stop`) or ISO image
  (read-only). Persistent host storage lives on the root VM's `DIOSIX_DATA`
  volume (`/var/lib/diosix/`).
* The VirtIO-vsock device enforces direct parent-child-only isolation with
  hypervisor-verified source CID headers (`reset_gen` checked across resets);
  `RUN_FLAG_NET_UPSTREAM_SHIFT` never forwards sibling vsock packets. Typed
  zero-shell `dsx ctrl` RPCs use the dedicated M-mode `CTRL_SEND` / `CTRL_RECV`
  queues so they work identically from root passthrough and nested parent VMs
  on QEMU and bare metal.
* Mainline Diosix uses a headless, SSH-first architecture: M-mode omits
  VirtIO-GPU and VirtIO-Input emulation, and mainline builds ship no
  `diosix-gui`, `linux-desktop` image, or `diosix.ui` boot policy. The native
  GUI compositor and zero-copy scanout bridge are preserved on the `gui`
  branch, while userland tools link directly against `libdiosix`.

### Unified M-mode console rings
Each guest owns an interrupt-safe 8 KiB transmit ring and 512-byte receive ring
in M-mode. Guest I/O on both the SBI debug console and the bidirectional
emulated 16550A UART (`UART0`) feeds those rings (`dsx console` for parent
access to `CID >= 2`), while parent console input writes into the receive ring
and wakes idle virtual CPUs. Guests (including the root VM) never read or write
the physical host UART: Stage-2 and PMP rules deny its address everywhere, and
guest DTBs omit serial nodes and `stdout-path`/`earlycon` parameters. Release
hypervisor builds emit zero serial bytes; Debug builds stream only the boot
banner/version, hardware summary, root VM start summary, a tunable
`STATUS_INTERVAL_SEC` one-line status update, and M-mode crash diagnostics
directly to physical serial without log buffering.

---

## Charter guard and standby root failover

To protect critical deployments against root VM crashes or misbehavior, M-mode
enforces charter governance rules directly below the root VM:

```mermaid
flowchart TD
    PRINCIPAL["Operator"]
    HV["M-mode charter guard"]
    PRINCIPAL ==>|"Seals charter.toml hash"| HV
    subgraph TIER0["Tier 0: root & standby root"]
        ROOT["Active root VM (CID 1)"]
        STBY["Warm standby root VM"]
    end
    subgraph TIER1["Tier 1: steward VMs (CID 2..K)"]
        S1["Steward alpha"]
        S2["Steward beta"]
        S3["Steward gamma"]
    end
    HV --- TIER0
    ROOT <==>|"M-mode whisper rings (CID 0 / >=2)"| S1 & S2 & S3
```

* Sealing a charter records the SHA-384 digest of the charter manifest and the
  required steward quorum threshold in M-mode.
* M-mode blocks parent console, graphical scanout, and virtual input access to
  steward VMs, and once sealed, blocks foreign memory mapping and denies
  termination, resets, quota reductions, or steward containment unless a
  quorum of stewards casts ratification votes in M-mode (the top-level VM
  cannot vote).
* Steward VMs exchange consensus frames vertically with the parent root VM
  (`CID 0`) over dedicated M-mode whisper ring buffers that bypass the L2
  network switch, while M-mode denies direct sibling-to-sibling whispers.
* Each root VM hypercall increments monotonic `root_heartbeat_ticks` in M-mode
  so stewards can verify active hub liveness independently of L2 switches.
* When a warm standby replica is running and either the initial top-level VM
  crashes or a quorum of stewards ratifies failover, M-mode revokes hardware
  trust from the exiting VM, promotes the standby replica as the new top-level
  VM, and reparents surviving child VMs in place.

---

## Multi-host fleet collaboration

In fleet deployments (`dsx swarm` or `./scripts/build.sh run-swarm`), separate
physical or virtual hosts operate autonomously while collaborating over
transmission control protocol (TCP) port `8486`—like individual autonomous
vehicles coordinating across a shared fleet:

```mermaid
flowchart LR
    P["Principal (ML-DSA-87 root key)"]
    H1["Host 1 (`dsx swarm`:8486)"]
    H2["Host 2 (`dsx swarm`:8486)"]
    P ==>|"Signed Charter v1/v2"| H1
    P ==>|"Signed Charter v1/v2"| H2
    H1 <-->|"ML-DSA-87 state & ML-KEM-1024 proposals"| H2
    H1 --> C1["Host 1 subtrees (`diosix0`:8485/8081/8080)"]
    H2 --> C2["Host 2 subtrees (`diosix0`:8485/8081/8080)"]
```

* Each host generates post-quantum ML-DSA-87 identity and module-lattice key
  encapsulation mechanism (ML-KEM-1024) keypairs
  (`/var/lib/diosix/keys/swarm_mldsa87` and `swarm_mlkem1024`), signs peer
  records with ML-DSA-87 alongside sender timestamp (`last_seen_ts`), active
  SHA-384 charter digest, and M-mode conserved stake metrics, and wraps fleet
  proposals in authenticated ML-KEM-1024 + HMAC-based key derivation function
  (HKDF-SHA-384) + `AES-256-GCM` envelopes while receivers track local liveness
  separately (`local_seen_ts`) so persisted signatures stay intact. Firewall
  rules (`iptables.conf`) drop incoming `diosix0` child traffic to TCP port
  `8486` so lateral host mesh connections never bridge child subtrees.
* Parents mediate inference over `diosix0:8081` (`POST /v1/infer`) using
  `minimal`, `low`, `medium`, and `high` tiers, conserving total tokens and
  micro-USD budgets across every edge of the tree without placing API secrets
  inside child VMs.
* Top-level autonomous agents (`dsx agent`) sort live peer public keys and
  shard `[spec]` unit counts deterministically across live hosts
  (`computeLocalUnitTarget`), automatically rebalancing capacity without a
  single central coordinator.
* Dissemination and consensus bind signed amendments down local parent boards
  and aggregate stake votes upward along tree edges (`SEAL_MISSION` and
  `VOTE_MISSION`). Peer records carry signed monotonic failover epochs checked
  against persisted per-peer epochs (`swarm-epochs.txt`), and remote stake
  totals clamp to constitutional per-host caps (`max_host_stake_pages`).
* Parent boards record an append-only, time-respecting provenance directed
  acyclic graph (DAG) via caller-visible `--inputs` references, archive
  compacted segments to `.1`..`.8` with keyed **HMAC-SHA384** `# board-anchor`
  verification, and work alongside file-locked quarantine holds that fence both
  admission and gateway settlement; `dsx agent release <child>
  --wipe-agent-state` stamps a child-manifest wipe directive consumed by the
  child agent on its next tick. Pinned `steward_models` and tier models fail
  closed unless `allow_auto_fallback = true` is explicitly configured.

---

## Academic foundations

Four foundational system studies inform Diosix's containment, whisper, failover
fencing, and provenance architecture:

| Mechanism in Diosix | Study |
| :--- | :--- |
| Provenance DAG, taint tracing, and fence-then-prune containment holds | Zhonghao Zhan et al., [*"Airlock: Bounding the Multi-Agent Blast Radius via Selective Online Containment"*](https://www.alphaxiv.org/abs/2611.06727) (2026) |
| M-mode bidirectional subtree containment (`normal`, `restricted`, `jail`) | Asadullah Abdullah Khan and Toqeer Ali Syed, [*"Agent-ZTA: A Chain-Aware Zero Trust Model for Bidirectional Security-State Propagation and Runtime Containment in Multi-Agent Delegation"*](https://www.alphaxiv.org/abs/2611.18999) (2026) |
| Vertical hub-and-spoke whisper rings and Byzantine anomaly isolation | Aya El Mir, Martin Takáč, and Salem Lahlou, [*"Byzantine Cheap Talk: Adversarial Resilience and Topology Effects in LLM Coordination Games"*](https://www.alphaxiv.org/abs/2606.07790) (2026) |
| Monotonic failover-epoch fencing, stake-cap clamping, and heartbeat liveness | Sasank Annapureddy and Anjaneya Prasad Thamatani, [*"PRIMUS: Identity, Governance, and Verification for Multi-Agent Federations"*](https://www.alphaxiv.org/abs/2609.07910) (2026) |

---

## Memory address space terminology

Diosix distinguishes three address spaces across code and documentation:

| Address space | Meaning |
| :--- | :--- |
| Host physical address (HPA) | A physical DRAM or device MMIO address on the host hardware. |
| Guest physical address (GPA) | A physical address from a guest VM's perspective, translated to HPAs by second-stage Sv39x4 page tables or bounded by PMP rules. |
| Guest virtual address (GVA) | A virtual address translated by a guest OS kernel's first-stage page tables. |
