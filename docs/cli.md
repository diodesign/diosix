# Diosix command-line interface

The `dsx` command (also installed as `diosix-ctl`) manages virtual machines
(VMs), virtual disks, guest images, networking, passkeys, and charter
governance on the Diosix machine-mode (M-mode) hypervisor.

Running `dsx` requires root privileges inside the guest OS. For task-based
walkthroughs and background on why each feature works the way it does, see
[Deploying and provisioning guest VMs](guests.md) and
[Security, networking, and governance](security.md).

---

## Runtime configuration files and permissions

Diosix keeps runtime policy and tunable defaults in `/etc/diosix` and
`/var/lib/diosix` rather than hardcoding them into binaries. For build-time
configuration files, see [Build system, porting, and debugging](build.md).

| File | Permissions | Purpose |
| :--- | :--- | :--- |
| `/etc/diosix/diosix.toml` | `0644` | Default child VM sizing and runtime policy paths. |
| `/etc/diosix/edition` | `0644` | Selected edition identifier (`core`, `swarm`, or `personal`). |
| `/etc/diosix/personal.toml` | `0644` | Desktop guest profile template included in Diosix Personal (`-Dedition=personal`). |
| `/etc/diosix/catalog.toml` | `0644` | Guest OS and steward VM repository catalog with pinned 64-character SHA-256 (or 96-character SHA-384) digests. |
| `/etc/diosix/install.toml` | `0644` | Default disk installation profile for expert provisioning. |
| `/etc/diosix/charter.toml` | `0644` | Charter defining steward quorum thresholds, workload units, and isolation rules. |
| `/etc/diosix/agent.toml` | `0644` | Default provider, model, polling interval, and local proxy port for `dsx agent`. |
| `/etc/diosix/constitution.md` | `0644` | Human- and steward-readable charter rules and operating invariants. |
| `/etc/diosix/system.toml` | `0644` | Declarative multi-domain topology and service routing policy. |
| `/var/lib/diosix/keys/` | `0700` | Root-owned (`0:0`) enrolled operator passkeys and internal management keys (files stored with mode `0600`; all `DIOSIX_DATA` image files ship root-owned `0:0`). |
| `/var/lib/diosix/cache/` | `0755` | Root-owned (`0:0`) cache holding `resolved_models.toml` (`0644 root:root`) and CRSI `harness_overlay.json` (`0640 root:agent`) isolated from `UID 1000` mutations. |
| `/run/diosix/{llm,board,pkg}.sock` | `0660` | Local `SO_PEERCRED` Unix domain sockets authenticating same-host callers by kernel UID (replacing `127.0.0.1` loopback trust). |

---

## Context ID syntax

Commands accepting a `<cid>` or `<target>` argument take relative context IDs
(CIDs), friendly VM names, or symbolic aliases:

| Target | Meaning |
| :--- | :--- |
| `self` or `1` | Refers to the calling VM. |
| `parent` or `0` | Refers to the immediate parent VM. |
| `2..N` | Numeric CID of a direct child VM. |
| `<name>` | Friendly domain or VM name assigned when the VM was created. |

---

## Command reference

### `dsx info`
Shows runtime status, hardware trust, architecture, virtual CPU (vCPU) count,
active child count, and quota usage for the current VM, a direct child VM, or
the host.

```bash
dsx info [name|cid|self] [--host|-h] [--json|-j]
```

* `name|cid|self`: Target to inspect (defaults to `self`). Passing a child CID
  or name inspects a direct child VM; querying `parent` (`0`) is denied.
* `--host`, `-h`: Inspects the physical host and M-mode hypervisor (same as
  `dsx host info`).
* `--json`, `-j`: Prints machine-readable JSON output, including hypervisor
  telemetry (`cpu_khz_ticks`, `runqueue_wait_khz_ticks`, `throttled_windows`,
  `stage2_faults`, and `mmio_traps`).

Example output for the calling VM (`dsx info`, showing `Parent : CID 0` inside
a child VM and `Parent : hypervisor` at the top level):
```text
Assigned CID   : 1
Parent         : hypervisor
Architecture   : riscv64
Hardware trust : yes
Logical RAM    : 256 MB (65536 pages)
RAM quota pool : 1536 MB total / 512 MB delegated / 1024 MB available
Logical vCPUs  : 4
pCPU quota     : 100% granted / 50% delegated / 50% retained
Child VMs      : 1
```

Example output for a child VM (`dsx info user`):
```text
Name           : user
Context ID     : 2
Status         : running
Hardware trust : untrusted
RAM allocation : 256 MB
Virtual CPUs   : 2
Storage disk   : /var/lib/diosix/disks/user.img
CD-ROM media   : none
IP / Endpoint  : 10.0.3.2
```

---

### `dsx host`
Inspects and manages the physical host, disk installation, and M-mode
hypervisor. Host reset and installation commands are restricted to the top-level
VM whose parent is the hypervisor (aliases: `dsx reboot`, `dsx poweroff`, and
`dsx shutdown`).

```bash
dsx host <info [--json]|pqc [--json]|install [options]|reboot|poweroff|shutdown>
```

* `host info [--json]`: Shows the hypervisor version and channel, Git commit
  hash, application binary interface (ABI) version, host CPU core count and
  instruction set architecture (ISA), host RAM totals, hypervisor memory
  footprint, and active capability flags. Pass `--json` (`-j`) for JSON output.
* `host pqc [--json]`: Audits live Commercial National Security Algorithm Suite
  2.0 (CNSA 2.0) and post-quantum cryptography (PQC) posture across the root-VM
  Dropbear binary (`mlkem768x25519-sha256` Level-3 hybrid KEX without classical
  fallbacks), CNSA 1.0 NIST P-384 SSH host and management keys,
  `/etc/ssl/openssl.cnf` strict Level-5 TLS 1.3 (`TLS_AES_256_GCM_SHA384`,
  `SecP384r1MLKEM1024:MLKEM1024`, `mldsa87`), M-mode `ML-DSA-87` + `SHA-384`
  Mission ABI/seal state, Swarm `ML-DSA-87` + `ML-KEM-1024` node keys, enrolled
  key inventory, and Action 6 plan of action and milestones (POA&M) gaps
  (`ssh_kex_level3_mlkem768x25519`, `ietf_ssh_auth_pending_mldsa87`, and
  `linux_kernel_monolithic_no_mod_sig`). Reports `cnsa_2_0_transition_ready`
  separately from strict `cnsa_2_0_ready`.
* `host install [options]`: Partitions an NVMe, VirtIO, or SATA disk with GPT
  boot, state, and data partitions, initializes `/var/lib/diosix` on the data
  partition, and writes `/var/lib/diosix/install.receipt`.
  * `--mode basic|expert`, `-m <mode>`: Selects the `basic` profile or the
    declarative `expert` profile from `/etc/diosix/install.toml`.
  * `--disk <dev>`, `--target <dev>`, `-d <dev>`: Target block device (defaults
    to `/dev/vda`; accepts `/dev/*`, `/tmp/*`, or `/var/lib/diosix/*` without
    `..`).
  * `--config <file.toml>`, `-c <file.toml>`: Declarative installation manifest
    (defaults to `/etc/diosix/install.toml` in expert mode).
  * `--hostname <name>`: Hostname recorded in the installation receipt (1 to 64
    RFC-1123 alphanumeric or hyphen characters).
  * `--edition <core|swarm|personal>`: Persists the installed host edition in
    `/var/lib/diosix/state/edition` (adopted on persistent boots).
  * `--personal-image <path>`: Configures the desktop image path stored in
    `/var/lib/diosix/etc/personal.toml` for Personal edition hosts.
  * `--llm-key-file <path>`: Imports `.diosixrc`, TOML, or raw upstream LLM
    credentials into the installed `DIOSIX_DATA` volume (`/keys/llm.secret`,
    mode `0600`). Live `/var/lib/diosix/keys/llm.secret` credentials also
    carry over automatically when present.
  * `--dma-trusted`: Enables `dma_trusted = true` direct memory access (DMA)
    trust in the written Personal profile configuration.
  * `--auto-start`: Enables `auto_start = true` so `S50diosix` starts the
    configured desktop profile automatically on boot.
  * `--stewards`: Records steward VM enablement in the receipt.
  * `--standby-root`: Records standby root enablement in the receipt.
  * `--dry-run`: Checks the target disk and planned GPT partition layout
    without writing to disk.
  * `--json`, `-j`: Prints JSON output.
* `host reboot`: Reboots the physical host machine.
* `host poweroff` (or `host shutdown`): Powers off the physical host hardware.

Host info output (`dsx host info`):
```text
Hypervisor build : Version 26.1 (beta) devel/b3d4773 (Zig 0.17.0 riscv64)
Footprint        : 512 KB reserved, 256 KB free
ABI version      : 0.2.0
Host cores       : 4 physical hart(s) RV64GC
Host RAM         : 2048 MB total / 1536 MB free
Timer frequency  : 10000000 Hz
Capabilities     :
  [x] Hardware H-extension (nested virtualization)
  [x] Stage-2 Sv39x4 paging
  [x] Cross-arch JIT dynamic recompilation
  [x] VirtIO-vsock (AF_VSOCK in-hypervisor networking)
  [ ] Constitutional Charter sealed in M-mode
```

> [!NOTE]
> Diosix requires at least 256 MiB of physical host RAM (512 MiB or more is
> recommended when running child VMs). At boot, M-mode allocates one-quarter
> (25%) of host RAM to the initial top-level VM (root VM)—clamped to 128 MiB
> through 512 MiB—and assigns 1 to 4 vCPUs matching the physical core count,
> leaving the remaining host RAM available in the buddy pool for descendant VMs.

---

### `dsx run`
Launches an isolated child VM in the background with private virtual
networking, device tree blob (DTB) generation, and optional manifest staging
(alias: `dsx create`).

```bash
dsx run <image|name> [options]
dsx run --manifest <system.toml> --domain <domain_name> [options]
```

* `image|name`: Name or path of the guest image to boot. Accepts 64-bit or
  32-bit ELF kernels, flat RISC-V Linux or BSD `Image` binaries, self-contained
  portable executable (PE) `.efi` stubs, bootable ISO9660 images, and raw,
  ext4, or FAT32 disk images. Bare names are resolved against the current
  directory and `/var/lib/diosix/images/`.
* `--name <name>`, `-n <name>`: Friendly name for the VM (defaults to the
  domain name or image basename).
* `--vcpus <N>`: Logical vCPUs advertised in the child's DTB (1 to 4,096;
  defaults to 1).
* `--ram <size>`: Logical RAM size advertised in the child's DTB (such as
  `256M` or `2GiB`; must fit within `--ram-quota`).
* `--pcpu <1-90>`, `--pcpu-quota <1-90>`: Physical CPU time percentage
  delegated to the child VM and its subtree (1% to 90%, bounded by the parent's
  available share).
* `--ram-quota <size>`: Physical RAM pool granted to the child VM and its
  subtree (defaults to `--ram`, clamped to at least `--ram`).
* `--disk <name|size>`, `-d <name|size>`: Stages an existing virtual disk by
  name (such as `--disk user-data`), or creates and formats a new ext4 disk up
  to 2 GiB (bounded by assigned child RAM) staged as a **volatile in-RAM copy**
  into the upper half of child RAM as `/dev/vda` (no automatic writeback to the
  host file on `dsx stop`). Newly created disks are pre-seeded with the default
  guest kernel and NoCloud cloud-init files.
* `--cdrom <iso|path>` (or `--iso <path>`, `--media <path>`): Stages a
  read-only ISO image of up to 2 GiB (bounded by assigned child RAM) into child
  RAM. Each child boot has a single staged in-RAM media slot; if both `--cdrom`
  and `--disk` are passed, `--cdrom` takes precedence as the staged payload.
* `--initrd <path>` (or `--initramfs <path>`): Stages an external initial RAM
  disk into child guest RAM and records its bounds in the child DTB.
* `--cmdline <args>` (or `--append <args>`, `--bootargs <args>`): Appends
  custom kernel command-line arguments to `/chosen/bootargs` in the child DTB.
* `--ip <address>`: Static private IP address (defaults to the caller's virtual
  subnet, such as `10.0.3.<cid>` at depth 0 or `10.0.<3+depth>.<cid>` in nested
  child VMs).
* `--net <none|local|wan|router>`: Network policy for the child VM (defaults
  to `local`, or inferred from `--domain` capabilities):
  * `none`: Air-gaps the VM in M-mode so all network transmission and reception
    is rejected.
  * `local`: Enables a host-only parent link while blocking sibling traffic and
    wide area network (WAN) internet forwarding.
  * `wan`: Enables outbound WAN network address translation (NAT) forwarding
    through the parent router.
  * `router`: Configures the VM as a layer-3 (L3) routing, filtering, and
    logging middlebox that sibling VMs can chain through with `--net-via` or
    `dsx net route`.
* `--net-via <vm|cid>`: Routes all traffic from this child VM through a
  designated sibling router VM, permitting layer-2 (L2) frames between the two
  VMs while blocking direct WAN bypass and other sibling traffic.
* `--init-from <snap_id>`: Verifies the snapshot's `ML-DSA-87` + `SHA-384`
  authenticity fail-closed, stages the child's physical RAM pages while vCPUs
  remain stopped, re-seeds `# diosix-clone-id:` and `# diosix-clone-seed:`,
  re-attenuates capabilities against parent policy, and starts the VM.
* `--packages <*|none|pkg1,pkg2>`: Restricts Alpine `apk` packages permitted to
  the child VM (`*` for parent's full ceiling, `none`, or a comma-separated
  allowlist), enforced monotonically against the caller's own ceiling.
* `--leaf`: Marks the child as a leaf VM (`RUN_FLAG_LEAF_NO_CHILDREN`, blocking
  nested child creation cleanly at depth zero).
* `--max-children <N>`, `--max-depth <D>`: Sets nested descendant count and
  subtree depth ceilings (`0` locks the limit using `QUOTA_ZERO_SENTINEL`).
* `--delegate-stake` / `--no-stake`: Explicitly grants or withholds
  `VOTE_MISSION` governance stake delegation (`--no-stake` is the default so
  plain workload VMs do not dilute parent stake).
* `--tokens <N>`, `--budget-usd <USD>`, `--max-thinking <tier>`: Allocates a
  conserved child inference allowance and maximum thinking tier (`minimal`,
  `low`, `medium`, or `high`) in the parent's gateway ledger (`0` by default).
* `--agent-mode <off|root|sudoer|non-sudoer>`: Stamps `# diosix-agent-mode:`
  into the child's M-mode manifest for `/usr/sbin/diosix-agent-start --auto`
  (defaults to `non-sudoer`).
* `--domain <name>`: Loads settings and policies for `<name>` from
  `/etc/diosix/system.toml`.
* `--manifest <path>`, `-m <path>`: Path to `system.toml`.
* `--dtb <path>`: Custom base DTB file (defaults to `/sys/firmware/fdt`).
* `--trusted` / `--untrusted`: Grants or withholds physical hardware trust
  (untrusted by default).
* `--dma-trusted`: Allocates contiguous identity-mapped child RAM for DMA-safe
  hardware passthrough and authorizes writable device mappings when no
  input-output memory management unit (IOMMU) is present. Because
  `hostHasHardwareIommu()` fails closed today, M-mode denies `--dma-trusted`
  whenever any confidential, steward, or standby VM or sealed charter/mission
  is active.
* `--mmio <hpa:size[:ro|rw]>`: Maps a page-aligned host memory-mapped
  input/output (MMIO) window into the child VM (`rw` by default; writable
  ranges require `--dma-trusted` unless an IOMMU is active).
* `--irq <phys[:virt]>`: Delegates a physical interrupt request (IRQ) line to
  the child's virtual interrupt controller (optional `virt` index `16..127`).
* `--keep-fdt <prefix>`: Preserves matching host flattened device tree (FDT)
  nodes (such as `pci@`) in the patched child DTB alongside delegated hardware.
* `--steward`: Marks the child VM as a steward VM. Under a sealed charter, the
  parent VM cannot stop or lower the quotas of a steward VM without steward
  quorum ratification.
* `--standby-root`: Marks the child VM as a warm standby root VM eligible for
  M-mode failover promotion.
* `--confidential`: Enables guest memory confidentiality, allowing initial
  pre-boot memory loading while virtual CPUs remain stopped and permanently
  blocking parent foreign memory mappings once any vCPU starts, regardless of
  charter seal state.
* `--arch <arch>`, `-a <arch>`: Guest architecture (`riscv64` or `riscv32`;
  `aarch64` and `x86_64` are recognized and report that cross-architecture
  emulation is not yet enabled).

Examples:
```bash
# Boot a live ISO in RAM
dsx run custom-riscv64.iso --name live-os --vcpus 2 --ram 1024M

# Launch the built-in CLI VM (when built with -Dextra-guests=true)
dsx run linux-cli --name cli-work --vcpus 2 --ram 256M

# Launch a sandboxed VM with 2 vCPUs, 512 MiB RAM, and a 128 MiB in-RAM disk
dsx run linux-guest --name user --vcpus 2 --ram 512M --disk 128M

# Launch a trusted driver domain with 1 vCPU and 128 MiB RAM
dsx run linux-guest --name sys-domain --trusted --vcpus 1 --ram 128M

# Boot a flat RISC-V Linux kernel with an external initrd and custom cmdline
dsx run /var/lib/diosix/images/Image \
    --initrd /var/lib/diosix/images/initramfs.cpio \
    --cmdline "root=/dev/vda rw console=hvc0" \
    --disk app-disk \
    --ram 512M

# Launch a domain defined in /etc/diosix/system.toml
dsx run --manifest /etc/diosix/system.toml --domain sys
```

---

### `dsx net`
Inspects and updates per-VM network policies, M-mode air-gap isolation, and
router-VM chaining (alias: `dsx network`).

```bash
dsx net status
dsx net grant <vm|cid> [none|local|wan|router]
dsx net revoke <vm|cid>
dsx net isolate <vm|cid>
dsx net route <vm|cid> --via <router-vm|cid|root>
```

* `status` (or `list`): Lists each active child VM's CID, name, IP, mode
  (`none`, `local`, `wan`, `router`), upstream gateway, and WAN state.
* `grant <vm|cid> [wan|router|local|none]`: Grants outbound WAN access (`wan` by
  default) or router role to a running child VM (clamped to the parent's own
  network ceiling) and persists the mode to `guests.toml`.
* `revoke <vm|cid>`: Revokes WAN access from `<vm|cid>`, returning it to
  `local` (parent-child link only).
* `isolate <vm|cid>`: Air-gaps `<vm|cid>` in M-mode, blocking all packet
  transmission and reception.
* `route <vm|cid> --via <router-vm|cid|root>`: Chains `<vm|cid>`'s network
  traffic through `<router-vm>` (rejected for `none` air-gapped VMs) or restores
  direct parent routing (`--via root`).

---

### `dsx list`
Lists the calling VM (`self`, CID 1) and its direct child VMs as a one-level
tree with their CIDs, vCPU counts, RAM allocations, status, trust level, and IP
endpoints (aliases: `dsx ps`, `dsx ls`). Because child subtrees remain opaque,
nested grandchildren appear only inside the child's own local view.

```bash
dsx list
dsx ps
dsx ls
```

Example output:
```text
CID  Name                 vCPUs  RAM      Status   Trust     IP / Endpoint
1    diosix-rootvm (self) 4      256 MB   running  trusted   local (hypervisor)
2    ├─ sys-domain        1      128 MB   running  trusted   10.0.3.2
3    └─ user              2      256 MB   running  untrusted 10.0.3.3

Note: child subtrees are opaque; only direct children are visible.
```

---

### `dsx ssh`
**Inner-VM SSH has been removed.** Dropbear SSH runs strictly on the root VM
(`HAS_PARENT=0`) for operator login with all forwarding disabled and explicit
non-wildcard binds; inner VMs (`HAS_PARENT=1`) disable Dropbear completely and
omit `dbclient`. Invoking `dsx ssh` against any child VM target fails closed
and directs you to `dsx ctrl` (typed zero-shell M-mode RPCs) or `dsx
console` (aliases: `dsx login`, `dsx exec`).

```bash
dsx ssh [user@]<self|root> [-- [command...]]
```

---

### `dsx ctrl`
Controls direct child VMs over typed, zero-shell M-mode hypervisor control
remote procedure calls (RPCs) authenticated by `DIOSIX.CTRL_SEND` (`FID 39`) and
`DIOSIX.CTRL_RECV` (`FID 40`, `src_cid = 0` for the immediate parent). Arbitrary
shell commands (`cmd`, `argv`, and unknown JSON fields) are unconditionally
rejected, and confidential, trusted, Steward, standby root, air-gapped
(`--net none`), and `.jail`-contained targets are denied.

```bash
dsx ctrl serve [--daemon]
dsx ctrl <vm|cid> <health|status|kv_start|kv_stop|reload_unit <unit>>
```

* `serve [--daemon]`: Runs the child-side M-mode control RPC daemon.
* `health` / `status`: Queries child liveness and runtime status.
* `kv_start` / `kv_stop`: Starts or stops the native zero-shell `kv_service`
  daemon inside the target child VM.
* `reload_unit <unit>`: Reloads a validated unit identifier without invoking a
  shell (`route_sync` is managed internally by `dsx net`).

Examples:
```bash
# Query health and status of child VM 'worker' over M-mode control RPC
dsx ctrl worker health
dsx ctrl worker status

# Reload a specific workload unit inside child CID 2
dsx ctrl 2 reload_unit edge-http
```

---

### `dsx console`
Attaches to a child VM's hypervisor serial console, streaming buffered boot
logs and bidirectional supervisor binary interface (SBI) console input/output
(I/O) alongside transmit output from the emulated 16550A universal asynchronous
receiver-transmitter (UART), even when a guest has no network interface.

```bash
dsx console <name|cid> [--dump|-d]
```

* `<name|cid>`: Friendly name or CID (2 or higher) of a direct child VM.
* `--dump`, `-d`: Applies stateful ANSI/CSI/OSC/C1 escape sanitization to all
  buffered output from the child VM's 8 KiB M-mode transmit ring, prints it,
  and exits without opening an interactive session.

In interactive mode, press `Ctrl+]` to detach and return to the parent shell
without stopping the child VM.

Examples:
```bash
# Attach interactively to child VM 'new-guest' (press Ctrl+] to detach)
dsx console new-guest

# Print buffered kernel boot messages from child CID 2 and exit
dsx console 2 --dump
```

---

### `dsx stop`
Stops a running guest VM and all of its descendants, returning their physical
RAM pages and CPU quotas to the parent VM (aliases: `dsx kill`,
`dsx terminate`).

```bash
dsx stop <name|cid|self>
dsx kill <name|cid|self>
dsx terminate <name|cid|self>
```

* `name|cid`: Direct child VM to stop.
* `self`: Stops the calling child VM (denied at the top-level VM whose parent is
  the hypervisor; use `dsx host poweroff` instead).

Examples:
```bash
# Stop child VM 'user'
dsx stop user

# Stop child VM 3
dsx kill 3

# Stop the calling child VM from inside itself
dsx stop self
```

---

### `dsx restart`
Validates that the target child VM is registered in `/run/diosix/guests.toml`,
stops it, and boots it again using the saved image, vCPU count, RAM size,
attached media, IP address, upstream router CID, manifest capability policies,
and hardware trust flag.

```bash
dsx restart <name|cid>
```

Example:
```bash
dsx restart user
```

---

### `dsx quota`
Inspects or updates physical resource quotas on a direct child VM or lowers
quotas on the calling VM (`self`). Called without flags, it prints current RAM
pools, physical CPU percentages, and logical limits.

```bash
dsx quota [cid|self] [--pcpu <1-99>] [--retained-pcpu <1-99>] [--ram <MB>] \
    [--vcpus <N>] [--depth <N>] [--descendants <N>]
```

* `cid|self`: Target VM to inspect or update (defaults to `self`).
* `--pcpu <1-99>`: Sets physical CPU time percentage granted to a direct child
  VM (1% to 99%, within the parent's available pool).
* `--retained-pcpu <1-99>`: On the calling VM (`self`), sets the physical CPU
  percentage kept for itself (1% to 99%, 10% by default), leaving the
  remainder available for children.
* `--ram <MB>`: Updates the physical RAM quota pool in megabytes. Lowering a
  running child VM's pool below its currently faulted pages triggers an
  out-of-memory (OOM) stop of that child.
* `--vcpus <N>`: Sets the logical vCPU ceiling (1 to 4,096).
* `--depth <N>`: Sets maximum child nesting depth (`0` locks to zero via
  `QUOTA_ZERO_SENTINEL`).
* `--descendants <N>`: Sets maximum descendant VM count (`0` locks to zero via
  `QUOTA_ZERO_SENTINEL`).

Passing `self` lets a VM permanently lower its own quotas before running
untrusted workloads.

Examples:
```bash
# View current quotas, free RAM pool, and pCPU delegation
dsx quota

# Grant child VM 2 50% of parent pCPU time and a 512 MB RAM pool
dsx quota 2 --pcpu 50 --ram 512

# Lower the calling VM's own RAM pool to 256 MB
dsx quota self --ram 256
```

---

### `dsx manifest`
Inspects, validates, prunes, and stages capability manifests (top-level alias
for service lookup: `dsx resolve`).

```bash
dsx manifest <subcmd> [options]
dsx resolve <service_alias> [--manifest <file.toml>]
```

Subcommands:
* `show [--file <path>] [--hv] [--cid <cid>]`: Prints the manifest from
  `/etc/diosix/system.toml`, a file path, or hypervisor memory (`--hv`).
* `validate <file.toml>`: Checks manifest syntax and capability rules.
* `prune <system.toml> --domain <name> [-o <out.toml>]`: Generates a pruned
  child manifest containing only the routes `<name>` is allowed to require.
* `resolve <service_alias> [--manifest <file.toml>]` (or `dsx resolve`):
  Resolves a service alias to its target CID and transport route.
* `set <cid> <file.toml>`: Validates `# diosix-*` directives, child `[vm]` TOML
  syntax, and monotonic parent network, package, and leaf ceilings (failing
  closed on malformed or privilege-escalating manifests) before staging the
  manifest in hypervisor memory for `<cid>`.

Examples:
```bash
# Validate the system manifest
dsx manifest validate /etc/diosix/system.toml

# Prune the manifest for child domain 'sys'
dsx manifest prune /etc/diosix/system.toml --domain sys -o /tmp/sys-child.toml

# Stage the pruned manifest for child VM 2
dsx manifest set 2 /tmp/sys-child.toml

# Resolve a service alias
dsx resolve gui.display -m /tmp/user-child.toml
```

---

### `dsx disk`
Manages virtual disk image files in `/var/lib/diosix/disks/` on the host
`DIOSIX_DATA` volume (alias: `dsx storage`). When passed to `dsx run --disk`,
disks up to 2 GiB (bounded by assigned child RAM) are staged as a **volatile
in-RAM copy** into the upper half of child RAM and exposed as `/dev/vda`;
writes inside a running child VM do **not** write back to the host `.img` file
on `dsx stop`.

```bash
dsx disk <subcmd> [options]
```

Subcommands:
* `create <name> [--size <size>]`: Creates an ext4 virtual disk image (defaults
  to `1GiB`) in userland (`mkfs.ext4`) and seeds the default guest kernel and
  NoCloud cloud-init files.
* `seed <name> [--hostname <name>] [--ip <ip>] [--pubkey <file>]` (alias:
  `provision`): Updates an unattached ext4 virtual disk image in userland via
  `debugfs` (no host loop mount, with `O_NOFOLLOW` confinement and YAML
  validation) to write `/etc/hostname`, `/etc/network/interfaces`, and NoCloud
  cloud-init seed files.
* `list` (or `ls`): Lists virtual disks with their size, format, attached VM,
  and file path.
* `info <name>`: Shows format, capacity, path, and attachment state for a disk.
* `delete <name>` (or `rm`): Deletes an unattached disk image (refuses to
  delete disks currently attached to a running VM).
* `resize <name> --size <size>`: Resizes a disk image.

Examples:
```bash
# Create a 128 MiB ext4 virtual disk ready for dsx run --disk
dsx disk create user-data --size 128M

# Seed hostname, static IP, and cloud-init onto a guest disk
dsx disk seed debian-root --hostname debian-vm --ip 10.0.3.2

# List virtual disks and attached VMs
dsx disk list

# Inspect a disk
dsx disk info user-data

# Resize a disk to 256 MiB
dsx disk resize user-data --size 256M

# Delete an unattached disk
dsx disk delete user-data
```

---

### `dsx snapshot`
Saves, lists, restores, and deletes live child RAM checkpoints and quota
metadata (including `base_gpa`) inside `/var/lib/diosix/snapshots/` (`0700`
directory, `0600` `.snap`, `.snap.mem`, and `.snap.arch` files). Every snapshot
computes streaming SHA-384 digests of `.mem` and `.arch` signed with the host's
`ML-DSA-87` node key (`diosix-snapshot-mldsa87-v1:`) and verifies them
fail-closed on `restore` and `dsx run --init-from`. Snapshots are authenticated
and host-permission-protected, **not** encrypted at rest; place
`/var/lib/diosix/snapshots/` on encrypted host storage if at-rest encryption is
required.

```bash
dsx snapshot <subcmd> [options]
```

Subcommands:
* `save <name|cid> [snap_id]` (alias: `create`): Checks `fstatfs` free disk
  headroom (preserving a 64 MiB reserve), saves a running child VM's RAM pages,
  architectural state, `base_gpa`, and quota metadata with `0600` permissions,
  and writes an `ML-DSA-87` + `SHA-384` authenticated `.snap` manifest.
* `list [--json]` (or `ls`): Lists saved snapshots and their target VMs.
* `restore [vm] <snap_id>`: Verifies the `.snap` `ML-DSA-87` signature and
  `SHA-384` digests fail-closed, rejects `.jail` targets, restores saved RAM
  pages and quota limits onto the matching child VM, and re-attenuates network
  and package policies against current parent ceilings.
* `delete [vm] <snap_id>` (or `rm`): Deletes `<snap_id>` and its saved memory
  image.

Examples:
```bash
dsx snapshot save user backup-1
dsx snapshot list --json
dsx snapshot restore user backup-1
dsx snapshot delete user backup-1
```

---

### `dsx image`
Manages guest OS kernels and steward images in `/var/lib/diosix/images/` and
installer ISOs in `/var/lib/diosix/iso/` (alias: `dsx iso`).

```bash
dsx image <subcmd> [options]
```

Subcommands:
* `list [--remote] [--json]` (or `ls`): Lists local kernels, steward images,
  and ISOs with their tier, OS family, and format. Pass `--remote` (`-r`) to
  include remote catalog entries.
* `catalog [--json]`: Lists entries from `/etc/diosix/catalog.toml` (or the
  built-in catalog if absent), including immutable versioned distribution ISOs
  (rolling mutable URLs such as NetBSD daily snapshots are rejected) and the
  steward VM image. You can add custom HTTPS or `file://` mirror entries with
  pinned `sha256` or `sha384` digests to `/etc/diosix/catalog.toml`.
* `pull <catalog-id|url> [--name <name>] [--sha256 <hex>|--sha384 <hex>]`
  `[--allow-unverified] [--json]` (or `fetch`): Downloads an image by catalog
  ID or from an immutable `https://` (`--max-redirect=0`) or `file://` URL.
  Catalog pulls—including local built-in ELFs—verify the file against the
  pinned SHA-256 or SHA-384 digest in `/etc/diosix/catalog.toml` and exit
  non-zero on mismatch; direct URL pulls require `--sha256` or `--sha384`
  unless `--allow-unverified` is passed explicitly.
* `import <file> [--name <name>]` (or `add`): Copies a local ISO or kernel into
  the image repository.
* `verify <name> [--sha256 <hex>|--sha384 <hex>] [--json]`: Computes the
  SHA-256 or SHA-384 digest of a local image or ISO, verifies it against the
  requested flag or its catalog entry, and exits non-zero on mismatch.
* `delete <name>` (or `rm`): Removes an image or ISO from the repository.

Examples:
```bash
# Browse the catalog (/etc/diosix/catalog.toml)
dsx image catalog

# Pull the steward VM image (verifies pinned SHA-256)
dsx image pull steward

# Pull the FreeBSD RISC-V installer ISO
dsx image pull freebsd-riscv64

# Pull from a custom HTTPS URL with SHA-256 verification
dsx image pull https://mirror.example.org/diosix/custom-kernel.elf \
    --name custom.elf \
    --sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# Import and verify a local ISO
dsx image import debian-13.7.0-riscv64-netinst.iso --name debian-13.iso
dsx image verify debian-13.iso

# List and delete local images
dsx image list
dsx image delete debian-13.iso
```

---

### `dsx install-guest`
Downloads and verifies an installer ISO (up to 2 GiB, bounded by assigned child
RAM), verifies any pre-existing cached ISO fail-closed via `O_NOFOLLOW` against
its pinned catalog digest (or explicit `--sha256`/`--sha384`), provisions a
virtual disk file in `/var/lib/diosix/disks/`, and launches the guest through
the supervisor-mode (S-mode) guest bootloader shim.

```bash
dsx install-guest <os-name|iso> [--name <vm>] [--disk <disk>] \
    [--size <size>] [--vcpus <N>] [--ram <size>] \
    [--sha256 <hex>|--sha384 <hex>] [--allow-unverified]
```

* `os-name|iso`: Catalog ID, alias (such as `alpine-riscv64`, `debian`, or
  `freebsd`), or path/name of an `.iso` image up to 2 GiB.
* `--name <vm>`: Friendly name for the guest VM.
* `--disk <disk>`: Target disk name in `/var/lib/diosix/disks/` (created if
  absent).
* `--size <size>`: Target disk size (defaults to catalog size or `4GiB`).
* `--vcpus <N>`: vCPU count (defaults to catalog count or 2).
* `--ram <size>`: Logical RAM size (defaults to catalog size or `1024M`).
* `--sha256 <hex>` / `--sha384 <hex>`: Explicit expected digest for local ISOs
  not matched in `/etc/diosix/catalog.toml` (required unless
  `--allow-unverified` is explicitly supplied).

> [!NOTE]
> Each child VM boot stages a single volatile in-RAM media slot (`--cdrom`
> takes precedence over `--disk` when both are supplied), and child `VirtioBlk`
> writes do not write back to host files on `dsx stop`. For repeatable
> host-stored rootfs images, prepare and seed a disk image with `dsx disk seed`
> and launch it via `dsx run guest-shim --name <vm> --disk <disk>`.

Examples:
```bash
dsx install-guest alpine-riscv64 --disk alpine-root --size 256M --ram 512M
dsx stop alpine
dsx run guest-shim --name alpine --disk alpine-root --ram 512M
```

---

### `dsx auth`
Manages passkey login, fast identity online 2 (FIDO2) and trusted platform
module (TPM) 2.0 hardware-backed keys, QR WebAuthn pairing URIs, and serial
challenge-response verification (alias: `dsx passkey`).

```bash
dsx auth <subcmd> [options]
dsx passkey <subcmd> [options]
```

Subcommands:
* `status [--json]`: Shows authentication status, boot mode, seat profile,
  attached FIDO2 USB tokens, TPM 2.0 presence, and enrolled passkey count.
* `list [--json]` (or `ls`): Lists enrolled passkeys in
  `/var/lib/diosix/keys/authorized_passkeys` with their kind, key type, SHA-256
  fingerprint, and label.
* `enroll [--pqc] [--key-out <path>] [--comment <str>]`
  `[--key <pubkey>|--file <path>|--tpm|--fido2|--qr] [--label <name>] [--json]`:
  * `--pqc`: Generates a CNSA 2.0 hedged `ML-DSA-87` keypair
    (`ssh-mldsa87@diosix.org`), saves its private seed to `--key-out` (default
    `/var/lib/diosix/keys/passkey_mldsa87`, mode `0600`), and enrolls the
    public key in `authorized_passkeys` and `/root/.ssh/authorized_keys`.
  * `--key` / `--file`: Enrolls an OpenSSH, `ssh-mldsa87@diosix.org`, ECDSA
    P-384, or FIDO2 public key into `authorized_passkeys` and
    `/root/.ssh/authorized_keys`.
  * `--tpm`: Mixes `/dev/tpmrm0` `TPM2_GetRandom` retry output into a fresh
    `ML-DSA-87` seed and seals it under the TPM Owner-SRK via
    `TPM2_Create`/`TPM2_Load`/`TPM2_Unseal` as a `DSXTPM1` blob in
    `/var/lib/diosix/keys/passkey_mldsa87` (failing closed if `/dev/tpmrm0` is
    unavailable). M-mode PCR measured boot and `TPM2_Quote` remote swarm
    attestation are not yet implemented.
  * `--fido2`: Invokes `ssh-keygen -t ed25519-sk -O verify-required` with a
    unique per-enrollment key filename (`UP|UV` user verification and monotonic
    signature counters enforced) and enrolls the public key.
  * `--qr`: Prints a WebAuthn QR pairing URI containing a fresh 256-bit nonce.
* `revoke <id|fingerprint|label> [--json]` (aliases: `remove`, `rm`): Removes a
  passkey by 1-based index, SHA-256 prefix, or label from both
  `authorized_passkeys` and `/root/.ssh/authorized_keys`.
* `challenge [--json]`: Writes a single-use 256-bit challenge nonce to
  `/run/diosix/auth_challenge.state` for serial challenge-response
  verification.
* `sign <challenge> [--key <seed-path>] [--json]`: Signs a challenge string
  with a stored `ML-DSA-87` private seed (default
  `/var/lib/diosix/keys/passkey_mldsa87`) and prints the 9,254-hex-character
  signature.
* `verify <signature-hex> [--challenge <str>] [--json]`: Checks a hex
  `ML-DSA-87` (9,254-char), ECDSA P-384 (192-char or DER), or Ed25519
  (128-char) signature against enrolled public keys and consumes the challenge
  nonce so it cannot be replayed.

Examples:
```bash
dsx auth status
dsx auth enroll --pqc --comment cnsa2-operator
dsx auth enroll --file ~/.ssh/id_ed25519_sk.pub --label yubikey-5-nfc
dsx auth enroll --tpm --label platform-tpm
dsx auth enroll --qr
dsx auth challenge
dsx auth sign diosix-challenge:<64-hex>
dsx auth verify <signature-hex>
```

---

### `dsx charter`
Manages `/etc/diosix/charter.toml`, module-lattice digital signature algorithm
(`ML-DSA-87`) principal signing, `SHA-384` digests, machine-mode (M-mode)
charter and mission sealing, conserved RAM quota-stake voting, steward quorum
ratification votes, whisper consensus frames, steward resets, and standby root
VM failover (alias: `dsx steward`).

```bash
dsx charter \
    <status|contract|deploy|keygen|sign|verify|disseminate|vote> [opts]
dsx charter \
    <propose|ratify|whisper|reset-steward|failover|audit> [opts]
```

Subcommands:
* `status [--file <path>] [--json]`: Shows the parsed charter (`[charter]`,
  `[spec]`, and `[invariants]` including `max_host_stake_pages`), SHA-384
  digest (`file_sha384`, `mmode_sha384`, `mission_sha384`), `ML-DSA-87`
  principal signature state, M-mode seal status, conserved stake tally, quorum
  settings, minimum steward count, standby root flag, failover epoch,
  containment mode, and `root_heartbeat_ticks`.
* `contract [--file <path>] [--json]`: Evaluates bilateral
  `[contract.principal_provides]` and `[contract.agent_delivers]` obligations
  against live system state (LLM credentials, quotas, required packages and
  images, WAN uplink), prints `FULFILLED` or `BREACHED`, and posts
  `principal_contract_breach` on parent board topic `contract` when breached.
* `deploy [--file <path> | --bundle <dir>] [--json]` (alias: `seal`): Loads
  either `/etc/diosix/charter.toml` or a directory mission bundle read once in
  memory with `openat(O_NOFOLLOW)` + `statx(AT.EMPTY_PATH)` (staging optional
  `INSTRUCTIONS.md`, `RULES.md`, and `skills/<name>/SKILL.md` atomically under
  `/var/lib/diosix/charter/bundle/`), verifies the `[charter]` `ML-DSA-87`
  principal signature, file digests, and `[spec]`/`[invariants]`/`[[units]]`
  anti-ransomware and isolation checks, and seals in M-mode (`SEAL_CHARTER` and
  `SEAL_MISSION`). Amending an already-sealed principal mission requires both a
  fresh valid `ML-DSA-87` signature and supermajority approval
  (`>= stake_quorum_pct`, default `67%`) across conserved physical RAM stake.
* `keygen [--priv <path>] [--pub <path>] [--json]`: Generates a mode `0600`
  `ML-DSA-87` principal seed and public key (`principal_mldsa87` and
  `principal_mldsa87.pub` in `/etc/diosix/keys/` by default; `5,184`-hex
  public key).
* `sign [--file <path> | --bundle <dir>] [--key <priv>]`
  `[--rotate-from <old_priv>] [--out <path>] [--json]`: Stamps `[bundle]`
  SHA-384 digests when signing a directory bundle, writes `principal_pubkey`
  (`5,184` hex chars) and `signature` (`9,254` hex chars) under `[charter]` in
  `charter.toml`, and when rotating keys with `--rotate-from <old_priv>`,
  signs the new `principal_pubkey` in the 2,680-byte mission preimage with the
  retiring key.
* `verify [--file <path> | --bundle <dir>] [--against <baseline>]`
  `[--pubkey <hex>] [--json]`: Verifies the attached `ML-DSA-87` signature,
  checks `[bundle]` SHA-384 file integrity on directory bundles, and enforces
  transition invariants against an active baseline charter (rejecting
  zero-replica drops, weakened unit `confidential_memory` or WAN isolation, or
  unratified volume encryption and wipe flags).
* `disseminate [--file <path>] [--port P] [--json]`: Stages
  `/run/diosix/charter/pending.toml` and broadcasts the signed proposal down
  the local `dsx board` on topic `charter` for child VMs to inspect and vote.
* `vote [--file <path>] [--approve|--reject|--auto] [--port P] [--json]`:
  Evaluates the pending proposal (or `--file`), rejecting `--approve` with
  `ConstitutionalViolation` when transition invariants fail, records the
  caller's conserved RAM quota-stake vote in M-mode (`VOTE_MISSION`), and posts
  a signed vote receipt to the parent board.
* `propose <action> [--unit <id>] [--count <N>] [--total <M>] [--quorum]`
  `[--file <path>] [--json]`: Evaluates a proposed action (`amend-charter`,
  `terminate-steward`, `reset-steward`, `root-failover`, `terminate-units`,
  `delete-volume`, `export-volume`, or `enable-wan-egress`) offline against the
  invariants in `charter.toml`.
* `ratify [--target <cid>] [--json]`: Casts a steward ratification vote in
  M-mode. Restricted to steward VMs (CIDs 2 through 63); the top-level VM
  cannot vote.
* `whisper <send|recv> [options] [--json]`: Sends or reads Byzantine
  fault-tolerant (BFT) whisper frames across M-mode steward rings:
  * `send [--to <cid>] [--from <cid>]`
    `[--type <heartbeat|propose|ratify|reset-vote|failover-vote>]`
    `[--payload <str>]`: Sends a whisper frame via M-mode.
  * `recv [--frame <str>]`: Reads the next queued whisper frame from M-mode or
    parses `--frame`.
* `reset-steward <cid> [--json]`: Resets steward VM `<cid>` virtual CPUs and
  rings to its initial entry point in place after steward quorum ratification
  (non-reentrant Linux kernels halt their prior OS instance and require a
  quorum-ratified respawn to reload fresh RAM).
* `failover [--standby <cid>] [--json]`: Promotes a standby root VM to active
  root VM after steward quorum ratification, reparenting surviving child VMs
  without rebooting the host.
* `audit [--file <path>] [--json]`: Confirms `/etc/diosix/charter.toml` exists,
  is sealed in M-mode, and matches the sealed M-mode SHA-384 digest.

Examples:
```bash
dsx charter keygen --priv /tmp/p.key --pub /tmp/p.pub
dsx charter sign --file /etc/diosix/charter.toml --key /tmp/p.key
dsx charter deploy --json
dsx charter vote --auto --json
dsx charter status
```

---

### `dsx pkg`
Inspects and controls the recursive attenuating Alpine Package Keeper (`apk`)
HTTP proxy (`diosix0:8080`, aliases: `dsx package`, `dsx apk`).

```bash
dsx pkg <status|policy|allow|deny|sync|serve> [options]
```

Subcommands:
* `status [--json]`: Shows local proxy daemon status, port (`8080`), upstream
  source, seed/cached `.apk` counts, and the calling VM's package ceiling.
* `policy [<vm|cid|self>] [--json]`: Displays the effective allowlist and
  denylist for `self` or a direct child VM.
* `allow <vm|cid> <*|none|pkg1,pkg2>`: Sets a direct child's package allowlist,
  rejected if it exceeds the parent's own ceiling.
* `deny <vm|cid> <none|pkg1,pkg2>`: Adds explicit package denials to a child VM
  (always merges and preserves parent-level denials).
* `sync [--branch v3.24] [--repo main] [--arch riscv64] [--port P]`: Fetches
  a fresh `APKINDEX.tar.gz` from `BOOT_SERVER` (on diskless nodes), the
  upstream parent proxy, or the Alpine CDN into `/var/cache/diosix/pkg/`.
* `serve [--port P] [--daemon]`: Starts the attenuating APK proxy server on
  `diosix0:8080` and `/run/diosix/pkg.sock` (`SO_PEERCRED`), enforcing a 32 MiB
  gzip decompression cap, Stream-3 `datahash` + `.SIGN.*` verification, bounded
  LRU caching, and HTTPS `BOOT_SERVER` upstream fetches. Also serves
  `GET /v1/images/diosix-node.elf` to non-leaf child stewards (`403 Forbidden`
  when `LEAF_NO_CHILDREN` is set) and per-workload attenuated, SHA-384-verified
  mission endpoints under `/v1/mission/` (`manifest.json`, `instructions.md`,
  `rules.md`, `skills/<name>/SKILL.md`, and `skills/<name>/<subpath>`).

Examples:
```bash
dsx pkg status --json
dsx pkg allow child-sup chrony,doas
dsx pkg deny child-sup chrony
```

---

### `dsx board`
Posts to and reads from the parent-moderated, hash-chained message board
(`diosix0:8485` for MAC-authenticated children and `/run/diosix/board.sock` for
local `SO_PEERCRED` callers). Compaction archives rotated segments to `.1`..`.8`
with keyed **HMAC-SHA384** `# board-anchor` verification. Child VMs can only
post to `target_cid = 0` (`all` or `parent`) and see scoped `/v1/status` and
per-child `vis_seq`/`vis_prev` cursors; any attempt by a child VM to message a
sibling (`target_cid >= 2`) fails with HTTP `403 Forbidden`.

```bash
dsx board <post|list|trace|status|policy|serve> [options]
```

Subcommands:
* `post <message> [--topic T] [--to all|parent|vm|cid] [--inputs <h1,h2>]`
  `[--parent|--local] [--port P] [--json]`: Appends a message to the board with
  optional causal provenance references.
* `list [--topic T] [--since <seq>] [--timestamps|-T] [--parent|--local]`
  `[--port P] [--json]`:
  Lists entries visible to the caller (own posts, direct messages to the caller,
  or genuine parent broadcasts; peer `charter_vote` entries remain hidden from
  siblings). Pass `--timestamps` (`-T`) to prefix each line with the
  server-recorded UTC ISO-8601 timestamp (omitted by default). Parent-only
  topics `task`, `charter`, and `contract` require `author_cid == 0`.
* `trace <seq|hash> [--forward|--backward] [--parent|--local] [--port P]`
  `[--json]`: Traces forward taint reachability or backward provenance across
  board DAG links.
* `status [--parent|--local] [--port P] [--json]`: Queries board count and
  hash-chain verification status.
* `policy [--allow-topics <*|csv>] [--mute <vm|cid>] [--unmute <vm|cid>]`:
  Updates `/run/diosix/board-policy.toml` on the calling parent VM.
* `serve [--port P] [--daemon]`: Runs the local board HTTP server.

Examples:
```bash
dsx board post "boot ready" --topic status --parent
dsx board post "rotate key" --to worker --topic ops
dsx board list --topic ops --json
```

---

### `dsx agent`
Runs and inspects the autonomous node agent and its generic thinking gateway
(`diosix0:8081` for MAC-bound children and `/run/diosix/llm.sock` for local
`SO_PEERCRED` callers, replacing `127.0.0.1` loopback trust). Provider
configuration reads `/etc/diosix/agent.toml`, root-only secrets
(`/var/lib/diosix/keys/llm.secret`), and environment overrides (when permitted
by `allow_secrets`), resolving to OpenRouter, OpenCode, a local server, the
parent gateway (`http://diosix-parent:8081/v1/infer`), or a deterministic
policy brain while conserving tokens and micro-USD (`cost_micros_usd`). Guests
default to unprivileged `non-sudoer` mode (`UID 1000` with checked
`prctl(PR_SET_NO_NEW_PRIVS)`) via `/usr/sbin/diosix-agent-start`.

```bash
dsx agent <status|ask|chat|skills|skill|set-key|clear-key|models> [options]
dsx agent <quota|grant|hold|release|proxy|step|start|stop|restart|run> [opts]
dsx agent <sim|evolve> [status|show|evolve|reset] [options]
```

Subcommands:
* `status [--json]`: Shows resolved provider, active model and selection reason,
  per-tier BYOM mappings (`minimal`, `low`, `medium`, `high`), default thinking
  tier, endpoint, and whether the gateway (`:8081`) and agent daemon run
  (including the active privilege mode).
* `ask <prompt> [--thinking T] [--max-tokens N] [--format text|json] [--json]`:
  Queries the local or parent thinking gateway (`POST /v1/infer`) using the
  requested thinking level (`minimal`, `low`, `medium`, or `high`) and reports
  exact token, micro-USD usage, `model_used`, and `model_reason`.
* `chat [<message>] [--once <msg>] [--yes] [--json]`: Opens an interactive
  terminal user interface (TUI) operator session (or answers one turn with
  `--once`) grounded on pinned telemetry, charter and `[contract.*]` status,
  `:8485` board events, structured multi-turn `messages[]` tool/skill history,
  real-time Server-Sent Events (SSE) token streaming over `:8081`, rolled
  `<conversation_summary>` from `/var/lib/diosix/agent/chat_summary.md` (with
  auto-compaction of evicted turns via the `minimal` tier), on-demand
  `agentskills.io` skill loading (`READ_SKILL:` / `READ_SKILL_REF:`), and
  up to 4 multi-turn `TOOL_CALL:` steps (`dsx_inspect` and confined
  `read_file` run automatically; mutating actions prompt `[y/N]` interactively
  or require `--yes` with `--once`). Supports Up/Down prompt history, Tab
  completion, slash commands (`/help`, `/status`, `/models`, `/skills`,
  `/skill <name> [ref]`, `/contract`, `/board [topic]`, `/thinking [tier]`,
  `/sim [status|show|evolve|reset]`, `/set-key`, `/clear-key`, `/compact`,
  `/clear`), a BYOM model/reason usage footer, and exiting via `quit`, `exit`,
  `:q`, or `Ctrl-D`. In offline
  `policy` mode, `chat` prints a concise supervisor status card without
  exposing raw prompt markup.
* `skills [--json]`: Lists all eight built-in `diosix-*` platform skills under
  `/usr/share/diosix/skills/` alongside any deployed mission skills filtered by
  caller unit allowlists.
* `skill <name> [--ref <subpath>] [--json]`: Prints a skill's parsed `SKILL.md`
  body or a specific safe sub-document (such as `references/action-schemas.md`
  on `diosix-workload-provisioning`) opened with `openat(O_NOFOLLOW)` +
  `statx(AT.EMPTY_PATH)`.
* `set-key [--provider <P>] [--key-file <path> | --stdin]`
  `[--endpoint <url>] [--allow-local-endpoint] [--model <id>]`
  `[--thinking <tier>] [--no-probe] [--json]`:
  Stores upstream provider credentials atomically (`0600`) on a root VM at
  `/var/lib/diosix/keys/llm.secret`; rejected on child VMs. Passing `--key/-k`
  on the command line is explicitly forbidden so secrets never appear in
  `/proc/<pid>/cmdline`. When invoked with no input flags, auto-discovers piped
  stdin, trusted `.diosixrc` files, `/root/.diosixrc`, `/etc/diosix/diosixrc`,
  or `/run/diosix/host.diosixrc`, or prompts interactively with terminal echo
  off. Unless `--no-probe` is passed, queries `GET /api/v1/models/user`
  (OpenRouter) or `GET .../models` (`local` endpoints such as Ollama,
  `llama.cpp`, or vLLM), caches discovered tier models and pricing at root-owned
  `/var/lib/diosix/cache/resolved_models.toml` (`0644 root:root`, keyed by a
  SHA-256 `key_fp` fingerprint without writing any raw key), and logs `[byom]`
  decisions to `/var/log/diosix-agent.log`. On `local` providers, probe
  failures warn rather than fail `set-key`.
* `clear-key [--json]` (alias: `unset-key`): Securely scrubs and deletes
  `/var/lib/diosix/keys/llm.secret` and
  `/var/lib/diosix/cache/resolved_models.toml` on a root VM without removing
  any staged `/run/diosix/host.diosixrc`.
* `models [--refresh] [--json]`: Shows the active BYOM tier models, pricing
  tier selection reasons (`default tier`, `configured tier override`, `MODEL`
  `override`, `only model allowed by API key`, `remapped to key allowlist`,
  `openrouter/auto fallback`, `steward diversity rotation`, `delegated to`
  `parent :8081`, or `offline deterministic policy`), and cached upstream
  catalog preview. Pass `--refresh` on a root VM with an OpenRouter API key or
  `local` provider to re-query `GET /api/v1/models/user` or `GET .../models`
  and update `/var/lib/diosix/cache/resolved_models.toml`. By default,
  `allow_auto_fallback = false` so pinned models and `steward_models` fail
  closed on upstream errors; set `allow_auto_fallback = true` in
  `/etc/diosix/agent.toml` to opt in to secondary `openrouter/auto` fallback
  routing within the `240s` gateway budget. `local` calls send clean
  OpenAI-compatible payloads without OpenRouter-only fields and settle at `0`
  micro-USD (`$0`).
* `quota [<vm|cid|self>] [--json]`: Displays resolved provider, conserved
  token, micro-USD, thinking-tier, and per-minute rate limits (`rpm`, `tpm`)
  from `GET /v1/quota` or the gateway ledger.
* `grant <vm|cid> [--tokens N|+N] [--budget-usd USD|+USD] [--max-thinking T]`
  `[--rpm N] [--tpm N] [--json]`: Delegates or tops up a direct child VM's token
  and USD budget within the caller's available ceiling and syncs child manifest
  directives (`--rpm 0` and `--tpm 0` are rejected; `--tokens` alone suffices
  when the parent uses a `local` provider).
* `hold <vm|cid> [--mode restricted|jail] [--json]`: Applies M-mode subtree
  containment and records a monotonic `fence_seq` quarantine hold enforced at
  gateway admission and settlement (`HTTP 423`).
* `release <vm|cid> [--ack-seq N] [--wipe-agent-state] [--json]`: Releases a
  quarantine hold after matching `--ack-seq`, optionally deleting local
  checkpoint, Self-Improvement Memory (SIM), harness overlay, and trace state
  on `self` or stamping `# diosix-agent-wipe-ts:` into a child manifest so it
  clears its state files before restoring `.normal` mode.
* `proxy [--port P] [--daemon]`: Starts the HTTP thinking gateway (`POST
  /v1/infer` with optional `"stream": true` SSE, `GET /v1/quota`, and legacy
  `POST /v1/chat/completions`) on `diosix0` (MAC-bound via `ATF_COM|ATF_PERM`)
  and `/run/diosix/llm.sock` (`SO_PEERCRED`), with `240s` socket timeouts and
  streaming JSON DLP.
* `step [--mode non-sudoer|sudoer|root] [--as-root] [--json]`: Runs one
  reconciliation tick (defaulting to `non-sudoer`, dropping from `UID 0` to
  `UID 1000` unless `--mode root` or `--as-root` is given, and enforcing
  checked `prctl(PR_SET_NO_NEW_PRIVS, 1)` strictly in `non-sudoer` mode—omitted
  in `sudoer` mode so narrowed SUID `doas` rules can run): audits bilateral
  `[contract.*]` clauses (`principal_contract_breach` on `contract` topic),
  reconciles bare and skill-driven `[[units]]` drift (including optional
  `health_port` and `health_expect` HTTP probes under
  `[contract.agent_delivers]`), syncs Charter SHA-384-verified attenuated
  mission files from parent `:8080` `/v1/mission/` on child VMs, polls charter
  proposals (`VOTE_MISSION` after deterministic checks and live semantic LLM
  goal/contract review), executes up to 6 Observe-Act-Verify turns scoped by
  parent vs. child `target_cid` matching with structured `messages[]` tool
  history, progressive `agentskills.io` disclosure (`read_skill`,
  `read_skill_ref`), `<harness_adaptations>` prompt injection,
  `ExecutionGatingInterlock` verification gates (skipped on offline `policy`
  fallback), bounded output capture + observation masking (`ObsLog` sized by
  harness overlay budgets), confined `O_NOFOLLOW` `read_file` checks, grounded
  `topic=task` actions (`spawn_vm`, `hold_vm`, `dsx ctrl` vsock RPCs,
  `grant_quota`, `report_board`, `delegate_task`), heals unread child
  `topic=alert` events (blocking cross-sibling spoof alerts and constraining
  repairs via `AlertActionCeiling` into `repair_receipt`), logs trusted
  execution traces (`evolve_traces.jsonl`, excluding quarantined alert heals)
  with SIM outcome backfilling, seals amendments on top-level VMs, and
  optionally runs `sim_auto_evolve` when tasks complete.
* `sim [status|show|evolve|reset] [options]` (and top-level alias `evolve`):
  Manages Continual Recursive Self-Improvement (CRSI) using SIM (`sim.json`),
  the root-owned trusted computing base (TCB) harness overlay
  (`/var/lib/diosix/cache/harness_overlay.json`, `0640 root:agent`), and
  execution traces (`evolve_traces.jsonl`). Enforces `^P[1-9][0-9]*$` problem
  IDs, XML prompt escaping, monotonic `ExecutionGatingInterlock` floors
  (`max_rejections <= 3`), `O_NOFOLLOW`, and fail-closed `flock`. `status`
  reports current gates, observation budgets, active model/domain, and
  `carried_from` environment transfers; `show [--problem P]` prints tracked
  problem histories, aliases, and active adaptations; `evolve [--problem P]
  [--candidates K] [--thinking T] [--dry-run]` proposes up to `K` (1-4, default
  2) overlay edits, verifying TCB safety invariants and trusted trace replay
  before committing; `reset [--keep-memory]` clears overlay and traces (plus
  `sim.json` unless `--keep-memory` is given). All subcommands accept `--json`
  (`-j`).
* `start [--mode non-sudoer|sudoer|root] [--interval S] [--json]` (alias:
  `restart`): Prepares `/var/lib/diosix/agent` ownership (`1000:1000`, using
  `O_NOFOLLOW` `fchown`/`fchmod`, while keeping
  `/var/lib/diosix/cache/resolved_models.toml` `0644 root:root` and
  `/var/lib/diosix/cache/harness_overlay.json` `0640 root:agent`), writes
  narrowed read-only `/etc/doas.d/agent.conf` rules in `sudoer` mode (blocking
  `apk`, `rc-service`, and raw `dsx`; omitting `PR_SET_NO_NEW_PRIVS` so SUID
  `doas` can run) or removes `doas` SUID and enforces checked
  `prctl(PR_SET_NO_NEW_PRIVS, 1)` in `non-sudoer` mode, and launches the
  background agent daemon cleanly under `UID 1000` (defaulting to
  `non-sudoer`).
* `stop [--json]`: Stops any running background agent daemon cleanly and removes
  `/run/diosix/agent/agent.pid`.
* `run [--mode non-sudoer|sudoer|root] [--interval S] [--daemon]`: Runs `step`
  continuously every `S` seconds (default `5`) with automatic `UID 1000`
  privilege drop.

Default `[tiers]` models (`max_tokens = 4096`, with OpenRouter receiving
`"reasoning": {"effort": "<tier>"}` per call unless `model` overrides tiers):

| Thinking tier | Default model | Use case |
| :--- | :--- | :--- |
| `minimal` | `google/gemini-3.8-flash` | Low-cost background checks and compaction |
| `low` (default) | `google/gemini-4-hydrogen` | Chat, task planning, and alert repairs |
| `medium` | `google/gemini-4-neon` | Multi-step coding and debugging |
| `high` | `google/gemini-4-carbon` | Deep fleet and security analysis |

Examples:
```bash
dsx agent set-key
dsx agent set-key --stdin < .diosixrc
dsx agent clear-key
dsx agent start --mode non-sudoer --interval 5
dsx agent stop
dsx agent skills --json
dsx agent chat
dsx agent chat --once "summarize fleet health and contract state"
dsx agent grant web-leaf --tokens 4096 --budget-usd 0.05 --max-thinking low
dsx agent ask "verify database replica health" --thinking low --json
dsx agent quota web-leaf --json
```

#### Using local LLMs (Ollama, llama.cpp, vLLM, and LM Studio)

Diosix natively supports local OpenAI-compatible inference servers (`provider =`
`"local"`) without cloud API keys or external billing (`cost_micros_usd = 0`).

1. **Choose the right endpoint URL for your deployment:**
   * **QEMU host bridge (default):** Inside QEMU user-mode networking, the
     guest reaches services listening on your host workstation through
     `10.0.2.2`. When you select `provider = "local"` without an endpoint,
     `dsx` defaults to Ollama's address:
     `http://10.0.2.2:11434/v1/chat/completions`.
     Make sure your host server listens on `127.0.0.1` or `0.0.0.0` (for
     example, Ollama default or `OLLAMA_HOST=0.0.0.0:11434` if bridging across
     a host firewall, `llama-server --port 8080`, vLLM on `:8000`, or LM Studio
     on `:1234`).
   * **Physical RISC-V boards on a local area network (LAN):** Point
     `--endpoint` at the inference server's LAN internet protocol (IP) address
     (for example, `http://192.168.1.50:11434/v1/chat/completions`).
   * **Inside the same VM:** Point `--endpoint` at loopback
     (`http://127.0.0.1:8080/v1/chat/completions`).

2. **Configure keyless local inference on the root VM in one command:**

   ```bash
   # Ollama on the QEMU host (auto-discovers models via GET .../v1/models)
   dsx agent set-key --provider local

   # Custom host port (llama.cpp :8080 or vLLM :8000) with explicit model
   dsx agent set-key --provider local \
       --endpoint http://10.0.2.2:8080/v1/chat/completions \
       --model qwen3:8b

   # Token-protected local endpoint (pass bearer token over --stdin)
   printf 'DIOSIX_LLM_API_KEY=local-secret-token\n' | \
       dsx agent set-key --provider local \
       --endpoint http://10.0.2.2:8000/v1/chat/completions \
       --stdin --model qwen3:8b
   ```

   You can also store local settings in `~/.diosixrc` on your host and opt in
   to staging them with `--rc-mode search` (or `--rc-file`), or set per-tier
   models permanently in `/etc/diosix/agent.toml`:

   ```toml
   # Host ~/.diosixrc (opt-in via --rc-mode search or --rc-file)
   DIOSIX_LLM_PROVIDER=local
   DIOSIX_LLM_BASE_URL=http://10.0.2.2:11434/v1/chat/completions
   # Omit DIOSIX_LLM_MODEL to map minimal/low/medium/high from /v1/models
   DIOSIX_LLM_MODEL=qwen3:8b
   # Optional bearer token for authenticated local servers:
   # DIOSIX_LLM_API_KEY=local-secret-token
   ```

3. **Verify discovery, zero-dollar accounting, streaming, and child sharing:**

   ```bash
   dsx agent status
   dsx agent models --refresh
   dsx agent ask "Summarize cluster health in one line." --json
   dsx agent chat --once "Inspect local VM telemetry"

   # Delegate token-only budgets to isolated child VMs (no --budget-usd needed)
   dsx run diosix-node --name local-worker --ram 128M --leaf
   dsx agent grant local-worker --tokens 50000
   dsx agent quota local-worker --json
   dsx ctrl local-worker status
   ```

   Child VMs keep calling the parent thinking gateway at
   `http://diosix-parent:8081/v1/infer` (`provider = "parent"`), sharing the
   host GPU or neural processing unit (NPU) while remaining isolated from the
   host LAN and bounded by token, RPM, TPM, thinking-tier, and quarantine
   limits.

4. **Troubleshooting local endpoints:**
   * Run `dsx agent status` and verify `Resolved provider` is `local` and
     `Endpoint` reaches your server.
   * Run `dsx agent models --refresh` after pulling a new Ollama model so cached
     tiers pick up the new catalog; pass `--model <id>` to pin a single model
     explicitly across all tiers.
   * If `dsx agent set-key` reports `ConnectFailed` inside QEMU, check that the
     host server is running and listening on `127.0.0.1` or `0.0.0.0`, and not
     only an isolated network interface or container bridge.

---

### `dsx swarm`
Connects peer Diosix hosts into a collaborative multi-host swarm fleet on
transmission control protocol (TCP) port `8486` (`iptables.conf` blocks child VM
access to port `8486` over `diosix0` to preserve strict tree isolation).

```bash
dsx swarm <status|serve|join|enroll-peer|allow-peer|propose|sync|
  failover-sync|failover-promote|bootstrap|guest-init|resources|
  validate-appliance> [options]
```

Subcommands:
* `status [--json]`: Shows the host's `ML-DSA-87` node public key (`5,184` hex
  chars), `ML-KEM-1024` encapsulation public key (`3,136` hex chars), active
  charter hash, known peers, and live peer count.
* `serve [--port P] [--daemon]`: Starts the TCP peer server (`8486` by default)
  serving `ML-DSA-87`-signed node state (`GET /v1/swarm/status` alongside the
  peer `ML-KEM-1024` public key), peer handshake and charter adoption (`POST
  /v1/swarm/join`), and encrypted fleet proposal dissemination (`POST
  /v1/swarm/propose`).
* `join <ip[:port]> [--trust-principal <hex|file>] [--json]`: Exchanges signed
  host identity records and `ML-KEM-1024` encapsulation keys (enforcing peer
  enrollment or allowlist admission on `POST /v1/swarm/join`, monotonic
  `failover_epoch` fencing under `flock`, timestamp freshness, and remote stake
  clamping) with a peer host. When the local host is not yet sealed, pass
  `--trust-principal` (or seed `/etc/diosix/principal.pub`) to verify and adopt
  the peer's sealed Principal-signed charter.
* `enroll-peer --node-pub <hex|file> --kem-pub <hex|file> [--key <seed>]`
  `[--out <sig>] [--json]`: Signs a node's `(node_pubkey, kem_pubkey)` binding
  with the Principal `ML-DSA-87` seed (`/etc/diosix/keys/principal_mldsa87`) to
  authorize passwordless zero-touch swarm admission.
* `allow-peer <node_pubkey_hex|file> [--json]`: Adds a peer's `ML-DSA-87`
  public key to `/etc/diosix/swarm-allowlist.txt` for direct admission.
* `propose --file <toml> [--json]`: Evaluates a signed proposal locally and
  disseminates it across every enrolled peer's board and child tree wrapped in
  an authenticated `ML-KEM-1024` + HKDF-SHA-384 + AES-256-GCM envelope signed
  by the sender's `ML-DSA-87` identity key.
* `sync [--json]`: Refreshes peer liveness and state across the local peer list.
* `failover-sync --standby-kem <hex|file> [--out P] [--json]`: Seals critical
  root state under `/var/lib/diosix/` into an authenticated `ML-KEM-1024` +
  `ML-DSA-87` signcrypted bundle (`/var/lib/diosix/failover/standby-bundle.pqc`
  by default) encrypted to the standby root VM's `ML-KEM-1024` public key.
* `failover-promote [--bundle P] [--root-pub P] [--kem-key P]`
  `[--state-dir D] [--guests-out P] [--json]`: Reconstructs
  `/run/diosix/guests.toml` authoritatively from M-mode for all reparented
  direct children and verifies and restores any present signcrypted failover
  state bundle fail-closed (succeeding cleanly if no bundle was staged, and
  failing closed if a staged bundle is tampered or corrupt).
* `bootstrap [--json]`: Bootstraps a Swarm Appliance on Root by syncing
  `swarm.toml` LLM settings, executing verified `startup/root.sh`, spawning
  Stewards with proportional quotas, and sealing the Charter and bundle in
  M-mode.
* `guest-init [--json]`: Verifies a child guest startup script against M-mode
  Charter state and executes `/etc/diosix/startup.sh` once before File
  Integrity Monitoring (FIM) initialization.
* `resources [--json]`: Queries M-mode `GET_HV_INFO` and `GET_INFO` counters to
  report host physical central processing units (pCPUs), random-access memory
  (RAM), and derived proportional Swarm Appliance quotas.
* `validate-appliance <-b|--bundle DIR> [--require-signed] [--json]`: Validates
  a declarative `swarms/<name>/` directory (`swarm.toml`, `charter.toml`,
  prompts, skills, and startup scripts), checking Module-Lattice Digital
  Signature Algorithm (ML-DSA-87) and Secure Hash Algorithm 384 (SHA-384)
  integrity when signed or `--require-signed` is passed.

Examples:
```bash
dsx swarm serve --daemon
dsx swarm allow-peer /tmp/peer.pub --json
dsx swarm join 10.0.2.12 --trust-principal /etc/diosix/principal.pub --json
dsx swarm propose --file /etc/diosix/charter.toml --json
dsx swarm resources --json
dsx swarm validate-appliance -b swarms/ha-service-mesh --require-signed --json
```

---

### `dsx personal`
Manages the desktop guest VM lifecycle and hardware passthrough profiles on
**Diosix Personal** hosts using `/etc/diosix/personal.toml` (and persistent
overrides in `/var/lib/diosix/etc/personal.toml`):

* `status [--json]`: Shows active desktop VM status, active/default profile
  names, `auto_start` state, and `dma_trusted` status.
* `start [profile] [overrides]`: Unbinds any configured platform host driver,
  launches the selected profile (or `default_profile`), and records the running
  context ID in `/run/diosix/personal.cid`. Supports runtime overrides
  `--image`, `--ram`, `--vcpus`, `--pcpu`, `--cmdline`, `--unbind`,
  `--dma-trusted`, `--mmio`, `--irq`, and `--keep-fdt`.
* `stop`: Gracefully stops and reaps the currently running desktop VM and
  releases its delegated MMIO and IRQ assignments.
* `switch <profile> [overrides]`: Stops any active desktop VM, waits for M-mode
  passthrough resource teardown, and boots `<profile>`.
* `configure [--profile <name>] [options]`: Updates `/etc/diosix/personal.toml`
  (and `/var/lib/diosix/etc/personal.toml` when persistent storage is mounted)
  with `--default <profile>`, `--auto-start <true|false>`, `--image <path>`,
  `--ram <mb>`, `--vcpus <n>`, `--cpu-pct <pct>`, `--dma-trusted <true|false>`,
  `--unbind <drv:dev>`, `--mmio <csv>`, `--irq <csv>`, `--keep-fdt <csv>`, or
  `--cmdline <str>`.

Examples:
```bash
dsx personal status --json
dsx personal configure --profile desktop --image desktop.img --ram 2048
dsx personal configure --profile desktop --dma-trusted true --auto-start true
dsx personal start desktop
dsx personal switch workstation
```

---

### `dsx tripwire`
Manages per-child inert honeytokens, drains M-mode security trap events,
verifies the keyed **HMAC-SHA384** tripwire ledger (with `.1`..`.8` rotation
anchors), exports alerts to TLS-enforced security information and event
management (SIEM) sinks, inspects M-mode intrusion detection system (IDS) flow
telemetry (alert-only on protected and steward VMs), and manages fail-closed
in-VM file integrity monitoring (FIM) and router-chained decoy VMs.

```bash
dsx tripwire <subcommand> [options]
```

Subcommands:
* `status [--json]`: Displays tripwire HMAC secret status, FIM baseline
  presence, HMAC-SHA384 ledger chain validity, self `security_traps`, and
  per-child M-mode containment modes and trap counts.
* `seed <vm|cid> [--json]`: Mints and stages an inert `sk-dsx-maint-v1-*`
  honeytoken header inside the target child VM's hypervisor manifest.
* `verify <token> [--json]`: Verifies a canary token in constant time against
  `/var/lib/diosix/keys/tripwire.secret` and returns the attributed child CID
  without printing secret key material.
* `init-guest [--json]`: Materializes staged guest recovery bait files and
  initializes `/var/lib/diosix/tripwire/fim.sha384` at guest boot.
* `fim <--init|--check> [--json]`: Initializes or checks the fail-closed local
  SHA-384 baseline covering `/usr/sbin/dsx`, `/usr/sbin/dropbear`,
  `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/root/.ssh/authorized_keys`,
  `authorized_passkeys`, `/etc/diosix/*.toml` (including `tripwire.toml`),
  `/etc/iptables.conf`, `/etc/ssl/openssl.cnf`, `/etc/init.d/*`, and
  `/etc/doas.d/*`.
* `check [--self-act] [--self-jail] [--json]`: Audits fail-closed local FIM
  hashes (missing baselines or deleted/unreadable files fail closed),
  role-scoped `TCP_LISTEN` ports in `/proc/net/tcp`, and canary file integrity.
  With `--self-act`, logs a `guest_self` event, posts a `security_consult`
  alert upward to `diosix-parent:8485`, and sets self containment to
  `restricted` (or `jail` with `--self-jail`).
* `poll [--json]`: Drains queued M-mode `child_security_trap` events and runs
  the forensic Andon cord on offending children.
* `events [--json]`: Verifies the keyed HMAC-SHA384 chain (and `.1`..`.8`
  rotation anchors) of `/var/lib/diosix/tripwire/events.jsonl` and lists
  recorded tripwire events.
* `siem [--flush|--status|--format <ocsf|syslog|cef>] [--json]`: Exports
  events beyond `/var/lib/diosix/tripwire/siem.cursor` as Open Cybersecurity
  Schema Framework (OCSF) v1.3.0 `Detection Finding` (`class_uid = 2004`)
  JSONL, RFC 5425 TLS syslog (`tls://` port `6514` by default), Common Event
  Format (CEF), or **HMAC-SHA384**-signed HTTPS webhook batches
  (`X-Diosix-Signature-384`) configured in `/etc/diosix/tripwire.toml` with
  certificate hostname/IP verification, canonical IPv6 SSRF blocking, and
  stdin secret loading.
* `ids [--scan] [--json]`: Queries M-mode `FlowStatsArgs` TX/RX counters,
  sibling lateral-probe bitmasks, and child `/v1/heartbeat` ages, optionally
  running an immediate rolling-window egress spike and heartbeat-timeout scan
  (alert-only on protected and steward VMs).
* `decoy <deploy|serve|status> [options]`: Deploys a router-chained decoy
  service VM (`--net router --cmdline diosix.decoy=1`), runs inert listeners
  (`:2222`, `:6379`, `:8088`) bound strictly to the downstream bridge interface,
  or displays registered decoy VM status.
* `dns <subcommand> [options]`: Alias for `dsx dns`, managing the parent and
  router Domain Name System (DNS) canary and exfiltration guard on port 53.

Examples:
```bash
dsx tripwire status --json
dsx tripwire check --json
dsx tripwire poll --json
dsx tripwire events --json
dsx tripwire siem --flush --json
dsx tripwire ids --scan --json
dsx tripwire decoy deploy --name decoy-gw --json
dsx dns status --json
```

---

### `dsx watchdog`
Runs and inspects the isolated non-network security watchdog process
(`diosix-watchdog`, alias `dsx diosix-watchdog`). The watchdog drains M-mode
`child_security_trap` queues every 250 ms and runs IDS flow/heartbeat scans
every 2 seconds in a dedicated process decoupled from HTTP, DNS, and decoy
network daemons so traffic floods or slow clients cannot blind containment.

```bash
dsx watchdog <serve [--daemon]|--daemon|--once|status> [--json]
```

* `serve [--daemon]` / `--daemon`: Starts the non-network watchdog loop
  (recording `/run/diosix/watchdog.pid` and logging to
  `/var/log/diosix-watchdog.log`).
* `--once [--json]`: Executes a single trap-drain and IDS scan tick and prints
  event counts.
* `status [--json]`: Reports whether `diosix-watchdog` is running, its PID, and
  configured polling intervals.

---

### `dsx reseed-entropy`
Reseeds the guest Linux kernel cryptographic random pool from M-mode
`/chosen/rng-seed` and clone manifest entropy (`RNDADDENTROPY` and
`RNDRESEEDCRNG`), or runs the fast 20 ms clone and failover watcher used by
`/usr/sbin/diosix-clone-watch`.

```bash
dsx reseed-entropy [--strict]
dsx reseed-entropy --watch <prev_clone_id>
dsx reseed-entropy --validate-hostname <host>
dsx reseed-entropy --validate-ipv4 <ip>
```

* `--strict`: Fails non-zero unless an independent hardware or M-mode entropy
  source contributes to the reseed.
* `--watch <prev_clone_id>`: Polls M-mode parent status and `# diosix-clone-id:`
  every 20 ms, quarantining network interfaces and signaling daemons immediately
  upon snapshot clone detection or standby root failover promotion.
* `--validate-hostname <host>` / `--validate-ipv4 <ip>`: Validates an RFC 1123
  hostname or IPv4 literal for shell init scripts.

---

### `dsx dns`
Runs the parent and router-VM DNS canary and exfiltration guard on UDP and TCP
port 53 (`diosix0:53` and router `eth0:53`), resolving local `/etc/hosts` names
and enforcing per-child domain allowlists, canary hostnames, base32/hex
secret-in-query detection, and high-entropy subdomain tunneling limits.

```bash
dsx dns serve [--bind <ip>] [--dev <if>] [--port <port>] [--daemon]
dsx dns status [--json]
dsx dns policy [<vm|cid|*>] [--json]
dsx dns allow <vm|cid|*> <*|none|csv> [--json]
dsx dns canary [--list] [--add <domain>] [--remove <domain>] [--json]
dsx dns query <domain> [--server <ip>] [--type <qtype>] [--tcp] [--json]
```

* `serve`: Binds both UDP and TCP sockets on `<bind>:<port>` (strictly
  interface-bound via `SO_BINDTODEVICE`, defaulting to `diosix0`, `lo` when
  `diosix0` is absent on non-routers, or `--dev <if>` on router VMs, with
  bounded worker pools and socket deadlines), answers `/etc/hosts` entries
  locally (returning `NOERROR` with `0` answers on `AAAA` queries so clients do
  not leak internal names upstream), filters DNS rebinding responses, inspects
  `.ip6.arpa` PTR and `_acme-challenge` probes, fails closed when `"*"` is
  absent, canonically re-serializes single-question queries to `[dns]`
  `dns_upstream` in `/etc/diosix/tripwire.toml` (or host `/etc/resolv.conf`
  nameservers), and forwards router-VM detections to the parent
  `POST /v1/tripwire/dns-report` endpoint. `auto_jail_dns_tunnel` defaults to
  `false`, escalating to jail after three sustained detections.
* `status [--json]`: Shows daemon running state, active upstream resolver,
  query totals, local hits, forwarded replies, policy refusals, tripwires fired,
  and configured canary rule count.
* `policy [<vm|cid|*>] [--json]`: Displays
  `/var/lib/diosix/tripwire/dns-policy.tab` or the effective domain allowlist
  for a specific child VM (`*` sets the default).
* `allow <vm|cid|*> <*|none|csv> [--json]`: Persists a wildcard (`*`), deny-all
  (`none`), or allowlist CSV (`alpinelinux.org,cdn-check.com`) in
  `/var/lib/diosix/tripwire/dns-policy.tab`. Unallowed queries return
  `REFUSED`.
* `canary`: Lists, adds (`--add <domain>`), or removes (`--remove <domain>`)
  custom canary domain suffixes in `/var/lib/diosix/tripwire/dns-canaries.txt`
  alongside built-in traps (`canary.diosix.internal`,
  `parent-vault.diosix.internal`, `steward-keys.diosix.internal`,
  `metadata.google.internal`, `instance-data.ec2.internal`) and per-child
  `DIOSIX_RECOVERY_VAULT_HOST`.
* `query <domain>`: Sends a live UDP or TCP (`--tcp`) DNS query to
  `--server <ip>` and `--port <port>` (supporting `A`, `AAAA`, `TXT`, `NULL`,
  `CNAME`, `MX`, or numeric `--type`), printing the response code and resolved
  IPv4 address.

Examples:
```bash
dsx dns status --json
dsx dns allow worker-1 alpinelinux.org,cdn-check.com --json
dsx dns canary --add secrets.corp.internal --json
dsx dns query dl-cdn.alpinelinux.org --server 10.0.3.1 --json
```

---

### `dsx drop-trust`
Permanently drops hardware trust and `can_delegate_passthrough` for the calling
VM, unmapping host physical MMIO pages, disabling direct hardware interrupt
routing, and removing `ALL_PHYSICAL_MEMORY` RWX on PMP fallback hosts.

```bash
dsx drop-trust
```
