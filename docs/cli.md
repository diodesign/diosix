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
| `/etc/diosix/install.toml` | `0644` | Default disk installation profile for expert provisioning (including edition, Personal profile, and large language model (LLM) key import keys). |
| `/etc/diosix/charter.toml` | `0644` | Charter defining steward quorum thresholds, workload units, and isolation rules. |
| `/etc/diosix/agent.toml` | `0644` | Default provider, model, polling interval, budgets, and local proxy port for `dsx agent`. |
| `/etc/diosix/constitution.md` | `0644` | Human- and steward-readable charter rules and operating invariants. |
| `/etc/diosix/system.toml` | `0644` | Declarative multi-domain topology and service routing policy. |
| `/etc/diosix/tripwire.toml` | `0644` | 24-key intrusion detection system (IDS), domain name system (DNS) guard, file integrity monitoring (FIM), and security information and event management (SIEM) export policy. |
| `/etc/diosix/dropbear.conf` | `0644` | Optional root VM SSH bind override (`bind_addr = "<ipv4>"` read by `S50dropbear`, refusing `0.0.0.0` and `diosix0` addresses). |
| `/etc/diosix/principal.pub` | `0644` | Pinned principal `ML-DSA-87` public key (5,184 hex characters) used for swarm admission, appliance validation, and bootstrap verification. |
| `/var/lib/diosix/charter/active.toml` | `0600` | Persisted active sealed charter; read-only `dsx charter` commands read this file before `/etc/diosix/charter.toml` unless `--file` is set. |
| `/var/lib/diosix/keys/` | `0700` | Root-owned (`0:0`) enrolled operator passkeys and internal management keys (files stored with mode `0600`; all `DIOSIX_DATA` image files ship root-owned `0:0`). |
| `/var/lib/diosix/cache/` | `0755` | Root-owned (`0:0`) cache holding `resolved_models.toml` (`0644 root:root`), `contract_state.toml` (`0600 root:root`), and continual recursive self-improvement (CRSI) `harness_overlay.json` (`0640 root:agent`) isolated from `UID 1000` mutations. |
| `/run/diosix/vm-policy-<cid>.toml` | `0600` | Per-child restart policy sidecar written on `dsx run` and patched by `dsx quota` and `dsx pkg` so `dsx restart` preserves full image, boot, verified-boot, passthrough, quota, and containment settings. |
| `/run/diosix/board-policy.toml` | `0600` | Runtime parent message board policy (`max_body_bytes`, `allowed_topics`, and `muted_cids`). |
| `/run/diosix/{llm,board,pkg,lifecycle}.sock` | `0660` | Local `SO_PEERCRED` Unix domain sockets authenticating same-host callers by kernel UID (replacing `127.0.0.1` loopback trust); `lifecycle.sock` (`root:agent`) mediates privileged operations for `non-sudoer` agents. |

---

## Context ID syntax

Commands accepting a `<cid>` or `<target>` argument take relative context IDs
(CIDs), friendly VM names, or symbolic aliases:

| Target | Meaning |
| :--- | :--- |
| `self`, `root`, `current`, or `1` | Refers to the calling VM (`CID_SELF`, `1`). |
| `parent` or `0` | Refers to the immediate parent VM (`CID_PARENT`, `0`). |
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
Architecture   : riscv64
Parent         : hypervisor
Hardware trust : yes
RAM allocation : 256 MB (65536 pages)
Virtual CPUs   : 4
pCPU quota     : 100% (50% delegated, 50% retained)
RAM quota pool : 1536 MB (1024 MB available for children)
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
  Dropbear binary (`mlkem768x25519-sha256` Level-3 hybrid key exchange (KEX)
  without classical fallbacks), CNSA 1.0 NIST P-384 SSH host and management
  keys, `/etc/ssl/openssl.cnf` transport layer security (TLS) 1.3 posture
  (`TLS_AES_256_GCM_SHA384`, `SecP384r1MLKEM1024:MLKEM1024` with optional
  `X25519MLKEM768` fallback, and `mldsa87` with optional CNSA 1.0 or
  `ecdsa_secp256r1_sha256` fallback), M-mode `ML-DSA-87` + `SHA-384` mission
  ABI/seal state, swarm `ML-DSA-87` + `ML-KEM-1024` node keys, enrolled key
  inventory, and Action 6 plan of action and milestones (POA&M) gaps. Always
  reports `ssh_kex_level3_mlkem768x25519`, `ietf_ssh_auth_pending_mldsa87`, and
  `linux_kernel_monolithic_no_mod_sig` in `poam_gaps`, and appends temporary
  gap tokens `tls_group_level3_x25519mlkem768_fallback` and
  `tls_sigalg_p256_transition_fallback` (labeled `(POA&M temporary)` in text
  output) when those TLS fallbacks are enabled; both are temporary transition
  fallbacks so vital external services such as OpenRouter work until they meet
  CNSA 2.0 Level-5. JSON output reports `cnsa_2_0_transition_ready` separately
  from strict `cnsa_2_0_ready`, along with `tls_pqc_enforced`,
  `tls_cnsa_2_0_strict`, `tls_hybrid_transition_fallback`,
  `tls_sigalg_p256_fallback`, and `tls_posture`.
* `host install [options]`: Partitions an NVMe, VirtIO, or SATA disk with a
  three-partition GPT single-volume `DIOSIX_DATA` persistence layout:
  `DIOSIX_BOOT` (partition 1, default 256 MB FAT32, reserved empty and
  unmounted), `DIOSIX_STATE` (partition 2, default 512 MB ext4, reserved empty
  and unmounted), and `DIOSIX_DATA` (partition 3, remaining capacity ext4,
  mounted at `/var/lib/diosix` holding `boot/slot_a`, `boot/slot_b`, `etc`,
  `state`, `charter`, `images`, `disks`, `iso`, and `keys`). Writes
  `/var/lib/diosix/install.receipt` only after target seeding succeeds.
  Restricted to the top-level VM (`has_parent == 0`). Defaults to seat profile
  `headless-serial` unless detected or overridden in config. Explicit CLI flags
  override values loaded from `--config`.
  * `--mode basic|expert`, `-m <mode>`: Selects the `basic` profile or the
    declarative `expert` profile (auto-loading `/etc/diosix/install.toml` when
    `--config` is omitted in `expert` mode).
  * `--disk <dev>`, `--target <dev>`, `-d <dev>`: Target block device or disk
    image path. Accepts `/dev/<disk>` or `/var/lib/diosix/<img>` without `..`;
    `/tmp/` paths are forbidden (`DSX-121`). When omitted (or left at
    `/dev/vda`), probes `/dev/nvme0n1`, `/dev/vdb`, `/dev/vda`, and `/dev/sda`
    in order and falls back to `/dev/vda`.
  * `--config <file.toml>`, `-c <file.toml>`: Declarative installation manifest
    (implies `--mode expert`; defaults to `/etc/diosix/install.toml` in expert
    mode). Under `[install]`, supports `mode`, `target_disk` (or `disk`),
    `hostname`, `seat_profile` (or `seat`), `boot_part_mb`, `state_part_mb`,
    `enable_stewards`, `standby_root` (or `standby_root_vm`), `edition`,
    `personal_image`, `personal_dma_trusted`, `personal_auto_start`, and
    `llm_key_file`.
  * `--hostname <name>`: Hostname recorded in `/var/lib/diosix/install.receipt`
    (1 to 64 RFC-1123 alphanumeric, hyphen, or dot characters; cannot start or
    end with `-` or `.`).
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
  * `--json`, `-j`: Prints JSON output including `status` (`installed` or
    `dry_run`), `mode`, `target_disk`, `hostname`, `seat_profile` (default
    `headless-serial`), `storage_layout` (`"single_volume_diosix_data"`),
    `partitions` (`DIOSIX_BOOT` and `DIOSIX_STATE` with
    `role: "reserved_empty"` and `mounted: false`; `DIOSIX_DATA` with
    `role: "persistent_root"`, `mounted: true`,
    `mountpoint: "/var/lib/diosix"`, and `slots: ["slot_a", "slot_b"]`),
    `enable_stewards`, `standby_root_vm`, `edition`, `personal_image`,
    `personal_dma_trusted`, and `personal_auto_start`.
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
  ext4, or FAT32 disk images. Built-in aliases include `diosix-node`,
  `linux-guest`, `steward` (and `steward.elf`, resolving to `diosix-node.elf`),
  `cli` (`linux-cli.elf`), and `guest-shim`. Other bare names resolve against
  the current directory and `/var/lib/diosix/images/`.
* `--name <name>`, `-n <name>`: Friendly name for the VM (defaults to the
  domain name or image basename).
* `--vcpus <N>`: Logical vCPUs advertised in the child's DTB (1 to 4,096;
  defaults to 1).
* `--ram <size>`: Logical RAM size advertised in the child's DTB (such as
  `256M` or `2GiB`; must fit within `--ram-quota`).
* `--pcpu <1-90>`, `--pcpu-quota <1-90>`: Physical CPU (pCPU) time percentage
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
* `--cdrom <iso|img|path>` (or `--iso <path>`, `--media <path>`): Stages a
  read-only `.iso`, `.img`, or `.raw` installer image of up to 2 GiB (bounded
  by assigned child RAM) from `/var/lib/diosix/iso/` into child RAM (including
  raw installers such as `install79-riscv64.img`). Bare names without an
  extension resolve as `<name>.iso`. Each child boot has a single staged in-RAM
  media slot; if both `--cdrom` and `--disk` are passed, `--cdrom` takes
  precedence as the staged payload.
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
* `--kernel-sha384 <96-hex>`: Pins the expected 96-character hex SHA-384
  digest injected into `/chosen/diosix,kernel-sha384` for `guest-shim`
  verified-boot launches. When omitted on shim boots, `dsx run` auto-hashes
  ISO9660 boot candidates or direct shim kernel payloads.
* `--initrd-sha384 <96-hex>`: Pins the expected 96-character hex SHA-384
  digest injected into `/chosen/diosix,initrd-sha384` for `guest-shim`
  verified-boot launches. When omitted, `dsx run` auto-hashes attached
  `--initrd` or ISO9660 initrd files.
* `--arch <arch>`, `-a <arch>` (or a bare `<arch>` positional token): Guest
  architecture (`riscv64` or `riscv32`; `aarch64` and `x86_64` are recognized
  and report that cross-architecture emulation is not yet enabled).

On launch, `dsx run` writes a `0600` per-child sidecar at
`/run/diosix/vm-policy-<cid>.toml` recording the full image path, DTB, initrd,
verified-boot SHA-384 digests, passthrough ranges, IRQs, FDT prefixes, quotas,
package ceilings, DNS allowlists, LLM limits, and agent mode so `dsx restart`
preserves all settings—including on confidential, steward, and standby root
VMs whose manifests are locked after startup.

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
dsx net route <vm|cid> [--via] <router-vm|cid|parent|root>
```

* `status` (alias: `list`, or bare `dsx net`): Lists each active child VM's
  CID, name, IP, mode (`none`, `local`, `wan`, `router`), upstream gateway, and
  WAN state.
* `grant <vm|cid> [wan|router|local|none]` (alias: `allow`): Grants outbound
  WAN access (`wan` by default) or router role to a running child VM (clamped
  to the parent's own network ceiling) and persists the mode to `guests.toml`.
  Mode aliases are accepted across both `dsx run --net` and `dsx net grant`:
  `none` (`isolated`, `airgap`, `off`), `local` (`host`, `internal`), `wan`
  (`internet`, `external`), and `router` (`gateway`, `filter`).
* `revoke <vm|cid>` (alias: `deny`): Revokes WAN access from `<vm|cid>`,
  returning it to `local` (parent-child link only) and flushing active flows.
* `isolate <vm|cid>`: Air-gaps `<vm|cid>` in M-mode, blocking all packet
  transmission and reception.
* `route <vm|cid> [--via] <router-vm|cid|parent|root>`: Chains `<vm|cid>`'s
  network traffic through an active running `<router-vm>` (rejected for `none`
  air-gapped VMs or non-router targets) or restores direct parent routing
  (`parent`, `root`, `0`, or `1`).

When staging child network manifests, `dsx net` stamps
`# diosix-net-gw-ports:` to `53,67,2222,6379,8080,8081,8088,8485` for children
routed through a registered decoy router VM and `53,67,8080,8081,8485` for
children routed through the parent or a standard router VM (omitted for `none`).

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
`dsx ssh` (aliases: `dsx login`, `dsx exec`) has been removed and always fails
closed. Dropbear SSH runs strictly on the root VM (`HAS_PARENT=0`) for operator
login with all forwarding disabled and explicit non-wildcard binds; inner VMs
(`HAS_PARENT=1`) disable Dropbear completely and omit `dbclient`. To manage or
bootstrap inner VMs, use `dsx ctrl` (typed zero-shell M-mode remote procedure
calls (RPCs)), `dsx console <name|cid>`, or principal-signed startup units
(`startup/units/<id>.sh` and `startup/stewards/<id>.sh`) in mission bundles.

---

### `dsx ctrl`
Controls direct child VMs over typed, zero-shell M-mode hypervisor control
RPCs authenticated by `DIOSIX.CTRL_SEND` (`FID 39`) and `DIOSIX.CTRL_RECV`
(`FID 40`, `src_cid = 0` for the immediate parent). Arbitrary shell commands
(`cmd`, `argv`, and unknown JSON fields) are unconditionally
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
Validates that the target child VM is registered in `/run/diosix/guests.toml`
and that its saved image, media, and DTB paths resolve cleanly before stopping
the running instance. Reboots the VM using the saved state from
`/run/diosix/vm-policy-<cid>.toml` and `guests.toml`—preserving image path,
vCPU count, RAM and quota pools, attached media, initrd, custom DTB,
verified-boot SHA-384 digests, passthrough MMIO/IRQ/FDT settings, IP address,
upstream router CID, manifest capability policies, LLM and DNS ceilings,
hardware trust flag, and IDS heartbeat seeding.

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
pools, pCPU percentages, and logical limits.

```bash
dsx quota [cid|self] [--pcpu|--pcpu-quota <pct>] [--ram <MB>] \
    [--vcpus <N>] [--depth <N>] [--descendants <N>]
```

* `cid|self`: Target VM to inspect or update (defaults to `self`). Querying or
  updating `parent` (`0`) fails closed.
* `--pcpu <pct>`, `--pcpu-quota <pct>`: On a direct child VM, sets the pCPU
  percentage delegated to that child from `1` to `90` (enforcing the 90%
  `MAX_CHILD_PCPU_QUOTA_PCT` ceiling because M-mode reserves 10% parent
  headroom, bounded by the parent's available pool). On `self`, monotonically
  lowers the calling VM's own pCPU quota (`1` to `99` to lower from 100%; `1`
  to `100` accepted).
* `--ram <MB>`: Updates the physical RAM quota pool in megabytes. Lowering a
  running child VM's pool below its currently faulted pages triggers an
  out-of-memory (OOM) stop of that child.
* `--vcpus <N>`: Sets the logical vCPU ceiling (1 to 4,096).
* `--depth <N>`: Sets maximum child nesting depth (`0` locks to zero via
  `QUOTA_ZERO_SENTINEL`).
* `--descendants <N>`: Sets maximum descendant VM count (`0` locks to zero via
  `QUOTA_ZERO_SENTINEL`).

Passing `self` lets a VM permanently lower its own RAM and pCPU quotas before
running untrusted workloads.

Examples:
```bash
# View current quotas, free RAM pool, and pCPU delegation
dsx quota

# Grant child VM 2 50% of parent pCPU time and a 512 MB RAM pool
dsx quota 2 --pcpu 50 --ram 512

# Monotonically lower the calling VM's own pCPU and RAM pools
dsx quota self --pcpu 50 --ram 256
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
* `show [--file|-f <path>] [--hv|--hypervisor] [--cid|-c <cid>]`: Prints the
  manifest from `/etc/diosix/manifest.toml`, `/etc/diosix/system.toml`, a file
  path, or hypervisor memory (`--hv` / `--hypervisor`; passing `--cid` implies
  `--hv`).
* `validate <file.toml>`: Checks manifest syntax and capability rules.
* `prune <system.toml> --domain|-d <name> [-o|--out <out.toml>]`
  `[--cid|-c <cid>] [--parent|-p <cid>]`: Generates a pruned child manifest
  containing only the routes `<name>` is allowed to require.
* `resolve <service_alias> [--manifest|-m <file.toml>]` (or `dsx resolve`):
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
* `create <name> [--size|-s <size>]` (alias: `add`): Creates an ext4 virtual
  disk image (defaults to `1GiB`) in userland (`mkfs.ext4`) with `O_EXCL` so
  existing or attached disks are never overwritten, and seeds the default guest
  kernel and NoCloud cloud-init files.
* `seed <name> [--hostname|-h <name>] [--ip <ip>] [--gateway <ip>]`
  `[--pubkey|-k <file>]` (alias: `provision`): Updates an unattached regular
  ext4 virtual disk image strictly in userland via `debugfs` (searching
  `/usr/local/sbin/debugfs`, `/sbin/debugfs`, and `/usr/sbin/debugfs`; fails
  closed if `debugfs` is absent with no host kernel loop-mount fallback,
  enforcing `O_NOFOLLOW` confinement and YAML validation) to write
  `/etc/hostname`, `/etc/network/interfaces`, and NoCloud cloud-init seed
  files. Defaults to `<subnet_prefix>2` (`10.0.3.2` on the default subnet) for
  `--ip` and derives `--gateway` as `<a.b.c>.1` from `--ip` (or
  `<subnet_prefix>1`, `10.0.3.1` by default, when `--ip` is omitted).
* `list [--json|-j]` (alias: `ls`): Lists virtual disks with their size,
  format, attached VM, and file path.
* `info <name>`: Shows format, capacity, path, and attachment state for a disk.
* `delete <name>` (alias: `rm`): Deletes an unattached disk image (refuses to
  delete disks currently attached to a running VM).
* `resize <name> --size|-s <size>`: Extends an unattached disk image (shrinking
  is not supported).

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
* `save <name|cid> [snap_id | --name|-n <snap_id>]` (alias: `create`): Checks
  `fstatfs` free disk headroom (preserving a 64 MiB reserve), saves a running
  child VM's RAM pages, architectural state, `base_gpa`, and quota metadata
  with `0600` permissions (`snap_id` defaults to `snap-1`), and writes an
  `ML-DSA-87` + `SHA-384` authenticated `.snap` manifest.
* `list [--json|-j]` (alias: `ls`): Lists saved snapshots and their target VMs.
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
installer media (`.iso` and raw `.img` images) in `/var/lib/diosix/iso/`
(alias: `dsx iso`).

```bash
dsx image <subcmd> [options]
```

Subcommands:
* `list [--remote] [--json]` (or `ls`): Lists local kernels, steward images,
  ISOs, and raw `.img` installer images with their tier, OS family, and format
  (`elf`, `iso9660`, or `raw`). Pass `--remote` (`-r`) to include remote
  catalog entries.
* `catalog [--json]`: Lists entries from `/etc/diosix/catalog.toml` (or the
  built-in catalog if absent), including immutable versioned distribution
  installer images—such as Debian, Alpine, and FreeBSD `.iso` images plus
  `openbsd-riscv64` (`alias = "openbsd"`, `format = "raw"`,
  `install79-riscv64.img`)—and the steward VM image. Rolling mutable URLs such
  as NetBSD daily snapshots are rejected. You can add custom HTTPS or `file://`
  mirror entries with pinned `sha256` or `sha384` digests to
  `/etc/diosix/catalog.toml`.
* `pull <catalog-id|url> [--name <name>] [--sha256 <hex>|--sha384 <hex>]`
  `[--allow-unverified] [--json]` (or `fetch`): Downloads an image by catalog
  ID or from an immutable `https://` (`--max-redirect=0`) or `file://` URL.
  Routes both `iso9660`/`.iso` and `raw`/`.img` installer media (such as
  `openbsd-riscv64` -> `/var/lib/diosix/iso/install79-riscv64.img`) into
  `/var/lib/diosix/iso/`, and kernels into `/var/lib/diosix/images/`. Catalog
  pulls—including local built-in ELFs—verify the file against the pinned
  SHA-256 or SHA-384 digest in `/etc/diosix/catalog.toml` and exit non-zero on
  mismatch; direct URL pulls require `--sha256` or `--sha384` unless
  `--allow-unverified` is passed explicitly.
* `import <file> [--name <name>]` (or `add`): Copies a local kernel, `.iso`, or
  `.img` installer image into the repository (placing `.iso` and `.img` files
  in `/var/lib/diosix/iso/` and kernels in `/var/lib/diosix/images/`).
* `verify <name> [--sha256 <hex>|--sha384 <hex>] [--json]`: Resolves catalog
  IDs, aliases (including `openbsd` / `openbsd-riscv64`), and `.iso`/`.img` or
  kernel filenames, computes SHA-256 and SHA-384 digests in a single
  `O_NOFOLLOW` pass, verifies against the requested flag or catalog entry, and
  exits non-zero on mismatch or when no expected digest exists.
* `delete <name>` (or `rm`): Removes a kernel from `/var/lib/diosix/images/` or
  an `.iso`/`.img` installer image from `/var/lib/diosix/iso/`.

Examples:
```bash
# Browse the catalog (/etc/diosix/catalog.toml)
dsx image catalog

# Pull the steward VM image (verifies pinned SHA-256)
dsx image pull steward

# Pull the FreeBSD ISO and OpenBSD raw .img installer
dsx image pull freebsd-riscv64
dsx image pull openbsd-riscv64
dsx image verify openbsd

# Pull from a custom HTTPS URL with SHA-256 verification
dsx image pull https://mirror.example.org/diosix/custom-kernel.elf \
    --name custom.elf \
    --sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

# Import and verify a local ISO against the pinned catalog entry
dsx image import debian-13.7.0-riscv64-netinst.iso
dsx image verify debian-riscv64

# Or import under a custom name and verify with an explicit digest
dsx image import debian-13.7.0-riscv64-netinst.iso --name debian-13.iso
dsx image verify debian-13.iso --sha384 <96-hex-digest>

# List and delete local images
dsx image list
dsx image delete debian-13.iso
```

---

### `dsx install-guest`
Downloads and verifies an installer image (`.iso` or raw `.img`, up to 2 GiB
and bounded by assigned child RAM), verifies any pre-existing cached media
fail-closed via `O_NOFOLLOW` against its pinned catalog digest (or explicit
`--sha256`/`--sha384`), provisions a virtual disk file in
`/var/lib/diosix/disks/`, and launches the guest through the supervisor-mode
(S-mode) guest bootloader shim.

```bash
dsx install-guest <os-name|iso|img> [--name <vm>] [--disk <disk>] \
    [--size <size>] [--vcpus <N>] [--ram <size>] \
    [--sha256 <hex>|--sha384 <hex>] [--allow-unverified]
```

* `os-name|iso|img`: Catalog ID, alias (such as `alpine-riscv64`, `debian`,
  `freebsd`, or `openbsd-riscv64` / `openbsd` for `install79-riscv64.img`), or
  path/name of an `.iso` or `.img` installer image under `/var/lib/diosix/iso/`
  up to 2 GiB.
* `--name <vm>`: Friendly name for the guest VM.
* `--disk <disk>`: Target disk name in `/var/lib/diosix/disks/` (created if
  absent).
* `--size <size>`: Target disk size (defaults to catalog size or `4GiB`).
* `--vcpus <N>`: vCPU count (defaults to catalog count or 2).
* `--ram <size>`: Logical RAM size (defaults to catalog size or `1024M`).
* `--sha256 <hex>` / `--sha384 <hex>`: Explicit expected digest for local
  `.iso` or `.img` media not matched in `/etc/diosix/catalog.toml` (required
  unless `--allow-unverified` is explicitly supplied).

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
* `status [--json|-j]`: Shows authentication status, boot mode, seat profile,
  attached FIDO2 USB tokens (reporting `/dev/hidraw0` or `/dev/hidraw1`),
  TPM 2.0 presence (`/dev/tpmrm0` or `/dev/tpm0`), and enrolled passkey count.
* `list [--json|-j]` (alias: `ls`): Lists enrolled passkeys in
  `/var/lib/diosix/keys/authorized_passkeys` with their kind, key type, SHA-256
  fingerprint, and label.
* `enroll [--pqc] [--key-out <path>] [--comment <str>]`
  `[--key|-k <pubkey>|--file|-f <path>|--tpm|--fido2|--qr]`
  `[--label|-l <name>] [--allow-classical] [--stdin|--passphrase-stdin]`
  `[--json|-j]`: Enrolls up to 64 passkeys into `authorized_passkeys` and
  `/root/.ssh/authorized_keys` (under exclusive `flock`). Passing
  `--passphrase` on argv is forbidden so secrets never appear in
  `/proc/<pid>/cmdline`; supply passphrases via `--stdin`
  (`--passphrase-stdin`) or the `DIOSIX_PASSKEY_PASSPHRASE` environment
  variable.
  * `--pqc`: Generates a CNSA 2.0 hedged `ML-DSA-87` keypair
    (`ssh-mldsa87@diosix.org`), seals its 32-byte private seed at rest to
    `--key-out` (default `/var/lib/diosix/keys/passkey_mldsa87`, mode `0600`,
    rejecting raw plaintext seed files on load), and enrolls the public key.
    Seeds seal as `DSXKEY1:argon2id:...` (Argon2id `t=2`, `m=19 MiB`, `p=1` +
    AES-256-GCM) when a passphrase is provided, `DSXTPM1:...` under TPM 2.0
    Owner-SRK when `/dev/tpmrm0` is present without a passphrase, or
    `DSXKEY1:hkdf:...` (HKDF-SHA384 wrapped with `0600` `.passkey_seal.key`)
    for headless hosts without TPM 2.0.
  * `--key` / `--file`: Enrolls an `ssh-mldsa87@diosix.org` or CNSA 1.0
    `ecdsa-sha2-nistp384` public key directly. Enrolling FIDO2 keys
    (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) via
    `--key`/`--file` or classical `ssh-ed25519` keys requires
    `--allow-classical`. Classical `ecdsa-sha2-nistp256` keys are always
    rejected.
  * `--tpm`: Mixes `/dev/tpmrm0` `TPM2_GetRandom` retry output into a fresh
    `ML-DSA-87` seed and seals it under the TPM Owner-SRK via
    `TPM2_Create`/`TPM2_Load`/`TPM2_Unseal` as a `DSXTPM1` blob in
    `/var/lib/diosix/keys/passkey_mldsa87` (failing closed if `/dev/tpmrm0` is
    unavailable). M-mode PCR measured boot and `TPM2_Quote` remote swarm
    attestation are not yet implemented.
  * `--fido2`: Invokes `ssh-keygen -t ed25519-sk -O verify-required` with a
    unique per-enrollment key filename (`UP|UV` user verification and strictly
    monotonic signature counters persisted in `0600`
    `/var/lib/diosix/keys/fido2_counters.tab` enforced; fails closed on
    rollback, replay, or corrupt rows) and enrolls the public key without
    needing `--allow-classical`.
  * `--qr`: Prints a WebAuthn QR pairing URI containing a fresh 256-bit nonce
    and records the challenge in `/run/diosix/auth_challenge.state`.
* `revoke <id|fingerprint|label> [--json|-j]` (aliases: `remove`, `rm`):
  Removes a passkey by 1-based index, SHA-256 prefix, or label from
  `authorized_passkeys`, `/root/.ssh/authorized_keys`, and
  `fido2_counters.tab`.
* `challenge [--json|-j]`: Writes a single-use 256-bit challenge nonce to
  `/run/diosix/auth_challenge.state` with a 120-second monotonic-clock
  time-to-live (TTL) for serial challenge-response verification.
* `sign <challenge> [--key|-k <seed-path>] [--stdin|--passphrase-stdin]`
  `[--json|-j]`: Unseals the stored `ML-DSA-87` private seed (default
  `/var/lib/diosix/keys/passkey_mldsa87`; reads passphrases from `--stdin` or
  `DIOSIX_PASSKEY_PASSPHRASE` and rejects `--passphrase` in argv), signs
  `diosix-auth-sign-v1:<challenge>` with FIPS 204 hedged `ML-DSA-87`, and
  prints the 9,254-hex-character signature.
* `verify <signature-hex> [--challenge|-c <str>] [--policy pqc|cnsa|any]`
  `[--allow-classical] [--json|-j]`: Consumes the active challenge nonce and
  verifies the hex signature strictly over `diosix-auth-sign-v1:<challenge>`
  against enrolled public keys. Defaults to `--policy pqc` (`ML-DSA-87` only);
  `--policy cnsa` also permits ECDSA P-384 (192-char raw or DER), and
  `--policy any` (or `--allow-classical`) also permits enrolled FIDO2 (`UP|UV`
  + monotonic counter) and Ed25519 (128-char) signatures.

Examples:
```bash
dsx auth status
dsx auth enroll --pqc --comment cnsa2-operator
dsx auth enroll --file ~/.ssh/id_ed25519_sk.pub --allow-classical \
    --label yubikey-5-nfc
dsx auth enroll --tpm --label platform-tpm
dsx auth enroll --qr
dsx auth challenge
dsx auth sign diosix-challenge:<64-hex>
dsx auth verify <mldsa87-signature-hex>
dsx auth verify <ecdsa-p384-signature-hex> --policy cnsa
dsx auth verify <fido2-or-ed25519-sig-hex> --allow-classical
```

---

### `dsx charter`
Manages `/etc/diosix/charter.toml`, module-lattice digital signature algorithm
(`ML-DSA-87`) principal signing, `SHA-384` digests, M-mode charter and mission
sealing, conserved RAM quota-stake voting, steward quorum ratification votes,
whisper consensus frames, steward resets, and standby root VM failover (alias:
`dsx steward`). Invoking `dsx charter` with no subcommand defaults to `status`
(`help` / `--help` prints usage).

Read-only subcommands (`status`, `contract`, `propose`, and `audit`) read
`/var/lib/diosix/charter/active.toml` when present and fall back to
`/etc/diosix/charter.toml` unless `--file` (`-f`) is specified. On unsealed
hosts, `/etc/diosix/principal.pub` pins the trusted 5,184-hex principal
`ML-DSA-87` public key.

```bash
dsx charter \
    <status|contract|deploy|keygen|sign|verify|disseminate|vote> [opts]
dsx charter \
    <propose|ratify|whisper|reset-steward|failover|audit|help> [opts]
```

Subcommands:
* `status [--file|-f <path>] [--json|-j]`: Shows the parsed charter
  (`[charter]`, `[spec]`, and `[invariants]` including `max_host_stake_pages`),
  SHA-384 digests (`file_sha384`, `mmode_sha384`, `mission_sha384`),
  `ML-DSA-87` principal signature status (`valid`, `invalid`, `unsigned`, or
  `unloaded`), M-mode seal state, conserved stake tally, live M-mode quorum and
  standby counts (`mmode_quorum_required`, `mmode_quorum_total`,
  `mmode_standby_replicas`, and live `quorum_required`/`quorum_total`/
  `standby_replicas` overriding file defaults when sealed), minimum steward
  count, failover epoch, containment mode, and `root_heartbeat_ticks`.
* `contract [--file|-f <path>] [--json|-j]`: Evaluates bilateral
  `[contract.principal_provides]` and `[contract.agent_delivers]` obligations
  against live system state (LLM credentials, quotas, required packages and
  images, WAN uplink), prints `FULFILLED` or `BREACHED`, persists transition
  state (`fulfilled=true|false` and `reason=<code>`) to
  `/var/lib/diosix/cache/contract_state.toml`, and posts
  `principal_contract_breach` or `contract_resumed` on parent board topic
  `contract`.
* `deploy [--file|-f <path> | --bundle|-b <dir>] [--trust-first-seal]`
  `[--json|-j]` (alias: `seal`): Loads either `/etc/diosix/charter.toml` or a
  directory mission bundle read once in memory with `openat(O_NOFOLLOW)` +
  `statx(AT.EMPTY_PATH)` (1 MiB total cap, 256 KiB per file, UTF-8 regular
  files only, no unlisted entries), verifies the `[charter]` `ML-DSA-87`
  principal signature, file digests, and `[spec]`/`[invariants]`/`[[units]]`
  anti-ransomware and isolation checks, stages the bundle and `active.toml`
  atomically with rollback protection, and seals in M-mode (`SEAL_CHARTER` and
  `SEAL_MISSION`). On unsealed hosts, `/etc/diosix/principal.pub` pins the
  expected principal key for both `--file` and `--bundle` deploys and overrides
  `--trust-first-seal`; when pinned, unsigned `--file` deploys always fail
  closed even if `--trust-first-seal` is passed. On unsealed hosts without
  `/etc/diosix/principal.pub`, both `--file` (signed or unsigned) and
  `--bundle` deploys fail closed unless `--trust-first-seal` is passed
  explicitly to opt in to trusting the initial seal. Amending an already-sealed
  principal mission requires both a fresh valid `ML-DSA-87` signature from the
  sealed principal key and supermajority approval (`>= stake_quorum_pct`,
  default `67%`) across conserved physical RAM stake. Allowed mission bundle
  layout under `/var/lib/diosix/charter/bundle/`:
  * `charter.toml` (required) plus optional `swarm.toml`, `INSTRUCTIONS.md`,
    and `RULES.md`.
  * `prompts/root.md`, `prompts/stewards/<id>.md`, and `prompts/units/<id>.md`.
  * `startup/root.sh`, `startup/stewards/<id>.sh`, and `startup/units/<id>.sh`.
  * `skills/<name>/SKILL.md` with optional `references/`, `scripts/`, and
    `assets/` subdirectories (names cannot shadow reserved `diosix-*` platform
    skills).
* `keygen [--priv|-p <path>] [--pub <path>] [--json|-j]`: Generates a mode
  `0600` `ML-DSA-87` principal seed and public key (`principal_mldsa87` and
  `principal_mldsa87.pub` in `/etc/diosix/keys/` by default; `5,184`-hex
  public key).
* `sign [--file|-f <path> | --bundle|-b <dir>] [--key|-k <priv>]`
  `[--out|-o <path>] [--json|-j]`: Stamps `[bundle]` SHA-384 digests when
  signing a directory bundle and writes `principal_pubkey` (`5,184` hex chars)
  and `signature` (`9,254` hex chars) under `[charter]` in `charter.toml`. Once
  sealed in M-mode, a principal `ML-DSA-87` key is permanently immutable and
  cannot be rotated.
* `verify [--file|-f <path> | --bundle|-b <dir>] [--against <baseline>]`
  `[--pubkey <hex>] [--json|-j]`: Verifies the attached `ML-DSA-87` signature,
  checks `[bundle]` SHA-384 file integrity on directory bundles, and enforces
  transition invariants against an active baseline charter (rejecting
  zero-replica drops, weakened unit `confidential_memory` or WAN isolation, or
  unratified volume encryption and wipe flags).
* `disseminate [--file|-f <path>] [--port P] [--json|-j]`: Stages
  `/run/diosix/charter/pending.toml` and broadcasts the signed proposal down
  the local `dsx board` on topic `charter` for child VMs to inspect and vote.
* `vote [--file|-f <path>] [--approve|--reject|--auto] [--port P] [--json|-j]`:
  Evaluates the pending proposal (or `--file`), rejecting `--approve` with
  `ConstitutionalViolation` when transition invariants fail, records the
  caller's conserved RAM quota-stake vote in M-mode (`VOTE_MISSION`), and posts
  a signed vote receipt to the parent board.
* `propose <action> [--unit <id>] [--count <N>] [--total <M>] [--quorum]`
  `[--file|-f <path>] [--json|-j]`: Evaluates a proposed action offline against
  the invariants in `charter.toml`. Accepts hyphenated or underscored names:
  `amend-charter`, `terminate-steward` (alias `retire-steward`),
  `reset-steward`, `root-failover` (alias `promote-standby-root`),
  `terminate-units` (alias `terminate-vm`), `delete-volume`, `export-volume`,
  and `enable-wan-egress`.
* `ratify [--op <OP>] [--target <cid> | <cid>] [--aux-cid <cid>] [--json|-j]`:
  Casts a steward ratification vote in M-mode. Restricted to steward VMs (CIDs
  2 through 63); the top-level VM cannot vote. `--op` selects one of 9 actions
  (hyphen or underscore forms): `steward-default`, `amend-charter`,
  `root-failover`, `reset-steward`, `root-terminate-steward`,
  `root-quota-steward`, `root-contain-steward`, `root-run-steward`, or
  `host-shutdown`. Pass `--aux-cid <cid>` when an operation names a second CID
  (such as a standby root target).
* `whisper [send|recv] [options] [--json|-j]`: Sends or reads Byzantine
  fault-tolerant (BFT) whisper frames across M-mode steward rings (defaults to
  `recv` when omitted):
  * `send [--to <cid>]`
    `[--type <heartbeat|propose|ratify|reset-vote|failover-vote>]`
    `[--payload <str>]`: Sends a whisper frame via M-mode (printable ASCII
    payload up to 128 bytes). `--from` is rejected (`DSX-119`) because M-mode
    authenticates the sender CID directly.
  * `recv [--frame <str>]`: Reads the next queued whisper frame from M-mode or
    parses `--frame`.
* `reset-steward <cid> [--json|-j]`: Verifies the immutable SHA-384 golden-image
  digest captured in M-mode, wipes dirty steward RAM with Stage-2 TLB
  shootdowns, reloads the verified golden RAM pages, and resets steward VM
  `<cid>` virtual CPUs and rings to its initial entry point in place after
  steward quorum ratification.
* `failover [--standby <cid> | <cid>] [--json|-j]`: Promotes a standby root VM
  to active root VM after steward quorum ratification, reparenting surviving
  child VMs without rebooting the host. Pair with `dsx swarm failover-sync`
  before promotion and `dsx swarm failover-promote` after promotion to
  replicate root keys, `active.toml`, and the full verified `charter/bundle/`
  tree (`prompts/*`, `skills/*`, `startup/*`, and top-level files).
* `audit [--file|-f <path>] [--json|-j]`: Confirms `/etc/diosix/charter.toml`
  (or `active.toml`) exists, is sealed in M-mode, and matches the sealed M-mode
  SHA-384 digest.

Examples:
```bash
dsx charter keygen --priv /var/lib/diosix/keys/principal.key \
    --pub /etc/diosix/principal.pub
dsx charter sign --file /etc/diosix/charter.toml \
    --key /var/lib/diosix/keys/principal.key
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
* `serve [--port|-p P] [--daemon|-d]`: Starts the attenuating APK proxy server
  on `diosix0:8080` and `/run/diosix/pkg.sock` (`SO_PEERCRED`), enforcing a
  32 MiB gzip decompression cap, Stream-3 `datahash` + `.SIGN.*` verification,
  bounded LRU caching, and HTTPS `BOOT_SERVER` upstream fetches. Serves `GET`
  and `HEAD /v1/images/diosix-node.elf` to any running non-leaf child VM
  (checked via `/run/diosix/guests.toml` for steward, confidential, and standby
  VMs and via `# diosix-leaf:` for normal children; returns `403 Forbidden` for
  leaf VMs, stopped VMs, or `CID_SELF`), per-workload attenuated,
  SHA-384-verified mission routes under `/v1/mission/` (`manifest.json`,
  `charter.toml`, `instructions.md`, `rules.md`, `startup.sh`,
  `skills/<name>/SKILL.md`, `skills/<name>/<subpath>`, and steward-only
  `bundle/<relpath>`), `GET`/`HEAD /healthz`, and auxiliary `POST` routes
  (`/v1/heartbeat`, `/v1/tripwire/decoy-report`, and `/v1/tripwire/dns-report`).

Examples:
```bash
dsx pkg status --json
dsx pkg allow child-sup chrony,doas
dsx pkg deny child-sup chrony
```

---

### `dsx board`
Posts to and reads from the parent-moderated, hash-chained message board
(`diosix0:8485` for media access control (MAC)-authenticated children and
`/run/diosix/board.sock` for local `SO_PEERCRED` callers, serving
`GET /v1/status`, `GET /v1/messages`, and `POST /v1/messages`). Compaction
archives rotated segments to `.1`..`.8` with keyed hash-based message
authentication code (HMAC-SHA384) `# board-anchor` verification. Child VMs can
only post to `target_cid = 0` (`all` or `parent`) and see scoped `/v1/status`
and per-child `vis_seq`/`vis_prev` cursors; any attempt by a child VM to
message a sibling (`target_cid >= 2`) fails with HTTP `403 Forbidden`.

```bash
dsx board <post|list|trace|status|policy|serve> [options]
```

Subcommands:
* `post <message> [--topic|-t T] [--to all|parent|vm|cid]`
  `[--inputs <h1,h2>] [--parent|--local] [--port|-p P] [--json|-j]`: Appends a
  message to the board with optional causal provenance references.
* `list [--topic|-t T] [--since <seq>] [--timestamps|-T] [--parent|--local]`
  `[--port|-p P] [--json|-j]`: Lists entries visible to the caller (own posts,
  direct messages to the caller, or genuine parent broadcasts; peer
  `charter_vote` entries remain hidden from siblings). Pass `--timestamps`
  (`-T`) to prefix each line with the server-recorded UTC ISO-8601 timestamp
  (omitted by default). Parent-only topics `task`, `charter`, and `contract`
  require `author_cid == 0`.
* `trace <seq|hash> [--forward|--backward] [--parent|--local] [--port|-p P]`
  `[--json|-j]`: Traces forward taint reachability or backward provenance
  across board directed acyclic graph (DAG) links.
* `status [--parent|--local] [--port|-p P] [--json|-j]`: Queries board count
  and hash-chain verification status.
* `policy [--allow-topics <*|csv>] [--mute <vm|cid>] [--unmute <vm|cid>]`:
  Updates `/run/diosix/board-policy.toml` (`0600`) on the calling parent VM.
  Supported keys in `board-policy.toml` are `max_body_bytes` (64 to 65,536;
  default `49152`), `allowed_topics` (`"*"` or comma-separated list), and
  `muted_cids` (comma-separated child CIDs).
* `serve [--port|-p P] [--daemon|-d]`: Runs the local board HTTP server.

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
dsx agent <quota|grant|hold|release|proxy|broker|step|start|stop> [options]
dsx agent <restart|run|sim|evolve> [options]
```

Subcommands:
* `status [--json|-j]`: Shows resolved provider, active model and selection
  reason, per-tier bring your own model (BYOM) mappings (`minimal`, `low`,
  `medium`, `high`), default thinking tier, endpoint, and whether the gateway
  (`:8081`) and agent daemon run (including the active privilege mode).
* `ask <prompt> [--thinking|-t T] [--max-tokens|-m N]`
  `[--format|-f text|json] [--json|-j]`: Queries the local or parent thinking
  gateway (`POST /v1/infer`) using the requested thinking level (`minimal`,
  `low`, `medium`, or `high`) and reports exact token, micro-USD usage,
  `model_used`, and `model_reason`.
* `chat [<message>] [--once <msg>] [--yes] [--json|-j]`: Opens an interactive
  terminal user interface (TUI) operator session (or answers one turn with
  `--once`) grounded on pinned telemetry, charter and `[contract.*]` status,
  `:8485` board events, structured multi-turn `messages[]` tool/skill history,
  real-time server-sent events (SSE) token streaming over `:8081`, rolled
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
  `:q`, or `Ctrl-D`. In offline `policy` mode, `chat` prints a concise
  supervisor status card without exposing raw prompt markup.
* `skills [--json|-j]`: Lists all eight built-in `diosix-*` platform skills
  under `/usr/share/diosix/skills/` alongside any deployed mission skills
  filtered by caller unit allowlists.
* `skill <name> [--ref <subpath>] [--json|-j]`: Prints a skill's parsed
  `SKILL.md` body or a specific safe sub-document (such as
  `references/action-schemas.md` on `diosix-workload-provisioning`) opened with
  `openat(O_NOFOLLOW)` + `statx(AT.EMPTY_PATH)`.
* `set-key [--provider <P>] [--key-file|-f <path> | --stdin]`
  `[--endpoint|-e <url>] [--allow-local-endpoint] [--model <id>]`
  `[--thinking <tier>] [--no-probe] [--json|-j]`: Stores upstream provider
  credentials atomically (`0600`) on a root VM at
  `/var/lib/diosix/keys/llm.secret`; rejected on child VMs. Passing `--key/-k`
  on the command line is forbidden so secrets never appear in
  `/proc/<pid>/cmdline`. When invoked with no input flags, checks piped stdin
  first, then searches strictly three fixed trusted paths in order—
  `/root/.diosixrc`, `/etc/diosix/diosixrc`, and `/run/diosix/host.diosixrc`
  (each validated once via `O_NOFOLLOW` + `statx` as a regular file owned by
  the current UID with mode `0600` or `0400` inside a non-world-writable
  directory; `/tmp`, `/var/tmp`, and `/dev/shm` are rejected)—before falling
  back to an interactive hidden-echo prompt. Cloud providers (`openrouter`,
  `opencode`) require public `https://` endpoints; `provider = "local"`
  requires `--allow-local-endpoint` whenever `--endpoint` targets loopback or
  RFC 1918 private addresses (while always blocking link-local/IMDS and
  `0.0.0.0/8`). Unless `--no-probe` is passed, queries
  `GET /api/v1/models/user` (OpenRouter) or `GET .../models` (`local`), caches
  discovered tier models and pricing at
  `/var/lib/diosix/cache/resolved_models.toml` (`0644 root:root`, keyed by a
  SHA-256 `key_fp` fingerprint without writing any raw key), and logs `[byom]`
  decisions to `/var/log/diosix-agent.log`. On `local` providers, probe
  failures warn rather than fail `set-key`.
* `clear-key [--json|-j]` (alias: `unset-key`): Overwrites
  `/var/lib/diosix/keys/llm.secret` in-place with zero bytes and calls `fsync`
  before unlinking it, removes `/var/lib/diosix/cache/resolved_models.toml`
  (and legacy cache files), and removes `/run/diosix/host.diosixrc` on a root
  VM.
* `models [--refresh|-r] [--json|-j]`: Shows the active BYOM tier models,
  pricing tier selection reasons (`default tier`, `configured tier override`,
  `MODEL override`, `only model allowed by API key`, `remapped to key
  allowlist`, `openrouter/auto fallback`, `steward diversity rotation`,
  `delegated to parent :8081`, or `offline deterministic policy`), and cached
  upstream catalog preview. Pass `--refresh` (`-r`) on a root VM with an
  OpenRouter API key or `local` provider to re-query `GET /api/v1/models/user`
  or `GET .../models` and update `/var/lib/diosix/cache/resolved_models.toml`.
  By default, `allow_auto_fallback = false` so pinned models and
  `steward_models` fail closed on upstream errors; set
  `allow_auto_fallback = true` in `/etc/diosix/agent.toml` to opt in to
  secondary `openrouter/auto` fallback routing within the `240s` gateway
  budget. `local` calls send clean OpenAI-compatible payloads without
  OpenRouter-only fields and settle at `0` micro-USD (`$0`).
* `quota [<vm|cid|self>] [--json|-j]`: Displays resolved provider, conserved
  token, micro-USD, thinking-tier, and per-minute rate limits (`rpm`, `tpm`)
  from `GET /v1/quota` or the gateway ledger.
* `grant <vm|cid> [--tokens N|+N] [--budget-usd USD|+USD] [--max-thinking T]`
  `[--rpm N] [--tpm N] [--json|-j]`: Delegates or tops up a direct child VM's
  token and USD budget within the caller's available ceiling and syncs child
  manifest directives (`--rpm 0` and `--tpm 0` are rejected; `--tokens` alone
  suffices when the parent uses a `local` provider).
* `hold <vm|cid> [--mode restricted|jail] [--json|-j]`: Applies M-mode subtree
  containment and records a monotonic `fence_seq` quarantine hold enforced at
  gateway admission and settlement (`HTTP 423`).
* `release <vm|cid> [--ack-seq N] [--wipe-agent-state] [--json|-j]`: Releases
  a quarantine hold after matching `--ack-seq`, optionally deleting local
  checkpoint, self-improvement memory (SIM), harness overlay, and trace state
  on `self` or stamping `# diosix-agent-wipe-ts:` into a child manifest so it
  clears its state files before restoring `.normal` mode.
* `proxy [--port|-p P] [--daemon|-d]`: Starts the HTTP thinking gateway on
  `diosix0:8081` (MAC-bound via `ATF_COM|ATF_PERM`) and `/run/diosix/llm.sock`
  (`SO_PEERCRED`), serving `GET /v1/status`, `GET /v1/containment` (local
  `SO_PEERCRED` callers only), `GET /v1/quota`, `POST /v1/infer` (with optional
  `"stream": true` SSE), and legacy `POST /v1/chat/completions`, with `240s`
  socket timeouts and streaming JSON data loss prevention (DLP).
* `broker [--daemon|-d|--ping|status|stop] [--json|-j]`: Runs or manages the
  UID 0 privilege-separated lifecycle broker on `/run/diosix/lifecycle.sock`
  (`0660 root:agent`, PID `/run/diosix/lifecycle.pid`, audit log
  `/var/log/diosix-lifecycle.log`). `non-sudoer` agents (running as `UID 1000`
  with `PR_SET_NO_NEW_PRIVS`) and `sudoer` agents (running as `UID 1000`
  without `PR_SET_NO_NEW_PRIVS` so narrowed SUID `doas` can run) mediate
  privileged lifecycle operations over this `AF_UNIX` socket authenticated
  strictly via `SO_PEERCRED` (`UID 0`, or `UID 1000` and group ID (GID) `1000`
  with `pid > 1`). All `POST` routes require `application/json` with strict
  schema validation (unknown JSON fields fail closed with
  `400 invalid_json_schema`), enforce containment checks, per-route rate
  limits, disjoint domain locks (`vm_mu`, `pkg_mu`, `charter_mu`), and 2
  reserved emergency slots (out of 10) so `/v1/lifecycle/hold` is never
  starved. Serves `GET /v1/healthz` and
  `POST /v1/lifecycle/{spawn,reconcile,stop,hold,grant-quota,charter/deploy,`
  `charter/vote,install-pkg,delegate-task,child-ctrl,inspect,self-sync}`.
  Passing no mode flag runs the broker in the foreground; `--daemon` (`-d`)
  binds the socket synchronously before daemonizing; `--ping` checks
  `/v1/healthz` and exits non-zero if unreachable; `status` prints running
  state, health, PID, and socket path; `stop` terminates the daemon and removes
  its PID file.
* `step [--mode|-m non-sudoer|sudoer|root] [--as-root] [--json|-j]`: Runs one
  reconciliation tick (defaulting to `non-sudoer`, dropping from `UID 0` to
  `UID 1000` unless `--mode root` or `--as-root` is given, and enforcing
  checked `prctl(PR_SET_NO_NEW_PRIVS, 1)` strictly in `non-sudoer` mode—omitted
  in `sudoer` mode so narrowed SUID `doas` rules can run): audits bilateral
  `[contract.*]` clauses (`principal_contract_breach` on `contract` topic),
  reconciles bare and skill-driven `[[units]]` drift (including optional
  `health_port` and `health_expect` HTTP probes under
  `[contract.agent_delivers]`), syncs charter SHA-384-verified attenuated
  mission files from parent `:8080` `/v1/mission/` on child VMs, polls charter
  proposals (`VOTE_MISSION` after deterministic checks and live semantic LLM
  goal/contract review), executes up to 6 Observe-Act-Verify turns scoped by
  parent vs. child `target_cid` matching with structured `messages[]` tool
  history, progressive `agentskills.io` disclosure (`read_skill`,
  `read_skill_ref`), `<harness_adaptations>` prompt injection,
  `ExecutionGatingInterlock` verification gates (skipped on offline `policy`
  fallback), bounded output capture + observation masking (`ObsLog` sized by
  harness overlay budgets), confined `O_NOFOLLOW` `read_file` checks, grounded
  `topic=task` actions (`spawn_vm`, `hold_vm`, `dsx ctrl` M-mode RPCs,
  `grant_quota`, `report_board`, `delegate_task`), heals unread child
  `topic=alert` events (blocking cross-sibling spoof alerts and constraining
  repairs via `AlertActionCeiling` into `repair_receipt`), logs trusted
  execution traces (`evolve_traces.jsonl`, excluding quarantined alert heals)
  with SIM outcome backfilling, seals amendments on top-level VMs, and
  optionally runs `sim_auto_evolve` when tasks complete.
* `sim [status|show|evolve|reset] [options]` (and top-level alias `evolve`):
  Manages CRSI using SIM (`sim.json`), the root-owned trusted computing base
  (TCB) harness overlay (`/var/lib/diosix/cache/harness_overlay.json`,
  `0640 root:agent`), and execution traces (`evolve_traces.jsonl`). Enforces
  `^P[1-9][0-9]*$` problem IDs, XML prompt escaping, monotonic
  `ExecutionGatingInterlock` floors (`max_rejections <= 3`), `O_NOFOLLOW`, and
  fail-closed `flock`. `status` reports current gates, observation budgets,
  active model/domain, and `carried_from` environment transfers; `show
  [--problem P]` prints tracked problem histories, aliases, and active
  adaptations; `evolve [--problem P] [--candidates K] [--thinking T]
  [--dry-run]` proposes up to `K` (1-4, default 2) overlay edits, verifying TCB
  safety invariants and trusted trace replay before committing; `reset
  [--keep-memory]` clears overlay and traces (plus `sim.json` unless
  `--keep-memory` is given). All subcommands accept `--json` (`-j`).
* `start [--mode|-m non-sudoer|sudoer|root] [--as-root] [--interval|-i S]`
  `[--json|-j]` (alias: `restart`): Prepares `/var/lib/diosix/agent` ownership
  (`1000:1000`, using `O_NOFOLLOW` `fchown`/`fchmod`, while keeping
  `/var/lib/diosix/cache/resolved_models.toml` `0644 root:root` and
  `/var/lib/diosix/cache/harness_overlay.json` `0640 root:agent`), writes
  narrowed read-only `/etc/doas.d/agent.conf` rules in `sudoer` mode (blocking
  `apk`, `rc-service`, and raw `dsx`; omitting `PR_SET_NO_NEW_PRIVS` so SUID
  `doas` can run) or removes `doas` SUID and enforces checked
  `prctl(PR_SET_NO_NEW_PRIVS, 1)` in `non-sudoer` mode, ensures
  `dsx agent broker --daemon` is running for `non-sudoer` and `sudoer` modes
  (stopping the broker in `root` mode), and launches the background agent
  daemon cleanly under `UID 1000` (defaulting to `non-sudoer`; `--interval` is
  clamped to 1–3,600 seconds).
* `stop [--json|-j]`: Stops any running background agent daemon cleanly and
  removes `/run/diosix/agent/agent.pid`.
* `run [--mode|-m non-sudoer|sudoer|root] [--as-root] [--interval|-i S]`
  `[--daemon|-d] [--json|-j]`: Runs `step` continuously every `S` seconds
  (default `5`, clamped to 1–3,600) with automatic `UID 1000` privilege drop.

Default `[tiers]` models (`max_tokens = 4096`, with OpenRouter receiving
`"reasoning": {"effort": "<tier>"}` per call unless `model` overrides tiers):

| Thinking tier | Default model | Use case |
| :--- | :--- | :--- |
| `minimal` | `google/gemini-3.8-flash` | Low-cost background checks and compaction |
| `low` (default) | `google/gemini-4-hydrogen` | Chat, task planning, and alert repairs |
| `medium` | `google/gemini-4-neon` | Multi-step coding and debugging |
| `high` | `google/gemini-4-carbon` | Deep fleet and security analysis |

`/etc/diosix/agent.toml` schema reference:

| Section | Key | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `[agent]` | `enabled` | `false` | Auto-start agent daemon on boot. |
| `[agent]` | `user_mode` | `"non-sudoer"` | Privilege mode (`off`, `non-sudoer`, `sudoer`, or `root`). |
| `[agent]` | `poll_interval_sec` | `5` | Reconciliation loop interval in seconds (`1..3600`). |
| `[agent]` | `provider` | `"auto"` | Upstream provider (`auto`, `openrouter`, `opencode`, `local`, `parent`, `policy`). |
| `[agent]` | `default_thinking` | `"low"` | Default thinking tier (`minimal`, `low`, `medium`, `high`). |
| `[agent]` | `model` | `""` | Optional single model ID overriding all tier models. |
| `[agent]` | `endpoint` | `""` | Custom upstream chat completions URL. |
| `[agent]` | `proxy_port` | `8081` | Listening port on `diosix0` for the thinking gateway. |
| `[agent]` | `max_tokens` | `4096` | Default maximum output tokens per call (`32..16384`). |
| `[agent]` | `root_token_budget` | `10000000` | Root VM total token budget. |
| `[agent]` | `root_budget_usd` | `"50.00"` | Root VM dollar budget (or `root_cost_budget_micros`). |
| `[agent]` | `tokens_per_min` | `120000` | Gateway tokens-per-minute (TPM) limit. |
| `[agent]` | `requests_per_min` | `60` | Gateway requests-per-minute (RPM) limit. |
| `[agent]` | `allowed_exec_bins` | `""` | Comma-separated read-only exec allowlist (empty uses built-in safe defaults). |
| `[agent]` | `sim_auto_evolve` | `false` | Run automatic CRSI evolution after completed tasks. |
| `[agent]` | `allow_auto_fallback` | `false` | Permit fallback to `openrouter/auto` when pinned models error. |
| `[tiers]` | `steward_models` | `""` | Comma-separated model rotation list for steward diversity. |
| `[tiers]` | `<tier>_model` | See table above | Model ID for `minimal`, `low`, `medium`, or `high`. |
| `[tiers]` | `<tier>_in_usd_per_1m` | Tier default | Input price in USD per 1M tokens (or `<tier>_in_micros_1k`). |
| `[tiers]` | `<tier>_out_usd_per_1m` | Tier default | Output price in USD per 1M tokens (or `<tier>_out_micros_1k`). |

`.diosixrc` and credential input key reference (accepted by `dsx agent set-key`
with optional `export ` prefixes, TOML quotes, or a single-line raw API key):

| Setting | Accepted keys | Notes |
| :--- | :--- | :--- |
| Provider | `DIOSIX_LLM_PROVIDER`, `provider`, `PROVIDER` | `openrouter`, `opencode`, `local`, or `policy`. |
| API key | `DIOSIX_LLM_API_KEY`, `DIOSIX_API_KEY`, `api_key`, `API_KEY`, `LOCAL_LLM_API_KEY`, `OPENROUTER_API_KEY`, `OPENCODE_API_KEY` | Lowercase variants also accepted; `OPENROUTER_API_KEY` / `OPENCODE_API_KEY` infer provider when unset. |
| Endpoint | `DIOSIX_LLM_BASE_URL`, `OPENCODE_BASE_URL`, `endpoint`, `ENDPOINT`, `base_url`, `BASE_URL` | Infers `provider = "local"` when no key is present. |
| Single model | `DIOSIX_LLM_MODEL`, `model`, `MODEL` | Overrides all tier models. |
| Per-tier models | `DIOSIX_<TIER>_MODEL`, `<tier>_model`, `<TIER>_MODEL` | `<tier>` is `minimal`, `low`, `medium`, or `high`. |
| Default thinking | `DIOSIX_LLM_THINKING`, `default_thinking`, `thinking`, `THINKING` | `minimal`, `low`, `medium`, or `high`. |

Examples:
```bash
dsx agent set-key
dsx agent set-key --stdin < .diosixrc
dsx agent clear-key
dsx agent start --mode non-sudoer --interval 5
dsx agent broker status --json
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
Passing `--endpoint` with a loopback or RFC 1918 private address requires
`--allow-local-endpoint` so server-side request forgery (SSRF) guards fail
closed unless you opt in.

1. Choose the endpoint URL that matches your deployment:
   * For the default QEMU user-mode networking bridge, the guest reaches
     services on your host build machine through `10.0.2.2`. Selecting
     `provider = "local"` without `--endpoint` defaults to Ollama's address:
     `http://10.0.2.2:11434/v1/chat/completions`. Ensure your host server
     listens on `127.0.0.1` or `0.0.0.0` (such as Ollama with
     `OLLAMA_HOST=0.0.0.0:11434` if bridging across a host firewall,
     `llama-server --port 8080`, vLLM on `:8000`, or LM Studio on `:1234`).
   * For physical RISC-V boards on a local area network (LAN), point
     `--endpoint` at the server's LAN address (for example,
     `http://192.168.1.50:11434/v1/chat/completions`) and pass
     `--allow-local-endpoint`.
   * For an inference server running inside the same VM, point `--endpoint` at
     loopback (`http://127.0.0.1:8080/v1/chat/completions`) and pass
     `--allow-local-endpoint`.

2. Configure keyless or bearer-authenticated local inference on the root VM:

   ```bash
   # Ollama on the QEMU host (auto-discovers models via GET .../v1/models)
   dsx agent set-key --provider local

   # Custom host port (llama.cpp :8080 or vLLM :8000) with explicit model
   dsx agent set-key --provider local \
       --endpoint http://10.0.2.2:8080/v1/chat/completions \
       --allow-local-endpoint --model qwen3:8b

   # Token-protected local endpoint (pass bearer token over --stdin)
   printf 'DIOSIX_LLM_API_KEY=local-secret-token\n' | \
       dsx agent set-key --provider local \
       --endpoint http://10.0.2.2:8000/v1/chat/completions \
       --allow-local-endpoint --stdin --model qwen3:8b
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

3. Verify model discovery, zero-dollar accounting, streaming, and child VM
   sharing:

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

4. Troubleshoot connectivity or catalog issues if a probe fails:
   * Run `dsx agent status` and confirm `Resolved provider` is `local` and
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
* `failover-sync --standby-kem <hex|file> [--out P] [--json]`: Seals allowlisted
  root state under `/var/lib/diosix/` (`keys/*`, `charter/active.toml`,
  `diosix.toml`) plus the full verified `charter/bundle/` tree—top-level files
  (`charter.toml`, `swarm.toml`, `INSTRUCTIONS.md`, `RULES.md`), `prompts/*`,
  `skills/*`, and `startup/*`—checking canonical bundle paths, `O_NOFOLLOW`,
  `[bundle]` SHA-384 digests when present, and mission bundle file-count and
  size caps into an authenticated `ML-KEM-1024` + `ML-DSA-87` signcrypted
  bundle (`/var/lib/diosix/failover/standby-bundle.pqc` plus companion `.pub`
  file by default) encrypted to the standby root VM's `ML-KEM-1024` public key
  for the next failover epoch (`epoch + 1`).
* `failover-promote [--bundle P] [--root-pub P] [--kem-key P]`
  `[--state-dir D] [--guests-out P] [--json]`: Reconstructs
  `/run/diosix/guests.toml` authoritatively from M-mode for all reparented
  direct children and verifies and restores allowlisted root state and verified
  `charter/bundle/` files from any staged signcrypted failover bundle against a
  pinned non-`DIOSIX_DATA` root public key (`/etc/diosix/failover-root.pub` by
  default) and monotonic failover epoch floor (succeeding cleanly if no bundle
  was staged, and failing closed if a staged bundle is tampered, replayed, or
  corrupt).
* `bootstrap [--json|-j]`: Bootstraps a swarm appliance on the root VM
  (`DSX-038`): verifies the staged bundle strictly against a pinned principal
  `ML-DSA-87` public key (M-mode sealed or `/etc/diosix/principal.pub`),
  persists `active.toml`, syncs `swarm.toml` LLM settings, spawns stewards with
  proportional quotas, seals the charter and bundle in M-mode **before**
  executing verified `startup/root.sh` via temporary `0600`
  `/run/diosix/verified-startup.sh`, records `/run/diosix/swarm-bootstrapped`,
  and seeds the initial root mission task on the board.
* `guest-init [--json|-j]`: Fetches `/v1/mission/manifest.json` from parent
  `:8080`, syncs the scoped mission bundle, checks child identity against the
  manifest, fetches `/v1/mission/charter.toml` and `/v1/mission/startup.sh`,
  verifies the script's SHA-384 digest against the M-mode-sealed charter and
  pinned principal key, executes it once from temporary `0600`
  `/run/diosix/verified-startup.sh` (unlinked immediately after execution)
  before FIM initialization, and writes `/run/diosix/startup-ran` after
  success.
* `resources [--json|-j]`: Queries M-mode `GET_HV_INFO` and `GET_INFO` counters
  to report host pCPUs, RAM, and derived proportional swarm appliance quotas.
* `validate-appliance [[-b|--bundle] <dir>] [--require-signed]`
  `[--trust-principal <hex|file>] [--json|-j]`: Validates a declarative
  `swarms/<name>/` directory (`swarm.toml`, `charter.toml`, prompts, skills,
  and startup scripts; defaults to `/var/lib/diosix/charter/bundle`), checking
  `ML-DSA-87` and `SHA-384` integrity when signed, when `--require-signed` is
  passed, or when `--trust-principal` (or `/etc/diosix/principal.pub` with
  `--require-signed`) pins an expected principal public key.

Six built-in swarm appliance bundles ship under `swarms/`:
`swarms/ha-service-mesh`, `swarms/secops-sentinel`, `swarms/hello-web`,
`swarms/personal-todo`, `swarms/sec-sibling-ctf`, and
`swarms/sec-nist-beacon`. For bundle layout and packaging commands, see
[Swarm appliances](run.md#compiling-and-booting-swarm-appliances) and
[Compiling swarm appliances](build.md#compiling-swarm-appliances).

Examples:
```bash
dsx swarm serve --daemon
dsx swarm allow-peer /tmp/peer.pub --json
dsx swarm join 10.0.2.12 --trust-principal /etc/diosix/principal.pub --json
dsx swarm propose --file /etc/diosix/charter.toml --json
dsx swarm resources --json
dsx swarm validate-appliance -b swarms/ha-service-mesh \
    --require-signed --trust-principal /etc/diosix/principal.pub --json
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
anchors), exports alerts to TLS-enforced SIEM sinks, inspects M-mode IDS flow
telemetry (alert-only on protected and steward VMs), and manages fail-closed
in-VM FIM and router-chained decoy VMs.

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
* `fim <--init|--check> [--json|-j]`: Initializes or checks the fail-closed
  local SHA-384 baseline covering `/usr/sbin/diosix-ctl`, `/usr/sbin/dsx`,
  `/usr/local/sbin/dropbear`, `/usr/sbin/dropbear`, `/etc/passwd`,
  `/etc/shadow`, `/etc/group`, `/root/.ssh/authorized_keys`,
  `authorized_passkeys`, `/etc/diosix/*.toml` (including `tripwire.toml`),
  `/etc/diosix/principal.pub`, `/etc/iptables.conf`, `/etc/ssl/openssl.cnf`,
  `/etc/init.d/*`, and `/etc/doas.d/*`.
* `check [--self-act] [--self-jail] [--periodic] [--json|-j]`: Audits
  fail-closed local FIM hashes (missing baselines or deleted/unreadable files
  fail closed), role-scoped listening ports in `/proc/net/tcp`,
  `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6`, and canary file
  integrity. With `--self-act`, logs a `guest_self` event, posts a
  `security_consult` alert upward to `diosix-parent:8485`, and sets self
  containment to `restricted` (or `jail` with `--self-jail`). Pass `--periodic`
  to run the periodic self-defense check loop hook.
* `poll [--json|-j]`: Drains queued M-mode `child_security_trap` events and
  runs the forensic Andon cord on offending children.
* `events [--json|-j]`: Verifies the keyed HMAC-SHA384 chain (and `.1`..`.8`
  rotation anchors) of `/var/lib/diosix/tripwire/events.jsonl` and lists
  recorded tripwire events.
* `siem [options]`: Exports events beyond `/var/lib/diosix/tripwire/siem.cursor`
  as Open Cybersecurity Schema Framework (OCSF) v1.3.0 `Detection Finding`
  (`class_uid = 2004`) JSONL, RFC 5425 TLS syslog (`tls://` port `6514` by
  default), Common Event Format (CEF), or HMAC-SHA384-signed HTTPS webhook
  batches (`X-Diosix-Signature-384: sha384=<hex>`) configured in
  `/etc/diosix/tripwire.toml` with certificate hostname/IP verification, SSRF
  blocking (including canonical IPv6 and DNS-pinned resolution), and file/stdin
  secret loading. Supported options:
  * `--flush` (default): Flushes new events to configured sinks.
  * `--status`: Prints active SIEM cursor, pending event count, and sinks.
  * `--format <ocsf|syslog|cef>`: Verifies ledger chain integrity and prints
    formatted events to stdout.
  * `--since-seq <n>`: Filters events strictly after sequence `<n>`.
  * `--all`: Exports from sequence `0` without advancing the cursor.
  * `--no-cursor`: Flushes without advancing `siem.cursor`.
  * `--reset-cursor`: Resets `/var/lib/diosix/tripwire/siem.cursor` to `0`.
  * `--ocsf-out <path>` / `--cef-out <path>`: Overrides local JSONL or CEF
    output sink paths (`0600`, `O_NOFOLLOW`).
  * `--syslog <url>` / `--webhook <url>`: Overrides remote `tls://` syslog or
    `https://` webhook sink URLs.
  * `--webhook-secret-file <path>` / `--webhook-secret-stdin`: Loads the
    HMAC-SHA384 webhook signing secret (`--webhook-secret` in argv is
    forbidden).
  * `--allow-insecure-transport`: Permits plaintext `http://`, `tcp://`, or
    `udp://` sinks for local development.
  * `--json` (`-j`) and `--help` (`-h`).
* `ids [--scan] [--status] [--json|-j]`: Queries M-mode `FlowStatsArgs` TX/RX
  counters, sibling lateral-probe bitmasks, and child `/v1/heartbeat` ages
  (`--status` is the default), optionally running an immediate rolling-window
  egress spike and heartbeat-timeout scan with `--scan` (alert-only on
  protected and steward VMs).
* `decoy <deploy|serve|status> [options]`: Manages router-chained decoy
  service VMs and listeners:
  * `deploy [--name <name>] [--ram <size>] [--image <img|alias>] [--json|-j]`:
    Launches a decoy router VM (`--net router --cmdline diosix.decoy=1`;
    defaults: `decoy-gw`, `128M`, `diosix-node`) and registers it in
    `/run/diosix/tripwire-decoys.tab` so routed children receive
    `# diosix-net-gw-ports: 53,67,2222,6379,8080,8081,8088,8485` (instead of
    `53,67,8080,8081,8485` for parent and standard routers).
  * `serve [--daemon]`: Runs inert SSH (`:2222`), Redis (`:6379`), and HTTP
    vault (`:8088`) listeners bound strictly to `eth0`'s IPv4 address via
    `SO_BINDTODEVICE` (failing closed if `eth0` has no IPv4; never binds
    `0.0.0.0`) and reports touches to parent `POST /v1/tripwire/decoy-report`
    on `:8080`.
  * `status [--json|-j]` (default when no action is given): Shows decoy daemon
    PID and registered decoy VMs.
* `dns <subcommand> [options]`: Alias for `dsx dns`, managing the parent and
  router DNS canary and exfiltration guard on port 53.
* `watchdog <serve|--daemon|--once|status> [--json|-j]`: Alias for
  `dsx watchdog`, managing the isolated non-network trap watchdog.

`/etc/diosix/tripwire.toml` 24-key schema reference:

| Section | Key | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `[ids]` | `egress_spike_kb` | `102400` | Rolling-window TX spike alert threshold in KiB. |
| `[ids]` | `heartbeat_timeout_sec` | `45` | Missing child `/v1/heartbeat` alert threshold in seconds. |
| `[ids]` | `heartbeat_interval_sec` | `10` | Child agent heartbeat send interval in seconds. |
| `[ids]` | `auto_jail_lateral_scan` | `true` | Auto-jail non-protected children on lateral scan traps. |
| `[ids]` | `auto_jail_egress_spike` | `false` | Auto-jail non-protected children on egress spikes. |
| `[ids]` | `auto_jail_missing_heartbeat` | `false` | Auto-jail non-protected children on missed heartbeats. |
| `[ids]` | `auto_jail_decoy` | `true` | Auto-jail non-protected children touching decoy ports. |
| `[dns]` | `dns_upstream` | `""` | Explicit upstream DNS resolver IP (empty uses `/etc/resolv.conf`). |
| `[dns]` | `dns_max_label_len` | `36` | Maximum single DNS label length before tunnel alert. |
| `[dns]` | `dns_max_sub_bytes` | `52` | Maximum cumulative subdomain bytes before tunnel alert. |
| `[dns]` | `dns_max_distinct_subs_per_min` | `15` | Distinct subdomain fanout cap per child per minute. |
| `[dns]` | `auto_jail_dns_canary` | `true` | Auto-jail child immediately on DNS canary query. |
| `[dns]` | `auto_jail_dns_tunnel` | `false` | Auto-jail child after sustained DNS tunneling detections. |
| `[dns]` | `auto_jail_dns_policy` | `false` | Auto-jail child on repeated allowlist policy violations. |
| `[dns]` | `dns_alert_unallowed` | `true` | Record tripwire alert when a query is refused by allowlist. |
| `[dns]` | `dns_allow_domains` | `""` | Default comma-separated domain allowlist fallback. |
| `[dns]` | `dns_canary_domains` | `""` | Additional comma-separated canary domain suffixes. |
| `[fim]` | `allow_ports` | `""` | Comma-separated extra listening TCP and user datagram protocol (UDP) ports permitted by FIM. |
| `[siem]` | `siem_ocsf_path` | `""` | Local OCSF v1.3.0 JSONL output file path. |
| `[siem]` | `siem_cef_path` | `""` | Local ArcSight CEF output file path. |
| `[siem]` | `siem_syslog_url` | `""` | Syslog sink URL (`tls://host:6514`, or `file://` / path). |
| `[siem]` | `siem_webhook_url` | `""` | HTTPS webhook endpoint URL for signed event batches. |
| `[siem]` | `siem_webhook_secret` | `""` | HMAC-SHA384 secret (prefer `--webhook-secret-file` or `tripwire-webhook.secret`). |
| `[siem]` | `siem_allow_insecure` | `false` | Allow plaintext `http://`/`tcp://`/`udp://` dev SIEM sinks. |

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
dsx dns status [--json|-j]
dsx dns policy [<vm|cid|*>] [--json|-j]
dsx dns allow <vm|cid|*> <none|csv> [--json|-j]
dsx dns canary [--list] [--add <domain>] [--remove <domain>] [--json|-j]
dsx dns query <domain> [--server <ip>] [--port <port>] [--type <qtype>] \
    [--tcp] [--json|-j]
```

* `serve`: Binds both UDP and TCP sockets on `<bind>:<port>` (strictly
  interface-bound via `SO_BINDTODEVICE`, defaulting to `diosix0`, `lo` when
  `diosix0` is absent on non-routers, or `--dev <if>` on router VMs, with
  bounded worker pools and socket deadlines), answers `/etc/hosts` entries
  locally (returning `NOERROR` with `0` answers on `AAAA` queries so clients do
  not leak internal names upstream), filters DNS rebinding responses, inspects
  `.ip6.arpa` PTR and `_acme-challenge` probes, fails closed on unconfigured
  or `none` child policies (bare `"*"` wildcards fail closed under `DSX-042`),
  canonically re-serializes single-question queries to `[dns]`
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
* `allow <vm|cid|*> <none|csv> [--json]`: Persists a deny-all (`none`) or
  explicit comma-separated domain allowlist (`alpinelinux.org,cdn-check.com`)
  in `/var/lib/diosix/tripwire/dns-policy.tab` (`*` as the first argument
  targets the default policy). Fails closed upfront (`DSX-042`) if `"*"` or any
  comma-separated values (CSV) list containing `"*"` is passed as the
  allowlist, because child VMs require explicit domain allowlists or `none`.
  Unallowed queries return `REFUSED`.
* `canary`: Lists, adds (`--add <domain>`), or removes (`--remove <domain>`)
  custom canary domain suffixes in `/var/lib/diosix/tripwire/dns-canaries.txt`
  alongside built-in traps (`canary.diosix.internal`,
  `parent-vault.diosix.internal`, `steward-keys.diosix.internal`,
  `metadata.google.internal`, `instance-data.ec2.internal`) and per-child
  `DIOSIX_RECOVERY_VAULT_HOST`.
* `query <domain>`: Sends a live UDP or TCP (`--tcp`) DNS query to
  `--server <ip>` and `--port <port>` (supporting `A`, `NS`, `CNAME`, `SOA`,
  `NULL`, `PTR`, `MX`, `TXT`, `AAAA`, `SRV`, `ANY`, or numeric `--type`),
  printing the response code and resolved IPv4 address.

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
routing, and removing `ALL_PHYSICAL_MEMORY` RWX on physical memory protection
(PMP) fallback hosts.

```bash
dsx drop-trust
```

---

### `dsx help`
Prints the command-line usage summary covering all top-level commands, aliases,
and common options (aliases: `dsx --help`, `dsx -h`).

```bash
dsx help
```

---

## Local and peer service endpoints

Parent daemons authenticate direct child VMs over `diosix0` via permanent
address resolution protocol (ARP) MAC bindings and authenticate same-host
callers over `0660` Unix domain sockets using `SO_PEERCRED`.

| Listener | Bind / socket | Routes | Access policy |
| :--- | :--- | :--- | :--- |
| `dsx pkg serve` | `diosix0:8080`, `/run/diosix/pkg.sock` | `GET`/`HEAD /healthz`, `/v1/images/diosix-node.elf`, `/v1/mission/*` (`manifest.json`, `charter.toml`, `instructions.md`, `rules.md`, `startup.sh`, `skills/<name>/*`, steward-only `bundle/*`), `/<branch>/<repo>/<arch>/<file>`; `POST /v1/heartbeat`, `/v1/tripwire/decoy-report`, `/v1/tripwire/dns-report` | Running child VMs attenuated by manifest package/leaf/workload ceilings; `/v1/images/diosix-node.elf` denied to leaf/stopped VMs and `CID_SELF`. |
| `dsx agent proxy` | `diosix0:8081`, `/run/diosix/llm.sock` | `GET /v1/status`, `/v1/containment` (local only), `/v1/quota`; `POST /v1/infer` (optional SSE), `/v1/chat/completions` | Direct children bounded by conserved token/USD/thinking/RPM/TPM quotas; `UID 1000` local callers capped at `medium` tier and `4096` output tokens. |
| `dsx agent broker` | `/run/diosix/lifecycle.sock` (`0660 root:agent`) | `GET /v1/healthz`; `POST /v1/lifecycle/{spawn,reconcile,stop,hold,grant-quota,charter/deploy,charter/vote,install-pkg,delegate-task,child-ctrl,inspect,self-sync}` | `AF_UNIX` only with `SO_PEERCRED` (`UID 0` or `UID 1000`/`GID 1000`, `pid > 1`); strict JSON schemas, per-route rate limits, containment checks, and 2 reserved emergency `hold` slots. |
| `dsx tripwire decoy serve` | Decoy VM `eth0:2222`, `:6379`, `:8088` | Inert SSH (`:2222`), Redis (`:6379`), and HTTP vault (`:8088`, returns `403 Forbidden`) traps | Bound strictly via `SO_BINDTODEVICE` to decoy `eth0` IPv4 (fails closed without `eth0` IPv4); reports touches to parent `:8080/v1/tripwire/decoy-report`. |
| `dsx board serve` | `diosix0:8485`, `/run/diosix/board.sock` | `GET /v1/status`, `GET /v1/messages`, `POST /v1/messages` | Parent-moderated; children see scoped cursors/counts and cannot address sibling CIDs (`403 Forbidden`) or post parent-only topics (`task`, `charter`, `contract`). |
| `dsx swarm serve` | Host TCP `:8486` | `GET /v1/swarm/status`, `POST /v1/swarm/join`, `POST /v1/swarm/propose` | Multi-host peer governance (`ML-DSA-87` + `ML-KEM-1024`); `iptables` and handler reject all child VMs on `diosix0` (`403 Forbidden`). |
