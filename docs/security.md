# Security, networking, and governance

Diosix sets conservative security defaults out of the box. Child virtual
machines (VMs) start isolated from the internet and from each other,
administrative SSH uses public-key authentication without placing private keys
inside guests, and critical workloads can be protected by a sealed charter in
machine mode (M-mode).

This guide explains why these mechanisms work this way and how to configure
them with `dsx`.

---

## Hierarchical VM tree and relative context IDs

### Why Diosix hides global VM IDs
In many hypervisors, every guest has a global ID or name on a shared management
bus. Diosix instead organizes VMs into a parent-child tree where each VM refers
only to its immediate neighbors using relative context IDs (CIDs):

* `1` (`self`) refers to the calling VM itself.
* `0` (`parent`) refers to the calling VM's immediate parent.
* `2..N` (or friendly VM names) refer to direct children created by the caller.

Because M-mode resolves CIDs relative to the caller, a child VM cannot list,
address, or probe siblings, cousins, or ancestors above its parent. Management
operations flow strictly downward from parent to child, so querying or altering
a parent VM's state returns a permission error.

---

## Network security and service-VM routing

### Why child VMs start on a local-only network
Each child VM receives a private IP address and defaults to local-only
networking:

* The parent VM can reach its direct children over SSH for management.
* The M-mode layer-2 (L2) switch stamps each child VM's assigned media access
  control (MAC) address onto outgoing Ethernet frames and drops frames
  addressed to sibling VMs unless a router link is configured.
* The parent VM's layer-3 (L3) firewall blocks wide area network (WAN)
  forwarding from child VMs until you explicitly grant internet or router
  access.

### Choosing a network mode

| Mode | Flag or command | Traffic allowed | Typical use |
| :--- | :--- | :--- | :--- |
| Air-gapped | `--net none` or `dsx net isolate <vm>` | No network frames (blocked in M-mode). | Key vaults, offline signing, or quarantined VMs. |
| Host-only (default) | `--net local` or `dsx net revoke <vm>` | Parent-child link only; no WAN forwarding. | Application sandboxes and internal services. |
| Internet | `--net wan` or `dsx net grant <vm> wan` | Outbound WAN network address translation (NAT) via parent. | Package installs or web clients. |
| Router or firewall | `--net router` or `dsx net grant <vm> router` | L3 IP forwarding and NAT for downstream VMs. | Dedicated firewall, packet-filtering, or logging VMs. |

### Granting or revoking internet access

```bash
# Start a VM with outbound internet (WAN) access enabled
dsx run linux-guest --name builder --net wan

# Or grant and revoke WAN access on a running VM
dsx net grant work wan
dsx net status
dsx net revoke work

# Cut off all network access for a VM in M-mode
dsx net isolate work
```

### Routing traffic through a firewall or logging VM

Instead of routing workload VMs straight through their parent VM to the
internet, you can chain their traffic through a dedicated sibling router VM
running your own firewall rules, packet capture tools, or VPN tunnel:

1. Start a sibling VM with the router role:

   ```bash
   dsx run linux-guest --name net-fw --net router
   ```

2. Launch a workload VM chained through `net-fw` (or re-route an existing VM):

   ```bash
   dsx run linux-guest --name app-vm --net-via net-fw
   dsx net route work --via net-fw
   ```

3. Confirm the active gateway chain:

   ```bash
   dsx net status
   ```

When `app-vm` is routed through `net-fw`, M-mode permits L2 frames between the
two VMs while preventing `app-vm` from bypassing `net-fw` to reach the parent
VM's WAN interface or other sibling VMs. `dsx net route` rejects air-gapped
(`none`) VMs, `dsx net grant` clamps child permissions against the caller's own
network ceiling, and runtime network policy updates persist in `guests.toml`.

---

## SSH passkeys and downward management

### Why Diosix disables SSH passwords and keeps private keys out of guests

* Dropbear SSH disables password logins, root password auth, and local/remote
  TCP port forwarding (`-s -g -j -k`) across all VMs, authenticating remote
  operators strictly against enrolled public keys while keeping guest systems
  and the root VM completely decoupled from the physical host serial port.
* On first boot (and whenever `# diosix-clone-id:` changes on a cloned VM), a
  guest re-seeds `/dev/urandom` and rotates its Dropbear host key and
  `id_management` keypair. When creating a child VM or seeding an ext4 image
  via `dsx disk seed` (mounted `loop,nosuid,nodev,noexec` with `O_NOFOLLOW`
  path confinement), only the public key is staged into authorized keys and
  `keys/authorized_passkeys` on state disks.
* Launching a VM as a steward, confidential guest, or standby root skips parent
  SSH key injection altogether so the parent VM never stages root SSH access
  inside the guest, and `dsx ssh` refuses connections to confidential, steward,
  and standby root targets.

### Enrolling and verifying keys

```bash
# View authentication status, boot mode, and detected hardware tokens
dsx auth status

# Enroll an SSH Ed25519 or ECDSA public key from a file
dsx auth enroll --file /root/operator.pub --label laptop-key

# Generate a local Ed25519 key seeded by TPM 2.0 RNG or a FIDO2 token check
dsx auth enroll --tpm --label tablet-key
dsx auth enroll --fido2 --label usb-key

# List enrolled keys and their SHA-256 hashes
dsx auth list

# Revoke a key by index, fingerprint prefix, or label
dsx auth revoke laptop-key
```

You can also issue and verify a single-use 256-bit Ed25519 challenge nonce (or
print a QR pairing URI with `dsx auth enroll --qr`):

```bash
# Generate a single-use 256-bit challenge nonce
dsx auth challenge

# Verify a 64-byte raw Ed25519 signature over that challenge
dsx auth verify <128-char-signature-hex>
```

---

## Declarative manifests and charter governance

### Defining multi-domain topologies
You can declare VM images, quotas, and allowed service routes in a manifest
file. Before starting a domain from a manifest, Diosix prunes the file so each
child VM receives only the service routes it is permitted to use:

```bash
# Check manifest syntax and capability rules
dsx manifest validate /etc/diosix/system.toml

# Prune a child manifest for a specific domain
dsx manifest prune /etc/diosix/system.toml --domain sys -o /tmp/sys.toml
```

### Sealing a charter and running steward VMs
To enforce M-mode governance rules on running VMs, launch your steward VMs with
`--steward` and an optional standby root VM with `--standby-root`, then seal
the charter into M-mode:

* M-mode blocks parent console, graphical scanout, virtual input, MMIO/IRQ
  passthrough, and network policy overrides against steward VMs and sealed
  standby root VMs, and once a charter hash is sealed, also blocks foreign
  memory mapping and denies termination, restarts, containment changes, or
  quota reductions unless a steward quorum ratifies the action. Once sealed,
  `RESET_STEWARD` only accepts a steward caller with a zero override entry.
* M-mode allows initial pre-boot memory loading for confidential VMs while
  virtual CPUs remain stopped, then permanently blocks parent console,
  graphical scanout, virtual input, and foreign memory mapping once any virtual
  CPU starts, regardless of charter seal state. `dsx ssh` and `dsx snapshot`
  also reject confidential targets immediately.
* If the active root VM crashes or a quorum of stewards ratifies failover,
  M-mode promotes a warm standby root VM and reparents surviving child VMs
  without rebooting the host. The promoted standby VM's `diosix-clone-watch`
  watcher detects the transition (`has_parent: false`) and brings up the
  top-level external interface and `diosix0` gateway automatically.

```bash
# View charter status, quorum thresholds, and M-mode seal state
dsx charter status

# Seal /etc/diosix/charter.toml's SHA-256 digest and quorum into M-mode
dsx charter deploy

# Confirm that the on-disk charter matches the sealed M-mode SHA-256 hash
dsx charter audit
```

---

## Hierarchical package attenuation

Child VMs start with no direct internet forwarding and install Alpine Package
Keeper (`apk`) packages strictly from their immediate parent's HTTP proxy
(`http://diosix-parent:8080/v3.24/main`). At each tree edge, the parent
enforces monotonic allowlists (`# diosix-pkg-allow:`) and denylists
(`# diosix-pkg-deny:`) staged in the child's manifest:

* Only packages permitted by both the parent's own ceiling and the child's
  manifest—along with their transitive dependencies not on any denylist—are
  served (`200 OK`); disallowed requests receive `403 Forbidden`.
* Restricting a child at spawn with `dsx run --packages <list>` or updating it
  at runtime with `dsx pkg allow` / `dsx pkg deny` blocks the child from
  delegating broader package permissions to grandchildren.
* Only the top-level VM reaches upstream Alpine mirrors when WAN networking is
  available, while offline boots serve signed packages from the built-in local
  seed repository (`/var/lib/diosix/apk/`).
* On `:8080`, `dsx pkg serve` also exposes attenuated `/v1/mission/` endpoints
  (`manifest.json`, `instructions.md`, `rules.md`, and `skills/<name>/...`)
  scoped strictly to the caller VM's MAC-bound unit allowlist (`skills` CSV)
  while reserving the `diosix-*` namespace (seven built-in platform skills plus
  `references/action-schemas.md`) under `/usr/share/diosix/skills/`.

---

## Anti-collusion parent message boards

Machine mode blocks lateral child-to-child Ethernet frames, VirtIO-vsock
streams, and Whisper rings unless explicitly chained as a router. To coordinate
autonomous workloads without covert peer collusion, every parent VM hosts a
local message board on `diosix0:8485` managed via `dsx board`:

* Each incoming post authenticates the sender's CID from its kernel-bound
  media access control (MAC) address (`02:00:00:00:HI:LO`) on `diosix0`.
* The server rejects child posts targeting any non-zero sibling CID
  (`target_cid != 0`) or parent-only control topics (`task`, `charter`,
  `contract`) with `403 Forbidden` and unknown JSON fields or raw
  control/ANSI escape bytes with `400 Bad Request`; children can only post to
  the parent board (`target_cid = 0`), while the parent can address private
  directives downward to specific children (`dsx board post --to <cid>`).
* Each message appends to a SHA-256 hash-chained log (`/run/diosix/board.jsonl`,
  retaining 768 of 1,024 entries on compaction with persisted per-child burst
  and sliding-window quotas) alongside optional `--inputs` provenance links
  forming a time-respecting directed acyclic graph (DAG) for `dsx board trace`,
  while CLI views scrub control characters before terminal output.
* Children querying `/v1/messages` see only their own upward posts, direct
  messages from their parent, and genuine downward parent broadcasts; sibling
  posts (`target_cid = 0` from another child) and peer `charter_vote` entries
  stay hidden to close covert broadcast channels and voting herd effects.
* File-locked quarantine holds (`dsx agent hold` and `dsx agent release`)
  record monotonic `fence_seq` watermarks, enforce `.jail` isolation in M-mode,
  reject inference admission and settlement with HTTP `423`, and require
  explicit `--ack-seq` to clear. Passing `--wipe-agent-state` for a child VM
  stamps `# diosix-agent-wipe-ts:` into the child manifest so the child clears
  its checkpoint state on the next step without cross-VM filesystem access.

---

## Autonomous node agents and mission consensus

Diosix combines cryptographic principal authority with tree-scoped multi-agent
governance so neither a compromised owner key nor a single runaway VM can
subvert a fleet (for instance, turning a benign deployment into a ransomware
attack that drops database replicas from three to zero and encrypts storage).

### Principal signatures, mission bundles, and consensus

* Owners sign `charter.toml` (embedding `principal_pubkey` and `signature` under
  `[charter]`) or a whole directory mission bundle (`--bundle <dir>` containing
  instructions, rules, bilateral contracts, and `agentskills.io` skills) with an
  Edwards-curve digital signature algorithm (Ed25519) key using `dsx charter
  keygen` and `dsx charter sign`.
* Bundle readers read each file once into memory with `openat(O_NOFOLLOW)` and
  `statx(AT.EMPTY_PATH)` to eliminate time-of-check to time-of-use (TOCTOU)
  races, verify `[bundle]` SHA-256 digests, and reject symlinks or attempts to
  shadow built-in skills under `/usr/share/diosix/skills/`.
* M-mode (`SEAL_MISSION`) verifies the 64-byte signature over the canonical
  96-byte mission preimage (binding version, minimum total replicas, quorum
  percentage, step-down percentage, and all 32 capability flags) and rejects
  rollbacks (`version <= active.version`). Key rotation signs the new
  `principal_pubkey` inside that canonical preimage with the retiring key.
* Charters can declare mutual obligations under `[contract.principal_provides]`
  and `[contract.agent_delivers]`; before each agent step and on `dsx charter
  contract`, stewards deterministically audit prerequisites and post
  `principal_contract_breach` onto the parent-only `contract` topic if breached.
* When an active sealed mission receives an amendment, every running VM active
  before the proposal snapshot votes via `VOTE_MISSION` with weight equal to its
  retained physical RAM pages (`max_ram_pages -| delegated_ram_pages`), summing
  stake to physical RAM to prevent Sybil vote amplification (following John R.
  Douceur, *"The Sybil Attack"*, IPTPS 2002).
* Proposals walk down parent boards while signed vote receipts bubble back up to
  parents and host peers—matching the hierarchical dissemination and
  aggregation pattern in Ray Neiheiser, Miguel Matos, and Luís Rodrigues
  (*"Kauri: Scalable BFT Consensus with Pipelined Tree-Based Dissemination and
  Aggregation"*, ACM SOSP 2021) paired with Byzantine supermajority quorum
  (`>= stake_quorum_pct`, default `67%`, following Miguel Castro and Barbara
  Liskov, *"Practical Byzantine Fault Tolerance"*, OSDI 1999).
* Even if an attacker compromises the principal private key and signs a hostile
  amendment, both child stewards (rejecting even manual `--approve` overrides
  with `ConstitutionalViolation`) and M-mode (`SEAL_MISSION`) veto zero-replica
  drops under `forbid_zero_replicas`, excessive step-downs, weakened unit
  `confidential_memory` or wide-area network isolation, and unratified volume
  encryption or wipe flags. Passing amendments undergo live LLM semantic review
  against `[PRINCIPAL_RULES]` before `VOTE_MISSION` approves them.

### Hypervisor containment, thinking gateway, and runtime safeguards

* Diosix never relies on guest-internal `uid` checks to isolate workloads. Plain
  workload VMs remain externally contained by Stage-2 memory permissions,
  `RUN_FLAG_LEAF_NO_CHILDREN` (`--leaf`), `RUN_FLAG_DELEGATE_STAKE` separation
  (M-mode denies `VOTE_MISSION` from non-stake children while preserving parent
  RAM weight), L2 source MAC and Address Resolution Protocol (ARP) `sha`
  stamping, 802.1Q virtual local area network (VLAN) tag rejection, and Stage-2
  read-only aperture write guards.
* The unified `diosix-node.elf` image provides an unprivileged `agent`
  (`uid=1000`) account and `/usr/sbin/diosix-agent-start` supporting `root`,
  `sudoer` (`/etc/doas.d/agent.conf`), and `non-sudoer` (`su` plus `setpriv
  `--nnp` and SUID stripping on `/usr/bin/doas`) modes while
  `/run/diosix/node-env` and `state.lock` keep root-owned `/run/diosix/agent`
  protected.
* Children send prompts and thinking tiers (`minimal`, `low`, `medium`, `high`)
  to `POST http://diosix-parent:8081/v1/infer` (authenticated by kernel ARP MAC
  binding), keeping API keys in `/var/lib/diosix/keys/llm.secret` on the root
  VM. Unconfigured children default to zero tokens and zero USD (`429
  quota_exceeded`), while `dsx agent grant` transfers conserved quotas with
  two-phase reservation, tier clamping, per-minute rate limits (`rpm`, `tpm`),
  and deterministic `steward_models` rotation by caller CID.
* Upward child alerts pass through deterministic Observer redaction that strips
  prompt-injection directives, blocks non-self alerts targeting live siblings,
  and constrains repairs under `AlertActionCeiling` (`hold_vm`, `stop_vm`,
  zero-budget leaf `spawn_vm`, `ssh_child`, and shell-free `sync_http` on ports
  `>= 1024`), excluding protected VMs. `processBoardTasks` scopes `task` items
  to matching `target_cid` boundaries so child stewards never re-execute root
  tasks.
* Autonomous action execution bans shell interpreters and runs explicit `argv`
  vectors against configured `allowed_exec_bins`. Gateway HTTP parsing rejects
  `Transfer-Encoding`, duplicate `Content-Length`, oversized headers, and CRLF
  header injection; planner and vote parsers coerce or reject untrusted LLM JSON
  safely inside bounded arenas; custom model overrides price at conservative
  tier ceilings; and `ssh_child` enforces variable and assignment allowlists.
* Root ownership (`0:0`, mode `0755`) on `/run/diosix/agent` isolates daemon
  controls from `/run/diosix/agent/state`, while checkpoint restores reject
  `.jail` targets and keep `--init-from` clone vCPUs stopped until RAM pages,
  cloned identities, and re-intersected Invariant I1 policies are applied.
* Swarm peer records and failover epochs synchronize under `flock`, separating
  signed sender timestamps (`last_seen_ts`) from receiver-local timestamps
  (`local_seen_ts`) so Ed25519 signatures remain valid on disk, allowing
  zero-stake unsealed hosts to bootstrap `dsx swarm join` while enforcing
  `principal_pubkey` verification on fleet proposals and stake tallies.
* Continual Recursive Self-Improvement (CRSI) keeps adaptive agent memory and
  harness state subordinate to the hypervisor trusted computing base (TCB).
  `dsx agent` stores Self-Improvement Memory (SIM, `sim.json`), overlay knobs
  (`harness_overlay.json`), and execution traces (`evolve_traces.jsonl`) under
  `UID 1000` `/var/lib/diosix/agent/` while excluding those paths (and path
  variants like `//` or `/./`) from autonomous `write_file` mutations. Only
  `dsx agent sim` and `evolve` modify the overlay after TCB safety checks on
  instruction text, hard bounds on `ExecutionGatingInterlock` retries
  (`max_rejections <= 3`) and observation budgets, and trusted trace replay
  verification. Quarantined `AlertActionCeiling` alert-healing turns never log
  to `evolve_traces.jsonl`, read-only `dsx_inspect` blocks `sim evolve` and
  `sim reset`, `carried_from` tracks model/domain shifts deterministically,
  and `dsx agent release --wipe-agent-state` scrubs SIM, overlay, and traces
  on `self` and quarantined children.

---

## Direct device passthrough and DMA security

Mainline Diosix removes M-mode VirtIO-GPU and VirtIO-Input emulation in favor
of SSH management and guest-hosted web interfaces. When running desktop
workloads under **Diosix Personal** (`-Dedition=personal`) on boards with a
built-in screen or High-Definition Multimedia Interface (HDMI) output, the
preferred model passes a physical display controller and input hardware
directly to a single desktop guest VM while keeping a small management VM for
lifecycle swaps over SSH.

Direct hardware delegation carries a critical architectural boundary around
direct memory access (DMA):

* When M-mode programs a RISC-V input-output memory management unit (IOMMU) page
  table for a passed-through device, DMA writes initiated by that device stay
  confined to the desktop VM's Stage-2 physical RAM ranges.
* Many first-generation 64-bit RISC-V boards—including PineTab-V (StarFive
  JH7110), HiFive Unleashed (SiFive FU540), PolarFire SoC Icicle, and
  ClockworkPi DevTerm R-01 (Allwinner D1)—lack a hardware IOMMU protecting
  platform DMA masters in M-mode. On that silicon, a guest kernel with direct
  register access to a GPU, display engine, or bus-mastering USB controller can
  program DMA transfers into arbitrary physical RAM, bypassing Stage-2 page
  tables and physical memory protection (PMP).
* Without an IOMMU, treat any VM holding direct DMA device access
  (`dma_trusted = true` in `/etc/diosix/personal.toml`) as part of the host's
  trusted hardware perimeter. Swapping desktop VMs from the management VM
  provides clean crash recovery and environment separation, not hardware
  security containment against a malicious desktop kernel.
* **Diosix Core** and **Diosix Swarm** never assign display or bus-mastering GPU
  hardware to guests and keep VirtIO-GPU emulation disabled by default,
  preserving strict Stage-2 and PMP isolation across untrusted child workloads.

### Machine-mode passthrough safeguards
When delegating host memory-mapped input/output (MMIO) controllers or
interrupts to a child VM, M-mode enforces five containment and teardown rules:

* Without an IOMMU, writable host MMIO mappings fail with `SBI_ERR_DENIED`
  unless the caller creates the child with DMA trust enabled and also passes the
  per-mapping DMA-trust flag. Read-only MMIO mappings remain permitted without
  DMA trust for inspect-only hardware windows.
* DMA-trusted child VMs allocate a single contiguous block mapped at matching
  guest physical addresses (GPAs) and host physical addresses (HPAs) so
  scatter-gather DMA descriptors target valid guest RAM directly.
* M-mode rejects MMIO passthrough requests overlapping hypervisor code or data,
  physical system RAM, root VM RAM, core local interruptor (CLINT),
  platform-level interrupt controller (PLIC), UART, the test/poweroff device,
  child RAM, or virtual child bus windows.
* Only one VM may hold any writable host MMIO window or physical PLIC interrupt
  request (IRQ) at a time.
* M-mode claims delegated physical IRQs, injects external interrupts into the
  child's virtual PLIC, forwards the child's end-of-interrupt (EOI) write back
  to the physical PLIC, and automatically unmaps MMIO windows, masks or
  completes IRQs, and frees identity RAM when the child exits.

---

## Academic security references

Ten security and agent-harness studies directly motivate Diosix's
anti-collusion, execution, quorum, self-improvement, and persistence
safeguards:

| Safeguard in Diosix | Study |
| :--- | :--- |
| Sibling broadcast isolation blocking vague covert initiation signals | Pramod Kaushik et al., [*"Who Else Is In? Multi-Agent Collusion Initiation via Strategic Vagueness"*](https://www.alphaxiv.org/abs/2610.37984) (2026) |
| Closing sibling-visible steganographic board channels | Qi Pang, Virginia Smith, and Wenting Zheng, [*"CODETTA: High-Capacity, Keyless, and Undetectable Multi-Agent Collusion"*](https://www.alphaxiv.org/abs/2609.28900) (2026) |
| Hiding peer `charter_vote` entries and fail-closed stateless voting | X. Shi, Y. Zhang, and D. Yang, [*"Emergent Collusion in Long-Horizon LLM Agent Interaction"*](https://www.alphaxiv.org/abs/2609.24967) (2026) |
| Clearing child self-state on quarantine release (`--wipe-agent-state`) | Joshua Adrian Cahyono, [*"Sticky Collusion: Persistence of LLM Agent Collusion after Incentive Removal and Partner Replacement"*](https://www.alphaxiv.org/abs/2610.39660) (2026) |
| Shell-free conjunctive `argv` execution and checkpoint I1 re-attenuation | Yingqi Zhang, [*"Agent libOS: A Runtime Substrate for Capability-Controlled Self-Evolving LLM Agents"*](https://www.alphaxiv.org/abs/2606.03895) (2026) |
| Upward alert Observer redaction isolating injected payloads before repair | Tanzim Hossain Safin et al., [*"Trust Propagation and Structural Containment in Multi-Agent LLM Pipelines"*](https://www.alphaxiv.org/abs/2609.17648) (2026) |
| Separating communication, `AlertActionCeiling` authorization, and execution | Junru Zhu et al., [*"Who Speaks, Who Authorizes, Who Acts? Understanding Trust Boundaries in Multi-Agent LLMs"*](https://www.alphaxiv.org/abs/2610.24298) (2026) |
| Cross-family `steward_models` diversity across quorum voters | Sribalaji C. Anand and George J. Pappas, [*"Resilient Consensus in Agentic AI"*](https://www.alphaxiv.org/abs/2606.15024) (2026) |
| Root-owned `/run/diosix/agent` vs. unprivileged state directory separation | Yimeng Chen et al., [*"Self-State Attacks on Self-Hosted AI Agents: How Far Can OS Defenses Go?"*](https://www.alphaxiv.org/abs/2607.17986) (2026) |
| CRSI, Self-Improvement Memory (`sim.json`), `harness_overlay.json`, and `ExecutionGatingInterlock` bounded within the TCB | Xin Yu et al., [*"Self-Improvement Memory Enables Continual Recursive Self-Improvement"*](https://www.alphaxiv.org/abs/2611.18856) (2026) |

---

## Reporting security issues

To report a security vulnerability privately, email
[security@diosix.org](mailto:security@diosix.org) with technical details.
