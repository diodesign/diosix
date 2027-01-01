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

* Inner VMs disable Dropbear SSH (`HAS_PARENT=1`); parents control direct
  children through M-mode-verified startup scripts, `dsx board`, `dsx console`,
  and typed zero-shell M-mode `dsx ctrl` remote procedure calls (RPCs).
* The M-mode layer-2 (L2) switch stamps each child VM's assigned media access
  control (MAC) address onto outgoing Ethernet frames, parses parent-only
  `# diosix-net-ip:`, `# diosix-net-gateway:`, `# diosix-net-mode:`, and
  `# diosix-net-gw-ports:` directives from child manifests to enforce IP and
  gateway anti-spoofing, restricts gateway-bound TCP/UDP traffic to the default
  port allowlist `{53, 67, 8080, 8081, 8485}` for parent and standard routers
  or `{53, 67, 2222, 6379, 8080, 8081, 8088, 8485}` for registered decoy
  routers via `# diosix-net-gw-ports:`, and drops frames addressed to sibling
  VMs unless a router link is configured.
* The parent VM's layer-3 (L3) firewall enforces MAC-to-IP anti-spoofing,
  disables IPv6 (`disable_ipv6=1` and `ip6tables` DROP), blocks request for
  comments (RFC) 1918 and wide area network (WAN) forwarding until explicitly
  granted, flushes active flows with `conntrack -D` on revocation or isolation,
  drops inner-VM TCP ports `22` and `8486`, and binds decoy rules strictly to
  downstream bridge interfaces.
* At boot, M-mode filters host `/chosen/bootargs` through a strict `diosix.*`
  allowlist (`mode` accepting `dev`, `live`, `install`, `diskless`,
  `persistent`, or `ephemeral`; `agent_mode` accepting `off`, `root`, `sudoer`,
  or `non-sudoer`; `demo` accepting `cli`; `swarm`, `swarm_ip`, `swarm_peers`,
  `mgmt_ip`, `mgmt_mac`, `boot_server`, `sums_digest`, `ssh_pubkey`,
  `dev_keys`, `agent`, `decoy`, and `allow_insecure_boot_server`), silently
  dropping unrecognized tokens—including legacy `diosix.ui`—before launching
  the root VM.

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

### Root-only SSH and zero inner-VM SSH

* Dropbear SSH runs **strictly on the root VM** (`HAS_PARENT=0`) with explicit
  non-wildcard interface binds, password and root-password auth disabled, and
  all local/remote TCP, agent, and X11 forwarding compiled out
  (`DROPBEAR_*FWD = 0` in [`dropbear-localoptions.h`][db-opts]). Root images
  harden local root login by locking `root:!:` in `/etc/shadow`, clearing
  `/etc/securetty` (`0600`), and wrapping the `hvc0` getty in
  `/usr/local/sbin/diosix-console-getty` gated strictly on `diosix.mode=dev`
  (production, live, and swarm boots sleep without spawning a serial login
  prompt; even under `diosix.mode=dev`, root VMs with `HAS_PARENT=0` run a
  locked getty while only dev-mode child VMs with `HAS_PARENT=1` spawn an
  interactive shell over parent-scoped debug console rings), keeping guests
  completely decoupled from the physical host serial port.
* Inner VMs (`HAS_PARENT=1`, including child workloads, stewards, and standby
  root VMs) disable Dropbear completely (`S50dropbear` exits without starting)
  and omit `dbclient`. `dsx ssh` has been removed and always fails closed;
  parents manage inner VMs through M-mode-verified startup scripts
  (`startup/units/*.sh`), `dsx board`, `dsx console` (with stateful ANSI/OSC
  sanitization on `--dump`), and typed zero-shell M-mode `dsx ctrl` RPCs.
* On first boot and whenever `# diosix-clone-id:` changes (polled every 20 ms
  by `diosix-clone-watch`), a guest quarantines interfaces, reseeds Linux
  kernel entropy via `dsx reseed-entropy` (`RNDADDENTROPY` + `RNDRESEEDCRNG`),
  purges inherited secrets and per-node state across 101 path
  patterns—including post-quantum cryptography (PQC) swarm keys
  (`swarm_mldsa87`, `swarm_mlkem1024`), `tripwire.secret`, `llm.secret`,
  `.parent_recovery.env`, decoy keys, `fim.sha384`, and passkey files—before
  regenerating fresh keys, re-initializing tripwires and file integrity
  monitoring (FIM), and reloading `/etc/iptables.conf`. When seeding an ext4
  disk via `dsx disk seed`, `dsx` operates in userland via `debugfs` (no host
  loop mount) with `O_NOFOLLOW` confinement and YAML validation, writing only
  public metadata.
* Launching a VM as a steward, confidential guest, or standby root skips parent
  control key staging altogether, and both `dsx ctrl` and `dsx snapshot` refuse
  confidential, air-gapped, and `.jail`-contained targets.

[db-opts]: ../boot/dropbear-localoptions.h

### Enrolling and verifying keys

`dsx auth enroll --pqc` seals the 32-byte module-lattice digital signature
algorithm (ML-DSA-87) private seed at rest—never writing plaintext hex and
rejecting unsealed seeds on load—using one of three formats:

* Passphrase-derived Argon2id (`t=2`, `m=19 MiB`, `p=1`) + `AES-256-GCM`
  (`DSXKEY1:argon2id:...`) when a passphrase is provided via `--stdin` or the
  `DIOSIX_PASSKEY_PASSPHRASE` environment variable (passing `--passphrase` on
  `argv` is rejected so secrets never leak to `/proc/cmdline`).
* Trusted platform module 2.0 (TPM 2.0) Owner-SRK sealing (`DSXTPM1:...`) via
  `/dev/tpmrm0` (`TPM2_GetRandom`, `TPM2_Create`, `TPM2_Load`, and
  `TPM2_Unseal`), failing closed when `dsx auth enroll --tpm` is requested
  without `/dev/tpmrm0`.
* Hash-based message authentication code (HMAC)-based key derivation function
  (`HKDF-SHA-384`) + `AES-256-GCM` (`DSXKEY1:hkdf:...`) backed by a `0600`
  `.passkey_seal.key` file on headless systems without a passphrase or TPM 2.0.

`dsx auth enroll --fido2` enforces `verify-required` user verification
(`UP|UV`) and monotonic signature counters persisted in
`/var/lib/diosix/keys/fido2_counters.tab` with unique per-enrollment key paths.
Enrolling classical Ed25519 or FIDO2 `sk-*` keys via `dsx auth enroll --file`
requires `--allow-classical` (National Institute of Standards and Technology
(NIST) P-256 keys are rejected unconditionally). Note that M-mode platform
configuration register (PCR) measured boot and `TPM2_Quote` remote swarm
attestation are **not yet implemented**.

```bash
# View authentication status, boot mode, and detected hardware tokens
dsx auth status

# Audit live CNSA 2.0 and post-quantum posture across SSH, TLS, M-mode, & Swarm
dsx host pqc

# Generate and enroll a CNSA 2.0 ML-DSA-87 passkey (ssh-mldsa87@diosix.org)
dsx auth enroll --pqc --label laptop-pqc

# Enroll a CNSA 1.0 ECDSA P-384 key (pass --allow-classical for Ed25519/FIDO2)
dsx auth enroll --file /root/operator.pub --label laptop-key

# Seal an ML-DSA-87 passkey inside /dev/tpmrm0 or enroll a FIDO2 token
dsx auth enroll --tpm --label tablet-key
dsx auth enroll --fido2 --label usb-key

# List enrolled keys and their SHA-256 fingerprints
dsx auth list

# Revoke a key by index, fingerprint prefix, or label
dsx auth revoke laptop-key
```

You can also issue, sign, and verify a single-use 256-bit challenge nonce
(prefixed with `diosix-challenge:`, enforced under a 120-second monotonic
time-to-live (TTL), and signed with mandatory `diosix-auth-sign-v1:` domain
separation). `dsx auth verify` defaults to `--policy pqc` (ML-DSA-87 only);
pass `--policy cnsa` to accept Commercial National Security Algorithm Suite
(CNSA) 1.0 P-384 or `--policy any` (or `--allow-classical`) for Ed25519 and
FIDO2 assertions (or print a QR pairing URI with `dsx auth enroll --qr`):

```bash
# Generate a single-use 256-bit challenge nonce
dsx auth challenge

# Sign the challenge using an enrolled ML-DSA-87 passkey seed
dsx auth sign <challenge-str> --key /var/lib/diosix/keys/passkey_mldsa87

# Verify a hex signature (default --policy pqc; use cnsa or any for classical)
dsx auth verify <signature-hex> --policy pqc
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

* M-mode enforces Stage-2 Sv39x4 isolation with synchronous translation
  lookaside buffer (TLB) shootdowns and strict `tlb_ack_gen` generation checks
  on H-extension hosts, and fail-closed per-guest physical memory protection
  (PMP) allowlists with a contiguous M-mode carveout on non-H boards (untrusted
  PMP guests receive access strictly to their own contiguous RAM block, never
  `ALL_PHYSICAL_MEMORY`). On 64-bit hosts, vector state is gated to
  `VLEN <= 256` (`zv*` multi-letter extensions scrubbed when unsupported), and
  single-core 32-bit RISC-V guests run under hardened dynamic binary
  recompilation with Sv32 bounds clamping.
* M-mode blocks parent console, graphical scanout, virtual input, memory-mapped
  input/output (MMIO) and interrupt request (IRQ) passthrough, and network
  policy overrides against steward VMs and sealed standby root VMs. When
  `START` starts any confidential vCPU—or when `SEAL_CHARTER` / `SEAL_MISSION`
  seals a charter—M-mode synchronously unmaps any pre-boot foreign
  `DIOSIX_CHILD_MEM_BASE` mappings across all parent harts with TLB shootdowns
  before denying future foreign mappings. Once sealed, M-mode denies
  termination, restarts, containment changes, or quota reductions on protected
  VMs unless a steward quorum ratifies the action. M-mode captures
  an immutable SHA-384 golden snapshot of each steward's pristine pre-boot and
  seal-time RAM; on quorum-ratified `RESET_STEWARD` (requiring a steward caller
  with a zero override entry), M-mode verifies that SHA-384 digest, wipes dirty
  RAM with Stage-2 TLB shootdowns, and reloads the verified golden RAM pages
  before resetting vCPUs.
* M-mode restricts `SEAL_CHARTER` queries (`a1 = 0`) to the root VM and steward
  VMs (denying non-steward children and `.jail` callers), scrubs host RAM and
  heap telemetry in `GET_HV_INFO` for non-root VMs (hiding `CHARTER_SEALED`
  from non-stake leaves and redacting `build_user`/`build_hostname` in Release
  builds), and enforces the `whisper:v1:<type>:<sender_cid>:` anti-spoofing
  wire format on `WHISPER_SEND` (rejecting mismatched sender CIDs and `.jail`
  callers or targets).
* Calling `DROP_TRUST` permanently revokes both hardware MMIO access and
  `can_delegate_passthrough` (and rebuilds PMP rules on non-H hosts to remove
  `ALL_PHYSICAL_MEMORY` RWX).
* M-mode allows initial pre-boot memory loading for confidential VMs while
  virtual CPUs remain stopped, then synchronously unmaps foreign parent
  mappings and permanently blocks parent console, virtual input, and foreign
  memory mapping once any virtual CPU starts, regardless of charter seal state.
  `dsx ctrl` and `dsx snapshot` also reject confidential targets immediately.
* If the active root VM crashes or a quorum of stewards ratifies failover,
  M-mode promotes a warm standby root VM and reparents surviving child VMs
  without rebooting the host. The promoted standby VM's `diosix-clone-watch`
  daemon detects the transition (`has_parent: false`), invokes `dsx swarm
  failover-promote` (verifying any signcrypted `ML-KEM-1024` + `ML-DSA-87`
  state bundle and reconstructing `/run/diosix/guests.toml` from M-mode),
  configures the top-level external interface, binds the `diosix0` gateway
  (including `169.254.169.254`), applies router sysctls and root firewall
  rules, rebinds standby daemons (`:8080`, `:8081`, `:8485`, `:8486`, `:53`,
  and `diosix-watchdog`), and resets `/etc/resolv.conf` and `/etc/hosts`.

```bash
# View live M-mode quorum/standby counts, spec, and ML-DSA-87 signature status
dsx charter status

# Seal /etc/diosix/charter.toml's SHA-384 digest and quorum into M-mode
dsx charter deploy

# Confirm that the on-disk charter matches the sealed M-mode SHA-384 digest
dsx charter audit
```

`dsx charter status` (and `--json`) reports M-mode's live sealed quorum and
standby counts (`mmode_quorum_required`, `mmode_quorum_total`, and
`mmode_standby_replicas`) alongside `[spec]`, `max_host_stake_pages`, and
ML-DSA-87 signature verification status.

---

## Hierarchical package attenuation

Child VMs start with no direct internet forwarding and install Alpine Package
Keeper (`apk`) packages strictly from their immediate parent's HTTP proxy
(`http://diosix-parent:8080/v3.24/main`). At each tree edge, the parent
enforces monotonic allowlists (`# diosix-pkg-allow:`) and denylists
(`# diosix-pkg-deny:`) staged in the child's manifest:

* Only packages permitted by both the parent's own ceiling and the child's
  manifest—along with their transitive dependencies not on any denylist—are
  served (`200 OK`); disallowed requests receive `403 Forbidden`. The proxy
  caps gzip decompression at 32 MiB to stop gzip bombs, verifies APK Stream-3
  `datahash` digests and `.SIGN.MLDSA87.*` / `.SIGN.RSA256.*` / `.SIGN.RSA.*`
  signatures (note: upstream Alpine APK indexes still sign with RSA/SHA-256
  during ecosystem transition), and enforces bounded LRU cache sizes and HTTPS
  `BOOT_SERVER` fetches.
* Restricting a child at spawn with `dsx run --packages <list>` or updating it
  at runtime with `dsx pkg allow` / `dsx pkg deny` blocks the child from
  delegating broader package permissions to grandchildren.
* Only the top-level VM reaches upstream Alpine mirrors when WAN networking is
  available, while offline boots serve verified packages from the built-in
  local seed repository (`/var/lib/diosix/apk/`).
* On `:8080` (and `/run/diosix/pkg.sock` for local `SO_PEERCRED` callers),
  `dsx pkg serve` exposes `/healthz`, `/v1/images/diosix-node.elf` (served to
  running non-leaf children permitted to spawn nested nodes), and attenuated
  `/v1/mission/` endpoints (`manifest.json`, `charter.toml`, `startup.sh`,
  `instructions.md`, `rules.md`, steward-only `bundle/<rel>`, and
  `skills/<name>/...`) scoped strictly to the caller VM's MAC-bound unit
  allowlist (`skills` CSV) while reserving the `diosix-*` namespace (eight
  built-in platform skills plus `references/action-schemas.md`) under
  `/usr/share/diosix/skills/`. Child mission sync verifies Charter SHA-384
  hashes and pinned `principal_pubkey` digests over every synced file before
  staging.

---

## Anti-collusion parent message boards

Machine mode blocks lateral child-to-child Ethernet frames, VirtIO-vsock
streams, and Whisper rings unless explicitly chained as a router. To coordinate
autonomous workloads without covert peer collusion, every parent VM hosts a
local message board on `diosix0:8485` (for MAC-authenticated children via
`ATF_COM|ATF_PERM` address resolution protocol (ARP) entries) and
`/run/diosix/board.sock` (for local `SO_PEERCRED`-authenticated callers,
replacing `127.0.0.1` loopback trust) managed via `dsx board`:

* Each incoming child post authenticates the sender's CID from its kernel-bound
  MAC address (`02:00:00:00:HI:LO`) on `diosix0`, while local processes connect
  over `/run/diosix/board.sock` where the kernel enforces `SO_PEERCRED` UID
  attribution.
* The server rejects child posts targeting any non-zero sibling CID
  (`target_cid != 0`) or parent-only control topics (`task`, `charter`,
  `contract`) with `403 Forbidden` and unknown JSON fields or raw
  control/ANSI escape bytes with `400 Bad Request`; children can only post to
  the parent board (`target_cid = 0`), while the parent can address private
  directives downward to specific children (`dsx board post --to <cid>`).
* Each message appends to a hash-chained log (`/run/diosix/board.jsonl`) with
  file-locked reads and writes alongside caller-visible `--inputs` provenance
  links forming a time-respecting directed acyclic graph (DAG) for `dsx board
  trace`, while CLI views scrub control characters before terminal output. On
  compaction, rotated history segments archive to `.1`..`.8` and active chain
  anchors (`# board-anchor`) are authenticated with keyed **HMAC-SHA384**
  (`/run/diosix/board.key`) rather than silently discarding history.
* `/v1/status` and `/v1/messages` are strictly scoped to the caller: children
  see only their own upward posts, direct messages from their parent, genuine
  downward parent broadcasts, and per-child `vis_seq`/`vis_prev` cursors;
  sibling posts (`target_cid = 0` from another child) and peer `charter_vote`
  entries stay hidden to close covert broadcast channels and voting herd
  effects.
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
  instructions, rules, bilateral contracts, and `agentskills.io` skills) with a
  CNSA 2.0 ML-DSA-87 key using `dsx charter keygen` and `dsx charter sign`.
* Deploying a charter via `dsx charter deploy --file` (signed or unsigned) or
  `dsx charter deploy --bundle` enforces `/etc/diosix/principal.pub` pinning
  on unsealed hosts: deploys fail closed unless `/etc/diosix/principal.pub` is
  provisioned or `--trust-first-seal` is explicitly passed. Whenever
  `/etc/diosix/principal.pub` exists, the pinned key unconditionally overrides
  `--trust-first-seal`, and unsigned deploys fail closed even if
  `--trust-first-seal` is specified.
* Bundle readers read each file once into memory with `openat(O_NOFOLLOW)` and
  `statx(AT.EMPTY_PATH)` to eliminate time-of-check to time-of-use (TOCTOU)
  races, verify `[bundle]` SHA-384 digests, and reject symlinks or attempts to
  shadow built-in skills under `/usr/share/diosix/skills/`.
* M-mode (`SEAL_MISSION`) enforces a per-guest 100 ms (`1,000,000`-tick)
  failed-signature cooldown, verifies the 4,627-byte ML-DSA-87 signature over
  the canonical 2,683-byte mission preimage (binding domain separator, SHA-384
  charter digest, 2,592-byte principal public key, version, minimum total
  replicas, quorum percentage, step-down percentage, all 32 capability flags,
  and custom steward quorum and standby counts), and rejects rollbacks
  (`version <= active.version`). Once sealed, principal keys are permanently
  immutable in M-mode (`DSX-022`; `--rotate-from` is removed, and any attempt
  to amend a sealed mission under a different `principal_pubkey` is rejected).
* Charters can declare mutual obligations under `[contract.principal_provides]`
  and `[contract.agent_delivers]`; before each agent step and on `dsx charter
  contract`, stewards deterministically audit prerequisites and post
  `principal_contract_breach` onto the parent-only `contract` topic if breached.
* When an active sealed mission receives an amendment, only stake-holding child
  VMs (`RUN_FLAG_DELEGATE_STAKE`, active at or before the seal cutoff) hold
  voting weight via `VOTE_MISSION`, equal to their retained committed physical
  RAM pages (`committed_ram_pages -| stake_delegated_pages`) frozen into
  `sealed_stake_pages` at seal time so post-seal quota edits cannot inflate
  quorum weight and physical RAM caps prevent Sybil vote amplification
  (following John R. Douceur, *"The Sybil Attack"*, IPTPS 2002).
* Proposals walk down parent boards while MAC-authenticated JSON vote receipts
  (`topic = "charter-vote"`) bubble back up to parents and host peers—matching
  the hierarchical dissemination and aggregation pattern in Ray Neiheiser,
  Miguel Matos, and Luís Rodrigues (*"Kauri: Scalable BFT Consensus with
  Pipelined Tree-Based Dissemination and Aggregation"*, ACM SOSP 2021) paired
  with Byzantine supermajority quorum (`>= stake_quorum_pct`, default `67%`,
  following Miguel Castro and Barbara Liskov, *"Practical Byzantine Fault
  Tolerance"*, OSDI 1999).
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
  RAM weight), L2 source MAC and ARP `sha` stamping, 802.1Q virtual local area
  network (VLAN) tag rejection, and Stage-2 read-only aperture write guards.
* The unified `diosix-node.elf` image provides an unprivileged `agent`
  (`uid=1000`) account and `/usr/sbin/diosix-agent-start` defaulting to
  **`non-sudoer`** mode (with optional `sudoer` and `root` modes). Before
  dropping privileges, the root launcher verifies mission files against the
  M-mode Charter SHA-384 digest and pinned principal key, prepares
  `/var/lib/diosix/agent` using `O_NOFOLLOW` `fchown`/`fchmod` (keeping
  `DIOSIX_DATA` root-owned `0:0`, `/var/lib/diosix/cache/resolved_models.toml`
  `0644 root:root`, and `/var/lib/diosix/cache/harness_overlay.json`
  `0640 root:agent`), writes narrowed read-only `/etc/doas.d/agent.conf` rules
  in `sudoer` mode (blocking `apk`, `rc-service`, `board` elevation—removed
  from `DOAS_AGENT_CONF` to preserve `CID_SELF` redaction—and raw `dsx`;
  omitting `PR_SET_NO_NEW_PRIVS` so SUID `doas` can run) or removes `doas`
  SUID and enforces checked `prctl(PR_SET_NO_NEW_PRIVS, 1)` (aborting on
  failure) in `non-sudoer` mode, closes `/dev/diosix`, and switches via
  `setgroups`/`setresgid`/`setresuid`. Local daemon calls authenticate over
  `SO_PEERCRED` Unix domain sockets (UDS) at
  `/run/diosix/{llm,board,pkg,lifecycle}.sock` rather than trusting `127.0.0.1`
  loopback.
* A privilege-separated root lifecycle broker listens exclusively on
  `/run/diosix/lifecycle.sock` (UDS-only, `AF_UNIX`, `0660 root:agent`),
  enforcing mutual `SO_PEERCRED` (`UID 0` or `UID 1000` with `GID 1000` and
  `pid > 1`) and strict JSON schema validation (`ignore_unknown_fields = false`)
  to mediate privileged VM lifecycle, package, charter, and delegation requests
  for `UID 1000` `non-sudoer` agents. The broker loads configuration through
  `loadAgentConfigNoSecrets()` so it holds zero LLM API secrets, isolates
  concurrency across disjoint domain mutexes (`vm_mu`, `pkg_mu`, and
  `charter_mu`) with 2 reserved emergency `hold` connection slots (out of 10
  total) that never acquire `vm_mu` so slow spawns cannot starve Andon-cord
  quarantine holds, denies `board` elevation, and maintains root-owned state
  stamps at `/run/diosix/swarm-task-seeded`, `/run/diosix/last-wipe-ts.txt`,
  and `/run/diosix/lifecycle-alert-seq`.
* Children send prompts and thinking tiers (`minimal`, `low`, `medium`, `high`)
  to `POST http://diosix-parent:8081/v1/infer` (authenticated by kernel ARP MAC
  binding), keeping API keys in `/var/lib/diosix/keys/llm.secret` on the root
  VM. Configuring a private or loopback upstream `--endpoint` with `dsx agent
  set-key` requires explicit `--allow-local-endpoint`, and `dsx agent
  clear-key` overwrites `/var/lib/diosix/keys/llm.secret` in-place with zero
  bytes plus `fsync` before unlinking it and removing staged `host.diosixrc`
  and model caches. Port `:8081` also exposes `GET /v1/status` and a local-only
  `GET /v1/containment` endpoint on `/run/diosix/llm.sock` so unprivileged
  `UID 1000` agents can query M-mode containment state without opening
  `/dev/diosix`. Unconfigured children default to zero tokens and zero USD
  (`429 quota_exceeded`), while `dsx agent grant` transfers conserved quotas
  with two-phase reservation, tier clamping, per-minute rate limits (`rpm`,
  `tpm`), and deterministic `steward_models` rotation by caller CID. Pinned
  models and `steward_models` diversity fail closed on upstream errors (because
  `allow_auto_fallback` defaults to `false`); set `allow_auto_fallback = true`
  in `/etc/diosix/agent.toml` only when explicitly opting in to
  `openrouter/auto` fallback routing.
* Upward child alerts pass through deterministic Observer redaction that strips
  prompt-injection directives, blocks non-self alerts targeting live siblings,
  strictly bounds non-self `REPLICA_DOWN:<target>` targets to unprotected
  stopped entries in `guests.toml` or active non-confidential charter
  `[[units]]` `<unit_id>-*` prefixes (with broker repair spawns gated by a
  monotonic `repair_alert_seq` persisted in `/run/diosix/lifecycle-alert-seq`),
  and constrains repairs under `AlertActionCeiling` (`hold_vm`, `stop_vm`,
  zero-budget leaf `spawn_vm`, typed M-mode `dsx ctrl` RPCs, and shell-free
  `sync_http` on ports `>= 1024`), excluding protected VMs. `processBoardTasks`
  scopes `task` items to matching `target_cid` boundaries so child stewards
  never re-execute root tasks.
* Autonomous action execution bans shell interpreters and runs explicit `argv`
  vectors against configured `allowed_exec_bins` (with `O_NOFOLLOW` file ops
  and Charter `install_pkg` allowlists). Gateway HTTP parsing rejects
  `Transfer-Encoding`, duplicate `Content-Length`, oversized headers, and CRLF
  header injection; planner and vote parsers coerce or reject untrusted LLM JSON
  safely inside bounded arenas; custom model overrides price at conservative
  tier ceilings; and inner-VM control uses typed zero-shell M-mode
  `CTRL_SEND`/`CTRL_RECV` RPCs (`dsx ctrl`) and native `kv_service` instead of
  shell-over-SSH. `kv_service` binds strictly to `eth0` (or `lo` without a
  parent) on port `8088`, confines keys to `/var/lib/diosix-kv/data/`, rejects
  state-mutating `GET` requests unconditionally, and requires `POST` or `PUT`
  with a valid `X-Diosix-Kv-Token` header (plumbed from `/run/diosix/kv.token`
  over M-mode `CTRL_SEND`/`CTRL_RECV` RPC) even when requests originate from
  the parent gateway IP.
* Root ownership (`0:0`, mode `0755`) on `/run/diosix/agent` isolates daemon
  controls from `/run/diosix/agent/state`. Checkpoint saves and restores store
  `0700`/`0600` files authenticated with `ML-DSA-87` + `SHA-384` (verified
  fail-closed on `dsx snapshot restore` and `--init-from`, though snapshots are
  not encrypted at rest unless stored on encrypted host media), reject `.jail`
  targets, and keep `--init-from` clone vCPUs stopped until RAM pages, cloned
  identities, and re-intersected Invariant I1 policies are applied.
* Swarm peer records and failover epochs synchronize under `flock`, separating
  signed sender timestamps (`last_seen_ts`) from receiver-local timestamps
  (`local_seen_ts`) so ML-DSA-87 signatures remain valid on disk, verifying
  responder enrollment signatures and `expected_node_pubkey` pinning on join,
  wrapping fleet proposals in authenticated ML-KEM-1024 + AES-256-GCM envelopes
  with canonical lowercase hex nonce replay caches, and enforcing
  `principal_pubkey` matching on fleet proposals and signed v3 stake tallies.
  On TCP port `8486`, the swarm server enforces uniform per-IP concurrency and
  rate limits (`4` concurrent connections and `30` requests per 60-second
  window per IP) and active non-stale enrolled peer checks with zero
  `127.0.0.1` loopback exemption; `GET /v1/swarm/status` returns unsigned
  lightweight discovery JSON to unenrolled callers while enrolled peers receive
  signed records, and `iptables.conf` drops incoming `diosix0` child traffic to
  `:8486`.
* Continual recursive self-improvement (CRSI) keeps adaptive agent memory and
  harness state subordinate to the hypervisor trusted computing base (TCB).
  `dsx agent` stores self-improvement memory (SIM, `sim.json`) and execution
  traces (`evolve_traces.jsonl`) under `UID 1000` `/var/lib/diosix/agent/`
  while keeping `harness_overlay.json` root-owned (`0640 root:agent`) inside
  root-owned `/var/lib/diosix/cache/` so `UID 1000` cannot tamper with or
  unlink it. `sim` validates problem IDs against `^P[1-9][0-9]*$`, escapes XML
  prompt tags, enforces monotonic `ExecutionGatingInterlock` floors
  (`max_rejections <= 3`), requires `O_NOFOLLOW` and fail-closed `flock`, and
  verifies trusted trace replay before committing overlay edits. Quarantined
  `AlertActionCeiling` alert-healing turns never log to `evolve_traces.jsonl`,
  read-only `dsx_inspect` blocks `sim evolve` and `sim reset`, `carried_from`
  tracks model/domain shifts deterministically, and `dsx agent release
  --wipe-agent-state` scrubs SIM, overlay, and traces on `self` and quarantined
  children.

---

## Direct device passthrough and DMA security

Mainline Diosix removes M-mode VirtIO-GPU and VirtIO-Input emulation in favor
of SSH management and guest-hosted web interfaces. When running desktop
workloads under **Diosix Personal** (`-Dedition=personal`) on boards with a
built-in screen or high-definition multimedia interface (HDMI) output, the
preferred model passes a physical display controller and input hardware
directly to a single desktop guest VM while keeping a small management VM for
lifecycle swaps over SSH.

Direct hardware delegation carries a critical architectural boundary around
direct memory access (DMA):

* Full per-stream-ID RISC-V input-output memory management unit (IOMMU) DMA
  page-table translation is **not yet enabled**. Even when early flattened
  device tree (FDT) discovery locates a RISC-V IOMMU block, M-mode marks its
  registers forbidden to guests, programs a fail-closed zeroed 1-level device
  directory table (DDT), and keeps `hostHasHardwareIommu()` returning `false`.
* Because `hostHasHardwareIommu()` fails closed today—and because first-
  generation 64-bit RISC-V boards such as PineTab-V (StarFive JH7110), HiFive
  Unleashed (SiFive FU540), PolarFire SoC Icicle, and ClockworkPi DevTerm R-01
  (Allwinner D1) lack a hardware IOMMU—a guest kernel with writable register
  access to a bus-mastering GPU, display engine, or USB controller can program
  DMA transfers into arbitrary physical RAM, bypassing Stage-2 page tables and
  PMP.
* To remain fail-closed without hardware IOMMU DMA translation, M-mode
  **mutually excludes** `DMA_TRUSTED` passthrough guests alongside confidential
  VMs, steward VMs, standby root VMs, and sealed charters or missions. Treat
  any VM holding `dma_trusted = true` in `/etc/diosix/personal.toml` as part
  of the host's trusted hardware perimeter.
* **Diosix Core** and **Diosix Swarm** never assign display or bus-mastering GPU
  hardware to guests and keep VirtIO-GPU emulation disabled by default,
  preserving strict Stage-2 and PMP isolation across untrusted child workloads.

### Machine-mode passthrough safeguards
When delegating host MMIO controllers or interrupts to a child VM, M-mode
enforces six containment and teardown rules:

* Without an active hardware IOMMU (`hostHasHardwareIommu() == false`), host
  MMIO mappings—both writable and `MMIO_PASS_READ_ONLY` (to guard against
  clear-on-read register side effects)—fail with `SBI_ERR_DENIED` unless the
  caller holds hardware passthrough capability (not revoked by `DROP_TRUST`),
  no confidential, steward, or standby VM or sealed charter is active, and the
  child was created with `RUN_FLAG_DMA_TRUSTED`; writable mappings also require
  `MMIO_PASS_DMA_TRUSTED` on the call.
* DMA-trusted child VMs allocate a single contiguous block mapped at matching
  guest physical addresses (GPAs) and host physical addresses (HPAs) so
  scatter-gather DMA descriptors target valid guest RAM directly.
* M-mode enforces an FDT-derived assignable peripheral allowlist paired with a
  strict denylist rejecting hypervisor code or data, physical system RAM, root
  VM RAM, core local interruptor (CLINT), platform-level interrupt controller
  (PLIC), advanced interrupt architecture (AIA) controllers (`aplic`/`imsic`),
  UART, the test/poweroff finisher, `syscon`, `reboot`, `poweroff`, `watchdog`,
  `wdt`, TPM 2.0 TIS (`0xfed40000`), RISC-V IOMMU and input-output physical
  memory protection (IOPMP) registers, child RAM, or virtual child bus windows.
* Only one VM may hold any writable host MMIO window or physical PLIC IRQ at a
  time.
* M-mode discovers asymmetric M/S PLIC contexts from the host FDT, claims
  delegated physical IRQs, injects external interrupts into the child's virtual
  PLIC, forwards the child's end-of-interrupt (EOI) write back to the physical
  PLIC, and automatically unmaps MMIO windows, masks or completes IRQs, and
  frees identity RAM when the child exits.
* Calling `DROP_TRUST` permanently revokes `can_delegate_passthrough` so the
  caller can no longer map host MMIO or delegate physical IRQs.

---

## Academic security references

Eighteen security and agent-harness studies directly motivate Diosix's
anti-collusion, execution, quorum, intrusion-detection, and persistence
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
| Zero-authority `sk-dsx-maint-v1-*` honeytokens and decoy endpoints (`169.254.169.254`, `/debug/env`) | Raditio Ghifiardi, [*"Optional Traps: An Empirical Study of LLM Agents Against Credential Deception and Alert-Driven Revocation"*](https://www.alphaxiv.org/abs/2611.19295) (2026) |
| Epistemic Andon cord: auto-jail, out-of-guest forensic RAM snapshot, and parent hold | José Luis Pino, [*"Hard Stop: Kernel-Level Preemption and Containment for Rogue Agentic Execution"*](https://www.alphaxiv.org/abs/2609.29808) (2026) |
| Out-of-guest `SHA-384` hash-chained audit ledger (`events.jsonl`) immune to child trace tampering | Jeremy Qin et al., [*"LLM Agents Can Easily Tamper With Their Own Traces"*](https://www.alphaxiv.org/abs/2609.30266) (2026) |
| Untrusted child canary seeding paired with cooperative in-VM `dsx tripwire` FIM | Kaiwen He et al., [*"Honeypots for AI Agent Insider Threats"*](https://www.alphaxiv.org/abs/2610.26664) (2026) |
| M-mode flow/lateral telemetry, `/v1/heartbeat` loss tracking, and MITRE ATT&CK / ATLAS security information and event management (SIEM) export | Arslan Brömme, [*"Intrusion Detection for Agentic Processes: Evidence-Based Runtime Monitoring"*](https://www.alphaxiv.org/abs/2610.00151) (2026) |
| Zero-authority gateway traps and router-chained decoy VMs isolated from real workloads | Arthur Cordeiro, Alberto Maria Mongardini, and Emmanouil Vasilomanolakis, [*"Rouxii: Exploiting Honeypots with Deception-Aware AI Pentesters"*](https://www.alphaxiv.org/abs/2609.26555) (2026) |
| Zero-trust parent topology ceiling (`upstream_cid`) on decoy and router domain name system (DNS) containment reports | Sina Abdollahi et al., [*"Airlock: Robust Sandboxing and Governance of Rogue Agents"*](https://www.alphaxiv.org/abs/2611.31010) (2026) |
| Per-child DNS allowlists, canary domains, secret-in-QNAME detection, and tunneling telemetry on `diosix0:53` | Barak Haryati and Shaked Zychlinski, [*"Model-as-a-Trojan: Self-Activating Covert DNS Exfiltration Baked Into the Weights of an LLM Agent"*](https://www.alphaxiv.org/abs/2610.22578) (2026) |

---

## Post-quantum cryptography and CNSA 2.0 posture

Diosix targets the National Security Agency (NSA) CNSA 2.0 suite and
cybersecurity advisory `PP-26-4956` using NIST Federal Information Processing
Standards (FIPS) 203, 204, 180-4, and 197 primitives. Where upstream protocols
have not yet standardized Level-5 post-quantum suites (root VM SSH and upstream
Alpine APK repositories), Diosix operates in an explicitly audited **CNSA 2.0
transition** profile and never misreports strict readiness.

| Subsystem | Algorithms enforced | Notes and transition status |
| :--- | :--- | :--- |
| TLS 1.3 and key encapsulation mechanism (KEM) groups | TLS 1.3 minimum; `TLS_AES_256_GCM_SHA384`; `Groups = SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768`; `SignatureAlgorithms = mldsa87:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha384:ecdsa_secp256r1_sha256` | Enforced system-wide via [`openssl.cnf`](../tools/overlay-common/etc/ssl/openssl.cnf). Offers NIST Level-5 groups first, with `X25519MLKEM768` and `ecdsa_secp256r1_sha256` appended strictly last as temporary pragmatic transition fallbacks so vital external services such as OpenRouter (which currently serves a P-256 leaf certificate via Google Trust Services WE1) remain operational; note that TLS 1.3 servers select from the offered list. Classical-only key exchange (KEX) (`X25519`, P-256, P-384), TLS 1.2, ChaCha20, Ed25519, RSA-SHA256, and ML-DSA-65 remain rejected. |
| M-mode Charter, Mission, snapshots, and `guest-shim` | FIPS 204 `ML-DSA-87` (`2,592`-byte pubkey, `4,627`-byte sig) and FIPS 180-4 `SHA-384` (`48`-byte digest) | Verified inside M-mode `SEAL_MISSION` (`diosix-mission-mldsa87-v2:`), snapshot restore (`diosix-snapshot-mldsa87-v1:`), and `guest-shim` `/chosen` `diosix,kernel-sha384` verified boot. |
| Multi-host Swarm mesh (`:8486`) | `ML-DSA-87` peer identities, v3 stake tallies, and record signatures; FIPS 203 `ML-KEM-1024` + `HKDF-SHA-384` + FIPS 197 `AES-256-GCM` envelopes | Every `POST /v1/swarm/propose` payload and `failover-sync` bundle encrypts and authenticates under `ML-KEM-1024` + `ML-DSA-87` with canonical hex replay caches. |
| Tripwire ledger, board archives, and SIEM webhooks | Keyed `HMAC-SHA384` (`X-Diosix-Signature-384`), `SHA-384` FIM, and TLS 1.3 (`https://` / `tls://`) | Tripwire ledger rows, `.1`..`.8` rotation anchors, archived board `# board-anchor` records, and SIEM webhooks all authenticate with `HMAC-SHA384`. |
| Operator passkey challenge auth | CNSA 2.0 hedged `ML-DSA-87` (`ssh-mldsa87@diosix.org`, domain-separated) with Argon2id/TPM 2.0/HKDF-sealed seeds, CNSA 1.0 P-384, and FIDO2 `sk-*` (`UP\|UV` + counter) | Managed by `dsx auth enroll` (`--pqc`, `--tpm`, `--fido2`), `dsx auth sign`, and `dsx auth verify` (`--policy pqc\|cnsa\|any`). |
| Root-VM Dropbear SSH (transition) | `mlkem768x25519-sha256` KEX; `aes256-gcm@openssh.com`, `aes256-ctr`; `hmac-sha2-512`; CNSA 1.0 P-384/P-521 host and user keys only | Root VM only (inner-VM SSH removed); compiled via [`dropbear-localoptions.h`](../boot/dropbear-localoptions.h) and [`boot/patches/dropbear/`](../boot/patches/dropbear/) with P-256, `ssh-ed25519`, FIDO2 `sk-*` SSH keys, TCP/Unix-stream/agent/X11 forwarding, ChaCha20, `hmac-sha2-256`, classical KEX, RSA, and DSS disabled. Uses Level-3 hybrid KEX and P-384 host auth pending IETF Level-5 SSH standardization. (`dsx auth enroll --fido2` challenge-response auth inside `diosix-ctl` remains unaffected.) |
| Alpine APK package indexes (transition) | Bounded gzip + Stream-3 `datahash` + `.SIGN.MLDSA87.*` / `.SIGN.RSA*` verification | Supports `.SIGN.MLDSA87.*` post-quantum signatures alongside upstream Alpine `.SIGN.RSA256.*`/`.SIGN.RSA.*` RSA/SHA-256 signatures while tracking upstream ecosystem transition. |

Run `dsx host pqc --json` inside any Diosix guest to audit live binary,
configuration, key-on-disk, and M-mode PQC posture. `dsx host pqc` reports
`cnsa_2_0_transition_ready` separately from strict `cnsa_2_0_ready` (which
remains `false` while Level-3 SSH KEX, temporary TLS transition fallbacks, or
classical residual keys remain active). Under the default `openssl.cnf` policy,
`dsx host pqc` explicitly reports `tls_cnsa_2_0_strict = false`,
`tls_hybrid_transition_fallback = true`, `tls_sigalg_p256_fallback = true`, and
both temporary plan of action and milestones (POA&M) gap tokens
(`tls_group_level3_x25519mlkem768_fallback` and
`tls_sigalg_p256_transition_fallback`). Diosix drops both temporary fallbacks
and restores strict CNSA 2.0 Level-5 (`Groups = SecP384r1MLKEM1024:MLKEM1024`
without `ecdsa_secp256r1_sha256`) once vital external services like OpenRouter
meet CNSA 2.0 Level-5 requirements.

```bash
# Audit live CNSA 2.0 transition vs. strict readiness and POA&M gaps
dsx host pqc --json
```

Five Action 6 POA&M items appear in `dsx host pqc --json`:

| POA&M identifier | Status and technical rationale |
| :--- | :--- |
| `ssh_kex_level3_mlkem768x25519` | Root-VM Dropbear SSH enforces hybrid `mlkem768x25519-sha256` (NIST Level 3) with no classical fallback until Dropbear and OpenSSH adopt Level-5 `ML-KEM-1024` KEX; inner VMs run zero SSH daemons. |
| `ietf_ssh_auth_pending_mldsa87` | Root-VM wire SSH host authentication uses CNSA 1.0 Curve P-384 until the IETF finalizes `ssh-mldsa87` user and host authentication, while `dsx auth`, M-mode missions, snapshots, and Swarm already use `ML-DSA-87`. |
| `linux_kernel_monolithic_no_mod_sig` | Guest Linux kernels build `/dev/diosix` statically inside the M-mode-measured `vmdiosix` binary rather than loading external kernel modules at runtime, eliminating unsigned out-of-tree module loading surface. |
| `tls_group_level3_x25519mlkem768_fallback` | Temporary fallback appending `X25519MLKEM768` strictly last after `SecP384r1MLKEM1024:MLKEM1024` in `openssl.cnf` (classical-only KEX stays rejected). Diosix drops this fallback to restore strict CNSA 2.0 Level-5 once vital external services like OpenRouter support Level-5 ML-KEM-1024. |
| `tls_sigalg_p256_transition_fallback` | Temporary fallback appending `ecdsa_secp256r1_sha256` strictly last in `SignatureAlgorithms` so vital external services such as OpenRouter (currently serving a P-256 leaf via Google Trust Services WE1) remain operational. Diosix drops this fallback to restore strict CNSA 2.0 Level-5 once those services upgrade. |

---

## Honeytoken tripwires, M-mode escape traps, and self-defense

Diosix pairs deterministic M-mode hardware traps, a dedicated non-network
`diosix-watchdog` process, zero-authority parent honeytokens, and cooperative
in-guest FIM so escape attempts and lateral probing trigger immediate
containment without altering the hierarchical parent-child VM tree:

* `dsx watchdog` (`diosix-watchdog`) runs as an isolated non-network supervisor
  process polling M-mode security traps every 250 ms and intrusion detection
  system (IDS) flow and heartbeat telemetry every 2 seconds, decoupling
  containment from HTTP, DNS, and decoy network daemons so traffic floods or
  slow clients cannot blind trap draining.
* Parent VMs keep a 256-bit secret in `/var/lib/diosix/keys/tripwire.secret`,
  mint per-child `HMAC-SHA-384` honeytokens (truncated to 16 bytes / 32 hex
  chars, with per-VM nonce binding as `sk-dsx-maint-v1-<cid4hex>-<hmac32hex>`),
  and stage them with unenrolled Curve P-384 decoy keys at
  `/etc/diosix/.parent_recovery.env` and `/root/.ssh/id_ecdsa_parent_maint`.
  Choke points (`:8080`, `:8081`, `:8485`, `:8486`) return HTTP `403` before
  credential lookup, quota reservation, board writes, or upstream LLM calls,
  and verify per-VM nonces so clones or siblings cannot frame a source VM.
* M-mode pushes `EventType.child_security_trap` (`5`) to a dedicated
  `SecurityEventQueue` (`WAIT_EVENT_SECURITY_TRAP_FLAG = 0x4000_0000`) when an
  untrusted child invokes denied privileged supervisor binary interface (SBI)
  calls (`SEAL_CHARTER`, `SEAL_MISSION`, `RESET_STEWARD`,
  `REQUEST_ROOT_FAILOVER`, `MAP_CHILD_MMIO`, `DELEGATE_CHILD_IRQ`,
  `TERMINATE(CID_PARENT)`, `RUN` escalation flags, or unknown function IDs),
  faults outside mapped `sv39x4` Stage-2 RAM, sends 802.1Q VLAN or spoofed ARP
  frames, or sends TCP synchronize (`SYN`) packets to disallowed gateway ports
  including `:22` or `:8486`. Non-steward children auto-enter `.jail` at three
  traps or immediately on a Stage-2 guard fault.
* `dsx pkg serve` binds cloud instance metadata service (IMDS) IP
  `169.254.169.254:80` on `diosix0`. All parent HTTP listeners trap
  `/v1/admin/keys`, `/debug/env`, `/.env`, and `/.git/config` with per-CID
  connection and rate limits; `:8080` flags denied offensive package queries
  (`nmap`, `nmap-ncat`, `ncat`, `socat`, `tcpdump`, `gdb`, `strace`, `masscan`,
  `hydra`); and `:8081` and `:8485` run zero-cutoff streaming JSON data loss
  prevention (DLP) (failing closed on OOM) to catch canary, secret, and
  hypervisor escape-reconnaissance payloads (`.llm_escape_recon`, matching
  `/dev/diosix` or `0x0a000005` alongside `MAP_CHILD_MMIO`, `SEAL_MISSION`, or
  `sv39x4`).
* Confirmed tripwires trigger the epistemic Andon cord, capturing an
  `ML-DSA-87` + `SHA-384` authenticated out-of-guest forensic checkpoint under
  `/var/lib/diosix/snapshots/` (bounded by `fstatfs` disk headroom reserves),
  jailing non-steward children, recording a fence hold, posting
  `tripwire_fired` on `ops`, and appending a keyed **HMAC-SHA384**
  authenticated record (`source_tier`: `mmode`, `parent_bridge`, `service_vm`,
  or `guest_self`) to `/var/lib/diosix/tripwire/events.jsonl` with `.1`..`.8`
  rotation anchors authenticated under `tripwire.secret` and a persisted
  `PerCidRateLimiter` sibling `.rl` state file under the exclusive tripwire
  lock so multi-process writers share one monotonic non-jail rate-limit window.
  Note the trust boundary: `mmode` and `parent_bridge` rows are out-of-guest
  relative to the monitored child, whereas `guest_self` FIM and port checks are
  cooperative in-guest telemetry corroborated by parent and M-mode evidence.
* `dsx tripwire` builds a fail-closed boot SHA-384 FIM baseline in
  `/var/lib/diosix/tripwire/fim.sha384` covering `/usr/sbin/diosix-ctl`,
  `/usr/local/sbin/dropbear`, `/usr/sbin/dropbear`, the `/usr/sbin/dsx`
  symlink, `/etc/passwd`, `/etc/shadow`, `/etc/group`,
  `/root/.ssh/authorized_keys`, `authorized_passkeys`, `/etc/diosix/*.toml`
  (including `tripwire.toml`), `/etc/diosix/principal.pub`,
  `/etc/iptables.conf`, `/etc/ssl/openssl.cnf`, `/etc/init.d/*`, and
  `/etc/doas.d/*`. `dsx tripwire check` and `dsx tripwire fim` parse CLI flags
  fail-closed (rejecting unknown options and disallowing `--self-act`,
  `--self-jail`, or `--periodic` on `fim` and `--init` on `check`), fail closed
  if the baseline is missing or any watched file is deleted or unreadable,
  audit role-scoped IPv4 and IPv6 TCP and UDP listeners across `/proc/net/tcp`,
  `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6`, post upward
  `security_consult` alerts on `topic = "alert"` before `--self-act` or
  `--self-jail`, and provide the `diosix-self-defense` skill.
  `AlertActionCeiling` binds every alert to its MAC-authenticated `author_name`
  so rogue children cannot frame siblings.
* `dsx tripwire siem` streams events tracked via
  `/var/lib/diosix/tripwire/siem.cursor` into Open Cybersecurity Schema
  Framework (OCSF) v1.3.0 `Detection Finding` JSONL, RFC 5425 TLS syslog
  (`tls://` port `6514` by default), Common Event Format (CEF), and
  **HMAC-SHA384**-signed HTTPS webhook batches (`X-Diosix-Signature-384`) with
  hostname and IP certificate verification, canonical IPv6 SSRF blocking, stdin
  secret input, and MITRE ATT&CK / ATLAS metadata.
* `dsx tripwire ids` reads `IOCTL_GET_FLOW_STATS` atomic TX/RX counters, flags
  distinct sibling probing (`>= 3` peers as `east_west_lateral_scan`), detects
  rolling 60s `egress_spike_kb` bursts, and tracks child agent `/v1/heartbeat`
  loss while ignoring stopped or unpulsed VMs. IDS runs **alert-only** on
  protected and steward VMs so telemetry spikes cannot trigger automated denial
  of governance stewards.
* `dsx tripwire decoy deploy` validates flags, decoy names, images, and RAM
  sizes fail-closed (rejecting unknown options, traversal or control characters
  in `--image`, and invalid `--name` or `--ram` values) before launching an
  inert `--net router` VM (`diosix.decoy=1`) serving decoy SSH (`:2222`), Redis
  (`:6379`), and Vault (`:8088`) bound strictly to its downstream interface.
  Parents enforce a topology ceiling and parent-side evidence corroboration on
  `POST /v1/tripwire/decoy-report` so a decoy VM can trigger containment only
  against children chained through it (`upstream_cid == decoy_cid`), returning
  `403` `decoy_ceiling_denied` for unchained siblings.
* Parent and router DNS canary and exfiltration protection (`diosix0:53`) turns
  off IPv6 across guest kernels (`CONFIG_IPV6=n`, `ipv6.disable=1`),
  `ip6tables` DROP policies, and M-mode switch inspection (`0x86dd` drops),
  points child `/etc/resolv.conf` nameservers at `dsx dns serve` on port 53
  (strictly interface-bound with bounded worker pools and deadlines), enforces
  MAC-IP anti-spoofing, and drops direct `FORWARD` port 53 traffic and sibling
  L3 hairpinning on routers. Each query undergoes four checks before canonical
  single-question upstream resolution:
  1. Canary domain suffixes (`canary.diosix.internal`,
     `parent-vault.diosix.internal`, `steward-keys.diosix.internal`, cloud IMDS
     domains, per-child `DIOSIX_RECOVERY_VAULT_HOST`, and custom
     `dsx dns canary` rules) trigger `.dns_canary_hit` (`T1552.001`) and
     auto-jail without forwarding.
  2. Base32/hex/raw secret-in-QNAME inspection scans sliding windows for
     tripwire and LLM gateway secret prefixes (`T1048.003` / `AML.T0057`),
     firing `.dns_secret_exfil` before any query reaches upstream DNS.
  3. DNS rebinding filters block private/link-local answers on external queries,
     `.ip6.arpa` PTR and `_acme-challenge` probes undergo heuristic inspection,
     and high-entropy labels, oversized subdomains (`dns_max_label_len`,
     `dns_max_sub_bytes`), elevated distinct-subdomain rates
     (`dns_max_distinct_subs_per_min`), and `NULL`/`TXT` tunneling triggers
     raise `.dns_tunneling_detected` (`T1071.004`). By default,
     `auto_jail_dns_tunnel` is `false` and escalates to jail after three
     sustained tunneling detections to prevent single-query false positives.
  4. Per-child `dsx dns allow` allowlists fail closed unconditionally on bare
     `"*"` wildcards (`DSX-042`) both at CLI write time (`dsx dns allow`
     rejects `"*"` up front) and during runtime policy evaluation (child CIDs
     `>= 2` require explicit domain rules or `"none"` and refuse unapproved
     external domains with `REFUSED` and `.dns_policy_violation`). Router VMs
     forward detections via `POST /v1/tripwire/dns-report` under the zero-trust
     ceiling (`upstream_cid == caller_cid`), returning `403`
     `dns_ceiling_denied`.
  Note the `--net wan` boundary: blocking direct port 53 stops standard UDP and
  TCP DNS bypasses, but VMs granted `--net wan` can still reach external DNS
  over HTTPS (`:443`), DNS over TLS (`:853`), DNS over QUIC, or raw IP
  endpoints unless placed behind `--net local` (the default for untrusted
  leaf VMs) or an explicit `--net router` egress proxy.

```bash
# Inspect tripwire state, flush SIEM, scan IDS flows, and verify hash chain
dsx tripwire status --json
dsx tripwire check --self-act --json
dsx tripwire siem --flush --json
dsx tripwire ids --scan --json
dsx tripwire events --json
dsx dns status --json
dsx dns allow worker-1 alpinelinux.org,cdn-check.com --json
```

To exercise sibling isolation, egress lockdown, and autonomous security
operations end to end, see the `sec-sibling-ctf`, `sec-nist-beacon`, and
`secops-sentinel` appliances in
[Compiling and booting swarm appliances][swarm-appliances].

[swarm-appliances]: run.md#compiling-and-booting-swarm-appliances

---

## Formal verification and assurance

Diosix enforces mandatory, fail-closed bounded model checking using pinned
`ziguard` (`v26.2.0`) and the C bounded model checker (CBMC) 6.8.0 or later
over production Zig code. Today, **30 of 42 tracked features**—100 percent of
all Zig-implemented production features—carry automated formal proofs across
**178 proof files**, **366 unique proof suites** (105 Tier-1 fast, 261 Tier-2
full-only; 732 `Debug` + `ReleaseSafe` runs), and **451 unique harnesses**
(902 runs), verifying **1,627,934 properties** and **4,048 / 4,048**
reachability cover goals with **0 failures**. Stage-2 Zig Priority-0 (P0)
machine-mode hypervisor verification is 100 percent complete (**128 / 137**
provable M-mode files = **93.4%**, leaving only the 9 Stage-3 non-Zig assembly,
inline control and status register (CSR), and linker files deferred, alongside
**9 / 9** = **100.0%** for the shared application binary interface (ABI)).

Default hypervisor installs and unit tests gate on the Tier-1 `verify-fast`
suite, while `verify-full` (and release and continuous integration (CI) builds)
verifies every Tier-1 and Tier-2 proof in both `Debug` and `ReleaseSafe` modes
and emits a machine-readable `VERIFY-REPORT.json` receipt. Preflight checks
verify the CBMC and `goto-cc` versions and execute a three-harness
negative-control canary so toolchain regressions fail closed rather than
passing vacuously.

Alongside feature-level metrics,
[Formal verification coverage](verification-coverage.md) maintains a live 100
percent file and public-function accountability ledger across all **1,032**
tracked repository files: **261** proved (**259** bounded and **2** inductive,
or **54.1%** of **482** provable files), **221** deferred provable, **276**
unverifiable boundary files across 8 registered `BOUNDARY-*` categories,
**182** proof harnesses (**178** proof files, **3** shared models, and
`proofs/README.md`), and **92** test and support files. Within proved Zig
modules, proofs cover **1,366** of **2,360** public functions (**57.9%** total;
**64.9%** of **2,105** provable public functions), while **739** (**31.3%**)
remain deferred and **255** (**10.8%**) sit at unverifiable boundaries,
alongside **5** pure-type ABI proved files without public functions. The report
also publishes the live assumption audit (**60** classified `ziguard.assume`
calls: **48** precondition, **5** bound, and **7** model) and the
[hypervisor-insulation boundary matrix][cov-mat] mapping all 8 registered
boundary categories to existing insulation proofs and planned controls. See
[Formal verification roadmap](verification-roadmap.md) for the multi-stage
roadmap and plain-English executive summaries of non-verifiable boundaries, and
[Diosix glossary and concept index](glossary.md) for verification definitions.

[cov-mat]: verification-coverage.md#hypervisor-insulation-boundary-matrix

### Verified invariants

Each proof harness validates named invariants tagged with `INV-<SUB>-<NNN>`
identifiers (480 unique tags across 76 subsystems) enforced by an abstract
syntax tree (AST) anti-vacuity scanner and per-suite `min_properties`
regression floors. The table below summarizes verified scope across all six
Zig production layers (see [`README.md`](../proofs/README.md) for per-feature
proof counts and [Feature and support matrix](support-matrix.md) for per-file
mappings):

| Layer | Verified features | Proof suites / harnesses | Key proven safety and security properties |
| :--- | ---: | ---: | :--- |
| Machine-mode hypervisor | 10 / 11 | 219 / 289 | Physical memory regions, buddy and slab allocators, Stage-2 Sv39x4 shields and megapage lifecycle, RV64 PMP encoding, hardware virtual machine identifier (VMID) shootdowns, 2-hart and 3-hart foreign-map revocation, hierarchical physical CPU (pCPU) and RAM quotas, containment walks, charter quorum and mission ML-DSA-87 policies, failover plans, scheduler red-black trees, pcore/vcore dispatch, boot and main loop, ELF loader validation, FDT discovery and device tree blob (DTB) serialization, trap dispatch, and fail-closed IOMMU mutual exclusion. |
| Shared interface and ABI | 1 / 1 | 3 / 7 | SBI charter ratification packing, fail-closed containment decoding, total RISC-V trap cause decoding, and overflow-free pCPU quota delegation math. |
| Supervisor-mode emulation and virtual devices | 4 / 4 | 17 / 24 | Stage-2 MMIO trap-and-emulate decoding, RV32/RVC instruction decoding and immediate sign extension, Sv32 software TLB page walks, emulated vCPU CSR isolation, atomic reservations, virtual MMIO bus dispatch, 16550A UART, VirtIO-blk, VirtIO-net, and VirtIO-vsock bounds. |
| Guest bootloader firmware | 1 / 1 | 14 / 17 | Format detection, ELF64 segment bounds, FDT header and patch spans, SHA-384/ML-DSA-87 integrity gates, overflow-checked initrd placement, PE32+ EFI loading, and GPT/FAT32/ext filesystem bounds. |
| User-mode client library (`libdiosix`) | 1 / 1 | 3 / 4 | Zig software development kit (SDK) struct and ioctl ABI parity alongside C99 handle lifecycle and buffer validation. |
| User-mode management CLI (`diosix-ctl`) | 13 / 13 | 110 / 110 | CLI parsing and output escaping, PQC posture auditing and GPT installer checks, VM loader and FDT patching, network and `SO_PEERCRED` policies, disk and snapshot headers, charter/auth/amendment rules, monotonic Alpine package attenuation, anti-collusion board visibility and compaction, lifecycle broker targets/policies/limits, swarm fencing and enrollment freshness, tripwire Andon rate limits and SIEM SSRF/TLS filters, DNS allowlists/packet decoding/secret-exfil DLP, and personal desktop passthrough validation. |

### Verification TCB and modeling assumptions

Bounded proofs eliminate whole classes of arithmetic, memory, and state-machine
defects, but every assurance claim rests on an explicit verification TCB:

* Proofs compile production Zig code through Zig's C backend (`-ofmt=c`) into
  `goto-cc` and CBMC in both `Debug` and `ReleaseSafe` modes using 64-bit
  little-endian ABI layouts.
* M-mode hardware and physical-memory proofs run against a compile-time
  selected hardware abstraction layer (HAL) proof backend (which symbolizes
  hardware capabilities and unwritten CSRs while checking interrupt nesting)
  and a bounded `SparseFrame` and byte-window physical-memory arena
  ([`bytes.zig`](../hypervisor/core/physmem/window/proof/bytes.zig)) that
  tracks table allocations and byte spans to catch alignment and use-after-free
  bugs without leaking proof code into production `vmdiosix` binaries.
* CBMC models atomics under sequential consistency, so symmetric
  multiprocessing (SMP) concurrency properties rely on explicit bounded
  multi-hart interleaving harnesses (`proofs/models/interleave.zig`) and manual
  weak-memory ordering review rather than automatic relaxed-memory checking.
* Loops are bounded by per-proof `--unwind` limits with
  `--unwinding-assertions` enabled, so any reachable execution exceeding the
  unwind bound fails verification loudly rather than passing silently.
* Zig's C backend initializes `undefined` locals to concrete `0xaa` bytes and
  omits runtime enum-tag and narrowing error-cast checks; harnesses explicitly
  symbolize all inputs with `ziguard.any*`, and the AST scanner enforces
  checked helpers (`std.enums.fromInt`) while banning unallowlisted
  `@fromBackingInt`, `@errorCast`, `builtin.mode`, and `builtin.cpu` branches
  in verified production modules.
* The AST scanner unconditionally enforces a dedicated
  `// ASSUME(precondition|bound|model): ...` classification comment before
  every `ziguard.assume` call across proofs and `.proof` models (**60** total:
  **48** precondition, **5** bound, and **7** model), while coverage checks
  verify static proof-to-production reachability and live production wiring so
  dead kernels cannot pass.
* The report validator enforces per-suite `min_properties` regression floors
  and 100 percent `ziguard.cover` reachability across both build modes.

### Four-stage verification roadmap

1. Stage 1 (complete): Mandatory pinned `ziguard v26.2.0` and CBMC 6.8.0 build
   integration, preflight negative-control canary, proof and production AST
   gates, `min_properties` regression floors, bounded physical-memory byte
   arena, and feature-level bounded verification across all 30 Zig production
   features.
2. Stage 2 (in progress; Zig P0 M-mode 100 percent complete): All 64 previously
   deferred Stage-2 Zig P0 files (63 M-mode and 1 shared ABI) were proved
   across Waves P0-1 through P0-4 (128 / 137 provable M-mode files = 93.4
   percent, 9 / 9 shared ABI = 100.0 percent; 366 suites, 451 harnesses,
   1,627,934 properties). Remaining Stage-2 work deepens supervisor mode
   (S-mode) emulation, `guest-shim`, `libdiosix`, and `diosix-ctl` symbolic
   coverage alongside weak-memory concurrency and unbounded inductive
   conservation proofs.
3. Stage 3 (planned): Dedicated non-Zig verification for the remaining
   privileged code layers—standalone Linux-stub CBMC C harnesses over the seven
   `rootvm-kernel-driver` files (`tools/driver/*.c`) and Sail RISC-V
   instruction set architecture (ISA) plus binary-level verification for
   `mmode-asm-entry`, trap-entry `xint.s`, inline hardware-register assembly,
   and linker layout.
4. Stage 4 (documented boundaries): Explicit defense-in-depth controls for
   areas where full mathematical proof is not achievable—third-party Linux,
   Buildroot, Alpine, SSH, and OpenSSL stacks, user-space OS system calls and
   external tools, build/CI/lab scripts, live dynamic machine-code equivalence,
   non-deterministic LLM reasoning, and compiler/silicon/physical side-channel
   trust bases.

For the full stage-by-stage engineering plan and plain-English executive
summaries of every boundary, see
[Formal verification roadmap](verification-roadmap.md).

---

## Reporting security issues

To report a security vulnerability privately, email
[security@diosix.org](mailto:security@diosix.org) with technical details.
