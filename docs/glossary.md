# Diosix glossary and concept index

This glossary defines the core architecture, security, governance, and formal
verification terms used across Diosix documentation. Use the
[Concept index](#concept-index) at the end of this page to jump directly to the
authoritative guide or technical reference for each topic.

---

## Privilege modes

RISC-V processors divide execution into three privilege levels so that a bug in
an application or guest operating system cannot take over the physical machine.

### Machine mode (M-mode)

M-mode is the highest hardware privilege level on a 64-bit RISC-V processor.
The Diosix hypervisor core runs exclusively in M-mode, where it configures
hardware memory isolation, schedules virtual CPUs, enforces quotas, and checks
charter governance rules. Device drivers, filesystems, and network stacks stay
outside M-mode so a driver defect cannot compromise the whole host.

### Supervisor mode (S-mode)

S-mode is the operating-system kernel privilege level. Guest kernels such as
Linux, the freestanding `guest-shim` bootloader, and the 32-bit RISC-V dynamic
recompiler run in S-mode inside hardware-isolated virtual machines (VMs).
S-mode code requests hypervisor services through supervisor binary interface
(SBI) calls.

### User mode (U-mode)

U-mode is the unprivileged application level inside each guest VM. Management
tools such as `dsx` (`diosix-ctl`), the `libdiosix` client library, autonomous
node agents, and user workloads run in U-mode and interact with the hypervisor
through the root VM kernel driver or local policy brokers.

---

## Virtual machines and roles

Diosix organizes every VM into a symmetric tree where each node addresses its
immediate parent as context ID (CID) `0`, itself as `CID 1`, and direct
children as `CID 2..N`.

### Root VM

The root VM is the first guest VM started by the hypervisor at boot. It runs
the same unified node image as child VMs, inherits initial host hardware access
and system quotas, manages top-level storage and SSH access, and delegates
slices of its CPU and RAM quotas to child VMs.

### Child VM

A child VM is any guest VM created by a parent VM from the parent's own CPU,
RAM, and capability quotas. Child VMs start without direct internet access or
an SSH daemon, cannot see sibling VMs or ancestor trees, and can create their
own nested grandchildren.

### Steward VM

A steward VM is a hardware-protected governance VM deployed under a sealed
charter to audit proposals, enforce operational and security rules, and cast
quorum votes. Stewards coordinate over M-mode whisper rings and cannot be
silently terminated or bypassed by a compromised parent VM.

### Standby root VM

A standby root VM is a pre-staged warm failover VM kept ready by the
hypervisor. If the primary root VM crashes, hangs, or loses a steward quorum
vote, M-mode promotes the standby root VM to take over top-level host control
without rebooting physical hardware.

---

## Governance and containment

Diosix pairs cryptographic signing with M-mode enforcement so human operators
and autonomous agents stay bounded by explicit rules.

### Charter

A charter is a declarative policy document (`charter.toml`) sealed into M-mode
by its SHA-384 digest and signed with an operator principal key. Once sealed,
the hypervisor enforces the charter's quorum rules, replica floors, and
immutable governance protections even if a guest kernel is compromised.

### Mission

A mission is a signed bundle of instructions, operational rules, bilateral
contracts, and agent skills distributed across a VM tree or multi-host fleet.
Missions bind autonomous agents to verifiable goals and allow deterministic
detection of contract breaches.

### Quorum

A quorum is the conserved supermajority of steward VMs or physical-RAM quota
stake required to ratify a charter amendment, reset a misbehaving steward, or
promote a standby root VM. Requiring a quorum prevents a single compromised
node or stolen signing key from weakening system safeguards unilaterally.

### Containment modes

Containment modes restrict what a misbehaving or suspected VM subtree can do
without immediately destroying forensic state. M-mode and the lifecycle broker
support three escalating levels:

| Mode | Effect on the target VM subtree |
| :--- | :--- |
| Normal | Standard operation within assigned quotas and network rules. |
| Restricted | Blocks escalation, new child spawns, and sensitive actions. |
| Jail | Freezes external and inter-VM traffic for forensic capture. |

---

## Isolation and hardware

Hardware isolation keeps guests separated in memory and confines untrusted
emulation and device traffic.

### Sv39x4

Sv39x4 is the RISC-V hypervisor extension's second-stage (G-stage) page-table
format for 64-bit guests. The hypervisor uses Sv39x4 tables to translate each
guest physical address (GPA) into a host physical address (HPA) so a guest
cannot read or write memory outside its assigned allocation, while the guest OS
translates each guest virtual address (GVA) to a GPA inside its own page
tables.

### Physical memory protection (PMP)

PMP is a RISC-V M-mode hardware mechanism that locks address ranges with read,
write, and execute permissions. On boards without the hypervisor paging
extension, Diosix uses fail-closed per-guest PMP allowlists and a contiguous
M-mode carveout to isolate the hypervisor and guests.

### VirtIO and vsock

VirtIO is the standard paravirtual device interface used by Diosix guests for
virtual block storage (`virtio-blk`), virtual Ethernet (`virtio-net`), and
virtual sockets (`virtio-vsock`). Virtual sockets (`vsock`) provide structured
parent-child stream channels without exposing a network stack or SSH service
inside inner VMs.

### Software translation lookaside buffer (SoftTLB) and dynamic recompiler

SoftTLB caches guest virtual-to-physical translations inside the S-mode 32-bit
RISC-V emulator, clamping every memory access to guest RAM. The dynamic
recompiler (Dynarec) translates hot 32-bit RISC-V instruction blocks into
native 64-bit host code at runtime and falls back to an interpreter for
privileged or rare instructions.

---

## Cryptography and security

Diosix targets long-term post-quantum resilience alongside active runtime
intrusion detection and privilege separation.

### Post-quantum cryptography (PQC)

PQC refers to public-key signature and key-exchange algorithms designed to
resist attacks from both classical and quantum computers. Diosix uses PQC for
charter signing, mission bundles, passkeys, multi-host swarm links, and system
transport layer security (TLS) 1.3.

### Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)

CNSA 2.0 is the National Security Agency standard for quantum-resistant
cryptography at National Institute of Standards and Technology (NIST) security
Level 5. Diosix pairs `SHA-384`, `AES-256-GCM`, `ML-DSA-87`, and `ML-KEM-1024`
to track both transition readiness and strict CNSA 2.0 compliance via
`dsx host pqc`.

### Module-lattice digital signature algorithm (ML-DSA-87)

`ML-DSA-87`, standardized as Federal Information Processing Standard (FIPS)
204, is Diosix's NIST Level-5 post-quantum digital signature scheme. It signs
principal charters, mission bundles, operator passkeys, authenticated RAM
snapshots, and multi-host swarm peer identities.

### Module-lattice key encapsulation mechanism (ML-KEM)

`ML-KEM`, standardized as FIPS 203, is Diosix's post-quantum key-exchange
algorithm. Diosix uses `ML-KEM-1024` for multi-host swarm proposal envelopes
and Level-5 TLS 1.3 key exchange, and hybrid `mlkem768x25519-sha256` on
root-VM Dropbear SSH.

### Honeytoken and tripwire

A honeytoken is a zero-authority decoy credential, canary domain, or metadata
endpoint planted inside a guest environment with no legitimate operational use.
A tripwire monitors those decoys alongside M-mode escape and port-probe traps;
touching one triggers an out-of-guest forensic response that jails the VM,
saves a signed RAM snapshot, and exports tamper-evident logs.

### Lifecycle broker

The lifecycle broker is a privilege-separated root daemon listening on a local
Unix domain socket (`/run/diosix/lifecycle.sock`). Unprivileged in-guest agents
cannot call hypervisor or package commands directly; they send typed requests
to the broker, which authenticates callers using kernel `SO_PEERCRED`
credentials and re-validates every action against charter and policy rules.

---

## Formal verification ledger concepts

Diosix accounts for every file and public function in its repository so formal
verification progress stays measurable and auditable.

### Tracked files

Tracked files are all source, proof, build, configuration, workflow, and test
files owned by the feature graph in `build/features.zon` and mapped 1:1 into
the coverage ledger (`build/coverage/**/*.zon`). Adding an untracked file fails
automated feature-graph verification until it is classified.

### Proved, deferred provable, and unverifiable boundary files

Every tracked file carries one of three primary verification dispositions
(alongside proof-harness and test-or-support files):

| Disposition | Meaning |
| :--- | :--- |
| Proved | Covered by at least one active, passing proof harness. |
| Deferred provable | Provable code queued for deeper Zig or Stage-3 proofs. |
| Unverifiable boundary | Outside source proof; mapped to a `BOUNDARY-*` ID. |

### Provable proved percentage

The provable proved percentage measures how much of the provable codebase
carries passing formal proofs. It divides proved files by the sum of proved
plus deferred provable files, excluding unverifiable boundaries, proof
harnesses, and test support files from the denominator.

### Public function coverage

Every public function (`pub fn`) inside a proved Zig module is classified into
one of three buckets so partial-file proofs cannot hide unverified entry
points:

| Bucket | Meaning |
| :--- | :--- |
| Covered | Reachable from an active harness and verified by model checking. |
| Deferred | Provable function queued for future symbolic proof coverage. |
| Boundary | Excluded function tied to OS I/O, inline assembly, or C calls. |

---

## Proof execution and artifacts

Diosix verifies production Zig modules using `ziguard` and the C bounded model
checker (CBMC) across two execution tiers.

### Proof suites: Tier-1 and Tier-2

A proof suite is a single entry in `build/proofs.zon` defining a proof file,
loop unwind limit, memory cap, property floor, and expected harnesses:

| Tier | Command | Build modes and purpose |
| :--- | :--- | :--- |
| Tier-1 | `verify-fast` | Fast `Debug` suites gating builds and unit tests. |
| Tier-2 | `verify-full` | Every suite in `Debug` and `ReleaseSafe` + report. |

### Exported harnesses

An exported harness is an individual verification entry point (`proof_*`)
inside a proof suite. Each harness initializes symbolic inputs, calls the real
production code, asserts security invariants, and checks reachability goals.

### Named invariants

Named invariants use the tag format `INV-<SUB>-<NNN>` inside `ziguard.assert`
messages, where `<SUB>` identifies the subsystem and `<NNN>` numbers the
invariant. Tags link each mathematical property back to architectural security
requirements and failure reports.

### Verified properties

Verified properties are the individual safety and assertion obligations CBMC
proves across all reachable paths in a harness, including integer-overflow
checks, array-bounds checks, pointer-validity checks, and explicit `INV-*`
assertions. Per-suite `min_properties` floors prevent silent proof shrinkage.

### Reachability cover goals

Reachability goals (`ziguard.cover`) verify that interesting success and error
branches inside a proof harness are actually reachable. Requiring 100 percent
of cover goals to be hit guarantees that overly restrictive assumptions cannot
make a harness pass vacuously without executing the target code.

### Classified assumptions

Every `ziguard.assume` call in `proofs/` and `.proof` models must carry an
audited classification comment enforced by an abstract syntax tree (AST)
scanner:

| Tag | Meaning |
| :--- | :--- |
| `ASSUME(precondition)` | Caller contract enforced before the function runs. |
| `ASSUME(bound)` | Explicit solver size or loop bound on search depth. |
| `ASSUME(model)` | Hardware or environment model rule in a proof stub. |

---

## Verification architecture and methodology

Formal assurance in Diosix combines boundary isolation, adversarial proof
design, and explicit modeling of proof strength.

### Hypervisor-insulation boundary matrix

The hypervisor-insulation boundary matrix in
[Formal verification coverage](verification-coverage.md) maps every registered
`BOUNDARY-*` category—such as third-party Linux code, user-space system calls,
and non-deterministic AI models—to the verified M-mode and CLI proofs that
insulate the rest of the system from faults behind that boundary.

### Mutation check and the Mutation Test Question

A mutation check verifies that a proof harness catches real bugs rather than
restating the implementation. Every proof review applies the Mutation Test
Question: if an adversary or coding mistake deletes a security check, weakens
`<` to `<=`, ignores an argument, or skips rollback in production, does CBMC
actually produce a counterexample?

### Bounded proof versus inductive proof

A bounded proof proves that an invariant holds for all symbolic inputs up to a
fixed loop unwind limit or step count, with unwinding assertions enabled so
exceeding the bound fails loudly. An inductive proof proves a base case and an
inductive preservation step showing that an invariant holds after arbitrarily
many operations or tree depths.

---

## Concept index

Use this index to open the authoritative document and section for each core
Diosix concept.

| Concept | Authoritative page and section |
| :--- | :--- |
| M-mode, S-mode, U-mode | [Architecture][idx-arch-core] |
| Root VM, child VM, relative CIDs | [Architecture][idx-arch-tree] |
| Steward VM and standby root VM | [Architecture][idx-arch-charter] |
| Charter, mission, and quorum | [Security guide][idx-sec-gov] |
| Containment modes | [Shared application binary interface (ABI)][abi] |
| Sv39x4 and memory address spaces | [Architecture][idx-arch-mem] |
| PMP | [Architecture][idx-arch-exec] |
| VirtIO and vsock | [Architecture][idx-arch-virtio] |
| SoftTLB and dynamic recompiler | [Architecture][idx-arch-dyn] |
| PQC, CNSA 2.0, ML-DSA-87, ML-KEM | [Security guide][idx-sec-pqc] |
| Honeytoken and tripwire | [Security guide][trip] |
| Lifecycle broker | [Security guide][agent] |
| Tracked files and coverage ledger | [Verification coverage][idx-cov-file] |
| Public function coverage | [Verification coverage][idx-cov-fn] |
| Proof suites and exported harnesses | [Proofs catalog][idx-prf-guar] |
| Named invariants and cover goals | [Proofs catalog][idx-prf-rubric] |
| Classified `ASSUME` tags | [Verification coverage][idx-cov-asm] |
| Hypervisor-insulation boundary matrix | [Verification coverage][idx-cov-bnd] |
| Mutation check and adversarial proofs | [Proofs catalog][adv] |
| Bounded versus inductive proofs | [Verification roadmap][s2] |
| Verification stages and boundaries | [Verification roadmap][idx-road-top] |
| CLI commands and `/etc/diosix/` config | [CLI reference][idx-cli-top] |
| Hardware passthrough and direct memory access | [Security guide][dma] |

[idx-arch-core]: architecture.md#core-design-philosophy-and-rationale
[idx-arch-tree]: architecture.md#hierarchical-vm-tree-and-relative-cids
[idx-arch-charter]: architecture.md#charter-guard-and-standby-root-failover
[idx-arch-mem]: architecture.md#memory-address-space-terminology
[idx-arch-exec]: architecture.md#execution-engines-and-memory-virtualization
[idx-arch-virtio]: architecture.md#virtual-switch-virtio-and-console-rings
[idx-arch-dyn]: architecture.md#dynamic-binary-recompiler-and-interpreter
[abi]: interface.md#subtree-containment
[idx-sec-gov]: security.md#declarative-manifests-and-charter-governance
[idx-sec-pqc]: security.md#post-quantum-cryptography-and-cnsa-20-posture
[trip]: security.md#honeytoken-tripwires-m-mode-escape-traps-and-self-defense
[agent]: security.md#autonomous-node-agents-and-mission-consensus
[dma]: security.md#direct-device-passthrough-and-dma-security
[idx-cov-file]: verification-coverage.md#repository-wide-file-accounting
[idx-cov-fn]: verification-coverage.md#function-level-coverage-in-proved-modules
[idx-cov-asm]: verification-coverage.md#proof-assumption-audit
[idx-cov-bnd]: verification-coverage.md#hypervisor-insulation-boundary-matrix
[idx-prf-guar]: ../proofs/README.md#verification-guarantees
[idx-prf-rubric]: ../proofs/README.md#comprehensive-proof-rubric
[adv]: ../proofs/README.md#adversarial-and-mutation-resistant-proof-standard
[s2]: verification-roadmap.md#bounded-step-limits
[idx-road-top]: verification-roadmap.md
[idx-cli-top]: cli.md
