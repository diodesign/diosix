# Formal verification roadmap

Diosix uses automated mathematical proofs alongside unit tests and full-stack
QEMU security suites to verify safety, isolation, and governance rules across
its codebase. Rather than testing only a few hand-picked examples, each proof
explores all reachable combinations of inputs up to a fixed step bound to show
that verified functions cannot overflow integers, overrun buffers, or violate
their security invariants.

This document records Diosix's verified coverage today, lays out the concrete
engineering roadmap to broaden and deepen formal assurance across the remaining
code layers, and provides plain-English executive summaries for every boundary
where full mathematical proof is not achievable or practical.

---

## Executive overview and current coverage

Diosix tracks 42 architectural features across 1,032 repository files in the
[Feature and support matrix](support-matrix.md). Today, **30 of 42 features**
carry mandatory automated proofs under pinned `ziguard` (`v26.2.0`) and the C
bounded model checker (CBMC) 6.8.0 or later. Those 30 features represent
**100 percent of all Zig-implemented production features** spanning machine
mode (M-mode), the shared application binary interface (ABI), supervisor mode
(S-mode) emulation, the freestanding guest bootloader firmware, the user-mode
(U-mode) `libdiosix` client library, and the `diosix-ctl` management CLI.
Continuous integration (CI) and release builds gate on these proofs alongside
host unit tests and live virtual machine (VM) security suites.

Stage-2 Zig Priority-0 (P0) machine-mode hypervisor verification is now **100
percent complete**: all 64 previously deferred Stage-2 Zig P0 files (63 M-mode
and 1 shared ABI) were proved across Waves P0-1 through P0-4, bringing M-mode
coverage to **128 / 137** provable files (**93.4%**, leaving only the **9**
Stage-3 non-Zig assembly, inline control and status register (CSR), and linker
files deferred) alongside **9 / 9** (**100.0%**) for the shared ABI.

Alongside feature-level verification,
[Formal verification coverage](verification-coverage.md) tracks file-level and
function-level accountability 1:1 across all **1,032** repository files:
**261** of **482** provable files carry formal proofs (**54.1%**: **259**
bounded and **2** inductive), proofs cover **1,366** of **2,105** provable
public functions in proved Zig modules (**64.9%**; **1,366** of **2,360** total
public functions plus **5** pure-type ABI proved files without public
functions), and all **60** proof assumptions carry audited classifications
(**48** precondition, **5** bound, and **7** model).

| Layer | Verified features | Proof files | Unique proof suites | Unique harnesses | Verified status |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Machine-mode hypervisor | 10 / 11 | 126 | 219 | 289 | Stage-2 Zig P0 complete (128 / 137 provable files = 93.4%); only 9 Stage-3 assembly, inline CSR, and linker files remain deferred |
| Shared interface and ABI | 1 / 1 | 3 | 3 | 7 | Complete (9 / 9 provable files = 100.0%) |
| Supervisor-mode emulation and virtual devices | 4 / 4 | 9 | 17 | 24 | Feature-level bounded proofs complete (19 / 32 provable files = 59.4%) |
| Guest bootloader firmware | 1 / 1 | 6 | 14 | 17 | Feature-level bounded proofs complete (8 / 10 provable files = 80.0%) |
| User-mode client library (libdiosix) | 1 / 1 | 2 | 3 | 4 | Feature-level bounded proofs complete (3 / 9 provable files = 33.3%) |
| User-mode management CLI | 13 / 13 | 32 | 110 | 110 | Feature-level bounded proofs complete (94 / 274 provable files = 34.3%) |
| Root VM kernel driver | 0 / 1 | 0 | 0 | 0 | Linux kernel C driver (0 / 11); targeted in Stage 3 |
| Root VM init and runtime configuration | 0 / 1 | 0 | 0 | 0 | Shell scripts, overlays, and policy files |
| Build, image, and test infrastructure | 0 / 9 | 0 | 0 | 0 | Build, packaging, CI, lab, and test tooling |
| **Total** | **30 / 42** | **178** | **366** | **451** | **Stage-2 Zig P0 M-mode 100% complete; all 30 Zig production features verified** |

Every full verification run (`./scripts/build.sh verify-full`) executes every
suite in both `Debug` and `ReleaseSafe` build modes and writes a
machine-readable receipt to `zig-out/verify/VERIFY-REPORT.json`:

| Metric | Current verified value |
| :--- | :--- |
| Verified features | 30 / 42 total (100 percent of Zig-implemented features) |
| Unique proof files | 178 proof files (plus 3 shared model files under `proofs/models/`) |
| Unique proof suites | 366 suites (105 Tier-1 fast, 261 Tier-2 full-only) |
| Total `Debug` + `ReleaseSafe` proof runs | 732 runs |
| Unique proof harnesses | 451 harnesses (163 Tier-1 fast) |
| Total `Debug` + `ReleaseSafe` harness runs | 902 runs |
| Named invariant tags (`INV-*`) | 480 unique tags across 76 subsystems |
| Properties verified | 1,627,934 total (813,967 per build mode) |
| Reachability cover goals hit | 4,048 / 4,048 (2,024 per build mode) |
| Failures | 0 |

For per-file accountability, function coverage, and assumption audits, see
[Formal verification coverage](verification-coverage.md). For plain-English
definitions of Diosix and verification terms, see
[Diosix glossary and concept index](glossary.md). For per-feature proof
catalogs and verification commands, see [`README.md`](../proofs/README.md) and
[Formal verification](development.md#formal-verification).

---

## Stage 1: feature-level Zig verification (complete)

Stage 1 achieved mandatory, fail-closed bounded verification across all 30 Zig
production features across M-mode, the shared ABI, S-mode emulation, the
freestanding guest bootloader shim, `libdiosix`, and all 13 `diosix-ctl`
command domains.

### Pipeline hardening and soundness gates

Stage 1 pairs the proof suite with automated anti-regression and anti-bypass
enforcement so proofs cannot silently weaken over time:

* Every verification run starts with `verify-preflight`, which checks the CBMC
  and `goto-cc` versions and executes a three-harness negative-control canary
  to confirm the solver still catches integer overflow, assertion failures, and
  vacuous assumptions.
* An abstract syntax tree (AST) scanner runs during `./scripts/build.sh test`
  and `./scripts/build.sh features` across both proof harnesses and verified
  production files. It blocks `@setRuntimeSafety`, raw `__CPROVER_*` calls,
  `ziguard` aliases, `cover(true)`, `assume(false)`, and `assume` statements
  after `cover` in proofs, requires a dedicated
  `// ASSUME(precondition|bound|model): ...` classification comment before
  every `ziguard.assume` call across proofs and `.proof` models, and bans
  unchecked `@enumFromInt`/`@fromBackingInt`, narrowing `@errorCast`, and
  unallowlisted `builtin.mode` or `builtin.cpu` branches in verified production
  Zig modules.
* The mandatory 1:1 coverage ledger in `build/coverage/**/*.zon` (rendered to
  [Formal verification coverage](verification-coverage.md)) classifies every
  tracked file and every public function in proved Zig modules, while static
  proof-to-production reachability and live production-wiring checks reject
  dead kernels that production code never invokes.
* The report validator enforces exact harness matching, non-zero per-harness
  property counts, full `ziguard.cover` reachability (4,048 / 4,048), and
  per-suite `min_properties` regression floors across both `Debug` and
  `ReleaseSafe` outputs.
* M-mode hardware and memory proofs run against a compile-time `.proof`
  hardware abstraction layer (HAL) backend and a bounded physical-memory byte
  window arena ([`bytes.zig`][phys-bytes]) that models table frames and
  arbitrary byte spans while catching alignment and use-after-free faults
  without linking proof code into production `vmdiosix` binaries.

[phys-bytes]: ../hypervisor/core/physmem/window/proof/bytes.zig

### Concrete defects eliminated by formal verification

Running CBMC against production code surfaced subtle edge-case defects that
host unit tests did not trigger, and each fix is now permanently locked in by
its corresponding proof harness:

* In the domain name system (DNS) packet decoder
  ([`packet.zig`](../tools/diosix-ctl/src/dns/packet.zig)), backward-pointer
  checks originally compared each compression pointer only against the current
  offset rather than a monotonically shrinking bound, and reply truncation
  lacked a short packet length guard. Proofs drove strictly decreasing
  `ptr_limit` tracking and explicit buffer clamping.
* In the freestanding guest bootloader
  ([`initrd.zig`](../tools/guest-shim/src/initrd.zig),
  [`efi.zig`](../tools/guest-shim/src/efi.zig), and
  [`fs.zig`](../tools/guest-shim/src/fs.zig)), initial RAM disk offset
  alignment could wrap on extreme kernel sizes and in-RAM image staging used
  `@memcpy` across potentially overlapping ranges. Proofs drove checked
  arithmetic (`planInitrdStage`) and alias-safe `@memmove` copies.
* In the child loader and flattened device tree (FDT) patcher
  ([`pe.zig`](../tools/diosix-ctl/src/loader/pe.zig) and
  [`fdt_patch.zig`](../tools/diosix-ctl/src/vm/fdt_patch.zig)), payload
  alignment math could wrap near `usize` limits and device tree blob (DTB)
  token decoding used raw `@fromBackingInt` casts. Proofs replaced both with
  overflow-checked alignment helpers and `std.enums.fromInt` validation.
* Across multi-host swarm peer freshness, proposal envelope skew checks,
  connection rate limiters, and intrusion detection windows
  ([`enroll.zig`](../tools/diosix-ctl/src/swarm/enroll.zig),
  [`open.zig`](../tools/diosix-ctl/src/swarm/envelope/open.zig),
  [`limit.zig`](../tools/diosix-ctl/src/swarm/server/limit.zig), and
  [`store.zig`](../tools/diosix-ctl/src/tripwire/ids/store.zig)), adversarial
  or out-of-order timestamps could trigger integer underflow or overflow.
  Proofs hardened every interval check to saturating arithmetic (`-|`).

---

## Stage 2: deeper symbolic coverage in verified Zig layers

Stage 1 verified core safety and security invariants across every Zig feature
node, and Waves P0-1 through P0-4 completed **100 percent of Stage-2 Zig P0
machine-mode hypervisor verification** (proving all 64 previously deferred
Stage-2 Zig P0 files (63 M-mode and 1 shared ABI) to reach **128 / 137** =
**93.4%** with only the 9 Stage-3 non-Zig assembly, inline CSR, and linker
files left deferred, alongside **9 / 9** = **100.0%** for the shared ABI). The
prioritized burn-down queue in [Formal verification coverage][coverage-queue]
tracks the remaining **221** deferred provable files (Stage-2 Priority-1 and
Priority-2 Zig depth plus Stage-3 non-Zig targets) alongside **739** deferred
public functions inside already-proved Zig modules. Remaining Stage-2 tracks
strengthen proofs across S-mode emulation, `guest-shim`, `libdiosix`, and
`diosix-ctl`, alongside deeper inductive and weak-memory verification:

[coverage-queue]: verification-coverage.md#prioritized-burn-down-queue

* Expand Stage-2 Sv39x4 and S-mode Sv32 page-table proofs to cover deeper
  multi-hop walks, larger concurrent megapage split and reclaim sequences, and
  multi-region physical buddy allocator coalescing beyond today's small bounded
  frame pools.
* Extend S-mode 32-bit RISC-V dynamic recompiler proofs from instruction
  decoding and software translation lookaside buffer (TLB) walking into block
  translator memory-bounds clamping, code-cache invalidation, and branch
  chaining safety invariants.
* Broaden multi-hart M-mode concurrency proofs beyond 2-hart and 3-hart
  sequential-consistency interleavings to cover multi-steward failover
  reparenting, remote TLB shootdown generation races, and explicit weak-memory
  visibility models for RISC-V acquire-release paths.
* Upgrade key loop-bounded invariants—such as hierarchical physical CPU and RAM
  quota conservation and buddy allocator page accounting—into inductive proofs
  that hold for arbitrary guest tree depths and arbitrary sequences of
  operations rather than fixed step counts.
* Deepen U-mode protocol and policy proofs over multi-step HTTP request
  framing, transport layer security (TLS) posture state machines, and
  cryptographic envelope validation boundaries.

---

## Stage 3: verifying the remaining non-Zig code layers

Only two active runtime code areas outside the Zig verification surface carry
direct privilege or isolation responsibility: the Linux root VM kernel driver
and the RISC-V M-mode assembly and linker routines. Stage 3 targets both with
dedicated non-Zig verification toolchains.

### Linux root VM kernel driver

The `rootvm-kernel-driver` feature comprises four headers (`diosix.h`,
`children.h`, `containment.h`, and `snapshot.h`) and seven C source files
totaling 2,326 lines under `tools/driver/`:

| Driver file | Lines | Primary Linux kernel APIs interleaved |
| :--- | ---: | :--- |
| [`diosix.c`](../tools/driver/diosix.c) | 430 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `dma_alloc_coherent`, `dma_free_coherent`, `kzalloc`, `misc_register` |
| [`child_mem.c`](../tools/driver/child_mem.c) | 399 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `vm_area_struct`, `remap_pfn_range`, `mutex_lock`, `mutex_unlock`, `atomic_t`, `kzalloc` |
| [`governance.c`](../tools/driver/governance.c) | 362 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `kzalloc` |
| [`mission.c`](../tools/driver/mission.c) | 306 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `kzalloc` |
| [`net.c`](../tools/driver/net.c) | 542 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `sk_buff`, `netif_rx`, `register_netdev`, `kmalloc`, `kzalloc` |
| [`children.c`](../tools/driver/children.c) | 175 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `kzalloc` |
| [`passthrough.c`](../tools/driver/passthrough.c) | 112 | `copy_from_user`, `copy_to_user`, `sbi_ecall`, `kzalloc` |

Every file interleaves hypercall marshaling tightly with Linux kernel
structures and allocators, so `ziguard` cannot verify them directly. The
Stage-3 verification route follows industry-standard Linux driver CBMC proof
architecture without modifying or polluting production kernel builds:

1. Maintain a standalone out-of-tree C proof harness directory that compiles
   the unmodified production `tools/driver/*.c` files directly with `goto-cc`
   and CBMC against a minimal, audited set of Linux kernel header stubs.
2. Model `copy_from_user` and `copy_to_user` with symbolic byte arrays and
   nondeterministic fault injection, `kzalloc` and `kmalloc` with bounded
   nondeterministic failure, `sbi_ecall` with symbolic return codes, and
   `vm_area_struct`, `remap_pfn_range`, `dma_alloc_coherent`, `mutex_lock`,
   `atomic_t`, and `sk_buff` with explicit lifetime and reference-count checks.
3. Prove absence of integer overflow, user-pointer bounds errors, uninitialized
   kernel-to-user stack leaks, missing `mutex_unlock` or `dma_free_coherent`
   cleanup on error paths, and `child_mem` virtual memory area (VMA)
   reference-count mismatches.
4. Register the C proof runs in the verification report aggregator so driver
   proofs share the same `VERIFY-REPORT.json` CI gate as Zig proofs.

### Early RISC-V M-mode assembly, trap entry, and linker layout

Raw assembly and linker placement in M-mode span the `mmode-asm-entry` feature
([`entry.s`][asm-entry], [`consts.s`][asm-consts], [`util.s`][asm-util], and
[`linker.ld`][asm-ld]), the trap-entry assembly file [`xint.s`][asm-xint]
tracked under `mmode-cpu-traps`, and small inline RISC-V CSR and memory-fence
instructions inside [`native.zig`][hal-native] and
`hypervisor/hardware/native/cpu/riscv64/csr/*.zig` that the `.proof` HAL
backend swaps out during Zig proofs. Together these routines park
non-supervisor monitor harts, run the atomic hart lottery, zero uninitialized
static memory (BSS), relocate the incoming DTB, save and restore guest register
frames on traps, and execute privileged hardware instructions.

[asm-entry]: ../hypervisor/hardware/native/cpu/riscv64/entry.s
[asm-consts]: ../hypervisor/hardware/native/cpu/riscv64/consts.s
[asm-util]: ../hypervisor/hardware/native/cpu/riscv64/util.s
[asm-ld]: ../hypervisor/hardware/native/cpu/riscv64/linker.ld
[asm-xint]: ../hypervisor/hardware/native/cpu/riscv64/xint.s
[hal-native]: ../hypervisor/core/hal/native.zig

Because Zig's C backend does not analyze raw RISC-V assembly, inline hardware
instructions, or linker scripts, Stage 3 targets binary-level and instruction
set architecture (ISA) verification:

1. Formalize the register-preservation, trap-frame layout, stack-alignment,
   BSS-zeroing, and hart-lottery preconditions and postconditions against the
   official Sail RISC-V ISA formal specification.
2. Run binary-level verification over the assembled `vmdiosix` ELF sections to
   confirm that `entry.s`, `util.s`, and `xint.s` preserve callee-saved and
   guest registers, never write outside the per-hart stack and BSS bounds
   defined by `linker.ld`, and maintain position-independent addressing at any
   2 MiB-aligned DRAM base.
3. Audit the compiled inline CSR and fence wrappers from `native.zig` and
   `csr/*.zig` directly against the Sail ISA model and extend existing CI
   disassembly checks (which today reject any M-mode stack frame reaching
   16 KiB) with automated ELF section-overlap and alignment assertions verified
   against `linker.ld`.

---

## Stage 4: where full formal verification cannot be achieved

Even after Stages 2 and 3 finish, no complex computing system can be 100
percent mathematically proved from silicon to cloud APIs. Ten of the 42 tracked
features consist of shell scripts, configuration files, third-party Linux
packaging, build pipelines, or test suites where mathematical proof is neither
practical nor meaningful, and several fundamental engineering boundaries sit
outside what software proofs can guarantee. The live hypervisor-insulation
boundary matrix in [Formal verification coverage][cov-bnd] maps all 8
registered `BOUNDARY-*` categories (**276** files) to their existing insulation
proofs and planned insulation controls.

[cov-bnd]: verification-coverage.md#hypervisor-insulation-boundary-matrix

### Complete inventory of the 12 unverified features today

| Feature ID | Layer | Roadmap disposition |
| :--- | :--- | :--- |
| `mmode-asm-entry` | Machine-mode hypervisor | Targeted in Stage 3 (Sail RISC-V ISA and binary verification alongside `xint.s`) |
| `rootvm-kernel-driver` | Root VM kernel driver | Targeted in Stage 3 (Linux-stub CBMC C harnesses) |
| `rootvm-init-overlay` | Root VM init and runtime configuration | Outside formal proof (shell scripts, overlays, policy files) |
| `build-zig-pipeline` | Build, image, and test infrastructure | Outside formal proof (build graph and wrapper scripts) |
| `buildroot-packaging` | Build, image, and test infrastructure | Outside formal proof (Buildroot, Linux kernel, and Alpine packaging) |
| `qemu-live-media` | Build, image, and test infrastructure | Outside formal proof (QEMU launchers, disk builders, packager) |
| `feature-graph-audit` | Build, image, and test infrastructure | Outside formal proof (repository audit and matrix generator) |
| `formal-verification` | Build, image, and test infrastructure | Outside formal proof (verification runner and receipt scripts) |
| `test-suites-harness` | Build, image, and test infrastructure | Outside formal proof (unit and QEMU integration test suites) |
| `ci-and-containers` | Build, image, and test infrastructure | Outside formal proof (GitHub Actions workflows and Dockerfiles) |
| `hil-hardware-lab` | Build, image, and test infrastructure | Outside formal proof (netboot server and smart-plug lab tools) |
| `swarm-appliance-compiler` | Build, image, and test infrastructure | Outside formal proof (appliance packager and example bundles) |

The plain-English executive summaries below explain every remaining boundary
for leadership, security reviewers, and auditors without assuming specialist
verification knowledge.

### Early startup assembly, trap handlers, and physical hardware

#### Why full mathematical proof is not realistic or useful here

Raw assembly in Diosix spans four small assembly files (`entry.s`, `consts.s`,
`util.s`, and the trap-entry handler `xint.s`), two memory-layout linker
scripts (`hypervisor/hardware/native/cpu/riscv64/linker.ld` and
`tools/guest-shim/linker.ld`), and small inline hardware-register instructions.
A Zig source analyzer cannot verify raw assembly or linker placement directly.
Even after Stage-3 assembly verification, every software proof still has to
trust that physical processor chips, memory controllers, and board firmware
obey their manuals without hidden hardware defects, physical tampering, or
chip-level timing or speculative-execution leaks.

#### How Diosix protects this area in practice

Diosix keeps hand-written assembly minimal and pushes memory-table checks, trap
decoding, and isolation policy into verified Zig code. Automated CI inspects
the compiled hypervisor binary on every build and rejects any function whose
stack frame reaches 16 KiB. On boards without hardware memory isolation for
peripheral devices, Diosix fails closed by preventing trusted device
passthrough from running alongside confidential VMs, steward VMs, standby root
VMs, or sealed charters.

### Linux kernel driver C code

#### Why full mathematical proof is not realistic or useful here

The root VM driver (`rootvm-kernel-driver`) is written in C and runs inside the
Linux kernel, calling Linux memory allocators, locks, page-mapping routines,
and network buffers on every request. Proving that the entire surrounding Linux
kernel upholds every driver contract is infeasible because Linux spans tens of
millions of lines of fast-moving C code. Stage 3 can prove memory safety inside
Diosix's own seven driver files against stubbed kernel APIs, but cannot prove
the Linux kernel underneath them.

#### How Diosix protects this area in practice

The driver runs strictly inside a guest VM—never inside the highest-privilege
hypervisor layer. Even if a bug compromised the entire Linux root kernel,
hardware memory tables in the verified hypervisor still enforce child
isolation, charter rules, and sealed governance checks. Automated tests
exercise every driver call, memory mapping, and virtual network path on live
multi-core QEMU runs.

### User-space system calls, sockets, storage, and external tools

#### Why full mathematical proof is not realistic or useful here

User-space proofs verify Diosix's pure decision, policy, and parsing logic, but
real management commands also invoke live Linux system calls—such as device
control calls, network sockets, file locks, and disk reads and writes—and run
external system utilities like firewall tools, filesystem formatting and
seeding tools, and connection-tracking utilities. Because those operations
execute inside the Linux kernel and external user-space programs, source-level
model checking cannot prove their end-to-end runtime behavior.

#### How Diosix protects this area in practice

Every user-space management tool runs inside an isolated VM behind verified
hypervisor memory tables, so a user-space bug cannot break out of its VM. Local
daemons authenticate callers through kernel peer credentials instead of
loopback network trust, file operations reject symlinks and apply file locks,
and external helpers run through explicit argument lists without shell
interpreters. Live QEMU integration and security suites continuously test the
real system calls, sockets, disks, and firewall rules end to end.

### Third-party Linux kernel, Buildroot userland, and system packages

#### Why full mathematical proof is not realistic or useful here

Diosix packages upstream software—including the Linux kernel, Buildroot
userland, BusyBox shell utilities, Dropbear SSH, OpenSSL, iptables firewalls,
and Alpine packages (`buildroot-packaging` and `rootvm-init-overlay`)—so guests
can run real workloads. These projects total millions of lines of third-party
code written outside Diosix and change regularly with upstream security
updates; mathematically verifying them from scratch is impossible for any
hypervisor team.

#### How Diosix protects this area in practice

Diosix moves the entire Linux kernel, device drivers, filesystems, SSH server,
and network stack out of the privileged hypervisor core into isolated VMs
enforced by hardware memory tables. Builds pin upstream Linux, Buildroot,
Alpine, and container digests by cryptographic hash and apply hardened kernel
configurations. Inner child VMs remove SSH completely in favor of narrow
hypervisor control messages, disable IPv6 and direct internet access by
default, and install packages only through a verified parent proxy that checks
signatures and shrinking allowlists.

### Build system, automation scripts, CI pipelines, and test tooling

#### Why full mathematical proof is not realistic or useful here

Nine tracked features (`build-zig-pipeline`, `qemu-live-media`,
`feature-graph-audit`, `formal-verification`, `test-suites-harness`,
`ci-and-containers`, `hil-hardware-lab`, `swarm-appliance-compiler`, plus the
packaging scripts in `buildroot-packaging`) consist of build graphs, Bash
scripts, Python test and packaging runners, Dockerfiles, GitHub Actions
workflows, disk-image tools, and physical hardware-lab controllers. These tools
coordinate external utilities, host filesystems, network boot servers, and
smart power plugs that have no practical mathematical model and do not ship
inside the runtime hypervisor.

#### How Diosix protects this area in practice

Container builds pin base images and toolchains by SHA-256 digest and build as
an unprivileged user. CI workflows pin third-party actions by full commit hash,
run formatting, unit tests, full formal proofs, stack-frame audits, and live
QEMU security suites across both Ubuntu and Fedora containers, and scrub build
usernames, hostnames, and timestamps. Release jobs publish SHA-256 and SHA-384
checksums with build provenance attestations alongside `VERIFY-REPORT.json`,
and the build pipeline self-checks every tracked file, proof harness, and
documentation link automatically.

### Runtime machine-code generation for 32-bit guests

#### Why full mathematical proof is not realistic or useful here

Diosix already proves that its 32-bit RISC-V instruction decoders never crash
and that its 32-bit software memory walker stays in bounds, and Stage 2 adds
proofs for generated memory clamping. However, proving that every sequence of
64-bit host instructions generated on the fly by the dynamic recompiler behaves
identically to the 32-bit guest program across every program and self-modifying
code pattern requires full formal models of both processor architectures and an
automated equivalence proof over live machine-code generation, which exceeds
practical automated verification.

#### How Diosix protects this area in practice

The recompiler runs strictly for single-core 32-bit guests inside the 32-bit
guest emulator, clamps every emulated address to guest RAM, flushes instruction
caches on code updates, throttles tight loops, and falls back to a simpler
instruction interpreter for complex edge cases. Dedicated regression,
privilege, security, and full 32-bit Linux boot suites test the recompiler
continuously.

### Non-deterministic AI agent behavior

#### Why full mathematical proof is not realistic or useful here

Autonomous swarm nodes consult large language models (LLMs) to plan repairs and
review changes. LLMs are probabilistic neural networks with billions of opaque
weights whose answers vary with prompt wording, context, and provider updates.
No mathematical proof can guarantee that a model will always reason truthfully,
resist hidden prompt injections, or produce the same decision twice.

#### How Diosix protects this area in practice

Diosix treats every AI model as an untrusted planner wrapped inside
deterministic, formally verified walls. Verified hypervisor isolation, relative
VM addresses, sealed charter quorums, and verified user-space DNS filters,
anti-collusion message boards, and lifecycle brokers prevent a misled or
compromised agent—or even a stolen signing key—from reaching sibling memory,
exfiltrating secrets, or deleting protected workloads. Agents run unprivileged
without shell access, never see upstream API keys, rotate across diverse model
families for quorum votes, and face honeytoken traps and out-of-guest forensic
snapshots.

### Structural limits of mathematical proofs

Four universal limits apply to every formally verified software system,
including Diosix.

#### Bounded step limits

Bounded model checking proves properties across all possible inputs up to a
chosen loop or step limit rather than over infinite executions. Diosix forces
any execution that exceeds a proof's bound to fail verification loudly rather
than pass silently, and pairs bounded proofs with full-stack stress tests and
Stage-2 inductive proofs for unbounded structures.

#### Cryptographic hardness versus code safety

Software proofs verify that signature wrappers, digests, key policies, and
cooldown logic obey their safety rules without memory bugs, but no software
proof can prove that underlying post-quantum or symmetric mathematics is
unbreakable by future computers or immune to physical power and timing
measurements. Diosix mitigates this risk by standardizing on National Institute
of Standards and Technology (NIST) Level-5 post-quantum cryptography and the
Commercial National Security Algorithm Suite 2.0 (CNSA 2.0), separating keys
and signatures by purpose, zeroing secret buffers after use, sealing keys at
rest, and exposing a built-in post-quantum posture audit command. Where
external ecosystems are still transitioning—specifically root-VM SSH hybrid
Level-3 key exchange, temporary external TLS fallbacks for third-party
interoperability, and upstream Alpine package signatures—Diosix tracks that
audited CNSA 2.0 transition profile explicitly rather than claiming strict
readiness early.

#### Compiler, verifier, and silicon trust base

Proofs check Zig source code translated through a C backend, whereas shipped
RISC-V binaries compile through LLVM. A defect in Zig, LLVM, CBMC, or the
physical processor chip could introduce a flaw that never appears during proof.
Diosix reduces this risk by pinning exact compiler and verifier versions by
SHA-256 hash, running three deliberately broken canary proofs on every run to
ensure the verifier still catches bugs, verifying both `Debug` and
`ReleaseSafe` build modes, and running every QEMU security suite against the
final shipped RISC-V binaries.

#### Real-time multi-core hardware timing and physical side channels

Automated proofs check logical memory and concurrency rules under simplified
timing models; they cannot prove immunity to speculative-execution hardware
leaks, cache timing channels, electromagnetic emissions, or physical board
probing. Diosix mitigates these risks through hardware memory isolation,
synchronous translation-cache flushes on VM switches, strict separation of
confidential workloads from direct device passthrough, and planned trusted
platform module 2.0 (TPM 2.0) measured boot.

---

## Summary of verification boundaries

| Boundary | Can full proof be achieved? | Primary protection in Diosix |
| :--- | :--- | :--- |
| All 30 Zig production features (hypervisor, shared interface, emulator, bootloader, client library, CLI) | Bounded / partial — Stage-1 feature proofs and Stage-2 Zig P0 M-mode proofs complete (128 / 137 M-mode, 9 / 9 shared ABI); remaining Stage-2 tracks deepen S-mode and U-mode coverage, while OS/hardware I/O wrappers, live 32-bit code emission, and unbounded runs cannot be proved | 366 suites, 451 harnesses, 1,627,934 checked properties, 0 failures |
| Linux root VM kernel driver (`rootvm-kernel-driver`) | Partial — Stage 3 proves driver C code over kernel stubs, not Linux itself | Runs unprivileged inside a guest VM behind verified hypervisor isolation |
| Early boot, trap-entry, and inline RISC-V assembly (`mmode-asm-entry`, `xint.s`, linker scripts) | Partial — Stage 3 proves assembly safety over the processor instruction specification, not physical silicon | Confined to 4 assembly files, 2 linker scripts, and CI 16 KiB stack audit |
| User-space system calls, sockets, storage I/O, and external OS utilities | No — executes across the Linux kernel and external host tools outside source-level proofs | Isolated inside guest VMs, peer-credential sockets, shell-free calls, live QEMU tests |
| Third-party Linux, Buildroot, Alpine, SSH, and OpenSSL | No — millions of lines of fast-moving upstream code | Hardware VM isolation, pinned digests, zero inner-VM SSH, attenuating proxy |
| Build, packaging, CI, test, and hardware-lab scripts | No — host orchestration and lab tooling outside the runtime core | Digest-pinned containers, pinned CI actions, build provenance, self-checks |
| Dynamic 32-bit machine-code equivalence | No — live code-generation equivalence across arbitrary programs | Verified decoders and memory walker, bounds clamping, interpreter fallback |
| Autonomous AI model reasoning | No — probabilistic neural models are non-deterministic | Untrusted planner behind verified hypervisor and user-space enforcement walls |
| Silicon, compiler backend, crypto hardness, and physical side channels | No — fundamental trust base of all verified software | Pinned toolchains, canary checks, NIST Level-5 post-quantum cryptography, live binary QEMU tests |
