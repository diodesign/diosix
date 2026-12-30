# Formal verification coverage

This report tracks formal verification coverage across every file in
Diosix, including the machine-mode (M-mode) hypervisor, shared
application binary interface (ABI), supervisor-mode (S-mode) emulation
layer, root virtual machine (VM), and user-mode (U-mode) tools.

> [!NOTE]
> Generated from [`coverage.zon`](../build/coverage.zon)
> by [`features.zig`](../scripts/features.zig).
> Run `./scripts/build.sh features` to regenerate this report after
> changing proof harnesses, source files, or coverage entries.

---

## Repository-wide file accounting

Every tracked file in the repository falls into one of six dispositions.
Proved and deferred-provable files form the provable denominator.

| Layer | Proved | Deferred provable | Unverifiable boundary | Proof harnesses | Test and support | Total | Provable proved |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Machine-mode hypervisor | 44 | 72 | 5 | 31 | 22 | 174 | 37.9% |
| Shared interface and ABI | 8 | 1 | 0 | 3 | 0 | 12 | 88.9% |
| Supervisor-mode emulation and virtual devices | 19 | 13 | 6 | 9 | 7 | 54 | 59.4% |
| Root VM kernel driver | 0 | 11 | 0 | 0 | 0 | 11 | 0.0% |
| Root VM init and runtime configuration | 0 | 0 | 36 | 0 | 1 | 37 | — |
| Guest bootloader firmware | 8 | 2 | 1 | 6 | 1 | 18 | 80.0% |
| User-mode management CLI | 94 | 180 | 46 | 32 | 4 | 356 | 34.3% |
| User-mode client library (libdiosix) | 3 | 6 | 5 | 2 | 2 | 18 | 33.3% |
| Build, image, and test infrastructure | 0 | 0 | 177 | 4 | 36 | 217 | — |
| **Total** | **176** | **285** | **276** | **87** | **73** | **897** | **38.2%** |

---

## Function-level coverage in proved modules

Every public function in a proved Zig file is partitioned into covered,
deferred, or boundary-excluded entries.

| Metric | Count | Share |
| :--- | ---: | ---: |
| Covered public functions | 727 | 50.7% |
| Deferred public functions | 460 | 32.1% |
| Boundary-excluded public functions | 248 | 17.3% |
| Total public functions in proved files | 1435 | 100.0% |
| Provable public functions covered | 727 / 1187 | 61.2% |

Pure-type ABI proved files without public functions: 4.

---

## Proof assumption audit

Every proof assumption is tagged as a caller precondition, a solver bound, or
an environment model constraint.

| Layer | Precondition | Bound | Model | Total |
| :--- | ---: | ---: | ---: | ---: |
| Machine-mode hypervisor | 38 | 5 | 4 | 47 |
| Shared interface and ABI | 2 | 0 | 0 | 2 |
| Supervisor-mode emulation and virtual devices | 0 | 0 | 0 | 0 |
| Root VM kernel driver | 0 | 0 | 0 | 0 |
| Root VM init and runtime configuration | 0 | 0 | 0 | 0 |
| Guest bootloader firmware | 0 | 0 | 0 | 0 |
| User-mode management CLI | 3 | 0 | 0 | 3 |
| User-mode client library (libdiosix) | 0 | 0 | 0 | 0 |
| Build, image, and test infrastructure | 0 | 0 | 1 | 1 |
| **Total** | **43** | **5** | **5** | **53** |

### Top bound-constrained proof files

| Proof file | Layer | Bound | Precondition | Model | Total |
| :--- | :--- | ---: | ---: | ---: | ---: |
| [`sv39x4.zig`](../proofs/hypervisor/hardware/native/cpu/riscv64/sv39x4.zig) | Machine-mode hypervisor | 4 | 7 | 0 | 11 |
| [`transfer.zig`](../proofs/hypervisor/core/vm/transfer.zig) | Machine-mode hypervisor | 1 | 0 | 0 | 1 |

---

## Hypervisor-insulation boundary matrix

Files outside direct Zig bounded model checking belong to a registered
boundary category with documented insulation proofs and roadmap tracking.

| Boundary ID | Category | Files | Roadmap section | Existing insulation proofs | Planned insulation |
| :--- | :--- | ---: | :--- | :--- | :--- |
| `BOUNDARY-ASM-HW` | Early startup assembly, trap handlers, and hardware | 4 | [`verification-roadmap.md`](verification-roadmap.md#early-startup-assembly-trap-handlers-and-physical-hardware) | `mmode-pmp`, `mmode-sv39x4`, `mmode-xint`, `mmode-passthrough-policy` | Minimal assembly confined to 4 files and 2 linker scripts; continuous integration 16 KiB stack audit; Stage-3 Sail RISC-V instruction set architecture and binary verification. |
| `BOUNDARY-LINUX-DRIVER` | Linux kernel driver C code | 0 | [`verification-roadmap.md`](verification-roadmap.md#linux-kernel-driver-c-code) | `mmode-sv39x4`, `mmode-child-mem-aperture`, `mmode-child-mem-revoke`, `mmode-containment`, `mmode-charter-quorum` | Driver runs inside root guest VM behind verified Stage-2 and hypercall isolation; Stage-3 Linux-stub bounded model checker C proofs planned. |
| `BOUNDARY-SYSCALL-IO` | User-space syscalls, sockets, storage, and external tools | 51 | [`verification-roadmap.md`](verification-roadmap.md#user-space-system-calls-sockets-storage-and-external-tools) | `mmode-sv39x4`, `mmode-containment`, `ctl-net-firewall`, `ctl-broker-policy-spawn-priv`, `ctl-storage-disk` | Tools run inside isolated VMs using peer-credential sockets, symlink-free file operations, shell-free argument lists, and live QEMU security suites. |
| `BOUNDARY-THIRD-PARTY` | Third-party Linux kernel, Buildroot, and system packages | 34 | [`verification-roadmap.md`](verification-roadmap.md#third-party-linux-kernel-buildroot-userland-and-system-packages) | `mmode-sv39x4`, `mmode-pmp`, `mmode-containment`, `ctl-pkg-ceiling`, `ctl-pkg-repo-tuple` | Linux, drivers, SSH, and packages run outside M-mode behind hardware VM isolation with digest-pinned builds and verified attenuating Alpine package proxy. |
| `BOUNDARY-BUILD-CI` | Build system, automation scripts, continuous integration, and test tooling | 106 | [`verification-roadmap.md`](verification-roadmap.md#build-system-automation-scripts-ci-pipelines-and-test-tooling) | `interface-governance`, `interface-containment`, `mmode-sv39x4`, `mmode-pmp` | Listed proofs provide continuous-integration-gated runtime assurances rather than proofs of the build scripts themselves; scripts rely on digest-pinned non-root containers, commit-pinned continuous integration actions, scrubbed reproducible builds, provenance attestations, and automated self-checks. |
| `BOUNDARY-JIT-CODEGEN` | Runtime machine-code generation for 32-bit guests | 6 | [`verification-roadmap.md`](verification-roadmap.md#runtime-machine-code-generation-for-32-bit-guests) | `smode-rv32-decode`, `smode-rv32-rvc`, `smode-softtlb-walk`, `smode-vcpu-csr`, `smode-reservation-static` | Single-core 32-bit RISC-V recompiler clamps addresses to guest RAM, flushes instruction cache, falls back to interpreter, and runs regression and security suites. |
| `BOUNDARY-AI-LLM` | Non-deterministic AI agent behavior | 75 | [`verification-roadmap.md`](verification-roadmap.md#non-deterministic-ai-agent-behavior) | `mmode-containment`, `mmode-charter-quorum`, `mmode-sbi-mission`, `ctl-broker-policy-spawn-priv`, `ctl-board-visibility`, `ctl-dns-eval-csv` | AI models run as untrusted non-shell planners behind verified M-mode isolation, charter quorums, anti-collusion boards, domain name system guards, and honeytokens. |
| `BOUNDARY-STRUCTURAL-LIMIT` | Structural limits of mathematical proofs | 0 | [`verification-roadmap.md`](verification-roadmap.md#structural-limits-of-mathematical-proofs) | `mmode-quota-pcpu`, `mmode-quota-resources`, `mmode-sbi-mission-mldsa87`, `ctl-host-pqc-readiness` | Pinned toolchains, 3-harness canary, Debug and ReleaseSafe proofs, National Institute of Standards and Technology Level-5 post-quantum cryptography, Stage-2 inductive proofs, and live QEMU suites. |

---

## Prioritized burn-down queue

Deferred provable files are ordered by priority tier, stage, and path so
maintainers can systematically raise coverage across the trusted computing
base (TCB) and userland tools.

### Priority 0: trusted computing base

| File | Stage | Feature | Reason |
| :--- | :--- | :--- | :--- |
| [`boot.zig`](../hypervisor/core/boot.zig) | Stage 2 (Zig depth) | `mmode-rootvm-boot` | M-mode early boot orchestration and multi-core startup deferred to Stage 2 |
| [`dsa.zig`](../hypervisor/core/dsa.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | M-mode general-purpose data structures and red-black tree primitives deferred to Stage 2 |
| [`dt.zig`](../hypervisor/core/dt.zig) | Stage 2 (Zig depth) | `mmode-fdt-discovery` | Structured device tree node representation and query engine deferred to Stage 2 |
| [`serialize.zig`](../hypervisor/core/dt/serialize.zig) | Stage 2 (Zig depth) | `mmode-fdt-discovery` | Device tree binary blob serializer deferred to Stage 2 |
| [`guest.zig`](../hypervisor/core/guest.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Guest VM control block lifecycle and coordination deferred to Stage 2 |
| [`containment.zig`](../hypervisor/core/guest/containment.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | M-mode bidirectional subtree containment state management deferred to Stage 2 |
| [`dtb.zig`](../hypervisor/core/guest/dtb.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Root guest device tree builder and memory reservation injection deferred to Stage 2 |
| [`failover.zig`](../hypervisor/core/guest/failover.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Steward reset and standby root VM failover coordination deferred to Stage 2 |
| [`golden.zig`](../hypervisor/core/guest/golden.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | SHA-384-verified immutable golden steward image capture and reload deferred to Stage 2 |
| [`lifecycle.zig`](../hypervisor/core/guest/lifecycle.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Guest VM allocation, atomic reference counting, and teardown helpers deferred to Stage 2 |
| [`lineage.zig`](../hypervisor/core/guest/lineage.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Parent-child guest hierarchy and two-column ID lookup tables deferred to Stage 2 |
| [`manifest.zig`](../hypervisor/core/guest/manifest.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Guest manifest storage and execution lifecycle state transitions deferred to Stage 2 |
| [`net.zig`](../hypervisor/core/guest/net.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | M-mode hierarchical Layer-2 virtual switch frame routing deferred to Stage 2 |
| [`inspect.zig`](../hypervisor/core/guest/net/inspect.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | M-mode frame inspection, port-probe, spoof, and lateral-scan sensors deferred to Stage 2 |
| [`ctrl.zig`](../hypervisor/core/guest/queues/ctrl.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Bounded M-mode control RPC queue with unspoofable source guest tagging deferred to Stage 2 |
| [`quota.zig`](../hypervisor/core/guest/quota.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | M-mode resource quota enforcement and virtual machine ID allocation deferred to Stage 2 |
| [`accounting.zig`](../hypervisor/core/guest/quota/accounting.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Atomic hierarchical RAM, virtual CPU, and descendant quota accounting deferred to Stage 2 |
| [`nodes.zig`](../hypervisor/core/guest/quota/nodes.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | Atomic snapshot and transfer adapters bridging guest quotas with proved kernels deferred to Stage 2 |
| [`tripwire.zig`](../hypervisor/core/guest/tripwire.zig) | Stage 2 (Zig depth) | `mmode-guest-hierarchy` | M-mode escape, probing, and spoofing tripwire sensors deferred to Stage 2 |
| [`metadata.zig`](../hypervisor/core/metadata.zig) | Stage 2 (Zig depth) | `mmode-main-loop` | Compile-time build metadata symbols exported for hypervisor telemetry deferred to Stage 2 |
| [`passthrough.zig`](../hypervisor/core/passthrough.zig) | Stage 2 (Zig depth) | `mmode-device-passthrough` | Scoped host device memory passthrough, direct memory access trust gate, and teardown deferred to Stage 2 |
| [`plic.zig`](../hypervisor/core/passthrough/plic.zig) | Stage 2 (Zig depth) | `mmode-device-passthrough` | Physical interrupt controller external delegation and completion forwarding deferred to Stage 2 |
| [`pcore.zig`](../hypervisor/core/pcore.zig) | Stage 2 (Zig depth) | `mmode-pcore-scheduler` | Physical CPU core descriptor and per-core state management deferred to Stage 2 |
| [`dispatch.zig`](../hypervisor/core/pcore/dispatch.zig) | Stage 2 (Zig depth) | `mmode-pcore-scheduler` | Physical core inter-processor interrupt signaling, parking, and context switching deferred to Stage 2 |
| [`physmem.zig`](../hypervisor/core/physmem.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Physical memory pool management and allocator dispatch deferred to Stage 2 |
| [`discovery.zig`](../hypervisor/core/physmem/discovery.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Physical memory region discovery from hardware device tree deferred to Stage 2 |
| [`sbi.zig`](../hypervisor/core/sbi.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Top-level RISC-V supervisor binary interface hypercall dispatcher deferred to Stage 2 |
| [`charter.zig`](../hypervisor/core/sbi/charter.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | M-mode constitutional charter and steward consensus hypercall handlers deferred to Stage 2 |
| [`state.zig`](../hypervisor/core/sbi/charter/state.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | M-mode constitutional charter locked state and steward quorum bookkeeping deferred to Stage 2 |
| [`children.zig`](../hypervisor/core/sbi/children.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall direct child enumeration handler deferred to Stage 2 |
| [`console.zig`](../hypervisor/core/sbi/console.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall parent-to-child serial console input and output handlers deferred to Stage 2 |
| [`containment.zig`](../hypervisor/core/sbi/containment.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall handler for bidirectional subtree containment mode transitions deferred to Stage 2 |
| [`ctrl.zig`](../hypervisor/core/sbi/ctrl.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall handler for authenticated parent-child typed control channels deferred to Stage 2 |
| [`diosix.zig`](../hypervisor/core/sbi/diosix.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Diosix custom hypercall extension dispatcher deferred to Stage 2 |
| [`lifecycle.zig`](../hypervisor/core/sbi/diosix/lifecycle.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall handlers for child guest creation, quota setup, and startup deferred to Stage 2 |
| [`quota.zig`](../hypervisor/core/sbi/diosix/quota.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall quota update handler with sealed-charter steward quorum guard deferred to Stage 2 |
| [`entropy.zig`](../hypervisor/core/sbi/entropy.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | M-mode cryptographic entropy pool and per-VM SHA-384 random generator hypercall deferred to Stage 2 |
| [`info.zig`](../hypervisor/core/sbi/info.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall guest and hypervisor telemetry query handlers deferred to Stage 2 |
| [`ipc.zig`](../hypervisor/core/sbi/ipc.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall inter-guest memory mapping, manifest, and networking handlers deferred to Stage 2 |
| [`child_mem.zig`](../hypervisor/core/sbi/ipc/child_mem.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall foreign child RAM mapping and revocation handlers deferred to Stage 2 |
| [`pages.zig`](../hypervisor/core/sbi/ipc/child_mem/pages.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Stage-2 page and megapage mirroring helpers for foreign child memory apertures deferred to Stage 2 |
| [`mission.zig`](../hypervisor/core/sbi/mission.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | M-mode cryptographic mission governance and conserved quota-stake consensus handlers deferred to Stage 2 |
| [`tally.zig`](../hypervisor/core/sbi/mission/tally.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Conserved physical quota-stake tally and ML-DSA-87 mission signature verification deferred to Stage 2 |
| [`snapshot.zig`](../hypervisor/core/sbi/snapshot.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Hypercall handler for child VM pause, resume, and architectural snapshots deferred to Stage 2 |
| [`devices.zig`](../hypervisor/core/sbi/snapshot/devices.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Virtual device state serialization helpers for guest snapshots deferred to Stage 2 |
| [`standard.zig`](../hypervisor/core/sbi/standard.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Standard RISC-V hypercall handlers for inter-processor interrupts, fences, and console deferred to Stage 2 |
| [`hsm.zig`](../hypervisor/core/sbi/standard/hsm.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | Standard RISC-V hart state management hypercall handler deferred to Stage 2 |
| [`steward.zig`](../hypervisor/core/sbi/steward.zig) | Stage 2 (Zig depth) | `mmode-sbi-dispatch` | M-mode steward whisper messaging, recovery, and failover hypercall handlers deferred to Stage 2 |
| [`scheduler.zig`](../hypervisor/core/scheduler.zig) | Stage 2 (Zig depth) | `mmode-pcore-scheduler` | Red-black tree virtual core scheduler with hierarchical CPU quota enforcement deferred to Stage 2 |
| [`quota.zig`](../hypervisor/core/scheduler/quota.zig) | Stage 2 (Zig depth) | `mmode-pcore-scheduler` | Hierarchical CPU quota share calculation and rolling-window accounting deferred to Stage 2 |
| [`vcore.zig`](../hypervisor/core/vcore.zig) | Stage 2 (Zig depth) | `mmode-pcore-scheduler` | Virtual CPU core context management and scheduling hooks deferred to Stage 2 |
| [`vm.zig`](../hypervisor/core/vm.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Unified guest address space wrapper and Stage-2 page table orchestration deferred to Stage 2 |
| [`mapping.zig`](../hypervisor/core/vm/mapping.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Stage-2 identity RAM and passthrough device memory mapping helpers deferred to Stage 2 |
| [`pmp.zig`](../hypervisor/core/vm/pmp.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Fail-closed physical memory protection fallback policy deferred to Stage 2 |
| [`reclaim.zig`](../hypervisor/core/vm/reclaim.zig) | Stage 2 (Zig depth) | `mmode-memory-isolation` | Deferred Stage-2 page reclamation with synchronous translation buffer shootdown deferred to Stage 2 |
| [`mod.zig`](../hypervisor/hardware/native/cpu/riscv64/mod.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | RISC-V architecture state, CPU context layout, feature auditing, and power helpers deferred to Stage 2 |
| [`xint.zig`](../hypervisor/hardware/native/cpu/riscv64/xint.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | High-level M-mode exception and interrupt trap dispatcher deferred to Stage 2 |
| [`fatal.zig`](../hypervisor/hardware/native/cpu/riscv64/xint/fatal.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | Fatal trap diagnostics and unrecoverable guest crash isolation deferred to Stage 2 |
| [`interrupt.zig`](../hypervisor/hardware/native/cpu/riscv64/xint/interrupt.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | Asynchronous physical interrupt handling and virtual interrupt injection deferred to Stage 2 |
| [`external.zig`](../hypervisor/hardware/native/cpu/riscv64/xint/interrupt/external.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | External and passthrough interrupt controller routing for virtual cores deferred to Stage 2 |
| [`state.zig`](../hypervisor/hardware/native/cpu/riscv64/xint/state.zig) | Stage 2 (Zig depth) | `mmode-cpu-traps` | Virtual core hardware state synchronization and physical core idle loop deferred to Stage 2 |
| [`discovery.zig`](../hypervisor/hardware/native/discovery.zig) | Stage 2 (Zig depth) | `mmode-fdt-discovery` | Hardware platform probing and device tree discovery layer deferred to Stage 2 |
| [`lib.zig`](../hypervisor/interface/lib.zig) | Stage 2 (Zig depth) | `interface-abi-contracts` | Shared ABI root re-export module whose submodules are already proved |
| [`main.zig`](../hypervisor/main.zig) | Stage 2 (Zig depth) | `mmode-main-loop` | M-mode hypervisor entry point and primary initialization orchestration deferred to Stage 2 |
| [`native.zig`](../hypervisor/core/hal/native.zig) | Stage 3 (non-Zig) | `mmode-memory-isolation` | Native RISC-V M-mode and H-mode hardware abstraction layer; Stage-3 Sail target |
| [`consts.s`](../hypervisor/hardware/native/cpu/riscv64/consts.s) | Stage 3 (non-Zig) | `mmode-asm-entry` | M-mode assembly memory layout and offset constants; Stage-3 Sail instruction set architecture target |
| [`csr.zig`](../hypervisor/hardware/native/cpu/riscv64/csr.zig) | Stage 3 (non-Zig) | `mmode-cpu-traps` | Inline M-mode and H-mode control-register wrappers; Stage-3 Sail instruction set architecture target |
| [`guest.zig`](../hypervisor/hardware/native/cpu/riscv64/csr/guest.zig) | Stage 3 (non-Zig) | `mmode-cpu-traps` | Inline virtual and physical supervisor control-register wrappers; Stage-3 Sail target |
| [`hmode.zig`](../hypervisor/hardware/native/cpu/riscv64/csr/hmode.zig) | Stage 3 (non-Zig) | `mmode-cpu-traps` | Inline hypervisor-extension control-register and virtual load wrappers; Stage-3 Sail target |
| [`entry.s`](../hypervisor/hardware/native/cpu/riscv64/entry.s) | Stage 3 (non-Zig) | `mmode-asm-entry` | M-mode boot assembly entry sequence; Stage-3 Sail RISC-V instruction set architecture target |
| [`linker.ld`](../hypervisor/hardware/native/cpu/riscv64/linker.ld) | Stage 3 (non-Zig) | `mmode-asm-entry` | M-mode hypervisor ELF linker script; Stage-3 binary section audit target |
| [`util.s`](../hypervisor/hardware/native/cpu/riscv64/util.s) | Stage 3 (non-Zig) | `mmode-asm-entry` | Low-level 64-bit RISC-V assembly utilities; Stage-3 Sail instruction set architecture target |
| [`xint.s`](../hypervisor/hardware/native/cpu/riscv64/xint.s) | Stage 3 (non-Zig) | `mmode-cpu-traps` | M-mode trap-entry register save and restore assembly; Stage-3 Sail instruction set architecture target |

### Priority 1: isolation and protocol boundaries

| File | Stage | Feature | Reason |
| :--- | :--- | :--- | :--- |
| [`emulation.zig`](../hypervisor/core/emulation.zig) | Stage 2 (Zig depth) | `smode-emulation-bridge` | Hypervisor integration wrapper for the freestanding dynamic recompiler deferred to Stage 2 |
| [`mod.zig`](../hypervisor/hardware/emulation/arch/riscv32/mod.zig) | Stage 2 (Zig depth) | `smode-emulation-bridge` | 32-bit RISC-V guest emulation dispatch and trap handling deferred to Stage 2 |
| [`block.zig`](../hypervisor/hardware/emulation/engine/dynarec/block.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Dynamic recompiler basic-block metadata and translation boundaries deferred to Stage 2 |
| [`cache.zig`](../hypervisor/hardware/emulation/engine/dynarec/cache.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Executable translation buffer allocator and block cache index deferred to Stage 2 |
| [`engine.zig`](../hypervisor/hardware/emulation/engine/dynarec/engine.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Dynamic binary translation and execution dispatch loop deferred to Stage 2 |
| [`interpreter.zig`](../hypervisor/hardware/emulation/engine/dynarec/interpreter.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | 32-bit RISC-V single-step interpreter and instruction dispatcher deferred to Stage 2 |
| [`fp.zig`](../hypervisor/hardware/emulation/engine/dynarec/interpreter/fp.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Software IEEE-754 floating-point instruction interpreter helpers deferred to Stage 2 |
| [`mem.zig`](../hypervisor/hardware/emulation/engine/dynarec/interpreter/mem.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | 32-bit RISC-V interpreter memory load, store, and atomic helpers deferred to Stage 2 |
| [`sys.zig`](../hypervisor/hardware/emulation/engine/dynarec/interpreter/sys.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Privileged control-register and trap-return interpreter helpers deferred to Stage 2 |
| [`translator.zig`](../hypervisor/hardware/emulation/engine/dynarec/translator.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | 32-bit to 64-bit RISC-V basic-block translator logic deferred to Stage 2 |
| [`mod.zig`](../hypervisor/hardware/emulation/mod.zig) | Stage 2 (Zig depth) | `smode-emulation-bridge` | Dynamic recompiler and virtual hardware module wiring deferred to Stage 2 |
| [`ops.zig`](../hypervisor/hardware/emulation/softtlb/ops.zig) | Stage 2 (Zig depth) | `smode-rv32-dynarec` | Software translation lookaside buffer load, store, fetch, and atomic memory operations deferred to Stage 2 |
| [`vcpu.zig`](../hypervisor/hardware/emulation/vcpu.zig) | Stage 2 (Zig depth) | `smode-emulation-bridge` | Emulated virtual CPU register context and control-register state transitions deferred to Stage 2 |
| [`gzip.zig`](../tools/guest-shim/src/gzip.zig) | Stage 2 (Zig depth) | `guest-shim-firmware` | Freestanding gzip decompressor for compressed guest kernels deferred to Stage 2 |
| [`main.zig`](../tools/guest-shim/src/main.zig) | Stage 2 (Zig depth) | `guest-shim-firmware` | Freestanding S-mode guest bootloader entry point and handoff orchestration deferred to Stage 2 |
| [`c_abi.zig`](../tools/libdiosix/src/c_abi.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | Core C ABI marshaling bindings for the guest control library deferred to Stage 2 |
| [`children.zig`](../tools/libdiosix/src/c_abi/children.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | C ABI marshaling bindings for entropy and direct child enumeration deferred to Stage 2 |
| [`containment.zig`](../tools/libdiosix/src/c_abi/containment.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | C ABI marshaling bindings for subtree containment controls deferred to Stage 2 |
| [`governance.zig`](../tools/libdiosix/src/c_abi/governance.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | C ABI marshaling bindings for charter, mission, and whisper governance deferred to Stage 2 |
| [`passthrough.zig`](../tools/libdiosix/src/c_abi/passthrough.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | C ABI marshaling bindings for device memory, RAM, and interrupt passthrough deferred to Stage 2 |
| [`snapshot.zig`](../tools/libdiosix/src/c_abi/snapshot.zig) | Stage 2 (Zig depth) | `libdiosix-userland-sdk` | C ABI marshaling bindings for guest VM snapshot operations deferred to Stage 2 |
| [`child_mem.c`](../tools/driver/child_mem.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver foreign child memory aperture C implementation; Stage-3 bounded model checker target |
| [`children.c`](../tools/driver/children.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver entropy and child enumeration C implementation; Stage-3 bounded model checker target |
| [`children.h`](../tools/driver/children.h) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver entropy and child enumeration C ABI header; Stage-3 bounded model checker target |
| [`containment.h`](../tools/driver/containment.h) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver subtree containment C ABI header; Stage-3 bounded model checker target |
| [`diosix.c`](../tools/driver/diosix.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel character driver core ioctl dispatcher in C; Stage-3 bounded model checker target |
| [`diosix.h`](../tools/driver/diosix.h) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel character driver shared C ABI header; Stage-3 bounded model checker target |
| [`governance.c`](../tools/driver/governance.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver manifest, memory, and governance C handlers; Stage-3 bounded model checker target |
| [`mission.c`](../tools/driver/mission.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver cryptographic mission governance C handlers; Stage-3 bounded model checker target |
| [`net.c`](../tools/driver/net.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel virtual network interface C driver; Stage-3 bounded model checker target |
| [`passthrough.c`](../tools/driver/passthrough.c) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver device passthrough C helpers; Stage-3 bounded model checker target |
| [`snapshot.h`](../tools/driver/snapshot.h) | Stage 3 (non-Zig) | `rootvm-kernel-driver` | Linux kernel driver guest snapshot C ABI header; Stage-3 bounded model checker target |

### Priority 2: CLI policy and workflows

| File | Stage | Feature | Reason |
| :--- | :--- | :--- | :--- |
| [`agent.zig`](../tools/diosix-ctl/src/agent.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous node agent and inference gateway CLI command dispatcher deferred to Stage 2 |
| [`admin.zig`](../tools/diosix-ctl/src/agent/admin.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Agent administrative status and query CLI subcommand handlers deferred to Stage 2 |
| [`models.zig`](../tools/diosix-ctl/src/agent/admin/models.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Agent API key persistence and model catalog inspection CLI handlers deferred to Stage 2 |
| [`validate.zig`](../tools/diosix-ctl/src/agent/admin/models/validate.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Model endpoint scheme and server-side request forgery validation deferred to Stage 2 |
| [`quota.zig`](../tools/diosix-ctl/src/agent/admin/quota.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Inference gateway quota inspection and child budget grant CLI handlers deferred to Stage 2 |
| [`autonomy.zig`](../tools/diosix-ctl/src/agent/autonomy.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous VM board task and child alert execution loop deferred to Stage 2 |
| [`actions.zig`](../tools/diosix-ctl/src/agent/autonomy/actions.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Bounded autonomous steward action executors for lifecycle and budget changes deferred to Stage 2 |
| [`fs.zig`](../tools/diosix-ctl/src/agent/autonomy/actions/fs.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Confined agent read and write path safety checks for Stage-2 proofs |
| [`vm_ops.zig`](../tools/diosix-ctl/src/agent/autonomy/actions/vm_ops.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Broker-backed steward VM spawn, stop, and quarantine hold actions deferred to Stage 2 |
| [`alert.zig`](../tools/diosix-ctl/src/agent/autonomy/alert.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Upward child alert observer redaction and deterministic action ceilings deferred to Stage 2 |
| [`redact.zig`](../tools/diosix-ctl/src/agent/autonomy/alert/redact.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Untrusted child alert redaction and framed prompt formatting deferred to Stage 2 |
| [`drift.zig`](../tools/diosix-ctl/src/agent/autonomy/drift.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Skill-unit replica count and health-probe drift reconciliation deferred to Stage 2 |
| [`exec.zig`](../tools/diosix-ctl/src/agent/autonomy/exec.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous command allowlist, argument validation, and key-value token parsing for Stage-2 proofs |
| [`interlock.zig`](../tools/diosix-ctl/src/agent/autonomy/interlock.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Execution gating interlock and autonomous turn safety state deferred to Stage 2 |
| [`prompt.zig`](../tools/diosix-ctl/src/agent/autonomy/prompt.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Multi-turn agent prompt assembly, board reporting, and task delegation deferred to Stage 2 |
| [`board.zig`](../tools/diosix-ctl/src/agent/autonomy/prompt/board.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous message board reporting, delegation, and quota grant helpers deferred to Stage 2 |
| [`telemetry.zig`](../tools/diosix-ctl/src/agent/autonomy/telemetry.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Closed-loop node telemetry, completed task cursors, and child alert polling deferred to Stage 2 |
| [`ops.zig`](../tools/diosix-ctl/src/agent/broker/ops.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Root lifecycle broker governance, package, delegation, inspection, and sync handlers deferred to Stage 2 |
| [`dispatch.zig`](../tools/diosix-ctl/src/agent/broker/server/dispatch.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Split-domain request route dispatcher for the root lifecycle broker deferred to Stage 2 |
| [`types.zig`](../tools/diosix-ctl/src/agent/broker/types.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Lifecycle broker wire routes, strict request schemas, and error types deferred to Stage 2 |
| [`vm.zig`](../tools/diosix-ctl/src/agent/broker/vm.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Root lifecycle broker VM reconcile, stop, and containment hold handlers deferred to Stage 2 |
| [`control.zig`](../tools/diosix-ctl/src/agent/broker/vm/control.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Root lifecycle broker quota grant and child control RPC handlers deferred to Stage 2 |
| [`spawn.zig`](../tools/diosix-ctl/src/agent/broker/vm/spawn.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Root lifecycle broker VM spawn handler and replica-down alert gate deferred to Stage 2 |
| [`chat.zig`](../tools/diosix-ctl/src/agent/chat.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Interactive SSH agent chat and skill inspection CLI commands deferred to Stage 2 |
| [`board.zig`](../tools/diosix-ctl/src/agent/chat/board.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Untrusted board event sanitization and framing for operator chat context deferred to Stage 2 |
| [`compact.zig`](../tools/diosix-ctl/src/agent/chat/compact.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Structured chat history store and constraint-pinned rolling compaction deferred to Stage 2 |
| [`context.zig`](../tools/diosix-ctl/src/agent/chat/context.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Grounded operator chat context assembly, rolling history, and skill lookup deferred to Stage 2 |
| [`editor.zig`](../tools/diosix-ctl/src/agent/chat/editor.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Interactive chat line buffer editing, history ring, and slash-command completion logic for Stage-2 proofs |
| [`render.zig`](../tools/diosix-ctl/src/agent/chat/render.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Supervisor status card and chat markdown formatting logic for Stage-2 proofs |
| [`tools.zig`](../tools/diosix-ctl/src/agent/chat/tools.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Interactive chat tool execution for read-only inspection and gated operations deferred to Stage 2 |
| [`inspect.zig`](../tools/diosix-ctl/src/agent/chat/tools/inspect.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Read-only chat inspection wrapper over broker command classification deferred to Stage 2 |
| [`turn.zig`](../tools/diosix-ctl/src/agent/chat/turn.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Multi-turn chat directive prefix detection and streaming prose state machine for Stage-2 proofs |
| [`byom.zig`](../tools/diosix-ctl/src/agent/config/byom.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Model catalog discovery, thinking-tier remapping, and cost caching deferred to Stage 2 |
| [`cache.zig`](../tools/diosix-ctl/src/agent/config/byom/cache.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Model catalog cache fingerprinting, TOML safety checks, and cached pricing validation for Stage-2 proofs |
| [`creds.zig`](../tools/diosix-ctl/src/agent/config/creds.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Credential input file parsing and root gateway secret serialization deferred to Stage 2 |
| [`parser.zig`](../tools/diosix-ctl/src/agent/config/parser.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | TOML, secret file, and environment parsers for autonomous agent configuration deferred to Stage 2 |
| [`fence.zig`](../tools/diosix-ctl/src/agent/fence.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Bidirectional containment hold, quarantine fencing, and release CLI handlers deferred to Stage 2 |
| [`store.zig`](../tools/diosix-ctl/src/agent/fence/store.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Containment hold mode parsing, monotonic sequence enforcement, and caller mode resolution for Stage-2 proofs |
| [`wipe.zig`](../tools/diosix-ctl/src/agent/fence/wipe.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-wipe directive timestamp extraction and validation for Stage-2 proofs |
| [`gateway.zig`](../tools/diosix-ctl/src/agent/gateway.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Inference gateway server handlers for inference and quota endpoints deferred to Stage 2 |
| [`backend.zig`](../tools/diosix-ctl/src/agent/gateway/backend.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Inference gateway backend dispatch and upstream client routing deferred to Stage 2 |
| [`catalog.zig`](../tools/diosix-ctl/src/agent/gateway/catalog.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Upstream model provider catalog URL derivation and response parsing for Stage-2 proofs |
| [`diversity.zig`](../tools/diosix-ctl/src/agent/gateway/diversity.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Steward model diversity selector preventing single-model monoculture deferred to Stage 2 |
| [`client.zig`](../tools/diosix-ctl/src/agent/gateway/stream/client.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Local inference gateway server-sent event delta and completion frame parser for Stage-2 proofs |
| [`sse.zig`](../tools/diosix-ctl/src/agent/gateway/stream/sse.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Server-sent event parser, accumulator, and wire frame forwarder deferred to Stage 2 |
| [`upstream.zig`](../tools/diosix-ctl/src/agent/gateway/upstream.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Inference gateway thinking-tier ceiling clamping, cost conversion, error mapping, and fallback selection for Stage-2 proofs |
| [`kv_service.zig`](../tools/diosix-ctl/src/agent/kv_service.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Local key-value service peer authorization, key and value sanitization, and bind policy for Stage-2 proofs |
| [`ledger.zig`](../tools/diosix-ctl/src/agent/ledger.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Conserved token, micro-dollar spend, thinking-tier, and rate-limit enforcement deferred to Stage 2 |
| [`grant.zig`](../tools/diosix-ctl/src/agent/ledger/grant.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Child VM token, spend, thinking-tier, and rate quota delegation logic deferred to Stage 2 |
| [`http.zig`](../tools/diosix-ctl/src/agent/ledger/http.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Local quota HTTP view JSON parser and node ceiling state synchronization for Stage-2 proofs |
| [`store.zig`](../tools/diosix-ctl/src/agent/ledger/store.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | In-memory child token and spend reservation accounting, recovery, and ceiling synchronization for Stage-2 proofs |
| [`llm.zig`](../tools/diosix-ctl/src/agent/llm.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous agent language-model client and deterministic fallback policy brain deferred to Stage 2 |
| [`https.zig`](../tools/diosix-ctl/src/agent/llm/https.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Hardened HTTPS client configuration builder preventing credential leaks and redirects for Stage-2 proofs |
| [`policy.zig`](../tools/diosix-ctl/src/agent/llm/policy.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Offline deterministic fail-closed policy brain when no model is configured deferred to Stage 2 |
| [`loop.zig`](../tools/diosix-ctl/src/agent/loop.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Autonomous node agent reconciliation loop and board consensus handler deferred to Stage 2 |
| [`history.zig`](../tools/diosix-ctl/src/agent/loop/history.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Bounded first-in first-out voted charter SHA-384 history tracker deferred to Stage 2 |
| [`reconcile.zig`](../tools/diosix-ctl/src/agent/loop/reconcile.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Root VM charter unit reconciler combining broker actions and skill-unit drift deferred to Stage 2 |
| [`vote.zig`](../tools/diosix-ctl/src/agent/loop/vote.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Child and steward charter proposal board polling and voting logic deferred to Stage 2 |
| [`diff.zig`](../tools/diosix-ctl/src/agent/loop/vote/diff.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Charter amendment prompt sanitization and structured diff formatting deferred to Stage 2 |
| [`proxy.zig`](../tools/diosix-ctl/src/agent/proxy.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Local agent inference and chat policy evaluation and thinking-tier resolution for Stage-2 proofs |
| [`sim.zig`](../tools/diosix-ctl/src/agent/sim.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-improvement memory CLI, automatic evolution, and chat slash integration deferred to Stage 2 |
| [`evolve.zig`](../tools/diosix-ctl/src/agent/sim/evolve.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-improvement proposer, candidate screener, and selector engine deferred to Stage 2 |
| [`guard.zig`](../tools/diosix-ctl/src/agent/sim/guard.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-improvement harness text allowlist, identifier grammar, and XML escaping deferred to Stage 2 |
| [`prompt.zig`](../tools/diosix-ctl/src/agent/sim/prompt.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-improvement proposer and selector prompt builders with XML-escaped framing deferred to Stage 2 |
| [`store.zig`](../tools/diosix-ctl/src/agent/sim/store.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | File-locked self-improvement memory store, trace log, and shift synchronization deferred to Stage 2 |
| [`types.zig`](../tools/diosix-ctl/src/agent/sim/types.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Self-improvement memory and harness overlay data types and JSON codec deferred to Stage 2 |
| [`vsock_ctrl.zig`](../tools/diosix-ctl/src/agent/vsock_ctrl.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Typed parent-to-child control request validation, registry targeting, and response matching for Stage-2 proofs |
| [`server.zig`](../tools/diosix-ctl/src/agent/vsock_ctrl/server.zig) | Stage 2 (Zig depth) | `cli-autonomous-agent` | Inner-VM control request routing, parent peer verification, and key-value token response formatting for Stage-2 proofs |
| [`api.zig`](../tools/diosix-ctl/src/api.zig) | Stage 2 (Zig depth) | `cli-core-dispatch` | Guest control API re-export wrapper over the shared userland library deferred to Stage 2 |
| [`auth.zig`](../tools/diosix-ctl/src/auth.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Zero-password passkey authentication CLI dispatcher deferred to Stage 2 |
| [`enroll.zig`](../tools/diosix-ctl/src/auth/enroll.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Zero-password passkey enrollment CLI handler deferred to Stage 2 |
| [`hardware.zig`](../tools/diosix-ctl/src/auth/hardware.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Hardware security module and FIDO2 passkey enrollment primitives deferred to Stage 2 |
| [`tpm2_seal.zig`](../tools/diosix-ctl/src/auth/hardware/tpm2_seal.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Hardware-sealed ML-DSA-87 seed codec and seal-unseal protocol deferred to Stage 2 |
| [`pqc.zig`](../tools/diosix-ctl/src/auth/pqc.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Post-quantum ML-DSA-87 passkey enrollment and challenge signing deferred to Stage 2 |
| [`revoke.zig`](../tools/diosix-ctl/src/auth/pqc/revoke.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Locked passkey file append and exact-field revocation logic deferred to Stage 2 |
| [`seal.zig`](../tools/diosix-ctl/src/auth/pqc/seal.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Encrypted-at-rest ML-DSA-87 passkey seed sealing logic deferred to Stage 2 |
| [`board.zig`](../tools/diosix-ctl/src/board.zig) | Stage 2 (Zig depth) | `cli-message-board` | Parent-level anti-collusion message board CLI dispatcher deferred to Stage 2 |
| [`admin.zig`](../tools/diosix-ctl/src/board/admin.zig) | Stage 2 (Zig depth) | `cli-message-board` | Message board status and moderation policy CLI subcommands deferred to Stage 2 |
| [`archive.zig`](../tools/diosix-ctl/src/board/store/archive.zig) | Stage 2 (Zig depth) | `cli-message-board` | Message board compaction anchor parsing and authentication code verification for Stage-2 proofs |
| [`bundle.zig`](../tools/diosix-ctl/src/charter/bundle.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | In-memory charter bundle cryptographic verification and deployment trust validation for Stage-2 proofs |
| [`cmd.zig`](../tools/diosix-ctl/src/charter/cmd.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Constitutional charter and steward quorum CLI dispatcher deferred to Stage 2 |
| [`board.zig`](../tools/diosix-ctl/src/charter/contract/board.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Bilateral contract board reconciliation and contract CLI handler deferred to Stage 2 |
| [`crypto.zig`](../tools/diosix-ctl/src/charter/crypto.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Principal ML-DSA-87 keypair generation, charter signing, and verification deferred to Stage 2 |
| [`ops.zig`](../tools/diosix-ctl/src/charter/ops.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Charter dissemination and conserved quota-stake voting operations deferred to Stage 2 |
| [`cmd.zig`](../tools/diosix-ctl/src/charter/ops/cmd.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | CLI handlers for charter dissemination and quota-stake voting deferred to Stage 2 |
| [`sign.zig`](../tools/diosix-ctl/src/charter/sign.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Charter key generation, ML-DSA-87 signing, and verification CLI handlers deferred to Stage 2 |
| [`status.zig`](../tools/diosix-ctl/src/charter/status.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Constitutional charter status, deployment, proposal, and audit handlers deferred to Stage 2 |
| [`deploy.zig`](../tools/diosix-ctl/src/charter/status/deploy.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Signed and unsigned constitutional charter deployment handler deferred to Stage 2 |
| [`toml.zig`](../tools/diosix-ctl/src/charter/toml.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Constitutional charter TOML parser and SHA-384 sealing logic deferred to Stage 2 |
| [`fields.zig`](../tools/diosix-ctl/src/charter/toml/fields.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Constitutional charter TOML field parsers and section key appliers deferred to Stage 2 |
| [`dns.zig`](../tools/diosix-ctl/src/dns.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Parent and router domain name canary and exfiltration guard CLI deferred to Stage 2 |
| [`canary.zig`](../tools/diosix-ctl/src/dns/canary.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Canary domain management CLI subcommands deferred to Stage 2 |
| [`fanout.zig`](../tools/diosix-ctl/src/dns/fanout.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Per-guest isolated subdomain fanout and sustained tunnel tracker deferred to Stage 2 |
| [`inspect.zig`](../tools/diosix-ctl/src/dns/inspect.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Domain name canary, covert secret exfiltration, and tunneling inspector deferred to Stage 2 |
| [`heuristics.zig`](../tools/diosix-ctl/src/dns/inspect/heuristics.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Query name entropy, reverse-lookup, and domain-structure tunneling heuristics deferred to Stage 2 |
| [`rebinding.zig`](../tools/diosix-ctl/src/dns/rebinding.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Domain name rebinding defense and upstream answer inspection filter deferred to Stage 2 |
| [`report.zig`](../tools/diosix-ctl/src/dns/report.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Domain name statistics, zero-trust router report ceiling, and tripwire dispatch deferred to Stage 2 |
| [`caller.zig`](../tools/diosix-ctl/src/dns/report/caller.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Domain query caller identity attribution and child network policy lookup deferred to Stage 2 |
| [`server.zig`](../tools/diosix-ctl/src/dns/server.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Callback-abstracted domain name query evaluation, local hosts lookup, rebinding defense, and canary blocking for Stage-2 proofs |
| [`cli.zig`](../tools/diosix-ctl/src/dns/transport/cli.zig) | Stage 2 (Zig depth) | `cli-dns-guard` | Domain name query type and command-line argument parser for Stage-2 proofs |
| [`governance.zig`](../tools/diosix-ctl/src/governance.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Guest management governance CLI command dispatcher deferred to Stage 2 |
| [`info.zig`](../tools/diosix-ctl/src/host/info.zig) | Stage 2 (Zig depth) | `cli-host-install` | Host version string and telemetry report formatting deferred to Stage 2 |
| [`pqc.zig`](../tools/diosix-ctl/src/host/pqc.zig) | Stage 2 (Zig depth) | `cli-host-install` | Live post-quantum cryptography posture audit CLI handler deferred to Stage 2 |
| [`fetch.zig`](../tools/diosix-ctl/src/image/fetch.zig) | Stage 2 (Zig depth) | `cli-storage-images-snapshots` | HTTPS-only remote fetcher argument builders and HTTP 200 header and body parsers for Stage-2 proofs |
| [`import.zig`](../tools/diosix-ctl/src/image/import.zig) | Stage 2 (Zig depth) | `cli-storage-images-snapshots` | Node image SHA-384 digest verification, writable-path rejection, and staging commitment logic for Stage-2 proofs |
| [`verify.zig`](../tools/diosix-ctl/src/image/verify.zig) | Stage 2 (Zig depth) | `cli-storage-images-snapshots` | Fail-closed guest image and ISO SHA-384 digest verification CLI deferred to Stage 2 |
| [`format.zig`](../tools/diosix-ctl/src/installer/format.zig) | Stage 2 (Zig depth) | `cli-host-install` | Host disk installer receipt and output formatters deferred to Stage 2 |
| [`main.zig`](../tools/diosix-ctl/src/main.zig) | Stage 2 (Zig depth) | `cli-core-dispatch` | Top-level guest management CLI argument parser and command dispatcher deferred to Stage 2 |
| [`manifest.zig`](../tools/diosix-ctl/src/manifest.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | System manifest data types, tokenizer, and parser deferred to Stage 2 |
| [`cmd.zig`](../tools/diosix-ctl/src/manifest/cmd.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Manifest inspection and service resolution CLI dispatcher deferred to Stage 2 |
| [`ops.zig`](../tools/diosix-ctl/src/manifest/cmd/ops.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Manifest display, pruning, and service resolution subcommand handlers deferred to Stage 2 |
| [`stage.zig`](../tools/diosix-ctl/src/manifest/stage.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Child manifest staging validation and parent ceiling enforcement deferred to Stage 2 |
| [`net.zig`](../tools/diosix-ctl/src/net.zig) | Stage 2 (Zig depth) | `cli-net-ssh` | Guest network security and routing CLI dispatcher deferred to Stage 2 |
| [`firewall.zig`](../tools/diosix-ctl/src/net/firewall.zig) | Stage 2 (Zig depth) | `cli-net-ssh` | Callback-abstracted host firewall orchestration, gateway port headers, and route transition ordering for Stage-2 proofs |
| [`peer.zig`](../tools/diosix-ctl/src/net/http/peer.zig) | Stage 2 (Zig depth) | `cli-net-ssh` | Neighbor table, routing table, and hosts parser mapping peer addresses to child guest IDs for Stage-2 proofs |
| [`pid.zig`](../tools/diosix-ctl/src/net/http/peer/pid.zig) | Stage 2 (Zig depth) | `cli-net-ssh` | Process status parser and start-time check preventing daemon process-ID reuse for Stage-2 proofs |
| [`counters.zig`](../tools/diosix-ctl/src/passkey/counters.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Monotonic FIDO2 signature counter persistence and anti-replay checks deferred to Stage 2 |
| [`verify.zig`](../tools/diosix-ctl/src/passkey/verify.zig) | Stage 2 (Zig depth) | `cli-governance-auth-charter` | Cryptographic passkey challenge verification across post-quantum and FIDO2 keys deferred to Stage 2 |
| [`pkg.zig`](../tools/diosix-ctl/src/pkg.zig) | Stage 2 (Zig depth) | `cli-pkg-proxy` | Hierarchical Alpine package manager and proxy CLI dispatcher deferred to Stage 2 |
| [`acl.zig`](../tools/diosix-ctl/src/pkg/acl.zig) | Stage 2 (Zig depth) | `cli-pkg-proxy` | Child VM Alpine package allow and deny list mutation helpers deferred to Stage 2 |
| [`sync.zig`](../tools/diosix-ctl/src/pkg/mission/sync.zig) | Stage 2 (Zig depth) | `cli-pkg-proxy` | Parent-to-child mission bundle digest verification, synced charter checks, and pinned image hash resolution for Stage-2 proofs |
| [`verify.zig`](../tools/diosix-ctl/src/pkg/verify.zig) | Stage 2 (Zig depth) | `cli-pkg-proxy` | Alpine package index and archive signature plus digest verification deferred to Stage 2 |
| [`crypto.zig`](../tools/diosix-ctl/src/pkg/verify/crypto.zig) | Stage 2 (Zig depth) | `cli-pkg-proxy` | Alpine package key loading and cryptographic signature verification primitives deferred to Stage 2 |
| [`snapshot.zig`](../tools/diosix-ctl/src/snapshot.zig) | Stage 2 (Zig depth) | `cli-storage-images-snapshots` | Snapshot target selection and save command-line argument parsing for Stage-2 proofs |
| [`auth.zig`](../tools/diosix-ctl/src/snapshot/auth.zig) | Stage 2 (Zig depth) | `cli-storage-images-snapshots` | Snapshot SHA-384 and ML-DSA-87 cryptographic authentication deferred to Stage 2 |
| [`ssh.zig`](../tools/diosix-ctl/src/ssh.zig) | Stage 2 (Zig depth) | `cli-net-ssh` | Fail-closed inner-VM SSH removal gate and IPv4 compatibility re-export deferred to Stage 2 |
| [`swarm.zig`](../tools/diosix-ctl/src/swarm.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Multi-host autonomous fleet collaboration CLI dispatcher deferred to Stage 2 |
| [`appliance.zig`](../tools/diosix-ctl/src/swarm/appliance.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Declarative swarm appliance manager, validator, and bootstrap dispatcher deferred to Stage 2 |
| [`bootstrap.zig`](../tools/diosix-ctl/src/swarm/appliance/bootstrap.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Root VM swarm appliance bootstrap, agent sync, steward spawn, and task seeding deferred to Stage 2 |
| [`sync.zig`](../tools/diosix-ctl/src/swarm/appliance/bootstrap/sync.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Declarative language-model config merger with TOML hygiene validation deferred to Stage 2 |
| [`guest.zig`](../tools/diosix-ctl/src/swarm/appliance/guest.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Cryptographically verified child startup and mission bundle synchronization deferred to Stage 2 |
| [`verify.zig`](../tools/diosix-ctl/src/swarm/appliance/guest/verify.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Cryptographic verification helpers for appliance guest startup scripts deferred to Stage 2 |
| [`doas.zig`](../tools/diosix-ctl/src/swarm/appliance/quota/doas.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Privileged resource snapshot JSON parser for swarm appliance quota discovery for Stage-2 proofs |
| [`units.zig`](../tools/diosix-ctl/src/swarm/appliance/units.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Root VM deterministic charter unit reconciler shared by loop and broker deferred to Stage 2 |
| [`client.zig`](../tools/diosix-ctl/src/swarm/client.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Swarm peer join client and trusted-principal mission charter adoption deferred to Stage 2 |
| [`trust.zig`](../tools/diosix-ctl/src/swarm/client/trust.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Trusted principal public key resolution and matching for swarm clients deferred to Stage 2 |
| [`cmd.zig`](../tools/diosix-ctl/src/swarm/enroll/cmd.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | CLI subcommands for swarm peer enrollment and allowlisting deferred to Stage 2 |
| [`envelope.zig`](../tools/diosix-ctl/src/swarm/envelope.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Post-quantum swarm signcryption combining ML-DSA-87, ML-KEM-1024, and AES-256-GCM deferred to Stage 2 |
| [`keys.zig`](../tools/diosix-ctl/src/swarm/envelope/keys.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Post-quantum swarm node identity keypairs for ML-DSA-87 and ML-KEM-1024 deferred to Stage 2 |
| [`open.zig`](../tools/diosix-ctl/src/swarm/envelope/open.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Authenticated post-quantum envelope opener and peer gatekeeper deferred to Stage 2 |
| [`replay.zig`](../tools/diosix-ctl/src/swarm/envelope/replay.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Replay-protection cache for authenticated post-quantum swarm envelopes deferred to Stage 2 |
| [`failover.zig`](../tools/diosix-ctl/src/swarm/failover.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Authenticated standby root state replication and failover promotion deferred to Stage 2 |
| [`cmd.zig`](../tools/diosix-ctl/src/swarm/failover/cmd.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | CLI handlers for standby root state replication and failover promotion deferred to Stage 2 |
| [`crypto.zig`](../tools/diosix-ctl/src/swarm/failover/crypto.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Cryptographic context, key derivation, and signing preimage for failover replication deferred to Stage 2 |
| [`registry.zig`](../tools/diosix-ctl/src/swarm/failover/registry.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Authoritative M-mode child registry reconstruction on standby root failover deferred to Stage 2 |
| [`protocol.zig`](../tools/diosix-ctl/src/swarm/protocol.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Multi-host ML-DSA-87 peer identity, state serialization, and workload sharding deferred to Stage 2 |
| [`propose.zig`](../tools/diosix-ctl/src/swarm/server/propose.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Swarm server post-quantum charter proposal verification and ingestion deferred to Stage 2 |
| [`status.zig`](../tools/diosix-ctl/src/swarm/status.zig) | Stage 2 (Zig depth) | `cli-multihost-swarm` | Swarm fleet status and peer synchronization CLI handlers deferred to Stage 2 |
| [`sysconfig.zig`](../tools/diosix-ctl/src/sysconfig.zig) | Stage 2 (Zig depth) | `cli-core-dispatch` | Runtime system and CLI TOML configuration parser and path defaults deferred to Stage 2 |
| [`tripwire.zig`](../tools/diosix-ctl/src/tripwire.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Host and guest tripwire, honeytoken, emergency stop, and integrity CLI dispatcher deferred to Stage 2 |
| [`ledger_rotate.zig`](../tools/diosix-ctl/src/tripwire/andon/ledger_rotate.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Emergency stop ledger rotation, anchor line parsing, and message authentication code verification for Stage-2 proofs |
| [`nonce.zig`](../tools/diosix-ctl/src/tripwire/canary/nonce.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Per-VM cryptographically random spawn nonces for active honeytoken attribution deferred to Stage 2 |
| [`deploy.zig`](../tools/diosix-ctl/src/tripwire/decoy/deploy.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Router-chained decoy VM provisioning CLI handler deferred to Stage 2 |
| [`fim.zig`](../tools/diosix-ctl/src/tripwire/fim.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | In-VM SHA-384 file integrity monitoring, listener audit, and self-defense logic deferred to Stage 2 |
| [`alert.zig`](../tools/diosix-ctl/src/tripwire/fim/alert.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Cooperative guest file integrity alerting and periodic check helper deferred to Stage 2 |
| [`child_dlp.zig`](../tools/diosix-ctl/src/tripwire/http_trap/child_dlp.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Active child honeytoken and decoy SSH encoded data loss prevention scanner deferred to Stage 2 |
| [`ids.zig`](../tools/diosix-ctl/src/tripwire/ids.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Network flow telemetry, missing-heartbeat detection, and decoy dispatch CLI deferred to Stage 2 |
| [`store.zig`](../tools/diosix-ctl/src/tripwire/ids/store.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Intrusion detection state persistence, configuration parser, and heartbeat analyzers deferred to Stage 2 |
| [`siem.zig`](../tools/diosix-ctl/src/tripwire/siem.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Security event export sink configuration loading and minimum active cursor calculation for Stage-2 proofs |
| [`cli.zig`](../tools/diosix-ctl/src/tripwire/siem/cli.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | CLI handler for security event export configuration and status deferred to Stage 2 |
| [`cursor.zig`](../tools/diosix-ctl/src/tripwire/siem/cursor.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Per-sink export cursor comment parsing and minimum selected cursor calculation for Stage-2 proofs |
| [`format.zig`](../tools/diosix-ctl/src/tripwire/siem/format.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Security event formatters for open cybersecurity schema, syslog, and common event format deferred to Stage 2 |
| [`ssrf.zig`](../tools/diosix-ctl/src/tripwire/siem/ssrf.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Security event sink hostname verification, reply address extraction, and server-side request forgery guard for Stage-2 proofs |
| [`tls.zig`](../tools/diosix-ctl/src/tripwire/siem/tls.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Transport security argument builders and pinned-address formatting for security event sinks for Stage-2 proofs |
| [`views.zig`](../tools/diosix-ctl/src/tripwire/views.zig) | Stage 2 (Zig depth) | `cli-tripwire-ids` | Tripwire CLI report views for guest integrity and event ledgers deferred to Stage 2 |
| [`vm.zig`](../tools/diosix-ctl/src/vm.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest VM lifecycle and resource quota CLI dispatcher deferred to Stage 2 |
| [`clone.zig`](../tools/diosix-ctl/src/vm/clone.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Snapshot-initialized VM cloning, entropy reseeding, and clone watch orchestration deferred to Stage 2 |
| [`watch.zig`](../tools/diosix-ctl/src/vm/clone/watch.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Process-ID file parsing and start-time validation for clone rekeying daemon signals for Stage-2 proofs |
| [`console.zig`](../tools/diosix-ctl/src/vm/console.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest serial console target resolution and detach-key sequence scanning for Stage-2 proofs |
| [`fdt_expand.zig`](../tools/diosix-ctl/src/vm/fdt_expand.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Child VM device tree CPU node expansion with checked arithmetic deferred to Stage 2 |
| [`fdt_guest.zig`](../tools/diosix-ctl/src/vm/fdt_guest.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Child VM device tree initial ramdisk, verified-boot digest, and boot-argument injection deferred to Stage 2 |
| [`info.zig`](../tools/diosix-ctl/src/vm/info.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest VM status and telemetry inspection CLI formatter deferred to Stage 2 |
| [`install.zig`](../tools/diosix-ctl/src/vm/install.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest installer ISO path safety checks, catalog matching, and expected digest resolution for Stage-2 proofs |
| [`media.zig`](../tools/diosix-ctl/src/vm/restart/media.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Pre-stop boot media and passthrough validation for guest restarts deferred to Stage 2 |
| [`sidecar.zig`](../tools/diosix-ctl/src/vm/restart/sidecar.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest restart sidecar path resolution and passthrough list parsing and formatting for Stage-2 proofs |
| [`state.zig`](../tools/diosix-ctl/src/vm/restart/state.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest restart policy capture, sidecar persistence, and exact quota builder deferred to Stage 2 |
| [`run.zig`](../tools/diosix-ctl/src/vm/run.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest VM spawn CLI orchestration and launch wiring deferred to Stage 2 |
| [`verify.zig`](../tools/diosix-ctl/src/vm/run/verify.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Verified-boot SHA-384 flag parsing and guest bootloader payload digest resolution deferred to Stage 2 |
| [`run_opts.zig`](../tools/diosix-ctl/src/vm/run_opts.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest VM launch option parser and validation deferred to Stage 2 |
| [`stage.zig`](../tools/diosix-ctl/src/vm/stage.zig) | Stage 2 (Zig depth) | `cli-vm-lifecycle` | Guest VM image and manifest staging orchestration deferred to Stage 2 |
