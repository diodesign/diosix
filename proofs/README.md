# Formal verification

Diosix uses pinned `ziguard` (`v26.2.0`) and the C bounded model checker (CBMC)
6.8.0 or later to prove safety and security invariants over production Zig
modules. Unlike unit tests that check hand-picked examples, each proof harness
feeds symbolic inputs into the real implementation and verifies that every
reachable execution satisfies its assertions without panics, buffer overruns,
or integer overflows.

Proof harnesses live under `proofs/`, organized by Zig module root so each
directory maps cleanly onto a single dependency set and avoids invalidating
guest image builds when proof files change. Pure and hardware-abstracted
machine-mode (M-mode) hypervisor modules are exposed through the verification
facade in [`verify.zig`](../hypervisor/verify.zig), which stays free of
exported entry points and inline assembly. Reusable concurrency proof drivers
live under [`models/`](models/mod.zig) (including the bounded N-actor
interleaving driver in [`interleave.zig`](models/interleave.zig)).

## Verification guarantees

Each proof harness validates one or more named `INV-<SUB>-<NNN>` invariants
and requires every `ziguard.cover` reachability goal to succeed so vacuous
assumptions fail loudly. Tier-1 (`verify-fast`) proofs gate default builds and
unit tests, while Tier-2 (`verify-full` / `verify`) runs all 29 proof entries
(56 unique harnesses across 16 proof files) in both `Debug` and `ReleaseSafe`
modes and writes `zig-out/verify/VERIFY-REPORT.json`.

| Proof file | Production modules | Invariant IDs | Tier |
| :--- | :--- | :--- | :--- |
| [`governance.zig`](interface/governance.zig) | [`governance.zig`](../hypervisor/interface/sbi/governance.zig) | `INV-ABI-001` | Fast |
| [`containment.zig`](interface/containment.zig) | [`containment.zig`](../hypervisor/interface/sbi/containment.zig), [`riscv.zig`](../hypervisor/interface/riscv.zig) | `INV-ABI-002` | Fast |
| [`quota.zig`](interface/quota.zig) | [`sbi.zig`](../hypervisor/interface/sbi.zig) | `INV-QUO-001` | Fast |
| [`regions.zig`](hypervisor/core/physmem/regions.zig) | [`regions.zig`](../hypervisor/core/physmem/regions.zig) | `INV-MEM-001` | Fast |
| [`sv39x4.zig`](hypervisor/hardware/native/cpu/riscv64/sv39x4.zig) | [`sv39x4.zig`](../hypervisor/hardware/native/cpu/riscv64/sv39x4.zig), [`window.zig`](../hypervisor/core/physmem/window.zig) | `INV-MMU-001`, `INV-MMU-002`, `INV-MMU-003`, `INV-HAL-001` | Fast |
| [`pmp.zig`](hypervisor/hardware/native/cpu/riscv64/pmp.zig) | [`pmp.zig`](../hypervisor/hardware/native/cpu/riscv64/pmp.zig), [`encode.zig`](../hypervisor/hardware/native/cpu/riscv64/pmp/encode.zig), [`shield.zig`](../hypervisor/hardware/native/cpu/riscv64/pmp/shield.zig) | `INV-PMP-001`, `INV-HAL-001` | Fast |
| [`vmid.zig`](hypervisor/core/guest/vmid.zig) | [`vmid.zig`](../hypervisor/core/guest/vmid.zig), [`hal.zig`](../hypervisor/core/hal.zig) | `INV-VMD-001`, `INV-HAL-001` | Fast |
| [`quota.zig`](hypervisor/core/guest/quota.zig) | [`pcpu.zig`](../hypervisor/core/guest/quota/pcpu.zig) | `INV-QUO-002` | Fast |
| [`containment.zig`](hypervisor/core/guest/containment.zig) | [`policy.zig`](../hypervisor/core/guest/containment/policy.zig) | `INV-CNT-001`, `INV-CNT-002` | Fast |
| [`child_mem.zig`](hypervisor/core/sbi/ipc/child_mem.zig) | [`aperture.zig`](../hypervisor/core/sbi/ipc/child_mem/aperture.zig), [`gate.zig`](../hypervisor/core/sbi/ipc/child_mem/gate.zig), [`interleave.zig`](models/interleave.zig) | `INV-MEM-002` | Fast (`aperture`, `revoke_two_hart`), Full (`revoke_three_hart`) |
| [`charter.zig`](hypervisor/core/sbi/charter.zig) | [`quorum.zig`](../hypervisor/core/sbi/charter/quorum.zig) | `INV-GOV-001` | Fast |
| [`rv32.zig`](emulation/engine/decoders/rv32.zig) | [`rv32.zig`](../hypervisor/hardware/emulation/engine/decoders/rv32.zig), [`rv32c.zig`](../hypervisor/hardware/emulation/engine/decoders/rv32c.zig) | `INV-EMU-001` | Fast (`decompress_rvc`, `sign_extend`), Full (`decode_rv32`) |
| [`loader.zig`](guest-shim/loader.zig) | [`loader.zig`](../tools/guest-shim/src/loader.zig) | `INV-SHIM-001` | Fast (`detect`), Full (`header`, `elf64_segments`) |
| [`fdt.zig`](guest-shim/fdt.zig) | [`fdt.zig`](../tools/guest-shim/src/fdt.zig) | `INV-SHIM-002` | Fast |
| [`policy.zig`](diosix-ctl/dns/policy.zig) | [`policy.zig`](../tools/diosix-ctl/src/dns/policy.zig), [`upstream.zig`](../tools/diosix-ctl/src/dns/policy/upstream.zig) | `INV-DNS-001`, `INV-DNS-002` | Fast (`is_safe_upstream_ip`), Full (`domain_*`) |
| [`target.zig`](diosix-ctl/agent/broker/target.zig) | [`target.zig`](../tools/diosix-ctl/src/agent/broker/target.zig), [`inspect.zig`](../tools/diosix-ctl/src/agent/broker/inspect.zig) | `INV-BRK-001` | Full |

Summary of proven invariants:

| Invariant | Proven property |
| :--- | :--- |
| `INV-ABI-001` | Supervisor binary interface (SBI) charter ratification packing round-trips all valid arguments and rejects non-zero reserved bits or unknown opcodes. |
| `INV-ABI-002` | Containment mode decoding fails closed to `.jail` on every unknown byte, and RISC-V trap cause decoding maps every machine word without panicking. |
| `INV-QUO-001` | Shared physical CPU (pCPU) delegation math never overflows across all `u32` inputs, obeys the 90 percent cap monotonically, and conserves retained plus delegable shares. |
| `INV-QUO-002` | Hierarchical pCPU delegation, self-reduction, reclaim, and standby root failover reparenting preserve conservation and never inflate parent ceilings under 1-induction. |
| `INV-MEM-001` | Physical region end addresses saturate without wrapping, and region overlap is symmetric, false for zero-size regions, and matches exact interval intersection. |
| `INV-MEM-002` | Foreign child RAM apertures stay aligned, inside the 256 MiB window, and disjoint from parent RAM, and 2-hart and 3-hart revocation interleaving guarantees zero live aliases once sealed or started (including reverse-order barrier handoff). |
| `INV-MMU-001` | Stage-2 page table entry (PTE) conversions round-trip 56-bit page-aligned host physical addresses (HPAs), index extraction stays in table bounds, and `hgatp` bitfields never overlap. |
| `INV-MMU-002` | Stage-2 `PageTable.mapPage` unconditionally blocks hypervisor carveouts and all six host-critical memory-mapped input/output (MMIO) categories, restricts untrusted mappings strictly to valid RAM banks (blocking inter-bank holes), forbids silent overwrites, and stays clean on out-of-memory failures. |
| `INV-MMU-003` | Stage-2 `PageTable.mapPage` handles covering L1 megapages idempotently on exact matches, rejects HPA or permission mismatches without mutating leaves, and rejects corrupted L2 leaves. |
| `INV-PMP-001` | Physical memory protection (PMP) encoding enforces RV64 54-bit `pmpaddr` bounds (`PA[55:2]`), rejects reserved `W=1, R=0` permissions, orders deny entries before allow entries, fails closed on unencodable or overflowing deny spans, and matches hardware programming. |
| `INV-VMD-001` | Virtual machine identifier (VMID) allocation permanently reserves VMID 0, clamps to hardware width, rolls over cleanly across bitmap words, and executes local `hfence.gvma` plus remote translation lookaside buffer (TLB) shootdowns before clearing the bitmap bit. |
| `INV-HAL-001` | Hardware abstraction layer (HAL) proof checks verify balanced interrupt request (IRQ) disable/restore nesting and quiescent exit state without same-hart spinlock self-deadlock. |
| `INV-CNT-001` | Central Diosix SBI containment policy fails closed on unknown function IDs, preserves monotonicity across modes, and prevents self-downgrade or weakening children below caller mode. |
| `INV-CNT-002` | Comptime-generic ancestor containment walking balances acquired references on every exit path, fails closed to `.jail` on cycles, depth exhaustion, or dying ancestors, and decouples sealed top-level root virtual machine (VM) jail from child subtrees. |
| `INV-GOV-001` | Charter quorum tables validate steward context IDs (CIDs) in `[2, 64)`, prevent duplicate-steward amplification, isolate `(target_cid, op, aux_cid)` tallies, enforce single-use consumption, and clear pending votes on both charter and mission sealing. |
| `INV-EMU-001` | Compressed and 32-bit RISC-V instruction decoding never panics across all bit patterns, preserves valid lengths, rejects zero halfwords, and sign-extends immediates cleanly. |
| `INV-SHIM-001` | Guest bootloader format detection and ELF64 loading never panic, keep writes inside destination bounds, and enforce executable loadable entry points. |
| `INV-SHIM-002` | Flattened device tree (FDT) header size validation and bounded device tree blob (DTB) span checks never overflow and stay inside guest RAM and patch limits. |
| `INV-DNS-001` | Domain name system (DNS) upstream filtering rejects unspecified, multicast, reserved, link-local, instance metadata service (IMDS), disallowed loopback, and self-loop addresses. |
| `INV-DNS-002` | DNS domain matching fails closed on bare wildcards and empty inputs, enforces strict dot label boundaries against suffix spoofing, and never accesses out of bounds. |
| `INV-BRK-001` | Lifecycle broker target validation rejects empty, overlong, all-digit, dash-prefixed, reserved, and control-byte names, and inspection classification rejects unsafe tokens without elevating board commands. |

## Trusted computing base and assumptions

Formal verification strengthens confidence in targeted modules, but every proof
relies on a specific trusted computing base (TCB) and modeling scope:

* Proofs compile Zig source through the stock C backend (`-ofmt=c`) into
  `goto-cc` and CBMC using `Debug` and `ReleaseSafe` modes so runtime safety
  checks remain active, and all target layouts must match the 64-bit
  little-endian host application binary interface (ABI).
* M-mode hardware proofs select the compile-time `.proof` backend in
  [`hal.zig`](../hypervisor/core/hal.zig) (havocking capabilities and unwritten
  control and status registers while checking IRQ nesting and sequence order)
  and the bounded `SparseFrame` memory model in
  [`window.zig`](../hypervisor/core/physmem/window.zig) (verifying table
  allocations, alignment, and use-after-free absence). Compile-time guards
  prevent proof or mock code from linking into `vmdiosix`.
* Atomic operations execute under sequential consistency without automatic
  weak-memory reordering, so symmetric multiprocessing (SMP) protocols such as
  foreign-map revocation are checked using explicit bounded multi-hart
  interleaving models in [`interleave.zig`](models/interleave.zig) alongside
  manual memory-ordering review.
* Loops verify up to each suite's configured `--unwind` limit with
  `--unwinding-assertions` enabled, so any execution exceeding the bound fails
  verification rather than silently passing.
* Zig's C backend fills `undefined` local variables with concrete `0xaa` bytes
  rather than symbolic values, so harnesses must initialize every symbolic
  input explicitly through `ziguard.any`, `ziguard.anyRange`, or
  `ziguard.anySlice`.
* Zig's C backend omits runtime enum-tag and narrowing error-cast checks in
  both `Debug` and `ReleaseSafe`, so production code uses checked helpers such
  as `std.enums.fromInt` instead of unchecked casts.
* Formal proofs complement, rather than replace, host unit tests and full-stack
  QEMU integration tests documented in
  [`development.md`](../docs/development.md) and
  [`security.md`](../docs/security.md).

## Running proofs

See [Formal verification requirements][fv-reqs] for host CBMC 6.8.0 setup
instructions. Check the local CBMC toolchain and negative-control canary:

[fv-reqs]: ../docs/build.md#formal-verification-requirements

```bash
./scripts/build.sh verify-preflight
```

Run the default fast verification tier during day-to-day development (also
executed automatically by default builds and `./scripts/build.sh test`):

```bash
./scripts/build.sh verify-fast
```

Run the full verification suite across `Debug` and `ReleaseSafe` and generate
`zig-out/verify/VERIFY-REPORT.json` before opening a pull request or cutting a
release (`./scripts/build.sh verify` is an alias):

```bash
./scripts/build.sh verify-full
```

Iterate on a single proof entry from [`proofs.zon`](../build/proofs.zon) or a
single harness filter:

```bash
./scripts/build.sh verify-proof -Dproof=mmode-sv39x4 -- --filter map_page
```

Every proof file follows the repository coding and writing standards in
[`style-guide.md`](../docs/style-guide.md) and runs under both `Debug` and
`ReleaseSafe` build modes.
