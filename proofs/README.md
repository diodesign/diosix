# Formal verification

Diosix uses `ziguard` and the C bounded model checker (CBMC) to prove safety
and security invariants over production Zig modules. Unlike unit tests that
check hand-picked examples, each proof harness feeds symbolic inputs into the
real implementation and verifies that every reachable execution satisfies its
assertions without panics, buffer overruns, or integer overflows.

Proof harnesses live under `proofs/`, organized by Zig module root so each
directory maps cleanly onto a single dependency set and avoids invalidating
guest image builds when proof files change. Pure hypervisor modules are
exposed through the verification facade in
[`verify.zig`](../hypervisor/verify.zig), which stays free of exported entry
points and inline assembly.

## Verification guarantees

Each proof harness validates one or more named invariants and requires every
`ziguard.cover` reachability goal to succeed so vacuous assumptions fail
loudly. Fast tier suites verify in seconds per file on developer machines and
pull requests, while full tier suites cover deeper symbolic slice and loader
harnesses.

| Proof file | Production modules | Invariant IDs | Tier |
| :--- | :--- | :--- | :--- |
| [`governance.zig`](interface/governance.zig) | [`governance.zig`](../hypervisor/interface/sbi/governance.zig) | `INV-ABI-001` | Fast |
| [`containment.zig`](interface/containment.zig) | [`containment.zig`](../hypervisor/interface/sbi/containment.zig), [`riscv.zig`](../hypervisor/interface/riscv.zig) | `INV-ABI-002` | Fast |
| [`quota.zig`](interface/quota.zig) | [`sbi.zig`](../hypervisor/interface/sbi.zig) | `INV-QUO-001` | Fast |
| [`regions.zig`](hypervisor/core/physmem/regions.zig) | [`regions.zig`](../hypervisor/core/physmem/regions.zig) | `INV-MEM-001` | Fast |
| [`sv39x4.zig`](hypervisor/hardware/native/cpu/riscv64/sv39x4.zig) | [`sv39x4.zig`](../hypervisor/hardware/native/cpu/riscv64/sv39x4.zig) | `INV-MMU-001` | Fast |
| [`rv32.zig`](emulation/engine/decoders/rv32.zig) | [`rv32.zig`](../hypervisor/hardware/emulation/engine/decoders/rv32.zig), [`rv32c.zig`](../hypervisor/hardware/emulation/engine/decoders/rv32c.zig) | `INV-EMU-001` | Fast (`decompress_rvc`, `sign_extend`), Full (`decode_rv32`) |
| [`loader.zig`](guest-shim/loader.zig) | [`loader.zig`](../tools/guest-shim/src/loader.zig) | `INV-SHIM-001` | Fast (`detect`), Full (`header`, `elf64_segments`) |
| [`fdt.zig`](guest-shim/fdt.zig) | [`fdt.zig`](../tools/guest-shim/src/fdt.zig) | `INV-SHIM-002` | Fast |
| [`policy.zig`](diosix-ctl/dns/policy.zig) | [`policy.zig`](../tools/diosix-ctl/src/dns/policy.zig), [`upstream.zig`](../tools/diosix-ctl/src/dns/policy/upstream.zig) | `INV-DNS-001`, `INV-DNS-002` | Fast (`is_safe_upstream_ip`), Full (`domain_*`) |
| [`target.zig`](diosix-ctl/agent/broker/target.zig) | [`target.zig`](../tools/diosix-ctl/src/agent/broker/target.zig), [`inspect.zig`](../tools/diosix-ctl/src/agent/broker/inspect.zig) | `INV-BRK-001` | Full |

Summary of proven invariants:

| Invariant | Proven property |
| :--- | :--- |
| `INV-ABI-001` | Supervisor binary interface (SBI) charter ratification packing round-trips all valid arguments and rejects non-zero reserved bits or unknown opcodes. |
| `INV-ABI-002` | Containment mode decoding fails closed to jail on every unknown byte, and RISC-V trap cause decoding maps every machine word without panicking. |
| `INV-QUO-001` | Shared physical CPU (pCPU) delegation math never overflows, obeys the 90 percent cap monotonically, and conserves retained plus delegable shares. |
| `INV-MEM-001` | Physical region end addresses saturate without wrapping, and region overlap is symmetric, false for zero-size regions, and matches exact interval intersection. |
| `INV-MMU-001` | Stage-2 page table entry conversions round-trip 56-bit page-aligned host physical addresses (HPAs), index extraction stays in table bounds, and address translation register fields never overlap. |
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
* Atomic operations execute under sequential consistency without multi-hart
  interleavings or weak memory reordering, so symmetric multiprocessing (SMP)
  race freedom requires separate concurrency analysis or protocol models.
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

Run the default fast verification tier during day-to-day development:

```bash
./scripts/build.sh verify-fast
```

Run the full verification suite, including deeper symbolic slice and ELF loader
proofs, before opening a pull request or cutting a release:

```bash
./scripts/build.sh verify-full
```

You can also run `./scripts/build.sh verify` as a shorthand for the full
verification suite (`verify-full`). Every proof file follows the repository
coding and writing standards in [`style-guide.md`](../docs/style-guide.md) and
runs under both `Debug` and `ReleaseSafe` build modes.
