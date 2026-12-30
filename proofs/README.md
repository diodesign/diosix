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
exported entry points and inline assembly. Reusable concurrency and paging
proof drivers live under [`models/`](models/mod.zig) (including the bounded
N-actor interleaving driver in [`interleave.zig`](models/interleave.zig) and
the Sv39x4 helper in [`sv39x4.zig`](models/sv39x4.zig)).

## Verification guarantees

Today, **30 of 42 features** (100 percent of all Zig-implemented production
features) carry mandatory bounded formal verification spanning M-mode, the
shared application binary interface (ABI), supervisor-mode (S-mode) emulation,
the freestanding guest bootloader, the user-mode `libdiosix` software
development kit (SDK), and the `diosix-ctl` management CLI. Each proof harness
validates one or more named `INV-<SUB>-<NNN>` invariants (210 unique invariant
tags across 41 subsystems) and requires every `ziguard.cover` reachability goal
to succeed so vacuous assumptions fail loudly.

Tier-1 (`verify-fast`) executes 79 fast proof suites (127 unique harnesses) in
`Debug` mode to gate default builds and unit tests. Tier-2 (`verify-full` /
`verify`) executes all **202 unique proof suites** across **83 proof files**
(**269 unique harnesses**) in both `Debug` and `ReleaseSafe` modes (**404 proof
runs**, **538 harness runs**, **912,672 properties verified**, and **2,296 /
2,296 cover goals hit** with **0 failures**) and emits
`zig-out/verify/VERIFY-REPORT.json`.

File-level accountability tracks all **897 tracked repository files** 1:1 in
`build/coverage/**/*.zon`: **176** proved (**174** bounded and **2** inductive,
or **38.2%** of **461** provable files), **285** deferred provable, **276**
unverifiable boundary files across 8 registered `BOUNDARY-*` categories, **87**
proof harnesses (**83** proof files, **3** shared models, and
`proofs/README.md`), and **73** test and support files. Across proved Zig
modules, proofs cover **727** of **1,435** public functions (**50.7%** total;
**61.2%** of **1,187** provable public functions), while **460** (**32.1%**)
remain deferred and **248** (**17.3%**) sit at unverifiable boundaries,
alongside **4** pure-type ABI proved files without public functions. The build
pipeline audits and classifies all **53** `ziguard.assume` calls (**43**
precondition, **5** bound, and **5** model).

See [Formal verification coverage](../docs/verification-coverage.md) for the
generated file, function, assumption, and boundary ledger,
[Formal verification roadmap](../docs/verification-roadmap.md) for the
four-stage roadmap and executive summaries of non-verifiable boundaries, and
[Feature and support matrix](../docs/support-matrix.md) for per-file links.

### Machine-mode hypervisor (10 / 11 features verified)

| Feature ID | Proof files | Suites (Fast) | Harnesses | Invariant prefixes | Scope |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `mmode-main-loop` | 1 | 2 (1) | 2 | `STS` | Periodic status formatting and build-mode guards |
| `mmode-fdt-discovery` | 2 | 4 (2) | 5 | `FDT`, `DTP` | Host flattened device tree (FDT) parsing and property edits |
| `mmode-cpu-traps` | 1 | 1 (1) | 3 | `TRP` | M-mode trap vector classification and dispatch bounds |
| `mmode-memory-isolation` | 8 | 19 (7) | 38 | `HAL`, `MEM`, `MMU`, `PMP` | Regions, buddy and slab allocators, Stage-2 Sv39x4 shields and lifecycle, physical memory protection encoding, guest copy |
| `mmode-pcore-scheduler` | 2 | 3 (0) | 7 | `SCH` | Red-black tree invariants and physical CPU quota budgets |
| `mmode-debug-console` | 1 | 1 (0) | 2 | `DBG` | Debug serial ring bounds and Release-mode silence |
| `mmode-rootvm-boot` | 2 | 4 (1) | 5 | `BOT`, `LDR` | Root virtual machine (VM) sizing policy and ELF segment validation |
| `mmode-guest-hierarchy` | 7 | 11 (6) | 26 | `CNT`, `DTB`, `FLV`, `QUE`, `QUO`, `VMD` | Hardware VM ID shootdowns, quotas, containment, failover, guest device tree filtering, queues |
| `mmode-sbi-dispatch` | 5 | 7 (4) | 16 | `GOV`, `MEM`, `MLD`, `MSN`, `SNP` | 2-hart and 3-hart child-memory revocation, charter quorum, mission ML-DSA-87 policies, snapshots |
| `mmode-device-passthrough` | 2 | 3 (1) | 3 | `PAS`, `PLC` | Fail-closed input-output memory management unit mutual exclusion and interrupt controller FDT parsing |

`mmode-asm-entry` is the only unverified M-mode feature, while the trap-entry
assembly file [`xint.s`][asm-xint] inside `mmode-cpu-traps` and small inline
hardware-register assembly wrappers in [`native.zig`][hal-native] and
`hypervisor/hardware/native/cpu/riscv64/csr/*.zig` are also raw assembly
targeted in Stage 3 of the
[Formal verification roadmap](../docs/verification-roadmap.md).

[asm-xint]: ../hypervisor/hardware/native/cpu/riscv64/xint.s
[hal-native]: ../hypervisor/core/hal/native.zig

### Shared ABI, S-mode emulation, bootloader, and SDK (7 / 7 features verified)

| Feature ID | Proof files | Suites (Fast) | Harnesses | Invariant prefixes | Scope |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `interface-abi-contracts` | 3 | 3 (3) | 7 | `ABI`, `QUO` | Supervisor binary interface (SBI) packing, containment, quota math |
| `smode-mmio-trap-emulate` | 1 | 1 (1) | 3 | `EMU` | Stage-2 memory-mapped device load and store trap decoder bounds |
| `smode-emulation-bridge` | 2 | 4 (1) | 6 | `EMU` | Emulated RV32 control and status registers (CSRs) and atomic reservations |
| `smode-rv32-dynarec` | 2 | 4 (3) | 6 | `EMU` | RV32/RVC decoders, sign extension, and Sv32 software page-table walk |
| `smode-virtual-mmio-bus` | 4 | 8 (3) | 9 | `DEV` | Virtual bus routing, 16550A serial console, VirtIO-blk, VirtIO-net, VirtIO-vsock |
| `guest-shim-firmware` | 6 | 14 (9) | 17 | `SHIM` | Format detection, ELF64, FDT, integrity, initrd, PE32+ EFI, filesystems |
| `libdiosix-userland-sdk` | 2 | 3 (3) | 4 | `LIB` | Zig SDK ABI parity and C99 handle and ioctl wrapper safety |

### User-mode management CLI (13 / 13 features verified)

| Feature ID | Proof files | Suites (Fast) | Harnesses | Invariant prefixes | Scope |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `cli-core-dispatch` | 2 | 12 (2) | 12 | `CTL` | CLI parsing, context ID validation, and JSON and text output escaping |
| `cli-host-install` | 2 | 8 (2) | 8 | `HST` | Post-quantum cryptography posture auditing and GPT disk installer |
| `cli-vm-lifecycle` | 2 | 6 (3) | 6 | `VML` | VM launch policy, PE/shim offset checks, and child device tree patching |
| `cli-net-ssh` | 2 | 5 (3) | 5 | `NET` | Network isolation rules, firewall policy, and `SO_PEERCRED` peer checks |
| `cli-storage-images-snapshots` | 2 | 6 (1) | 6 | `STG` | Virtual disk geometry and authenticated snapshot header validation |
| `cli-governance-auth-charter` | 3 | 10 (0) | 10 | `GOV` | Charter parsing, amendment rules, and passkey, hardware token, and FIDO2 policies |
| `cli-pkg-proxy` | 3 | 6 (0) | 6 | `PKG` | Monotonic Alpine package attenuation, install bounds, and repository parsing |
| `cli-message-board` | 2 | 6 (2) | 6 | `BRD` | Anti-collusion visibility filtering, compaction, rate limits, sanitization |
| `cli-autonomous-agent` | 4 | 18 (9) | 18 | `BRK` | Lifecycle broker target validation, policy, limits, and operation rules |
| `cli-multihost-swarm` | 3 | 8 (3) | 8 | `SWM` | Quorum fencing, peer enrollment freshness, and appliance spec validation |
| `cli-tripwire-ids` | 3 | 7 (2) | 7 | `TWR` | Andon cord rate limits, security event exporter network filters, decoy and flow policies |
| `cli-dns-guard` | 3 | 14 (6) | 14 | `DNS` | Upstream IP filters, domain allowlists, packet decoding, secret-exfiltration checks |
| `cli-personal-desktop` | 1 | 4 (0) | 4 | `PRS` | Personal desktop profile parsing and exclusive passthrough validation |

Every suite's exact unwind bound, memory budget, `min_properties` regression
floor, and expected harness list is declared in
[`proofs.zon`](../build/proofs.zon).

## Comprehensive proof rubric

Every formal proof in Diosix follows a five-point rubric enforced during
`./scripts/build.sh test`, `./scripts/build.sh features`, and
`./scripts/build.sh verify-full`:

| Rubric criterion | Required standard |
| :--- | :--- |
| Totality and input bounds | Feed full symbolic input domains through `ziguard.any`, `ziguard.anyRange`, or `ziguard.anySlice` and verify zero integer overflow, out-of-bounds memory access, or runtime panics. |
| Fail-closed `INV-*` invariants | Guard every security property with a named `INV-<SUB>-<NNN>:` `ziguard.assert` message and pair it with non-vacuous `ziguard.cover` reachability goals. |
| State invariants and inductive steps | Prove base and inductive preservation for stateful invariants where feasible, and classify each proved file honestly as `.proved_bounded` or `.proved_inductive`. |
| Classified `ASSUME` tags | Precede every `ziguard.assume` call across `proofs/` and `.proof` models with a dedicated `// ASSUME(precondition):`, `// ASSUME(bound):`, or `// ASSUME(model):` comment, enforced unconditionally by the abstract syntax tree (AST) scanner. |
| Live production wiring and function coverage | Register every tracked file in `build/coverage/**/*.zon` with static proof-to-production reachability, live production-wiring checks that block dead kernels, and 100 percent public-function accounting. |

## Trusted computing base and assumptions

Formal verification strengthens confidence in targeted modules, but every proof
relies on a specific trusted computing base (TCB) and modeling scope:

* Proofs compile Zig source through the stock C backend (`-ofmt=c`) into
  `goto-cc` and CBMC using `Debug` and `ReleaseSafe` modes so runtime safety
  checks remain active, and all target layouts must match the 64-bit
  little-endian host ABI.
* M-mode hardware proofs select the compile-time `.proof` backend in
  [`hal.zig`](../hypervisor/core/hal.zig) (havocking capabilities and unwritten
  CSRs while checking interrupt nesting and sequence order) and the bounded
  `SparseFrame` and byte-window arena in
  [`window.zig`](../hypervisor/core/physmem/window.zig) and
  [`bytes.zig`](../hypervisor/core/physmem/window/proof/bytes.zig) (verifying
  table allocations, byte spans, alignment, and use-after-free absence).
  Compile-time guards prevent proof or mock code from linking into `vmdiosix`.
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
  both `Debug` and `ReleaseSafe`, so an AST scanner enforces checked helpers
  such as `std.enums.fromInt` across verified production files and bans
  unallowlisted `@fromBackingInt`, `@errorCast`, `builtin.mode`, and
  `builtin.cpu` branches.
* The report validator enforces per-suite `min_properties` regression floors
  and 100 percent `ziguard.cover` reachability across both build modes.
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
