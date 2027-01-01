# Develop Diosix

Contributions to Diosix are welcome. Following the guidelines below keeps the
hypervisor, userland tools, and documentation reliable and straightforward to
review.

---

## Memory ownership and allocation

The hypervisor and userland tools manage memory explicitly to prevent leaks,
silent buffer truncations, and runtime crashes. During early machine-mode
(M-mode) boot before a heap allocator is initialized, boot code uses static
pre-allocated structures. Once an allocator is ready—whether the per-core heap
in M-mode or dynamic allocators in user-mode (U-mode) tools—allocate and resize
buffers dynamically rather than guessing fixed stack sizes.

Callers own any heap memory returned by functions that accept an allocator.
Free allocations with the same allocator using `defer` and `errdefer`, and make
sure no pointer or slice is read after being freed or invalidated by a resize.

---

## Testing and verification

Diosix relies on three layers of automated verification: fast host-native unit
tests, bounded formal verification proofs, and full-stack QEMU integration
tests.

### Unit testing

Place unit tests inside the same `.zig` file as the code they exercise so
public declarations go through compile-time semantic checks alongside their
behavioral assertions. Unit tests compile and run natively on your build
machine without starting an emulator, run the fast formal verification tier,
and also verify the feature graph, proof registry, Markdown links and section
anchors, the generated support matrix, and the verification coverage report:

```bash
./scripts/build.sh test --summary all
```

Whenever you add, split, or remove source files or documentation headings,
update the matching feature node in the `build/features/*.zon` shards (listed
under `feature_files` in `build/features.zon`) and the coverage entry in
`build/coverage/**/*.zon`, then verify the feature graph and regenerate both
`docs/support-matrix.md` and `docs/verification-coverage.md`:

```bash
./scripts/build.sh features
```

### Formal verification

Diosix uses pinned `ziguard` (`v26.2.0`) and the C bounded model checker (CBMC)
6.8.0 or later to prove invariants directly over production Zig modules (see
[Formal verification requirements](build.md#formal-verification-requirements)
for host toolchain setup). Today, 30 of 42 features (100 percent of all
Zig-implemented production features) are verified across 178 proof files, 366
unique proof suites (732 `Debug` + `ReleaseSafe` runs), and 451 unique
harnesses (902 runs), checking 1,627,934 properties and 4,048 / 4,048 cover
goals with 0 failures. Stage-2 Zig Priority-0 machine-mode hypervisor
verification is 100 percent complete (128 of 137 provable M-mode files proved,
or 93.4 percent, with only the 9 Stage-3 non-Zig assembly, inline control and
status register, and linker files deferred, alongside 9 of 9 shared application
binary interface (ABI) files).
Declarative proof definitions live in `build/proofs.zon`, proof harnesses live
under `proofs/`, and the build pipeline enforces mandatory fail-closed checks:

```bash
# Run toolchain version checks and the negative-control canary
./scripts/build.sh verify-preflight

# Run Tier-1 cached proofs in Debug mode (also gates default install and test)
./scripts/build.sh verify-fast

# Run all Tier-1 and Tier-2 proofs in Debug and ReleaseSafe and emit
# zig-out/verify/VERIFY-REPORT.json (shorthand: ./scripts/build.sh verify)
./scripts/build.sh verify-full

# Iterate interactively on one proof ID or a single harness filter
./scripts/build.sh verify-proof -Dproof=mmode-pmp -- --filter shield
```

Every proof harness follows the five-point
[Comprehensive proof rubric](../proofs/README.md#comprehensive-proof-rubric)
and the
[Adversarial and mutation-resistant proof standard][adv-proofs]:
full symbolic input domains with zero overflow or panics, named
`INV-<SUB>-<NNN>: <description>` `ziguard.assert` checks paired with reachable
`ziguard.cover` goals, base and inductive state preservation tagged honestly
as `.proved_bounded` or `.proved_inductive`, structured
`// ASSUME(precondition|bound|model): ...` comments before every
`ziguard.assume` call across proofs and `.proof` models, and 1:1 file and
public-function registration in `build/coverage/**/*.zon`.

[adv-proofs]: ../proofs/README.md#adversarial-and-mutation-resistant-proof-standard

All new and updated proofs must also satisfy the adversarial review gates:

* Ban code-mirroring tautologies and self-oracles; assert
  implementation-independent end-to-end security and state invariants rather
  than restating a helper's `if`/`else` branches.
* Ban hardcoded single-scenario concrete test cases inside CBMC harnesses for
  untrusted parsers or stateful controllers; require unconstrained symbolic
  inputs and CBMC-chosen multi-step operation sequences
  (`for (0..N) { const op = ziguard.any(Op); ... }`).
* Require non-aliasing, argument-checking, failure-injecting `Mock*Ops` and
  hardware abstraction layer (HAL) proof models that verify exact forwarded
  arguments, lock ordering, reference-count balance, zeroization, and error
  rollback.
* Apply the Mutation Test Question during every code review: if an adversary
  or coding mistake deletes a security check, weakens `<` to `<=`, ignores an
  argument, or skips rollback in production, does CBMC actually produce a
  counterexample?

During `./scripts/build.sh test` and `./scripts/build.sh features`, an abstract
syntax tree (AST) scanner enforces those assumption comments alongside
non-vacuity and anti-bypass rules across both proof files (blocking
`@setRuntimeSafety`, `__CPROVER_*`, `ziguard` aliases, `cover(true)`,
`assume(false)`, and `assume` calls after `cover`) and verified production Zig
files (blocking unallowlisted `@enumFromInt`/`@fromBackingInt`, narrowing
`@errorCast`, `builtin.mode`, and `builtin.cpu` branches). The verifier also
checks 1:1 parity across `proofs/`, `build/proofs.zon`,
`build/features/*.zon`, and `build/coverage/**/*.zon`, validates static
proof-to-production reachability and live production wiring so dead kernels
cannot pass, regenerates `docs/support-matrix.md` and
`docs/verification-coverage.md`, and enforces per-suite `min_properties`
regression floors. See [Formal verification coverage](verification-coverage.md)
for the live ledger of all 1,032 tracked files (261 of 482 provable files
proved, 1,366 of 2,105 provable public functions covered, and 60 classified
assumptions), [`README.md`](../proofs/README.md) for the full catalog of proven
invariants, [Diosix glossary and concept index](glossary.md) for verification
definitions, and [Formal verification roadmap](verification-roadmap.md) for
Stages 2 through 4 and executive summaries of non-verifiable boundaries.

### Memory-bounded verification on 16 GiB hosts

On 16 GiB build machines, wrap heavy verification commands in `flock` and a
systemd user memory scope so CBMC and Zig stay inside a hard OS cgroup memory
cap and avoid parallel `-j2` or higher solver spikes. Always run
`./scripts/build.sh` rather than raw `zig build`, keep Zig caches off
RAM-backed `tmpfs` `/tmp` mounts, and remove temporary solver directories
inside the same `flock` shell invocation so serialized jobs never race on
`/tmp/ziguard-run-*`:

```bash
flock /tmp/diosix-heavy.lock bash -c '
  systemd-run --user --scope \
    -p MemoryHigh=3G -p MemoryMax=4G -p MemorySwapMax=1G -- \
    ./scripts/build.sh verify-full --maxrss 3G -j1
  rc=$?
  rm -rf /tmp/ziguard-run-* /tmp/goto-cc-*
  exit "$rc"
'
```

### Integration testing

Multi-component integration tests live in dedicated `tests/` directories
alongside the live QEMU integration harness. When changing the supervisor
binary interface (SBI) hypercall ABI, the Linux
kernel driver, manifest pruning, or CLI workflows, run the continuous
integration (CI) and extended QEMU suites after building:

```bash
./scripts/build.sh
./scripts/build.sh sdk

# Core CI integration and security verification suites
python3 -B scripts/run_swarm.py --self-test
python3 -B scripts/test_manifest_integration.py
python3 -B scripts/test_pqc.py
python3 -B scripts/test_tripwires.py
python3 -B scripts/test_tripwires_wave2.py
python3 -B scripts/test_tripwires_wave3.py

# Swarm appliance compiler, end-to-end appliance, and passthrough suites
python3 -B scripts/test_swarm_compiler.py
python3 -B scripts/test_swarm_appliances.py
python3 -B scripts/test_personal_passthrough.py

# Demo, local LLM, live SIM/CRSI evolution, stress, HIL, and benchmarks
python3 -B scripts/test_cto_demos.py --demo all
python3 -B scripts/test_local_llm.py
python3 -B scripts/test_live_llm_app.py --self-test
python3 -B scripts/test_sim_crsi.py
python3 -B scripts/test_stress_gauntlet.py --stress all
python3 -B scripts/hil/runner.py --self-test
python3 -B scripts/bench_hypervisor.py
```

`scripts/test_pqc.py` verifies post-quantum cryptography (PQC) posture end to
end, `scripts/test_tripwires*.py` exercises honeytoken, Andon cord, watchdog,
and intrusion detection defenses across three test waves,
`scripts/test_swarm_compiler.py` and `scripts/test_swarm_appliances.py` validate
the declarative swarm packager and built-in appliance bundles,
`scripts/test_sim_crsi.py` exercises live self-improvement and constrained
recursive self-improvement (CRSI) evolution loops, and
`scripts/bench_hypervisor.py` runs an offline microbenchmark suite covering
boot traps, ELF launch latency, page-table overhead, and virtual switch
throughput.

### Live media builds and testing

To build and boot the standalone hybrid GPT live disk image:

```bash
# Build zig-out/diosix-live-riscv64.img or package a standalone release archive
./scripts/build.sh live-image
./scripts/build.sh release

# Boot QEMU with the live disk image attached as primary storage
./scripts/build.sh run-live
```

Make sure unit tests, formal proofs (`./scripts/build.sh verify-full`), and
integration tests pass before opening a pull request.

### Debugging in QEMU

The M-mode hypervisor does not embed a GNU debugger (GDB) stub; debug it
through QEMU's built-in GDB server instead. The server stays off by default
(`-Dqemu-gdb-port=0`), and passing `-Dqemu-gdb-port=1234` binds it to
`127.0.0.1:1234` only. The `--debug` wrapper flag passes `-Doptimize=Debug` to
Zig and nothing else, so add the port explicitly when you want to attach:

```bash
./scripts/build.sh run --debug -Dqemu-gdb-port=1234
gdb zig-out/guest-riscv64/bin/vmdiosix -ex "target remote 127.0.0.1:1234"
```

See [Remote debugging with GDB](build.md#remote-debugging-with-gdb) for more
examples and common GDB commands.

---

## Coding style and pre-commit review

All code and documentation changes follow the
[Diosix style guide](style-guide.md):

* Keep source files at 500 lines or fewer, decomposing larger modules into
  cohesive subdirectories without dropping features or tests.
* Wrap code, comments, and documentation prose at 80 characters or fewer.
* Use concise snake-case filenames without redundant prefixes, PascalCase for
  types, and camelCase for functions.
* Parse commands, flags, and configuration keys into enums and dispatch with
  `switch` instead of chained string comparisons.
* Keep repository paths, hardware sizing defaults, and runtime policy in
  declarative configuration files rather than hardcoding paths or magic numbers
  in source logic.
* Format Zig code with `zig fmt` and update documentation in `docs/` whenever
  behavior, flags, or interfaces change.

---

## Developing with AI agents

If you use an AI coding agent to write, review, or document Diosix code,
install the project skills from the
[diosix-agent-skills](https://github.com/diodesign/diosix-agent-skills)
repository so drafts match project conventions on the first pass:

```sh
git clone https://github.com/diodesign/diosix-agent-skills.git
```

* The `developing-diosix` skill covers Zig 0.17 idioms, memory ownership,
  symmetric multiprocessing (SMP) concurrency rules, and RISC-V M-mode
  constraints.
* The `reviewing-diosix` skill provides a pre-commit and pre-merge audit
  covering security boundaries, pointer lifetimes, dead-code removal, and line
  and file limits.
* The `documenting-diosix` skill keeps `docs/` and `README.md` synchronized
  with the codebase and aligned with the [style guide](style-guide.md).

Agents still make mistakes, so you remain responsible for every change you
submit. Review generated code and prose carefully, run the test suite, and keep
personal agent configuration outside version control. Every contribution is
evaluated on the clarity, safety, and accuracy of the resulting code and
documentation.

---

## Compatibility and internal refactoring

Maintainers separate external contracts that users rely on from internal
plumbing that ships together in this repository:

* External contracts—including the SBI hypercall ABI, kernel driver structures,
  documented CLI commands and JSON schemas, and runtime configuration
  files—preserve backwards compatibility across minor releases.
* Co-versioned internal paths where both producer and consumer ship in this
  repository are updated atomically in the same commit rather than accumulating
  multi-path fallback probes.
* Persistent disk layout changes on the data volume are migrated once at boot
  or installation time rather than scattering legacy checks across tools.

---

## Versioning and branching model

### Calendar versioning

Diosix uses calendar versioning (CalVer) in year-and-minor format, with an
optional patch number (such as 26.1, 26.2, or 26.2.1):

* Odd minor numbers (26.1, 26.3) mark beta development series leading up to the
  next stable release.
* Even minor numbers (26.2, 26.4) mark stable releases.
* Optional patch numbers (26.2.1) carry security or bug fixes on a released
  series.

### Branching workflow

Development uses two long-lived branches—`devel` for ongoing integration and
`stable` for tagged releases—alongside dedicated topic and flavor branches (for
example, `gui` preserves the legacy native desktop compositor and VirtIO-GPU
emulation stack) plus short-lived task branches:

1. Branch off `devel` for your feature or fix.
2. Implement your change, add or update tests, and run
   `./scripts/build.sh test --summary all`.
3. Open a pull request against `devel` for review and continuous integration.
4. When `devel` stabilizes for a release cycle, maintainers merge `devel` into
   `stable` and tag the release.
5. Delete the merged topic branch locally and on the remote.
