# Build system, porting, and debugging

The Diosix build pipeline pairs the Zig build system with a cached Buildroot
workspace to compile the machine-mode (M-mode) hypervisor, the `libdiosix`
userland library, `diosix-ctl`, the guest bootloader shim, and the embedded
Linux root virtual machine (VM) from source.

This reference covers host dependencies, build-time configuration files,
incremental caching, physical board deployment, and debugging with the GNU
debugger (GDB) through QEMU.

---

## Build process and dependencies

### Host build machine dependencies

To build Diosix on a Linux build machine, install Zig 0.17.0 or later, the C
bounded model checker (CBMC) 6.8.0 or later with `goto-cc` (for mandatory
`ziguard` formal verification), Git 2.54 or later, QEMU 10.0 or later (for
emulated runs), and standard Buildroot host packages.

On Debian or Ubuntu (such as Ubuntu 26.04 LTS):

```bash
sudo apt update
sudo apt install -y \
    bc bison build-essential cpio dosfstools e2fsprogs fakeroot fdisk \
    file findutils flex gawk git libelf-dev libssl-dev llvm mtools \
    openssh-client procps python3 python3-cryptography python3-pexpect \
    qemu-system-riscv rsync u-boot-tools unzip util-linux wget xz-utils
```

Ubuntu 26.04 LTS `apt` ships CBMC 6.6.0, which is below `ziguard`'s `6.8.0`
minimum. Build pinned CBMC 6.8.0 from source using the recipe in
[`ubuntu-26.04.Dockerfile`](../dockerfiles/ubuntu-26.04.Dockerfile) (see
[Formal verification requirements](#formal-verification-requirements)) or run
inside the provided Docker builder containers.

On Fedora (such as Fedora 44):

```bash
sudo dnf group install -y development-tools
sudo dnf install -y \
    bc bison cbmc cpio dosfstools e2fsprogs elfutils-libelf-devel fakeroot \
    file findutils flex gawk gcc-c++ git llvm mtools openssh-clients \
    openssl-devel perl-English perl-ExtUtils-MakeMaker perl-FindBin \
    perl-IPC-Cmd perl-Thread-Queue perl-open procps-ng python3 \
    python3-cryptography python3-passlib python3-pexpect \
    qemu-system-riscv rsync uboot-tools unzip util-linux wget which xz
```

`cbmc` provides CBMC 6.8.0 or later and `goto-cc` required by mandatory formal
verification, `fakeroot` builds root-owned ext4 staging images without host
root privileges, `llvm` provides `llvm-objdump` for machine-mode stack-frame
audits, and `python3-cryptography` powers end-to-end post-quantum cryptography
(PQC) tests.

### Containerized builds with Docker

If you want a self-contained build environment without installing packages on
your build machine, use the digest-pinned (`@sha256:`) Dockerfiles in
`dockerfiles/`, which verify the Zig 0.17.0 toolchain with SHA-256, ship CBMC
6.8.0 or later, pre-fetch pinned `ziguard` (`v26.2.0`) into `/opt/zig-pkgs`,
and build as non-root `USER builder`:

```bash
# Build the Ubuntu 26.04 LTS or Fedora 44 container image
docker build -f dockerfiles/ubuntu-26.04.Dockerfile -t diosix-ubuntu .
docker build -f dockerfiles/fedora-44.Dockerfile -t diosix-fedora .

# Compile the hypervisor and root VM (Zig resolves packages offline from
# /opt/zig-pkgs; initial Buildroot Linux and Alpine fetches need network access)
docker run -it --rm diosix-ubuntu ./scripts/build.sh --system /opt/zig-pkgs

# Run unit tests and full formal verification offline inside the container
docker run -it --rm --network none diosix-ubuntu \
    ./scripts/build.sh test --summary all --system /opt/zig-pkgs
docker run -it --rm --network none diosix-ubuntu \
    ./scripts/build.sh verify-full --summary all --system /opt/zig-pkgs
```

### Reproducible metadata and userland hardening

`./scripts/build.sh` scrubs local usernames and hostnames from build metadata
by default (set `DIOSIX_INCLUDE_BUILD_HOST=1` to opt in) and honors
`SOURCE_DATE_EPOCH` (falling back to the Git commit timestamp) for
deterministic build timestamps. Cross-compiled userland binaries (`diosix-ctl`
and `libdiosix`) compile with position-independent executables (PIE), full
relocation read-only (Full RELRO), non-executable stacks, and stack protectors,
while release workflows generate `SHA384SUMS`, `SHA256SUMS`, and Supply-chain
Levels for Software Artifacts (SLSA) provenance attestations. Note that apt/dnf
OS package layers inside Dockerfiles remain governed by upstream distribution
repositories unless mirrored privately.

### Build wrapper targets

Run builds through `./scripts/build.sh` so Git commit metadata, calendar
versioning (CalVer) numbers, and hardware sizing defaults are passed cleanly to
Zig:

| Command | Description |
| :--- | :--- |
| `./scripts/build.sh` | Compiles `libdiosix`, userland tools, the guest shim, the unified Alpine `diosix-node.elf` image, and the M-mode hypervisor binary gated on `verify-fast` (pass `-Dedition` set to `core`, `swarm`, or `personal` to pick an edition, or `-Dextra-guests=true` for optional `linux-cli.elf`). |
| `./scripts/build.sh sdk` | Cross-compiles `libdiosix.a`, `libdiosix.so`, `diosix.h`, and `diosix.pc` into `zig-out/sdk-riscv64/`. |
| `./scripts/build.sh test --summary all` | Runs all host-native unit test suites, runs Tier-1 `verify-fast` proofs, and verifies the feature graph, coverage ledger, proof registry, Markdown links, support matrix, and `docs/verification-coverage.md`. |
| `./scripts/build.sh verify-preflight` | Verifies CBMC (`>= 6.8.0`) and `goto-cc` versions and executes the three-harness negative-control canary. |
| `./scripts/build.sh verify-fast` | Runs cached Tier-1 formal verification proofs in `Debug` mode (automatically gates default install and `test`). |
| `./scripts/build.sh verify-full` | Runs all Tier-1 and Tier-2 formal proofs in both `Debug` and `ReleaseSafe` modes and writes `zig-out/verify/VERIFY-REPORT.json` (`./scripts/build.sh verify` is an alias). |
| `./scripts/build.sh verify-proof -Dproof=<id>` | Runs a single proof entry from `build/proofs.zon` interactively (append `-- --filter <fn>` to run one harness). |
| `./scripts/build.sh features` | Verifies the feature graph, coverage ledger, proof registry, and Markdown links and regenerates `docs/support-matrix.md` and `docs/verification-coverage.md`. |
| `./scripts/build.sh test-integration` | Builds the system and runs the live 4-hart QEMU integration suite. |
| `./scripts/build.sh guest-cli` | Compiles the optional `linux-cli.elf` Buildroot CLI guest image on demand. |
| `./scripts/build.sh run` | Builds and boots Diosix headless (`zig-out/serial.log`), waits for SSH on `2222`, and attaches automatically. |
| `./scripts/build.sh run-personal` | Builds and boots **Diosix Personal** headless with storage volume, `zig-out/serial.log`, and SSH auto-attach on `2222`. |
| `./scripts/build.sh run-cli` | Builds, launches `diosix-node.elf` (via `default.elf`) as `cli-guest`, logs M-mode serial to `zig-out/serial.log`, connects to the root VM over `127.0.0.1` SSH, and attaches via `dsx console cli-guest`. |
| `./scripts/build.sh run-swarm` | Builds and boots a 2-host simulated swarm cluster in QEMU via `scripts/run_swarm.py --hosts 2`. |
| `./scripts/build.sh run-tpm` | Builds and boots Diosix headless with an emulated trusted platform module (TPM) 2.0 (`/dev/tpmrm0` for `TPM2_GetRandom` and Owner-SRK `DSXTPM1` key sealing; M-mode PCR measured boot and `TPM2_Quote` attestation are not yet implemented), `zig-out/serial.log`, and SSH auto-attach. |
| `./scripts/build.sh live-image` | Builds the 640 MiB hybrid GPT live disk image, flat M-mode binary, U-Boot image source, and SSH-first `zig-out/run-qemu.sh`. |
| `./scripts/build.sh run-live` | Builds and boots the hybrid GPT live image headless (`zig-out/serial.log`) and attaches via SSH on `127.0.0.1:2222`. |
| `./scripts/build.sh release` | Packages edition and `libdiosix` software development kit (SDK) release tarballs (`diosix-26.1-<edition>-riscv64.tar.xz` and `libdiosix-26.1-riscv64.tar.xz`) with `SHA384SUMS` and `SHA256SUMS`. |
| `./scripts/build.sh host-ctl` | Builds the host-native `zig-out/bin/diosix-ctl` binary used to sign and validate swarm appliance bundles. |
| `./scripts/build.sh swarm-image -Dswarm=swarms/<name>` | Packages a declarative `swarms/<name>/` directory into a bootable hybrid GPT image (`zig-out/<name>-riscv64.img`) and `zig-out/run-<name>.sh` without rebuilding Buildroot. |
| `./scripts/build.sh --debug` | Passes `-Doptimize=Debug` to Zig and nothing else; QEMU's GDB server stays off unless you also pass `-Dqemu-gdb-port=1234`. |
| `./scripts/build.sh -h` | Lists all build targets and build-time `-D` options. |

### Build-time configuration options

Pass Zig build flags directly to `./scripts/build.sh`:

```bash
# Build Diosix Core (headless non-swarm) or Personal (management + desktop)
./scripts/build.sh -Dedition=core
./scripts/build.sh -Dedition=personal

# Test physical memory protection (PMP) fallback (disable H-extension)
./scripts/build.sh run -Dpmp=true

# Target CPUs or emulators without Sstc or Smstateen extensions
./scripts/build.sh run -Dlegacy-cpu=true

# Override DRAM base address (for example Allwinner D1 / ClockworkPi R-01)
./scripts/build.sh -Dram-base=0x40200000 -Dpmp=true -Dlegacy-cpu=true

# Build with ReleaseSafe optimizations (emits zero serial bytes)
./scripts/build.sh -Doptimize=ReleaseSafe

# Tune Debug M-mode periodic status interval in seconds (default 300)
./scripts/build.sh -Dstatus-interval-sec=300

# Change QEMU symmetric multiprocessing (SMP) core count and host RAM
./scripts/build.sh run -Dsmp=8 -Dmem=4G
```

All active Zig `-D` build options (in addition to the eight
`boot/hypervisor.conf` sizing options listed below):

| Option | Default | Description |
| :--- | :--- | :--- |
| `-Dedition=<core\|swarm\|personal>` | `swarm` | Selects the edition overlay (`run-personal` defaults to `personal`). |
| `-Doptimize=<mode>` | `Debug` | Zig optimization mode (`Debug`, `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall`); Release builds emit zero serial bytes. |
| `-Dpmp=<bool>` | `false` | Disables the RISC-V H-extension and runs fail-closed per-guest PMP fallback allowlists. |
| `-Dlegacy-cpu=<bool>` | `false` | Disables `Sstc` and `Smstateen` CPU extensions for older RISC-V silicon or emulators. |
| `-Dram-base=<hex>` | `0x80000000` | Physical DRAM load base address injected into the linker script. |
| `-Dsmp=<n>` | `4` | Number of QEMU SMP virtual cores. |
| `-Dmem=<size>` | `2G` | QEMU host RAM allocation (for example `2G` or `4G`). |
| `-Dqemu-cpu=<model>` | Auto | Overrides the QEMU `-cpu` string (defaults to `rv64,h=...,smstateen=...,sstc=...,v=true`). |
| `-Dqemu-extra="<args>"` | Unset | Space-separated extra arguments forwarded to QEMU across all QEMU run targets. |
| `-Dqemu-ssh-port=<port>` | `2222` | Host loopback TCP port (`127.0.0.1`) forwarded to root-VM SSH port `22`. |
| `-Dqemu-gdb-port=<port>` | `0` | Host loopback TCP port (`127.0.0.1`) for QEMU's GDB server (`0` disables; `--debug` does not change it). |
| `-Dtpm=<bool>` | `false` | Starts `scripts/setup_swtpm.sh` and attaches an emulated TPM 2.0 device to QEMU. |
| `-Dusb-key=<spec>` | Unset | Passes a host USB security key (`vid:pid`, `/dev/hidraw*`, or host device) into QEMU. |
| `-Dextra-guests=<bool>` | `false` | Also builds the optional `linux-cli.elf` guest image during default builds. |
| `-Dguest-arch=<arch>` | `riscv64` | Guest Buildroot target architecture (`riscv64` or `riscv32`). |
| `-Dguest-profile=<profile>` | `node` | Guest Buildroot profile (`node`, `minimal`, or `cli`; `riscv32` `minimal` omits Dropbear SSH). |
| `-Dguest-config=<path>` | Unset | Explicit Buildroot defconfig path overriding `-Dguest-arch` and `-Dguest-profile`. |
| `-Ddriver-ns16550`, `-Ddriver-clint`, `-Ddriver-sifive-test` | `true` | Compile-time toggles for the built-in M-mode NS16550 universal asynchronous receiver-transmitter (UART), core-local interruptor (CLINT) timer, and SiFive test reset drivers. |
| `-Dproof=<id>` | Unset | Selects a single proof entry from `build/proofs.zon` when running `./scripts/build.sh verify-proof`. |
| `-Dswarm=<dir>`, `-Dswarm-out=<path>` | Unset | Source bundle directory and output hybrid GPT image path for `./scripts/build.sh swarm-image`. |

---

## Formal verification requirements

Diosix integrates pinned `ziguard` (`v26.2.0` in `build.zig.zon`) and CBMC
6.8.0 or later as a mandatory, fail-closed part of the build pipeline. Both
`cbmc` and `goto-cc` must be present on `PATH` for default builds, unit tests,
and releases:

* On Fedora 44, install `cbmc` directly from the distribution repository
  (`sudo dnf install -y cbmc`), which ships CBMC 6.8.0 or later alongside
  `goto-cc`.
* On Ubuntu 26.04 LTS, the system `apt` package ships CBMC 6.6.0, which is
  below `ziguard`'s `6.8.0` minimum; build pinned CBMC 6.8.0 from source using
  the multi-stage recipe in
  [`ubuntu-26.04.Dockerfile`](../dockerfiles/ubuntu-26.04.Dockerfile) or run
  inside the Ubuntu or Fedora Docker builder images.
* Both Dockerfiles pre-populate `/opt/zig-pkgs` with the verified `ziguard`
  package so Zig-only targets (`test`, `verify-fast`, `verify-full`, `sdk`, and
  `host-ctl`) run completely offline with
  `docker run --network none ... --system /opt/zig-pkgs`. Full hypervisor and
  root VM builds still need network access (or a pre-populated Buildroot cache)
  on a cold container to fetch Buildroot, Linux, and Alpine sources.
* Default builds (`./scripts/build.sh`) and unit tests
  (`./scripts/build.sh test`) automatically run `verify-preflight` and cached
  Tier-1 `verify-fast` proofs (105 fast suites / 163 harnesses).
  `./scripts/build.sh release` and continuous integration (CI) workflows gate
  on `verify-full`—covering all 30 Zig production features (366 unique proof
  suites / 732 `Debug` + `ReleaseSafe` runs, 451 unique harnesses / 902 runs,
  1,627,934 checked properties, and 4,048 / 4,048 cover goals)—and package
  `zig-out/verify/VERIFY-REPORT.json`. See
  [Formal verification coverage](verification-coverage.md),
  [Formal verification roadmap](verification-roadmap.md),
  [Diosix glossary and concept index](glossary.md), and
  [`README.md`](../proofs/README.md) for file-level and function-level coverage
  details, assumption audits, and the roadmap.
* To keep parallel CBMC solver jobs within host memory limits,
  `./scripts/build.sh` automatically sets Zig's `--maxrss` budget to 45 percent
  of effective host or cgroup total RAM or 55 percent of available RAM
  (whichever is smaller), capped at 5 GiB on hosts with 16 GiB or less RAM,
  when neither `--maxrss` nor `-j` is passed (overrideable with `DIOSIX_MAXRSS`
  or an explicit `--maxrss <size>` flag). `./scripts/build.sh` unconditionally
  rejects `--skip-oom-steps` so memory pressure fails closed instead of
  silently skipping formal proofs.
* For local co-development against a sibling `ziguard` checkout, set
  `DIOSIX_ZIGUARD_FORK=/path/to/ziguard`. `./scripts/build.sh` ignores this
  variable whenever `CI` or `GITHUB_ACTIONS` is set or when running `release`,
  and `scripts/package_release.sh` rejects it fail-closed so CI and release
  builds always verify against the hash-pinned `build.zig.zon` dependency.

### Memory-bounded builds and proofs on 16 GiB hosts

On 16 GiB build machines, run builds, unit tests, and formal verification
through `./scripts/build.sh` (never raw `zig build`) inside `flock` and a
systemd user memory scope so overlapping commands serialize and CBMC stays
within a hard OS cgroup memory cap. Pass `-j1` to avoid parallel solver memory
spikes, keep Zig caches off RAM-backed `tmpfs` `/tmp` mounts, and clean
temporary solver directories inside the same `flock` shell invocation so
serialized jobs never race on `/tmp/ziguard-run-*`:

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

Replace `verify-full` with `test`, `features`, or `verify-fast`, or omit the
step name to run the default build.

---

## Build architecture and configuration files

### Declarative build configuration

Diosix keeps repository layout, feature-to-documentation mappings, formal proof
declarations, verification coverage accounting, and hardware sizing defaults in
declarative files outside the build logic:

| File | Permissions | Purpose |
| :--- | :--- | :--- |
| [`build/layout.zon`](../build/layout.zon) | `0644` | Module roots, assembly source paths, and unit test suite definitions read by `build.zig`. |
| [`build/features.zon`](../build/features.zon) | `0644` | Directed feature graph mapping every tracked file from the M-mode entry point and build graph to its callers and documentation headings. |
| [`build/coverage.zon`](../build/coverage.zon) | `0644` | Root verification coverage manifest indexing the `build/coverage/**/*.zon` shards that account 1:1 for every tracked file, public function in proved modules, and boundary category. |
| [`build/proofs.zon`](../build/proofs.zon) | `0644` | Declarative formal verification registry listing minimum CBMC version, proof roots, tiers, unwind bounds, memory budgets, and expected harnesses. |
| [`boot/hypervisor.conf`](../boot/hypervisor.conf) | `0644` | M-mode hypervisor hardware sizing, emulation limits, and Debug telemetry defaults parsed at compile time. |

All eight `boot/hypervisor.conf` keys can be overridden per build via either a
`-D` flag or a `DIOSIX_*` environment variable read by `./scripts/build.sh`:

| `boot/hypervisor.conf` key | Default | Zig `-D` flag | Environment override | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `ROOT_RAM_MIN_MB` | `128` | `-Droot-ram-min-mb` | `DIOSIX_ROOT_RAM_MIN_MB` | Minimum RAM allocated to the root VM in MiB. |
| `ROOT_RAM_MAX_MB` | `512` | `-Droot-ram-max-mb` | `DIOSIX_ROOT_RAM_MAX_MB` | Hard cap on root VM RAM in MiB. |
| `ROOT_RAM_HOST_DIVISOR` | `4` | `-Droot-ram-divisor` | `DIOSIX_ROOT_RAM_DIVISOR` | Host RAM divisor for root VM scaling (`4` = 25% of host RAM). |
| `ROOT_VCPUS_MAX` | `4` | `-Droot-vcpus-max` | `DIOSIX_ROOT_VCPUS_MAX` | Maximum virtual CPU cores assigned to the root VM. |
| `CHILD_RAM_DEFAULT_MB` | `256` | `-Dchild-ram-default-mb` | `DIOSIX_CHILD_RAM_DEFAULT_MB` | Default child VM RAM in MiB when unspecified in a manifest. |
| `MAX_EMULATED_VCORES` | `16` | `-Dmax-emulated-vcores` | `DIOSIX_MAX_EMULATED_VCORES` | Maximum concurrent emulated non-native virtual cores. |
| `INSTRUCTION_BATCH_SIZE` | `50000` | `-Dinstruction-batch-size` | `DIOSIX_INSTRUCTION_BATCH_SIZE` | Dynamic recompiler instruction budget per execution slice. |
| `STATUS_INTERVAL_SEC` | `300` | `-Dstatus-interval-sec` | `DIOSIX_STATUS_INTERVAL_SEC` | Periodic Debug M-mode serial status interval in seconds. |

### Environment variables, QEMU launchers, and swtpm

Build scripts and QEMU launchers accept namespaced `DIOSIX_*` environment
variables so automated workflows do not modify tracked files:

| Variable | Consumer | Purpose |
| :--- | :--- | :--- |
| `DIOSIX_INCLUDE_BUILD_HOST=1`, `DIOSIX_BUILD_USER`, `DIOSIX_BUILD_HOSTNAME`, `DIOSIX_BUILD_DATE`, `SOURCE_DATE_EPOCH` | `scripts/build.sh` | Controls reproducible build metadata (scrubbed by default). |
| `DIOSIX_MAXRSS` | `scripts/build.sh` | Overrides the default host/cgroup resident set size (RSS) memory cap (minimum of 45 percent total RAM and 55 percent available RAM, capped at 5 GiB on hosts with 16 GiB or less RAM) passed as Zig `--maxrss` for parallel builds and CBMC runs. |
| `DIOSIX_ZIGUARD_FORK` | `scripts/build.sh`, `scripts/package_release.sh` | Local developer override passing `--fork=<path>` for co-developing a sibling `ziguard` checkout (ignored in CI and rejected fail-closed during `release` packaging). |
| `DIOSIX_INCLUDE_HOST_SSH_KEYS=1` | `scripts/create_storage_disk.sh` | Opts in to staging build-machine `$HOME/.ssh/*.pub` P-384/P-521 keys into `dev` `storage.img` (default `0`). |
| `DIOSIX_ALLOW_UNVERIFIED_ISO=1` | `scripts/create_storage_disk.sh` | Overrides catalog SHA-256 verification when staging custom `.iso` files from `zig-out/dl/`. |
| `DIOSIX_SKIP_LIVE_BUILD=1` | `scripts/package_release.sh` | Reuses an existing `zig-out/diosix-live-riscv64.img` during release packaging. |
| `DIOSIX_SSH_KEY_PASSPHRASE` | `scripts/compile_swarm.py` | Encrypts an operator SSH key created with `--generate-ssh-key`. |
| `DIOSIX_SSH_PORT`, `DIOSIX_SSH_KEY`, `DIOSIX_SERIAL_LOG`, `DIOSIX_BOOT_TIMEOUT`, `DIOSIX_KNOWN_HOSTS` | QEMU launchers | Configures loopback SSH port (`2222`), launcher key (`.zig-cache/ssh/id_launcher`), serial log, timeout (`120` s), and pinned `known_hosts`. |
| `DIOSIX_RC_MODE`, `DIOSIX_RC_FILE`, `DIOSIX_NO_RC`, `DIOSIX_LOAD_RC`, `DIOSIX_DEFER_RC` | QEMU launchers | Controls opt-in `.diosixrc` injection (`off` default, `local`, `search`, or `defer` on `run_qemu_ssh.sh`). |
| `DIOSIX_TPM_DIR` | `scripts/setup_swtpm.sh`, `scripts/qemu.zig` | Overrides the private `0700` `swtpm` state and socket directory. |
| `DIOSIX_PORTS` | `zig-out/run-<swarm>.sh` | Overrides forwarded `[swarm].expose_ports` host mappings. |

The QEMU launchers (`scripts/run_qemu_ssh.sh`, `zig-out/run-qemu.sh`, and
`run-diosix.sh`) share common flags: `--cli`, `--ssh-port <port>`,
`--ssh-key <path>`, `--serial-log <path>`, `--known-hosts <path>`,
`--rc-mode <off|local|search>` (plus `defer` on `run_qemu_ssh.sh`), `--no-rc`,
`--load-rc`, and `--rc-file <path>`. `scripts/run_qemu_ssh.sh` also accepts
`--defer-rc`, `--timeout <sec>`, and `-- <qemu-command...>`, while `run-qemu.sh`
and `run-diosix.sh` accept `--smp <n>` and `--mem <size>` (plus `--mode
<live|install|persistent|dev>` on `run-qemu.sh`).

To manage an emulated TPM 2.0 daemon independently of `./scripts/build.sh
run-tpm`, install `swtpm` and `swtpm-tools` on the build machine and invoke
`scripts/setup_swtpm.sh`:

```bash
./scripts/setup_swtpm.sh start
./scripts/setup_swtpm.sh status
./scripts/setup_swtpm.sh stop
./scripts/setup_swtpm.sh clean
```

`setup_swtpm.sh` resolves its state directory in order—`DIOSIX_TPM_DIR`, then
`$XDG_RUNTIME_DIR/diosix-tpm`, then `.zig-cache/diosix-tpm`—enforcing owner-only
`0700` directory permissions, `0600` socket permissions, and symlink rejection.

### Metadata injection and multi-tier caching

* Zig caches the build graph across invocations, so running Git commands inside
  the build script itself would leave stale commit hashes when the build script
  has not changed. Instead, the wrapper script queries Git and the hypervisor
  configuration file up front and passes them as build options, recompiling
  only a small metadata object when the commit changes.
* Hypervisor source edits rebuild in seconds inside the Zig cache without
  recompiling Linux or userland packages.
* Cross-compiled userland tools are staged into a generated overlay directory
  under the build output folder rather than writing build artifacts into the
  tracked source tree.
* The Buildroot workspace retains the compiled Linux kernel, hypervisor
  character driver, and root filesystem packages across builds, repacking the
  root VM image only when staged overlay binaries change.

---

## Platform-agnostic M-mode bootstrap and hardware porting

Diosix compiles to a single position-independent M-mode binary that boots on
64-bit RISC-V system-on-chip (SoC) boards and emulators without board-specific
rebuilds.

### Early assembly bootstrap

* All early assembly uses program-counter-relative addressing so the hypervisor
  can execute from any 2 MiB-aligned DRAM base address.
* Rather than assuming hardware hart 0 is the boot processor—which fails on
  SoCs where hart 0 is a small monitor core and application cores start at hart
  1—monitor harts lacking supervisor mode (S-mode, `misa.S == 0`, such as
  SiFive E51 or S7 cores) park before the atomic lottery so an S-mode-capable
  application hart claims slot 0 and brings up the hypervisor.

### Runtime FDT hardware discovery

During early boot, the bootstrap hart parses the host flattened device tree
(FDT) device tree blob (DTB) passed by firmware to locate memory-mapped
input/output (MMIO) devices at runtime:

* In Debug builds, M-mode resolves `/chosen/stdout-path` (including `/aliases`
  expansion) and falls back to enabled `ns16550a`, `snps,dw-apb-uart`,
  `mrvl,pxa-uart`, or `sifive,uart0` nodes, honoring `reg-shift` and
  `reg-io-width` exclusively for M-mode boot, status, and crash output (never
  for guests; scrubbed alongside `console=`/`earlycon` from guest DTBs).
  Release builds emit zero serial bytes.
* It accepts `/memory` nodes with or without an `@addr` unit suffix and skips
  CPU nodes whose `status` is disabled or whose `mmu-type` is `riscv,none`.
* It enables hardware timer comparator registers when advertised in the FDT
  instruction set architecture (ISA) string, or falls back to CLINT MMIO timer
  registers.
* It reads the boot command line from the host DTB and forwards hypervisor and
  root VM boot parameters into the generated root VM DTB.

### Compiling swarm appliances

After building the `swarm` edition once (`./scripts/build.sh -Dedition=swarm`),
package any declarative swarm bundle (`swarms/<name>/`) into a bootable
hybrid GPT image and QEMU runner script without rebuilding the Linux root
filesystem:

```bash
# Build host-native CLI used to validate and sign bundles
./scripts/build.sh host-ctl

# Compile via the Zig build step (writes zig-out/<name>-riscv64.img)
./scripts/build.sh swarm-image -Dswarm=swarms/ha-service-mesh
./scripts/build.sh swarm-image -Dswarm=swarms/secops-sentinel \
  -Dswarm-out=zig-out/secops.img

# Generate a CNSA ECDSA P-384 SSH key if you do not have one yet
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384

# Or invoke the zero-rebuild packager directly with a P-384/P-521 SSH pubkey
python3 -B scripts/compile_swarm.py swarms/ha-service-mesh \
  --ssh-pubkey ~/.ssh/id_ecdsa_p384.pub
```

`scripts/compile_swarm.py` validates shell syntax (`sh -n`), rejects private
key material under `keys/` and non-CNSA SSH keys (Dropbear authenticates only
`ecdsa-sha2-nistp384` and `ecdsa-sha2-nistp521` keys), signs the bundle and
`charter.toml` with module-lattice digital signature algorithm (ML-DSA-87) and
SHA-384 digests, embeds only authorized SSH public keys, and emits
`zig-out/<name>-riscv64.img` alongside `zig-out/run-<name>.sh`. Pass
`--embed-llm-key /path/to/.diosixrc` only when explicitly provisioning offline
images; by default large language model (LLM) credentials stay external until
injected over SSH with `dsx agent set-key --stdin`.

### Booting on physical RISC-V boards

Run `./scripts/build.sh live-image` to produce physical boot artifacts under
`zig-out/`:

1. Flash the hybrid GPT live image to an SD card, eMMC module, or USB drive:

   ```bash
   sudo dd if=zig-out/diosix-live-riscv64.img of=/dev/sdX \
       bs=4M status=progress conv=fsync
   ```

   Alternatively, copy `zig-out/guest-riscv64/bin/vmdiosix.bin` (or the U-Boot
   flattened image tree (FIT) image `zig-out/u-boot.itb`) onto your board's
   boot partition.
2. Configure the board's M-mode loader (such as U-Boot secondary program loader
   (SPL)) to load `vmdiosix.bin` at `0x80000000` and jump to its entry point in
   M-mode.
3. Pass the physical hart ID in register `a0` and the board's DTB host physical
   address (HPA) in register `a1`.

The live and swarm images do not include a UEFI boot application such as
`BOOTRISCV64.EFI`, because Diosix does not yet ship a real PE32+ EFI stub.
Their EFI system partition carries `vmdiosix.elf`, `vmdiosix.bin`, the FIT
source (plus `u-boot.itb` when `mkimage` is installed), and an `extlinux`
configuration, so boot them from an M-mode loader such as U-Boot SPL rather
than from UEFI firmware.

### Network booting physical RISC-V boards

For rapid hardware-in-the-loop (HIL) testing without reflashing SD cards, build
`vmdiosix.bin` with the target board's DRAM base and instruction set flags,
then boot diskless over trivial file transfer protocol (TFTP) and HTTP:

| Board | Build flags | Notes |
| :--- | :--- | :--- |
| SpacemiT K3 | Default | H-extension and `Sstc` enabled; `mrvl,pxa-uart` at default `0x80000000`. |
| HiFive Unleashed | `-Dpmp=true -Dlegacy-cpu=true` | E51 monitor hart parks via `misa.S`; `sifive,uart0`; fail-closed per-guest PMP fallback allowlist. |
| PolarFire ICICLE | `-Dpmp=true -Dlegacy-cpu=true` | E51 monitor hart parks via `misa.S`; fail-closed per-guest PMP fallback allowlist. |
| PineTab-V (JH7110) | `-Dpmp=true -Dlegacy-cpu=true` | U74 fail-closed per-guest PMP fallback allowlist, `snps,dw-apb-uart`, USB-Ethernet (`usb0`). |
| ClockworkPi R-01 | `-Dram-base=0x40200000 -Dpmp=true -Dlegacy-cpu=true` | Allwinner D1 DRAM above SPL (`0x40200000`), `/memory` DT, fail-closed per-guest PMP fallback allowlist, USB-Ethernet. |

> [!NOTE]
> `-Dpmp=true` activates fail-closed per-guest PMP allowlists with a contiguous
> M-mode carveout (untrusted guests access only their own contiguous RAM block,
> never `ALL_PHYSICAL_MEMORY`). Non-H boards lack Stage-2 demand paging (guest
> RAM is allocated contiguously up front) and lack a hardware input-output
> memory management unit (IOMMU); because `hostHasHardwareIommu()` fails closed
> today across all targets, `DMA_TRUSTED` passthrough is mutually excluded
> alongside confidential, steward, or standby VMs and sealed charters or
> missions.

The root VM kernel config enables common USB-Ethernet adapters (`rtl8152`,
`ax88179_178a`, `cdc_ether`, `cdc_ncm`, `smsc95xx`) alongside `usb*` interfaces
in the network startup script. On boards whose resident U-Boot boots in S-mode
on OpenSBI, compile the OpenSBI `mexec` domain helper in
[`uboot_mexec.c`](../scripts/hil/uboot_mexec.c) alongside the verified chained
boot script in [`boot.cmd`](../scripts/hil/boot.cmd) (which parks secondary
harts before verifying `vmdiosix.bin`) so the loader fetches `vmdiosix.bin`
over TFTP, jumps back to M-mode with `(hartid, dtb_pa)`, and lets Diosix pull
its digest-pinned userland payloads in RAM (`diosix.sums_digest=` required)
from [`boot_server.py`](../scripts/hil/boot_server.py).

---

## Remote debugging with GDB

Diosix debugs through QEMU's built-in GDB server. The M-mode hypervisor does
not embed its own GDB stub, so nothing inside Diosix listens for a debugger.

### Debugging in QEMU over TCP

QEMU's GDB server is **disabled by default** (`-Dqemu-gdb-port=0`) so normal
builds never open a debugger port. Pass `-Dqemu-gdb-port=1234` to bind QEMU's
GDB server to `127.0.0.1:1234` only. The `--debug` wrapper flag passes
`-Doptimize=Debug` to Zig and nothing else, so it never opens the GDB port by
itself; combine it with an explicit port when you want to attach a debugger:

```bash
# Start QEMU with Debug symbols and GDB bound strictly to 127.0.0.1:1234
./scripts/build.sh run --debug -Dqemu-gdb-port=1234

# Combine the loopback GDB port with PMP fallback or a 32-bit guest profile
./scripts/build.sh run -Dpmp=true -Dqemu-gdb-port=1234
./scripts/build.sh run -Dguest-arch=riscv32 -Dguest-profile=minimal \
    -Dqemu-gdb-port=1234
```

In a second terminal, attach `gdb` using `vmdiosix` for M-mode hypervisor
symbols or `diosix-node.elf` for Linux node VM symbols:

```bash
gdb zig-out/guest-riscv64/bin/vmdiosix -ex "target remote 127.0.0.1:1234"
```

> [!NOTE]
> The 32-bit `minimal` Buildroot profile (`-Dguest-arch=riscv32
> -Dguest-profile=minimal`) omits Dropbear SSH, so `./scripts/build.sh run`
> times out waiting for SSH even when the guest boots normally; inspect
> `zig-out/serial.log` or attach GDB while QEMU is running.

### Common GDB commands

| Task | Command |
| :--- | :--- |
| Inspect call stack | `bt` |
| Inspect CPU registers | `info registers` |
| Set breakpoint | `break start_kernel` or `break *0x80000000` |
| Single-step instruction | `stepi` or `nexti` |

To dump registers and a backtrace non-interactively:

```bash
gdb -batch -ex "target remote 127.0.0.1:1234" \
    -ex "bt" -ex "info registers" \
    zig-out/guest-riscv64/bin/diosix-node.elf
```
