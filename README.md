[![Diosix continuous integration][ci-badge]][ci-url]
[![Language: Zig][zig-badge]](https://ziglang.org/)
[![Platform: riscv64][rv64-badge]](https://riscv.org/)

[ci-badge]: https://github.com/diodesign/diosix/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/diodesign/diosix/actions/workflows/ci.yml
[zig-badge]: https://img.shields.io/badge/language-zig-darkorange.svg
[rv64-badge]: https://img.shields.io/badge/platform-riscv64-lightblue.svg

# Diosix

Diosix is a bare-metal type-1 hypervisor written in Zig for multi-core 64-bit
RISC-V systems. It organizes guests into symmetric, hardware-isolated virtual
machine (VM) trees while keeping the machine-mode (M-mode) hypervisor core
small and confining device drivers, filesystems, and network stacks inside
guests.

For an architectural overview, interactive edition comparison, and direct live
media downloads, visit [diosix.org](https://diosix.org).

---

## Quickstart

Boot Diosix immediately using a prebuilt edition archive or compile from source
on Linux (or inside the provided Docker build containers).

### Obtain and run a live image

1. Install QEMU 10.0 or later (`qemu-system-riscv64`).
2. Download one of the three edition archives (`core`, `personal`, or `swarm`)
   from [GitHub Releases][releases], verify its digest, and boot in QEMU or
   flash `diosix-live-riscv64.img` to removable media:

[releases]: https://github.com/diodesign/diosix/releases/latest

   ```bash
   tar -xf diosix-26.1-swarm-riscv64.tar.xz
   cd diosix-26.1-swarm-riscv64
   sha384sum -c SHA384SUMS

   # Run QEMU (M-mode serial -> ./serial.log) and attach over 127.0.0.1 SSH
   ./run-diosix.sh

   # Or attach to cli-guest's serial console via root-VM SSH (dsx console)
   ./run-diosix.sh --cli

   # Or flash the 640 MiB hybrid GPT live image to a USB drive or SD card
   sudo dd if=diosix-live-riscv64.img of=/dev/sdX bs=4M status=progress \
       conv=fsync
   ```

### Fetch and build from source

1. Install the [build dependencies][build-deps] (Zig 0.17 or later, the C
   bounded model checker (CBMC) 6.8.0 or later with `goto-cc` for mandatory
   `ziguard` formal verification, QEMU 10.0 or later, and standard Buildroot
   host packages).

[build-deps]: docs/build.md#build-process-and-dependencies

2. Clone the repository, run host unit tests, formal verification, and
   feature-graph checks, build your chosen edition (`core`, `personal`, or
   `swarm`), and boot in QEMU:

   ```bash
   git clone https://github.com/diodesign/diosix.git
   cd diosix

   # Verify formatting, unit tests, Tier-1 formal proofs, and feature links
   zig fmt --check build.zig build.zig.zon build hypervisor proofs tools scripts
   ./scripts/build.sh test --summary all

   # Run the full Debug + ReleaseSafe formal proof suite (VERIFY-REPORT.json)
   ./scripts/build.sh verify-full --summary all

   # Build and boot Swarm (serial -> zig-out/serial.log) and attach over SSH
   ./scripts/build.sh run

   # Or target Core / Personal editions, live images, and the C/Zig SDK
   ./scripts/build.sh -Dedition=core
   ./scripts/build.sh run-personal
   ./scripts/build.sh live-image
   ./scripts/build.sh sdk

   # Or package a declarative Swarm Appliance directory into a GPT image
   python3 -B scripts/compile_swarm.py swarms/ha-service-mesh \
     --generate-ssh-key
   ./zig-out/run-ha-service-mesh.sh
   ```

If you prefer a reproducible container environment instead of installing host
packages (including CBMC 6.8.0 or later and offline `ziguard` packages), use
the included Dockerfiles:

```bash
git clone https://github.com/diodesign/diosix.git
cd diosix

docker build -f dockerfiles/ubuntu-26.04.Dockerfile -t diosix-ubuntu .
docker run -it --rm --network none diosix-ubuntu \
    ./scripts/build.sh test --summary all --system /opt/zig-pkgs
```

### Editions and boot modes

Diosix separates **what role the system runs** (edition) from **how the host
boots** (boot mode):

| Boot mode | Kernel flag | Storage and provisioning lifecycle | Core | Personal | Swarm |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Emulated** | `diosix.mode=dev` | QEMU evaluation with generated launcher P-384 SSH key (opt-in host keys) and host-backed `storage.img` | Sandboxed VMs over SSH | `dsx personal` desktop swaps | Parent boards, thinking gateway, peer tests |
| **Live** | `diosix.mode=live` | Removable media running in RAM (run `dsx host install` to provision disks) | Live appliance recovery | Hardware discovery & desktop install | Live multi-host onboarding |
| **Install** | `diosix.mode=install` | Copies live media into 768 MiB `tmpfs` and unmounts media for dedicated target-disk installation | Dedicated disk install | Unattended desktop install | Fleet host provisioning |
| **Ephemeral** | `diosix.mode=ephemeral` | Copies live media into 768 MiB `tmpfs` and unmounts media for stateless RAM-only runs | Ephemeral appliance session | Temporary desktop tests | Disposable cluster runs |
| **Installed** | `diosix.mode=persistent` | Post-install disk boot with single-volume `DIOSIX_DATA` persistence at `/var/lib/diosix` (`DIOSIX_BOOT` and `DIOSIX_STATE` stay reserved and unmounted) | Embedded or single-host hypervisor | `personal.toml` & `auto_start` desktop | Persistent autonomous fleet nodes |
| **Diskless** | `diosix.mode=diskless` | Stateless RAM netboot over HTTP from a boot server (no local disk writes) | Stateless embedded hardware tests | Diskless hardware passthrough tests | Ephemeral cluster & hardware-lab workers |

See [Diosix editions](docs/editions.md) and
[Getting started and running Diosix](docs/run.md) for full details.

### First commands to try inside Diosix

When QEMU finishes booting in emulated (`dev`) mode, QEMU forwards SSH strictly
on `127.0.0.1:2222` (with `qemu-gdb-port=0` and `DIOSIX_RC_MODE=off` by
default). The launcher generates an elliptic curve digital signature algorithm
(ECDSA) P-384 key at `.zig-cache/ssh/id_launcher`; build-machine
`$HOME/.ssh/*.pub` P-384/P-521 keys are staged into `storage.img` only when you
opt in with `DIOSIX_INCLUDE_HOST_SSH_KEYS=1`. Connect manually with:

```bash
ssh -i .zig-cache/ssh/id_launcher \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -p 2222 root@127.0.0.1
```

Then inspect the tree with `dsx` (inner VMs run zero SSH daemons and are
controlled via signed startup scripts, `dsx board`, `dsx ctrl`, and
`dsx console`):

```bash
# 1. Inspect host hardware and running hypervisor state
dsx host info

# 2. Launch an isolated Alpine node child VM with constrained packages
dsx run diosix-node --name worker --vcpus 2 --ram 256M --packages doas
dsx list

# 3. Post to the parent board and query the child over typed M-mode RPC
dsx board post "begin task" --to worker --topic ops
dsx ctrl worker status
dsx console worker --dump

# 4. Save an ML-DSA-87 + SHA-384 authenticated RAM checkpoint of the child VM
dsx snapshot save worker clean-boot

# 5. Browse SHA-256/SHA-384-verified guest images in the catalog
dsx image catalog

# 6. Inspect agent, post-quantum cryptography (PQC) posture, and swarm tools
dsx agent status
dsx host pqc
dsx swarm status
```

Type `exit` to close the SSH shell, or run `dsx host poweroff` inside the root
VM to terminate QEMU cleanly with exit status `0` (press `Ctrl-a` then `x` only
when invoking QEMU directly on an interactive serial terminal).

Here is a terminal recording ([play the local cast](docs/diosix-demo.cast) with
`asciinema play docs/diosix-demo.cast`) showing Diosix booting and managing
guest VMs, quotas, and snapshots:

[![asciicast of Diosix running](https://asciinema.org/a/1214657.svg)](https://asciinema.org/a/1214657)

---

## What makes Diosix different

Every VM runs with the same structural interfaces: it reads its device tree for
virtual hardware and its manifest for role bounds, addresses its immediate
parent as context ID (CID) `0`, itself as `CID 1`, and direct children as
`CID 2..N`, and delegates slices of its own CPU and RAM quota downward. Child
subtrees remain opaque to ancestors.

```text
M-mode Hypervisor (Stage-2 / PMP isolation, quotas, L2 virtual switch)
 `-- Top-level VM (CID 1, parent: hypervisor, initial hardware passthrough)
      |-- Child VM (CID 2 to parent -> sees self as CID 1, parent as CID 0)
      |    `-- Grandchild VM (opaque to grandparents; own nested switch)
      `-- Child VM (CID 3 to parent -> sees self as CID 1, parent as CID 0)
```

* Every VM boots from the same unified Alpine-based `diosix-node.elf` image
  with identical hypervisor application binary interfaces (ABIs) and `dsx`
  tooling. M-mode enforces Stage-2 Sv39x4 paging with synchronous translation
  lookaside buffer (TLB) shootdowns and strict acknowledgment generations—or
  fail-closed per-guest physical memory protection (PMP) fallback allowlists
  with a contiguous M-mode carveout—along with synchronous foreign child-RAM
  unmapping on child start and charter sealing, permanent hardware-passthrough
  revocation on `DROP_TRUST`, flattened device tree (FDT) memory-mapped
  input/output (MMIO) allowlists/denylists with asymmetric platform-level
  interrupt controller (PLIC) context mapping, and vector length (`VLEN <= 256`)
  gating.
* M-mode blocks lateral sibling network frames, sockets, and whispers, so
  autonomous agents coordinate strictly along parent-child edges through
  parent-moderated `dsx board` message boards.
* Child VMs start without internet access (`ip6tables` drop and IPv6 disabled,
  with `conntrack -D` flush on wide area network (WAN) revocation) and install
  Alpine packages recursively from their immediate parent via `dsx pkg`,
  attenuated monotonically by manifest allow and deny lists and checked with
  bounded decompression, Stream-3 `datahash`, and `.SIGN.*` verification.
* Native 64-bit RISC-V guests boot from ELF kernels, flat kernel images,
  installer ISOs, or seeded virtual disks via a `guest-shim` loader supporting
  SHA-384 `/chosen` verified boot, while single-core 32-bit RISC-V guests
  execute via hardened dynamic binary recompilation with Sv32 bounds clamping.
* **Diosix Core** (`-Dedition=core`), **Diosix Swarm** (`-Dedition=swarm`), and
  **Diosix Personal** (`-Dedition=personal`) share a headless M-mode core
  alongside the thread-safe C99 and Zig `libdiosix` software development kit
  (SDK). Guest VMs—including the root VM—never access host serial: release
  builds emit zero serial bytes while debug builds stream only the boot
  summary, a 5-minute status line, and M-mode diagnostics. Personal adds scoped
  host hardware passthrough with contiguous direct memory access (DMA)
  allocation and physical interrupt forwarding; because per-stream-ID RISC-V
  input-output memory management unit (IOMMU) DMA translation is not yet
  enabled (`hostHasHardwareIommu()` fails closed), `DMA_TRUSTED` passthrough is
  mutually excluded alongside confidential, steward, or standby VMs and sealed
  charters or missions. Mainline builds are headless and SSH-first; the legacy
  `diosix-gui` compositor and VirtIO-GPU emulation live on the `gui` branch.
* Dropbear SSH runs strictly on the root VM with all transmission control
  protocol (TCP), agent, and X11 forwarding disabled at compile time and
  explicit non-wildcard interface binds. Inner VMs (`HAS_PARENT=1`) disable
  Dropbear completely (zero inner-VM SSH) and are controlled through
  M-mode-verified startup scripts, `dsx board`, `dsx console`, and typed
  zero-shell M-mode `dsx ctrl` remote procedure calls (RPCs). Root images lock
  `root:!:` in `/etc/shadow` and gate `hvc0` serial login strictly to
  `diosix.mode=dev`.
* Operators seal `charter.toml` files or zero-TOCTOU directory mission bundles
  (`--bundle <dir>` with instructions, rules, bilateral `[contract.*]`
  obligations, and `agentskills.io` `SKILL.md` bundles) with Commercial
  National Security Algorithm Suite 2.0 (CNSA 2.0) module-lattice digital
  signature algorithm (`ML-DSA-87`) principal keys and SHA-384 digests. Runtime
  amendments require both a valid principal signature and conserved
  physical-RAM quota-stake supermajority approval, while M-mode and node agents
  veto ransomware transitions such as zero-replica step-downs or unratified
  volume encryption.
* Nodes run multi-turn `dsx agent` loops against a parent thinking gateway
  (`POST /v1/infer` on `diosix0:8081` and `SO_PEERCRED` Unix domain sockets
  under `/run/diosix/`) with interactive operator chat (`dsx agent chat`).
  In-guest agents default to unprivileged `non-sudoer` mode (`UID 1000` with
  checked `PR_SET_NO_NEW_PRIVS`) and request VM, package, and charter changes
  through a privilege-separated root lifecycle broker on
  `/run/diosix/lifecycle.sock` that authenticates callers with `SO_PEERCRED`
  and re-checks every request against policy. API keys remain root-only on the
  root VM, pinned models fail closed unless `allow_auto_fallback = true` is
  explicitly enabled, and parents enforce conserved token/USD budgets, verified
  `:8080` `/v1/mission/` distribution, and deterministic
  `principal_contract_breach` checks.
* Separate hosts collaborate over TCP port `8486` (`dsx swarm`) with
  `ML-DSA-87` peer identities, module-lattice key encapsulation mechanism
  (`ML-KEM-1024`) + `AES-256-GCM` proposal envelopes, fleet-wide mission
  dissemination, stake tallying, and deterministic replica sharding. System
  transport layer security (TLS) 1.3 enforces `TLS_AES_256_GCM_SHA384` and
  offers Level-5 `SecP384r1MLKEM1024` and `MLKEM1024` key exchange first,
  followed by CNSA 1.0 signatures alongside `mldsa87`. Temporary
  `X25519MLKEM768` and `ecdsa_secp256r1_sha256` fallbacks come last so
  external services such as OpenRouter keep working until they meet CNSA 2.0
  Level 5, after which Diosix reverts to strict Level-5 settings. Root-VM
  Dropbear SSH uses hybrid Level-3 `mlkem768x25519-sha256` key exchange with
  CNSA 1.0 P-384 keys (and legacy Alpine APK RSA/SHA-256 compatibility), and
  `dsx host pqc` reports `cnsa_2_0_transition_ready` separately from strict
  `cnsa_2_0_ready`.
* Supply-chain verification enforces mandatory SHA-256/SHA-384 checks on `dsx
  image pull`/`verify` and cached ISOs, immutable catalog URLs, mandatory
  `diosix.sums_digest` on diskless netboots, digest-pinned Dockerfiles, and
  Supply-chain Levels for Software Artifacts (SLSA) provenance alongside
  `SHA384SUMS` on GitHub Releases.
* Zero-authority honeytoken tripwires (`sk-dsx-maint-v1-*` tokens,
  `169.254.169.254` instance metadata service (IMDS) decoys, streaming HTTP
  data loss prevention (DLP), and M-mode escape/port-probe/lateral-scan traps)
  are monitored by a dedicated non-network `diosix-watchdog` process and
  trigger an out-of-guest forensic Andon cord (automatic jailing, ML-DSA-87 +
  SHA-384 authenticated RAM checkpoints, HMAC-SHA384-authenticated
  `events.jsonl` logs with `.1`..`.8` rotation anchors, and TLS-enforced
  security information and event management (SIEM) export to Open Cybersecurity
  Schema Framework (OCSF), RFC 5425 TLS syslog, Common Event Format (CEF), and
  HMAC-SHA384 webhooks), while `dsx tripwire` and `dsx dns` enforce intrusion
  detection system (IDS) flow/heartbeat checks (alert-only on protected and
  steward VMs), router-chained decoy VMs, fail-closed boot SHA-384 file
  integrity monitoring (FIM), and hardened `diosix0:53` domain name system
  (DNS) allowlists, rebinding/PTR filters, canary domains, and covert tunneling
  guards.

---

## Documentation

Documentation is split into two tracks depending on what you want to do:

### User guides

| Guide | What it covers |
| :--- | :--- |
| [Diosix editions](docs/editions.md) | SSH-first workflows and choosing between Diosix Core, Diosix Swarm, and Diosix Personal editions. |
| [Getting started and running Diosix](docs/run.md) | Booting in QEMU, managing hosts and guests over SSH, running diskless and Shelly hardware-in-the-loop (HIL) tests, and provisioning target disks. |
| [Deploying and provisioning guest VMs](docs/guests.md) | Running built-in sandboxes, booting installer ISOs, seeding disk images, booting custom kernels, and managing quotas and RAM checkpoints. |
| [Security, networking, and governance](docs/security.md) | Default guest network isolation, chaining VMs through a firewall VM, DMA passthrough security, managing SSH passkeys, Principal-signed Mission consensus, and sealing a charter. |
| [CLI and configuration reference](docs/cli.md) | Full command reference for `dsx` (including `agent`, `swarm`, `charter`, `pkg`, `dns`, and `board`) and runtime configuration files in `/etc/diosix/`. |

### Technical reference

| Reference | What it covers |
| :--- | :--- |
| [Hypervisor architecture](docs/architecture.md) | Design rationale behind the symmetric self-organizing VM tree, M-mode resource model, headless VirtIO devices, dynamic recompilation, multi-host swarm collaboration, and standby failover. |
| [Shared interface and ABI](docs/interface.md) | Supervisor binary interface (SBI) hypercalls, C and Zig `libdiosix` API, Linux kernel driver calls, and the virtual MMIO bus map. |
| [Feature support matrix](docs/support-matrix.md) | Generated map of every hypervisor, emulation, kernel driver, CLI, SDK, and build feature alongside its source files, formal proofs, callers, and documentation links. |
| [Formal verification](proofs/README.md) | Catalog of mandatory `ziguard` and CBMC proofs across all 30 Zig production features (366 suites, 451 harnesses, 1,627,934 checked properties; 100 percent of Stage-2 Zig Priority-0 (P0) M-mode hypervisor files proved), modeling assumptions, and verification commands. |
| [Formal verification coverage](docs/verification-coverage.md) | Generated accountability report tracking all 1,032 repository files (128 / 137 M-mode, 9 / 9 shared ABI, 261 / 482 provable files), public-function proof coverage, classified proof assumptions, hypervisor-insulation boundaries, and the prioritized burn-down queue. |
| [Formal verification roadmap](docs/verification-roadmap.md) | Verified coverage summary, four-stage roadmap covering Stage-2 Zig depth (P0 M-mode complete), Linux driver C harnesses, and assembly verification, plus executive summaries of non-verifiable boundaries. |
| [Glossary and concept index](docs/glossary.md) | Plain-English definitions of core Diosix architecture, security, governance, and formal verification terms with a clickable concept index linking to authoritative documentation sections. |
| [Build system, porting, and debugging](docs/build.md) | Build pipeline caching, declarative layout manifests, position-independent M-mode bootstrap, physical board and network deployment, and QEMU GNU debugger (GDB) debugging. |
| [Contributor guide](docs/development.md) & [Style guide](docs/style-guide.md) | Memory ownership, concurrency rules, unit and integration testing, calendar versioning (CalVer), and code and prose conventions. |

Community expectations are outlined in the [Code of conduct](docs/conduct.md).

---

## Legal

Unless otherwise stated, Diosix source code and provided binaries are
distributed under the terms of the MIT License. See [LICENSE.md](LICENSE.md)
for the full text and [CONTRIBUTORS.md](CONTRIBUTORS.md) for the list of
copyright holders.

All product names, logos, brands, trademarks, and registered trademarks are
property of their respective owners. Company, product, and service names used
in this repository are for identification purposes only and do not imply
endorsement.
