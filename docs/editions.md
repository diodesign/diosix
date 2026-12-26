# Diosix editions

Diosix builds into three focused editions from a shared bare-metal machine-mode
(M-mode) hypervisor core and a shared `diosix-node.elf` base filesystem. Each
edition layers only the init scripts, configuration defaults, and runtime
services required for its deployment model.

---

## SSH-first interaction model

Mainline Diosix uses SSH as its operator interface on the root virtual machine
(VM) while removing SSH entirely from inner VMs:

* The root VM (`HAS_PARENT=0`) boots headless with key-only Dropbear SSH bound
  to explicit non-wildcard interface addresses and all transmission control
  protocol (TCP), agent, and X11 forwarding disabled at compile time. Inner VMs
  (`HAS_PARENT=1`, including child workloads, stewards, and standby root VMs)
  disable Dropbear completely and are controlled through M-mode-verified
  startup scripts, `dsx board`, `dsx console`, and typed zero-shell M-mode
  `dsx ctrl` remote procedure calls (RPCs). Neither the root VM nor any child
  guest reads or writes the physical host universal asynchronous
  receiver-transmitter (UART).
* Release hypervisor builds emit zero bytes on the physical host serial port.
  Debug builds stream only the boot banner and version, detected hardware
  summary, embedded root VM summary and start confirmation, a tunable 5-minute
  (`STATUS_INTERVAL_SEC`) one-line telemetry update (`Status: vms=1 | vcpus=4`
  `... | vm_ram=... | hv_ram=...`), and M-mode crash or diagnostic messages
  directly to serial without log buffering.
* QEMU launchers (`run_qemu_ssh.sh`, `run-diosix.sh`, and `run-qemu.sh`) bind
  SSH port forwarding strictly to `127.0.0.1`, keep QEMU GNU debugger (GDB)
  disabled by default (`qemu-gdb-port=0`), direct serial output to
  `zig-out/serial.log` (or `./serial.log`) for `tail -f` monitoring, default to
  `DIOSIX_RC_MODE=off` (never auto-pushing `.diosixrc` secrets unless you opt
  in with `--rc-mode` or `--rc-file`), and exit cleanly on `dsx host poweroff`.
* Workloads requiring graphical or browser interfaces serve web apps or remote
  network protocols over their isolated virtual network. The legacy native
  desktop compositor (`diosix-gui`) and M-mode VirtIO-GPU scanout bridge remain
  preserved on the `gui` branch (`git checkout gui`).
* Installed hosts record the seat profile detected at install time, which is
  `headless-serial` on mainline headless hardware. `dsx host install` reports
  `desktop-kbd` or `touch-tablet` only when the host exposes a display device
  (plus a touchscreen for tablets), and expert installation manifests can
  override it with `seat_profile`.

---

## Comparing Diosix editions

| Edition | Build flag | Included overlays | Startup services | Primary use case |
| :--- | :--- | :--- | :--- | :--- |
| **Diosix Core** | `-Dedition=core` | `tools/overlay-common/` | Root-only key-only SSH, `diosix0` switch, `dsx pkg serve`, `diosix-watchdog` | Single-host sandboxes, embedded appliances, and non-agent infrastructure VMs. |
| **Diosix Swarm** | `-Dedition=swarm` (default) | `tools/overlay-common/` + `tools/overlay-swarm/` | Core services plus `dsx agent proxy`, `dsx board serve`, `dsx swarm`, `diosix-agent-start`, and the lifecycle broker (`dsx agent broker`) | Headless multi-VM and multi-host self-orchestrating autonomous agent fleets. |
| **Diosix Personal** | `-Dedition=personal` | `tools/overlay-common/` + `tools/overlay-personal/` | Core services plus `/etc/diosix/personal.toml` desktop template | Personal workstation or tablet hardware (such as PineTab-V) running a small management VM and a dedicated desktop guest VM. |

```mermaid
flowchart TD
    START["Choose a Diosix deployment"]
    Q1{"Need autonomous LLM or swarm agents?"}
    Q2{"Driving a physical display on personal hardware?"}
    SWARM["Diosix Swarm (-Dedition=swarm)"]
    PERS["Diosix Personal (-Dedition=personal)"]
    CORE["Diosix Core (-Dedition=core)"]

    START --> Q1
    Q1 -->|"Yes"| SWARM
    Q1 -->|"No"| Q2
    Q2 -->|"Yes"| PERS
    Q2 -->|"No"| CORE
```

Swarm agents run as unprivileged `non-sudoer` processes by default. Before
starting an agent in `non-sudoer` or `sudoer` mode, `diosix-agent-start`
launches a root-owned lifecycle broker on `/run/diosix/lifecycle.sock` (mode
`0660`, group `agent`). The broker identifies each caller from its kernel peer
credentials, re-checks every VM, package, and charter request against policy
before acting, and holds no large language model (LLM) credentials, so an
agent never needs root privileges to manage its children.

### Editions and boot modes

Every edition runs across six boot modes configured by `diosix.mode=`.
Installation (`dsx host install`) transitions a host from **Live** or
**Install** media to an **Installed** disk layout while preserving the selected
edition and profiles:

| Boot mode | Kernel flag | Storage behavior | Core | Personal | Swarm |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Emulated** | `diosix.mode=dev` | QEMU evaluation with generated launcher P-384 SSH key (opt-in host keys) and host `storage.img` | Sandboxed VM dev & tests | Headless dev & device passthrough tests | Single- or multi-host swarm dev |
| **Live** | `diosix.mode=live` | Removable media in RAM; target disks remain unmounted until `dsx host install` | Rescue & appliance staging | Hardware inspection & desktop install | Live fleet node onboarding |
| **Install** | `diosix.mode=install` | Copies live media into 768 MiB `tmpfs` and unmounts boot media for dedicated disk installation | Dedicated disk install | Unattended desktop install | Fleet node provisioning |
| **Ephemeral** | `diosix.mode=ephemeral` | Copies live media into 768 MiB `tmpfs` and unmounts boot media for RAM-only sessions | Ephemeral appliance session | Temporary passthrough tests | Disposable cluster runs |
| **Installed** | `diosix.mode=persistent` | Single-volume `DIOSIX_DATA` persistence at `/var/lib/diosix`; the `DIOSIX_BOOT` and `DIOSIX_STATE` GPT partitions stay reserved and unmounted | Dedicated embedded/appliance host | `personal.toml` & `auto_start` workstation | Production autonomous cluster host |
| **Diskless** | `diosix.mode=diskless` | Stateless RAM boot staged over HTTP from a network boot server | Automated board testing | Diskless passthrough verification | Ephemeral compute nodes |

To package a self-contained Diosix Swarm fleet image from declarative prompts,
skills, charters, and startup scripts, see
[Compiling and booting swarm appliances][swarm-run] and
[Compiling swarm appliances][swarm-build].

[swarm-run]: run.md#compiling-and-booting-swarm-appliances
[swarm-build]: build.md#compiling-swarm-appliances

---

## Building and selecting an edition

Pass `-Dedition=<core|swarm|personal>` when building from source with
`./scripts/build.sh` or packaging standalone releases:

```bash
# Build headless Diosix Core (embedded / single-host non-swarm)
./scripts/build.sh -Dedition=core

# Build Diosix Swarm (default autonomous fleet edition)
./scripts/build.sh -Dedition=swarm

# Build Diosix Personal (management VM + desktop guest profile)
./scripts/build.sh -Dedition=personal
```

At boot, `S50diosix` reads `/etc/diosix/edition` (adopting persistent overrides
from `/var/lib/diosix/state/edition` written by `dsx host install --edition`)
and records `DIOSIX_EDITION` in `/run/diosix/node-env`. Only `swarm` (or hosts
booted with explicit `diosix.swarm=1` or `diosix.swarm_ip=` kernel parameters)
starts the message board, LLM proxy, and autonomous agent daemons. On
`personal` hosts, `S50diosix` symlinks `/etc/diosix/personal.toml`
to `/var/lib/diosix/etc/personal.toml` when persistent storage is mounted
(seeding it from `/etc/diosix/personal.toml` first if absent) and launches
`dsx personal start` at boot whenever `auto_start = true` is configured.

Packaging produces an edition-tagged tarball alongside the standalone
`libdiosix` C and Zig software development kit (SDK):

```bash
./scripts/package_release.sh riscv64 swarm
# Produces:
#   zig-out/release/diosix-26.1-swarm-riscv64.tar.xz
#   zig-out/release/libdiosix-26.1-riscv64.tar.xz
```

---

## Direct hardware access and desktop workloads

Diosix Personal keeps the top-level management VM small and SSH-accessible so
an administrator can stop, reboot, or swap a full-screen desktop guest VM
without rebooting the machine.

Release bundles do not bake a large distribution desktop disk image into the
firmware payload. Operators supply or download their own desktop image into
`/var/lib/diosix/images/`, configure profiles with `dsx personal configure`,
and start, stop, or switch desktop guests with `dsx personal start`,
`dsx personal stop`, and `dsx personal switch`.

All six Diosix boot modes support the edition model:

* Emulated (`dev`): Run `./scripts/build.sh run-personal` (or pass
  `-Dedition=personal`) in QEMU for a RAM-plus-disk development session.
* Live (`live`): Flash `./scripts/make_live_image.sh` output to a removable
  drive; live boot keeps `/etc/diosix/edition` and runs in RAM so target
  disks remain unmounted until you run `dsx host install`.
* Install (`install`): Copies live media into a 768 MiB `tmpfs` and unmounts
  `/run/diosix-live` so removable media can be detached or overwritten during
  dedicated target-disk installation.
* Ephemeral (`ephemeral`): Copies live media into a 768 MiB `tmpfs` and
  unmounts `/run/diosix-live` for RAM-only sessions without keeping live media
  mounted.
* Installed (`persistent`): Run `dsx host install --edition personal` (with
  optional `--personal-image`, `--dma-trusted`, and `--auto-start`) to persist
  `/var/lib/diosix/state/edition` and `/var/lib/diosix/etc/personal.toml`,
  so `S50diosix` restores the desktop profile automatically on reboot.
* Diskless (`diskless`): Boot over the network into RAM from a boot server to
  validate physical board passthrough without writing to local flash.

Direct device passthrough for graphics, USB, or input peripherals changes the
hardware isolation boundary because per-stream-ID RISC-V input-output memory
management unit (IOMMU) direct memory access (DMA) translation is not yet
enabled (`hostHasHardwareIommu()` fails closed). Today, M-mode mutually
excludes `dma_trusted = true` desktop guests alongside confidential, steward,
or standby VMs and sealed charters or missions. Before delegating hardware
controllers in `/etc/diosix/personal.toml`, review the
[direct device passthrough and DMA security][pt-sec] threat model.

[pt-sec]: security.md#direct-device-passthrough-and-dma-security
