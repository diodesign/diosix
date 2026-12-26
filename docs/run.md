# Getting started and running Diosix

When Diosix boots, the machine-mode (M-mode) hypervisor sets up hardware memory
and CPU isolation and starts a privileged Linux virtual machine (VM) called the
root VM. Operators connect to the root VM over SSH, while inner
VMs disable Dropbear SSH (`HAS_PARENT=1`) and are controlled via signed startup
scripts, `dsx board`, `dsx console`, and typed zero-shell M-mode `dsx ctrl`
remote procedure calls (RPCs). Guests needing user interfaces serve web or
network services over the virtual switch, and guests never mirror output to the
physical host serial port.

This guide walks through booting Diosix in QEMU, connecting over SSH, and
provisioning a target disk.

---

## System requirements

* Physical target hardware or an emulator must provide a 64-bit RISC-V
  processor with either the RISC-V hypervisor (H) extension or physical memory
  protection (PMP), plus at least 256 MiB of RAM (512 MiB or more is
  recommended when running child VMs).
* Emulated runs require QEMU 10.0 or later. On Debian or Ubuntu, install it
  with `sudo apt install -y qemu-system-riscv`; on Fedora, run
  `sudo dnf install -y qemu-system-riscv`.

---

## Booting Diosix in QEMU

### Running a prebuilt release bundle

If you downloaded an edition archive such as
`diosix-26.1-swarm-riscv64.tar.xz` (`core`, `swarm`, or `personal`) from GitHub
Releases, unpack it and run `run-diosix.sh` directly without installing any
compiler or Buildroot packages:

```bash
tar -xf diosix-26.1-swarm-riscv64.tar.xz
cd diosix-26.1-swarm-riscv64
sha384sum -c SHA384SUMS

# Boot QEMU headless (serial -> ./serial.log) and attach over 127.0.0.1 SSH
./run-diosix.sh

# Or connect to the root VM over SSH and attach to cli-guest's console
./run-diosix.sh --cli
```

### Building and booting from source

Once you have the [build dependencies](build.md#build-process-and-dependencies)
installed (or are inside one of the Docker containers in `dockerfiles/`), run
`./scripts/build.sh` to compile, boot QEMU in the background with serial output
logged to `zig-out/serial.log`, and attach over SSH automatically:

```bash
# Build and attach to the root VM over SSH (serial -> zig-out/serial.log)
./scripts/build.sh run

# Select a different edition before building or booting (core|swarm|personal)
./scripts/build.sh -Dedition=core

# Boot two networked QEMU hosts for multi-host swarm collaboration
./scripts/build.sh run-swarm

# Build, launch diosix-node.elf as cli-guest, and attach via root-VM SSH
./scripts/build.sh run-cli
```

### How boot modes work

Diosix adjusts its startup behavior across six boot modes (`diosix.mode=`),
three editions (`/etc/diosix/edition`), and runtime kernel command-line flags:

| Boot mode | Kernel flag | Root & storage lifecycle |
| :--- | :--- | :--- |
| **Emulated** | `diosix.mode=dev` | Stages the generated elliptic curve digital signature algorithm (ECDSA) P-384 `.zig-cache/dev_id_launcher.pub` key plus the launcher's `diosix.ssh_pubkey=` key (build-machine `$HOME/.ssh/*.pub` P-384/P-521 keys are staged only when `DIOSIX_INCLUDE_HOST_SSH_KEYS=1` is set), opts in to the `hvc0` serial getty (with locked `root:!:` in `/etc/shadow`), and mounts root-owned `zig-out/storage.img` read-write for `127.0.0.1:2222` QEMU SSH access. |
| **Live** | `diosix.mode=live` | Mounts a writable `tmpfs` (`size=50%`) at `/var/lib/diosix` while keeping the read-only live media at `/run/diosix-live` so you can run `dsx host install`. |
| **Install** | `diosix.mode=install` | Copies live media into a 768 MiB `tmpfs` at `/var/lib/diosix`, unmounts `/run/diosix-live` so install media can be detached or overwritten, and reports `install` mode for target-disk provisioning. |
| **Ephemeral** | `diosix.mode=ephemeral` | Copies live media into a 768 MiB `tmpfs` at `/var/lib/diosix` and unmounts `/run/diosix-live` for RAM-only sessions without keeping live media mounted. |
| **Installed** | `diosix.mode=persistent` | Mounts the single ext4 `DIOSIX_DATA` volume read-write at `/var/lib/diosix` to retain SSH keys, guest images, virtual disks, `/var/lib/diosix/state/edition`, and `/var/lib/diosix/etc/personal.toml` across reboots; the `DIOSIX_BOOT` and `DIOSIX_STATE` partitions stay reserved and unmounted. |
| **Diskless** | `diosix.mode=diskless` | Stages verified payloads into `tmpfs` over HTTP from a trivial file transfer protocol (TFTP) or HTTP boot server without touching local storage. |

* Installing onto storage (`dsx host install`) transitions a **Live** or
  **Install** host to **Installed**, partitioning the target disk and writing
  the persistent edition override and Personal profile configuration.
* Selecting `Diosix Swarm` (`-Dedition=swarm`) or passing `diosix.swarm=1` or
  `diosix.swarm_ip=<cidr>` activates the parent message board (`diosix0:8485`),
  large language model (LLM) proxy (`diosix0:8081`), `dsx agent`, and
  multi-host `dsx swarm` daemons alongside optional `diosix.swarm_peers=`,
  `diosix.agent=<0|1>`, and `diosix.agent_mode=<off|root|sudoer|non-sudoer>`
  flags. When `diosix.swarm_ip=` is set, optional `diosix.mgmt_ip=<cidr>` and
  `diosix.mgmt_mac=<mac>` assign a dedicated management network interface and
  Dropbear SSH bind address.
* On Swarm hosts, `/usr/sbin/diosix-agent-start` controls the node agent
  lifecycle (`--mode <off|root|sudoer|non-sudoer>`, `--interval <sec>`,
  `--auto`, `--stop`, or `--status`). With `--auto`, it resolves the privilege
  mode in order: `diosix.agent_mode=` from `/proc/cmdline`, then the
  `# diosix-agent-mode:` manifest header, then `diosix.agent=1` or
  `/etc/diosix/agent.toml` (`enabled = true`, defaulting to `user_mode`), and
  otherwise stays `off`.
* Passing `diosix.demo=cli` spawns the built-in interactive `cli-guest` VM at
  boot and writes `/run/diosix/cli_demo_autostart` so interactive console login
  (or `run_qemu_ssh.sh --cli`) attaches directly to it. `cli` is the only
  demo value on mainline.

To try the 640 MiB hybrid GPT live image in QEMU:

```bash
# Boot live image in background (serial -> zig-out/serial.log) and attach SSH
./scripts/build.sh run-live
```

Building the live image with `./scripts/build.sh live-image` also generates a
standalone launcher script so you can re-run the packaged image without
invoking the build system:

```bash
./zig-out/run-qemu.sh [--cli] [--ssh-port 2222] [--smp 4] [--mem 2G] \
    [--mode live|install|persistent|dev]
```

### Monitoring serial telemetry and disconnecting

Neither the root VM nor any child guest emits output to the physical host
serial port. Release hypervisor builds write zero serial bytes; Debug builds
write only the boot banner, hardware summary, root VM start line, periodic
status lines, and hypervisor crashes to `zig-out/serial.log` (or `./serial.log`
from `run-diosix.sh`):

```text
Status: vms=1 | vcpus=4 (1 run, 0 wait, 3 sleep) |
  vm_ram=512MB used, 1318MB free | hv_ram=203MB used, 14MB free
```

```bash
# Watch Debug M-mode boot and 5-minute status lines in a second terminal
tail -f zig-out/serial.log
```

The QEMU launchers (`run_qemu_ssh.sh`, `run-qemu.sh`, and `run-diosix.sh`) bind
SSH port forwarding strictly to `127.0.0.1` and keep the QEMU GNU debugger
(GDB) server disabled by default (`qemu-gdb-port=0`, opt-in bound strictly to
`127.0.0.1`). For
ephemeral QEMU boots without `--known-hosts <path>` (`DIOSIX_KNOWN_HOSTS`),
each launcher clears any stale port entry, records the new boot's host key in a
session `known_hosts` file on the initial readiness probe
(`StrictHostKeyChecking=accept-new`), and enforces `StrictHostKeyChecking=yes`
for all subsequent commands in that session. Passing `--known-hosts <path>`
(`DIOSIX_KNOWN_HOSTS`) enforces strict pre-pinned `StrictHostKeyChecking=yes`
from the very first probe.

Credential loading is controlled by `DIOSIX_RC_MODE` (`off`, `local`, `search`,
or `defer`) and `--rc-mode <mode>`, defaulting to **`off`** so launchers never
silently push `.diosixrc` secrets into a VM. Opt in explicitly with
`--rc-mode local` (checks `./.diosixrc`), `--load-rc` (`--rc-mode search`,
walks upward from `$PWD` to `/`, then `~/.diosixrc` and
`~/.config/diosix/diosixrc`), `--rc-file <path>`, or `--defer-rc`
(`--rc-mode defer`, `run_qemu_ssh.sh` only). In all active opt-in modes
(`--rc-mode local`, `--rc-mode search`, and `--rc-file <path>`), all launchers
(`run_qemu_ssh.sh`, `run-qemu.sh`, and `run-diosix.sh`) pipe `.diosixrc`
directly over SSH to `dsx agent set-key --stdin`
(`/var/lib/diosix/keys/llm.secret`, mode `0600`), and `run_qemu_ssh.sh` also
removes any `/run/diosix/host.diosixrc`. Only `--defer-rc` (`--rc-mode defer`,
`run_qemu_ssh.sh` only) writes `/run/diosix/host.diosixrc` (`0600`) without
running `dsx agent set-key`. This works identically for cloud OpenRouter keys
and keyless local LLM servers (Ollama, `llama.cpp`, vLLM, or LM Studio over
`10.0.2.2`); see
[Using local LLMs](cli.md#using-local-llms-ollama-llamacpp-vllm-and-lm-studio).

Type `exit` to close the SSH shell, or run `dsx host poweroff` inside the root
VM to shut down QEMU cleanly with exit status `0`.

---

## Managing hosts and guests over SSH

Mainline Diosix runs headless so the hypervisor and root VM expose only a
minimal control surface. SSH connects to the **root VM** only; inner VMs run
zero SSH daemons and respond to `dsx ctrl` (typed M-mode RPCs), `dsx
board`, and `dsx console`. In `dev` mode, connect using the launcher's ECDSA
P-384 key and hybrid post-quantum key exchange (set
`DIOSIX_INCLUDE_HOST_SSH_KEYS=1` at build time if you also want your build
machine's `$HOME/.ssh/*.pub` P-384/P-521 keys staged into `storage.img`):

```bash
# Connect from your host machine once QEMU boots in developer mode
ssh -i .zig-cache/ssh/id_launcher \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -p 2222 root@127.0.0.1

# Inspect host telemetry and launch a child node VM
dsx host info
dsx run diosix-node --name worker --vcpus 2 --ram 256M

# Inspect child health via typed M-mode RPC or attach to its serial console
dsx ctrl worker status
dsx console worker --dump
```

SSH is the default and only remote login path. The root VM runs key-only
Dropbear SSH with password logins disabled, and outside developer mode the
`hvc0` serial console runs no login prompt at all. Booting with
`diosix.mode=dev`, which the `run`, `run-cli`, `run-personal`, and `run-tpm`
build targets pass by default, opts in to an `hvc0` serial getty: the root
VM's getty still cannot log anyone in because its root password is locked,
while dev-mode child VMs get a direct shell that only their parent reaches
through `dsx console`. Production, live, and swarm images booted without
`diosix.mode=dev` never spawn a serial login prompt.

Any guest VM requiring a user interface can bind a web server or remote service
inside its own isolated virtual network (`10.0.3.x`), and `dsx net` / parent
routing policies control which guests reach the host LAN. Teams needing the
legacy local VirtIO-GPU compositor (`diosix-gui`) can check out the `gui`
branch (`git checkout gui`).

---

## Provisioning a target disk

From a live session, `dsx host install` writes a GPT layout to an NVMe,
VirtIO, or SATA disk and initializes the single persistent `DIOSIX_DATA`
volume, which holds all host state at `/var/lib/diosix` (preserving
`/var/lib/diosix/keys/llm.secret` when present, or importing
`--llm-key-file`). The installer also creates `DIOSIX_BOOT` and `DIOSIX_STATE`
partitions but leaves them reserved and unmounted. To flash a bootable
standalone image onto raw media for physical boards, see
[Booting on physical RISC-V boards][phys-boards].

[phys-boards]: build.md#booting-on-physical-risc-v-boards

1. Preview the planned partition layout without modifying the disk:

   ```bash
   dsx host install --mode basic --disk /dev/vda --dry-run
   ```

2. Apply the partition layout and data-volume setup interactively or from an
   installation manifest:

   ```bash
   dsx host install --mode basic --disk /dev/vda --hostname my-diosix-host
   dsx host install --mode basic --disk /dev/vda --edition personal \
       --personal-image /var/lib/diosix/images/desktop.img --dma-trusted \
       --auto-start
   dsx host install --mode expert --config /etc/diosix/install.toml --json
   ```

---

## Running diskless and hardware-lab tests

Diskless boot keeps all guest storage in RAM so physical RISC-V boards can run
automated test cycles without writing to local flash or SD cards. Pass these
kernel command-line parameters from the bootloader or flattened device tree
(FDT) `/chosen/bootargs`:

* `diosix.mode=diskless`: Mounts `/var/lib/diosix` purely on `tmpfs` without
  formatting or touching local block devices.
* `diosix.boot_server=https://<host>:8090` (or `http://` on isolated labs):
  Instructs `/usr/sbin/diosix-stage-storage` to download `SHA256SUMS`, verify
  it against the mandatory `diosix.sums_digest=` pin, strictly verify payload
  digests, and stage `images/diosix-node.elf` into RAM before booting children
  or serving verified Alpine packages from `${BOOT_SERVER}/apk`.
* `diosix.sums_digest=sha256:<hex>` (or `sha384:<hex>`): Mandatory integrity
  anchor for diskless network staging; `diosix-stage-storage` fails closed and
  aborts staging if this parameter is missing, malformed, or does not match the
  fetched manifest.
* `diosix.allow_insecure_boot_server=1`: Explicit developer-only opt-in that
  allows `diosix-stage-storage` to fetch an unpinned `SHA256SUMS` when
  `diosix.sums_digest=` is omitted on an isolated test bench (never use on
  untrusted networks).
* `diosix.dev_keys=1`: Opts in to staging development SSH keys
  (`keys/dev_authorized_keys`) from the boot server for unattended test runs.

For Raspberry Pi and Shelly smart-plug hardware-in-the-loop (HIL) labs:

1. Copy [`scripts/hil/lab.example.toml`](../scripts/hil/lab.example.toml) and
   fill in each board's serial device, build flags, and Shelly Gen1/Gen2+ plug
   IP address or hostnames.
2. Preview generated config or run a hardware-in-the-loop suite (or verify the
   full workflow in QEMU without block devices using `--self-test`):

   ```bash
   python3 -B scripts/hil/runner.py --self-test
   python3 -B scripts/hil/runner.py setup-pi --lab lab.toml \
       --out-dir /etc/diosix-hil
   python3 -B scripts/hil/runner.py run --lab lab.toml --suite smoke
   ```

To control a stock Shelly Gen1 or Gen2+ smart plug directly from the command
line, use `scripts/hil/shelly.py` (uses HTTPS with SHA-256 Digest
authentication by default, refuses HTTP redirects, and reads credentials from
`--password-file` or `DIOSIX_HIL_PLUG_PASSWORD`):

```bash
python3 -B scripts/hil/shelly.py --host 192.168.1.50 \
    --password-file ~/.config/diosix/shelly.pw --action cycle --off-sec 2.0
```

Available flags: `--host <addr>` (required), `--port <port>`,
`--insecure-http` (opt-in cleartext HTTP), `--switch-id <n>` (default `0`),
`--user <name>` (default `admin`), `--password-file <path>`,
`--action <status|info|on|off|cycle>` (default `status`), and
`--off-sec <seconds>` (default `2.0`).

## Compiling and booting swarm appliances

A declarative swarm bundle lives under `swarms/<name>/` and packages everything
an autonomous fleet needs before first boot:

```text
swarms/<name>/
  swarm.toml                 # Coordinator model, quota ratios, Steward specs
  charter.toml               # Constitutional rules, units, [bundle] digests
  RULES.md                   # Global behavioral baseline
  prompts/root.md            # Root agent adaptation prompt
  prompts/stewards/<id>.md   # Base Steward prompt templates
  prompts/units/<id>.md      # Base workload unit prompt templates
  skills/<skill>/SKILL.md    # Bundled agentskills.io skills
  startup/{root,stewards/,units/}*.sh  # SHA-384-verified bootstrap scripts
  keys/root_authorized_keys  # Optional operator SSH public keys
```

Six built-in bundles ship under `swarms/`:

* `swarms/ha-service-mesh`: three-Steward high-availability web service mesh.
* `swarms/secops-sentinel`: continuous security operations monitoring triad.
* `swarms/hello-web`: delegated Hello World web server (`hello-leaf:8088`).
* `swarms/personal-todo`: Todo web app (`todo-leaf:8088`) backed by a loopback
  `ext4` image created inside volatile child RAM initramfs (data survives
  service restarts within a VM run, not host reboots).
* `swarms/sec-sibling-ctf`: lateral isolation benchmark between siblings.
* `swarms/sec-nist-beacon`: external egress lockdown test targeting NIST Beacon.

Optional `[swarm].expose_ports` lists non-reserved transmission control protocol
(TCP) ports (`1024`-`65535`, excluding the nine reserved ports `1234`, `2222`,
`6379`, `8080`, `8081`, `8099`, `8484`, `8485`, and `8486`) that
`run-<name>.sh` forwards onto localhost. Remap host ports with repeatable
`--port <host>:<guest>` flags (`--port <host>` shorthand for single-port
bundles) and `--ssh-port <port>`, or set `DIOSIX_PORTS` and `DIOSIX_SSH_PORT`.

Compile any built-in example (`swarms/ha-service-mesh`, `swarms/hello-web`, or
security bundles) and boot in QEMU or write the hybrid GPT image to removable
media (USB, SD, or NVMe):

```bash
python3 -B scripts/compile_swarm.py swarms/ha-service-mesh \
  --generate-ssh-key
./zig-out/run-ha-service-mesh.sh
# Or flash zig-out/ha-service-mesh-riscv64.img to removable media:
sudo dd if=zig-out/ha-service-mesh-riscv64.img of=/dev/sdX bs=4M \
  status=progress oflag=sync
```

On boot, Root reads host hardware limits from M-mode (`dsx swarm resources`)
and derives proportional Steward and unit token, budget, CPU, and memory
quotas. Before file integrity monitoring (FIM) initializes, Root and every child
VM verify each startup script against M-mode-sealed module-lattice digital
signature algorithm (ML-DSA-87) and SHA-384 Charter state.

LLM credentials stay off disk images by default so built images remain
shareable. `scripts/compile_swarm.py` refuses symlinks across all bundle paths,
creates `--key-dir` with mode `0700`, and writes any opt-in `--embed-llm-key`
payload with mode `0600` (all `DIOSIX_DATA` files are packaged root-owned
`0:0`). Provide credentials at runtime over SSH (using the operator key
generated by `--generate-ssh-key` or passed via `--ssh-pubkey`) or opt into
`--embed-llm-key` only on trusted hosts:

```bash
cat ~/.diosixrc | ssh -i zig-out/keys/ha-service-mesh-operator-key \
    -o KexAlgorithms=mlkem768x25519-sha256 \
    -p 2222 root@127.0.0.1 dsx agent set-key --stdin
```

---

## Next steps

* [Deploying and provisioning guest VMs](guests.md) covers launching quick
  sandboxes, booting installer ISOs, seeding disk images, booting custom
  kernels, and managing quotas.
* [Security, networking, and governance](security.md) covers guest network
  modes, chaining VMs through a firewall VM, enrolling SSH passkeys, and
  sealing a charter.
* [CLI and configuration reference](cli.md) documents every command, flag, and
  runtime configuration file.
