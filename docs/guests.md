# Deploying and provisioning guest VMs

Diosix runs single-purpose Linux sandboxes, installer ISOs, seeded disk images,
and custom 64-bit or 32-bit RISC-V kernels inside hardware-isolated virtual
machines (VMs).

This guide explains which workflow fits each task, why it works that way, and
how to run it with `dsx`.

---

## Choosing a guest workflow

| Goal | Workflow | Command |
| :--- | :--- | :--- |
| Boot a unified Alpine Linux node VM (default) | Built-in `diosix-node` image | `dsx run diosix-node --name svc --vcpus 2 --ram 256M` |
| Spin up an optional CLI sandbox (`-Dextra-guests=true`) | Optional CLI guest image | `dsx run linux-cli --name app --vcpus 2 --ram 256M` |
| Boot a 64-bit RISC-V installer or live ISO in RAM | Bootloader shim ISO boot | `dsx run /var/lib/diosix/iso/alpine-standard-3.24.3-riscv64.iso --ram 512M` |
| Seed and boot an ext4 or FAT32 disk image (up to 2 GiB) | Disk seeding and shim boot | `dsx disk create my-disk --size 128M && dsx disk seed my-disk --ip 10.0.3.2 && dsx run my-disk.img --ram 1024M` |
| Boot a custom kernel and initial RAM disk | Direct kernel boot | `dsx run Image --initrd initrd.cpio --cmdline "console=hvc0"` |

---

## Built-in RISC-V guest images

### Why use them
By default, Diosix builds and stages one unified 64-bit RISC-V Alpine Linux ELF
image under `/var/lib/diosix/images/diosix-node.elf` (symlinked as
`default.elf`), used identically by the top-level VM and all child VMs. An
optional CLI demo image (`linux-cli.elf`) can be built on demand with
`-Dextra-guests=true` (or the `guest-cli` build step):

| Image file | `dsx run` aliases | Default role |
| :--- | :--- | :--- |
| `diosix-node.elf` | `diosix-node`, `diosix-linux`, `steward`, `default` | Unified Alpine Linux 3.24 + `apk` + Linux 7.0 node image for top-level VMs, autonomous child VMs, stewards, and domain manifests (256 MiB RAM minimum). |
| `linux-cli.elf` | `linux-cli`, `cli` | Optional interactive Buildroot CLI sandbox built with `-Dextra-guests=true` or `zig build guest-cli`. |

Inside `diosix-node.elf`, child VMs automatically point `/etc/apk/repositories`
at `http://diosix-parent:8080/v3.24/main` so `apk add` pulls signed packages
recursively through the tree within the parent's allowed ceiling. In
**Diosix Swarm** builds, child agents likewise inherit parent message-board
access at `http://diosix-parent:8485` and large language model (LLM) inference
proxying at `http://diosix-parent:8081`.

> [!NOTE]
> Mainline editions are headless and SSH-first; guests needing user interfaces
> serve web apps or network services. Graphical desktop profiles using native
> VirtIO-GPU emulation live on the `gui` branch, while direct hardware desktop
> workflows target [Diosix Personal](editions.md#comparing-diosix-editions).

### How to run them

Inner VMs disable Dropbear SSH (`HAS_PARENT=1`), and `dsx ssh` has been removed
and always fails closed. Manage running child nodes via `dsx console`,
`dsx board`, signed startup units, and typed zero-shell machine-mode (M-mode)
`dsx ctrl` remote procedure calls (RPCs):

```bash
# Launch a unified node child with package ceiling 'doas' and stake
dsx run diosix-node --name work --vcpus 2 --ram 256M --packages doas \
    --agent-mode non-sudoer --delegate-stake --tokens 100000 --budget-usd 1.00

# Launch an externally contained leaf workload VM (no children, no stake)
dsx run diosix-node --name web-leaf --ram 256M --leaf

# View running VMs and their private IP addresses
dsx list

# Inspect child health over typed M-mode RPC or attach to its serial console
dsx ctrl work status
dsx console work
```

Passing `--disk 128M` (with `--ram 512M` or larger so the staged disk fits
inside the upper half of child RAM) formats an ext4 file under
`/var/lib/diosix/disks/`, seeds your host metadata and default guest kernel
onto it, and stages a **volatile in-RAM copy** to the guest as `/dev/vda`.
Child `VirtioBlk` writes stay in volatile guest RAM for the lifetime of that VM
run and do **not** write back to the host file on `dsx stop`; persistent
storage on the host lives on the root VM's `DIOSIX_DATA` volume
(`/var/lib/diosix/`).

---

## Booting an ISO9660 image

### Why use it
When booting a 64-bit RISC-V live or installer ISO (up to 2 GiB, bounded by the
RAM assigned to the child VM) that contains a gzip-compressed, ELF, or flat
Linux kernel and an initial RAM disk, Diosix stages the ISO near the top of
child RAM, marks it reserved in the child device tree, and boots it through a
freestanding supervisor-mode (S-mode) bootloader shim. The shim resolves
ISO9660 directory entries using both standard identifiers and Rock Ridge (`NM`)
long filenames, enforces fail-closed verified boot via `/chosen` SHA-384
digests (`diosix,kernel-sha384`) or module-lattice digital signature algorithm
(ML-DSA-87) signatures (`diosix,kernel-pubkey` and `diosix,kernel-sig`), and
requires a matching `diosix,initrd-sha384` digest before staging any initial
RAM disk. It exposes the ISO as a read-only VirtIO block device alongside
VirtIO networking, VirtIO-vsock, and a virtual serial console (`dsx console`).
Mainline Diosix omits VirtIO-GPU and VirtIO-Input emulation; graphical guest
displays live on the `gui` branch.

For `guest-shim` launches, `dsx run` computes and injects `diosix,kernel-sha384`
and `diosix,initrd-sha384` automatically into `/chosen`. Pass
`--kernel-sha384 <96-hex>` or `--initrd-sha384 <96-hex>` to override the
computed digests and pin expected payloads explicitly.

> [!NOTE]
> Each child VM stages a single ISO or disk payload (up to 2 GiB, bounded by
> the RAM assigned to the child VM) into volatile guest RAM. Writes to a
> `VirtioBlk` virtual disk persist only in volatile RAM for the lifetime of
> that VM run with no automatic host writeback on `dsx stop`. The bootloader
> shim boots gzip-compressed, ELF, and flat RISC-V kernels or self-contained
> Linux EFI stubs (full UEFI boot-services loaders are not yet supported),
> and it reads only ISO9660, FAT32, and ext2, ext3, or ext4 media.

The catalog also lists raw `.img` installer media, such as the
`openbsd-riscv64` entry (`format = "raw"`, file `install79-riscv64.img`).
`dsx image pull` verifies these images against their pinned digests and
stores them beside ISOs in `/var/lib/diosix/iso/`, but the shim cannot boot
them today: it does not read the OpenBSD UFS2 filesystem or provide the full
UEFI boot services that the OpenBSD loader expects.

### How to run it

1. View configured catalog entries and their pinned SHA-256/SHA-384 digests:

   ```bash
   dsx image catalog
   ```

2. Pull a catalog ISO (or import a local 64-bit RISC-V ISO with an explicit
   digest) and launch it with enough child RAM to hold both the guest OS and
   the staged ISO:

   ```bash
   dsx image pull alpine-riscv64
   dsx run /var/lib/diosix/iso/alpine-standard-3.24.3-riscv64.iso \
       --name alpine-live --vcpus 2 --ram 512M --net wan
   ```

3. Attach to the guest's serial console (press `Ctrl+]` to detach without
   stopping the VM):

   ```bash
   dsx console alpine-live
   ```

---

## Seeding and booting disk images

### Why use it
Pre-built ext4 root filesystems (up to 2 GiB, bounded by assigned child RAM)
need hostname, network settings, and optional NoCloud cloud-init files before
first boot. `dsx disk seed` updates unattached ext4 images in userland via
`debugfs` (avoiding host loop mounts) with `O_NOFOLLOW` confinement and strict
YAML validation. Only public metadata is written—private keys never leave the
parent. When booting a disk image directly through `guest-shim`, the shim
locates kernels and initial RAM disks strictly through structured GPT and MBR
partition tables, FAT32 long filenames (LFN) and 8.3 entries, and ext2, ext3,
and ext4 trees (supporting extents plus direct, single-, double-, and
triple-indirect block pointers), verifying both kernel and initrd against
`/chosen` SHA-384 digests (or ML-DSA-87 kernel signatures) fail-closed before
handoff. Because `VirtioBlk` operates on a volatile in-RAM copy during a child
run, modifications made inside the running child VM do not persist back to the
backing `.img` file after `dsx stop`.

### How to run it

1. Create or copy an ext4 disk image of up to 2 GiB:

   ```bash
   dsx disk create app-disk --size 128M
   ```

2. Seed the disk with a hostname and static internet protocol (IP) address
   matching its target context ID (CID):

   ```bash
   dsx disk seed app-disk --hostname web-01 --ip 10.0.3.2
   ```

3. Boot a kernel with the seeded disk staged in RAM (`--ram 512M` leaves room
   for both guest memory and the 128 MiB in-RAM disk) and attach over serial
   console:

   ```bash
   dsx run diosix-node --name web-01 --disk app-disk --vcpus 2 --ram 512M
   dsx console web-01
   ```

---

## Direct kernel boot

### Why use it
When testing a custom 64-bit or single-core 32-bit RISC-V Linux or BSD kernel,
you can boot the kernel binary directly without wrapping it in an ISO or disk
image. Diosix loads 64-bit and 32-bit ELF kernels, flat RISC-V Linux or BSD
kernel images, and self-contained portable executable (PE) EFI stubs on 64-bit
RISC-V.

32-bit guests run on the dynamic recompiler, which keeps two strict limits:

* It does not emulate the RISC-V vector extension, so `misa.V` reads as `0`
  and vector instructions trap as illegal instructions.
* With paging off (bare mode), the guest reaches only its own RAM and
  registered memory-mapped input/output (MMIO) ranges. Any other address
  raises an access fault, with no aliasing of low or high kernel addresses.

### How to run it

Pass `--initrd` to stage an external initial RAM disk and `--cmdline` to set
kernel boot arguments (`console=hvc0` enables interactive supervisor binary
interface (SBI) console input and output). When launching through `guest-shim`,
you can also pass `--kernel-sha384 <96-hex>` and `--initrd-sha384 <96-hex>` to
pin verified-boot digests explicitly:

```bash
dsx run /var/lib/diosix/images/Image \
    --initrd /var/lib/diosix/images/initramfs.cpio.gz \
    --cmdline "root=/dev/vda rw console=hvc0" \
    --disk app-disk \
    --vcpus 2 \
    --ram 512M \
    --name custom-kernel
```

Diosix maps the kernel and initial RAM disk into child guest physical address
(GPA) memory and records the ramdisk bounds and command line inside the child's
device tree blob (DTB).

To inspect kernel output from early boot:

```bash
# Print buffered kernel boot messages and exit
dsx console custom-kernel --dump

# Or open an interactive console (press Ctrl+] to detach)
dsx console custom-kernel
```

---

## Managing resource quotas

### Why logical VM size and physical quotas are separate
The RAM size and virtual CPU count assigned when creating a VM set the logical
hardware advertised in the guest's DTB. Separately, the M-mode hypervisor
enforces a physical subtree quota:

* On hosts with the RISC-V hypervisor (H) extension, physical pages are
  allocated on demand as the guest touches memory, so you can raise or lower a
  running child VM's physical RAM pool or CPU time share on the fly.
* If a child VM launches grandchild VMs, their memory and CPU consumption draw
  from that child's quota pool, preventing a busy subtree from starving sibling
  VMs or the parent VM.

### How to use it

A VM can lower its own physical CPU (pCPU) share with `--pcpu` on `self`, but
it can never raise its own share again; only its parent can. M-mode also caps
delegation: across all of its children, a parent can hand out at most 90% of
its own pCPU share, so it always keeps time to manage its subtree. A VM cannot
lower its own share below what that ceiling needs to cover existing child
grants.

```bash
# Check your current RAM pool, pCPU share, and delegated child quotas
dsx quota

# Give child VM 2 up to 40% of parent pCPU time and a 512 MiB RAM pool
dsx quota 2 --pcpu 40 --ram 512

# Lower the calling VM's own pCPU share to 75% (only its parent can raise it)
dsx quota self --pcpu 75
```

---

## Saving and restoring live VM checkpoints

### Why use it
For live experiments or fast sandbox cloning on `riscv64` child VMs (`<= 8`
vCPUs), `dsx snapshot` saves quiescent physical RAM pages (`.mem`) alongside an
architectural CPU and virtual device state file (`.arch`) inside a root-only
`0700` directory with `0600` files. Every snapshot manifest (`.snap`) records
SHA-384 digests of `.mem` and `.arch` signed with the host's ML-DSA-87 node
key, and `dsx snapshot restore` and `dsx run --init-from` verify the signature
and digests fail-closed before writing any guest memory. Snapshots are
authenticated and protected by host file permissions, **not** encrypted at
rest; store `/var/lib/diosix/snapshots/` on encrypted host storage if
checkpoint confidentiality at rest is required.

On restore, M-mode denies `.jail`-contained, confidential, DMA-trusted, and
sealed steward or standby-root targets, scrubs dirty zero pages across guest
RAM, clamps restored vCPU privilege bits inside the target stage-2 space, and
re-intersects network and package policies against current parent ceilings so
snapshots never resurrect revoked capabilities. Launching a new VM with
`--init-from` forks live state directly into the child and stamps a unique
`# diosix-clone-id:` and `# diosix-clone-seed:` header so
`/usr/sbin/diosix-clone-watch` (polling every 20 milliseconds) immediately
quarantines interfaces, reseeds guest kernel entropy via `dsx reseed-entropy`
(`RNDADDENTROPY` and `RNDRESEEDCRNG`), purges inherited credentials and per-node
state across 101 path patterns, rotates post-quantum swarm keys, and updates
the clone's media access control (MAC) and IP identity.

### How to use it

```bash
# Save an authenticated RAM checkpoint of running VM 'work'
dsx snapshot save work before-test

# List saved snapshots
dsx snapshot list

# Verify and write saved RAM pages back into child VM 'work'
dsx snapshot restore work before-test

# Fork a zero-stake leaf VM initialized from a verified snapshot
dsx run diosix-node --name work-clone --init-from before-test --leaf

# Remove a snapshot you no longer need
dsx snapshot delete work before-test
```
