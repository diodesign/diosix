// Verification surface facade for ziguard proof harnesses.
//
// Rooted at `hypervisor/` so relative imports stay inside the module path
// without pulling in `hypervisor/main.zig`'s exported M-mode entry point.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

pub const alloc = @import("core/alloc.zig");
pub const buddy = @import("core/physmem/buddy.zig");
pub const hal = @import("core/hal.zig");
pub const regions = @import("core/physmem/regions.zig");
pub const physmem = @import("core/physmem.zig");
pub const physmem_discovery = @import("core/physmem/discovery.zig");
pub const physmem_window = @import("core/physmem/window.zig");
pub const dt = @import("core/dt.zig");
pub const pcore = @import("core/pcore.zig");
pub const pcore_dispatch = @import("core/pcore/dispatch.zig");
pub const scheduler = @import("core/scheduler.zig");
pub const scheduler_engine = @import("core/scheduler/engine.zig");
pub const scheduler_quota = @import("core/scheduler/quota.zig");
pub const sbi = @import("core/sbi.zig");
pub const sbi_diosix = @import("core/sbi/diosix.zig");
pub const sbi_diosix_lifecycle = @import("core/sbi/diosix/lifecycle.zig");
pub const sbi_diosix_lifecycle_run =
    @import("core/sbi/diosix/lifecycle/run.zig");
pub const sbi_diosix_quota = @import("core/sbi/diosix/quota.zig");
pub const sbi_standard = @import("core/sbi/standard.zig");
pub const sbi_standard_dbcn = @import("core/sbi/standard/dbcn.zig");
pub const sbi_standard_hsm = @import("core/sbi/standard/hsm.zig");
pub const sbi_charter = @import("core/sbi/charter.zig");
pub const sbi_charter_state = @import("core/sbi/charter/state.zig");
pub const sbi_children = @import("core/sbi/children.zig");
pub const sbi_console = @import("core/sbi/console.zig");
pub const sbi_containment = @import("core/sbi/containment.zig");
pub const sbi_ctrl = @import("core/sbi/ctrl.zig");
pub const sbi_entropy = @import("core/sbi/entropy.zig");
pub const sbi_info = @import("core/sbi/info.zig");
pub const sbi_ipc = @import("core/sbi/ipc.zig");
pub const sbi_child_mem = @import("core/sbi/ipc/child_mem.zig");
pub const sbi_child_mem_pages = @import("core/sbi/ipc/child_mem/pages.zig");
pub const sbi_mission = @import("core/sbi/mission.zig");
pub const sbi_mission_seal = @import("core/sbi/mission/seal.zig");
pub const sbi_mission_tally = @import("core/sbi/mission/tally.zig");
pub const sbi_snapshot = @import("core/sbi/snapshot.zig");
pub const sbi_snapshot_devices = @import("core/sbi/snapshot/devices.zig");
pub const sbi_steward = @import("core/sbi/steward.zig");
pub const dsa = @import("core/dsa.zig");
pub const rbtree = @import("core/dsa/rbtree.zig");
pub const sched_quota_budget = @import("core/scheduler/quota/budget.zig");
pub const vm = @import("core/vm.zig");
pub const vm_mapping = @import("core/vm/mapping.zig");
pub const vm_pmp = @import("core/vm/pmp.zig");
pub const vm_reclaim = @import("core/vm/reclaim.zig");
pub const vm_transfer = @import("core/vm/transfer.zig");
pub const riscv = @import("hardware/native/cpu/riscv64/mod.zig");
pub const xint = @import("hardware/native/cpu/riscv64/xint.zig");
pub const xint_csr = @import("hardware/native/cpu/riscv64/xint/csr.zig");
pub const xint_exception =
    @import("hardware/native/cpu/riscv64/xint/exception.zig");
pub const xint_fatal = @import("hardware/native/cpu/riscv64/xint/fatal.zig");
pub const xint_fp = @import("hardware/native/cpu/riscv64/xint/fp.zig");
pub const xint_interrupt =
    @import("hardware/native/cpu/riscv64/xint/interrupt.zig");
pub const xint_external =
    @import("hardware/native/cpu/riscv64/xint/interrupt/external.zig");
pub const xint_state = @import("hardware/native/cpu/riscv64/xint/state.zig");
pub const xint_mmio = @import("hardware/native/cpu/riscv64/xint/mmio.zig");
pub const quota_pcpu = @import("core/guest/quota/pcpu.zig");
pub const quota_resources = @import("core/guest/quota/resources.zig");
pub const guest_quota = @import("core/guest/quota.zig");
pub const guest_quota_policy = @import("core/guest/quota/policy.zig");
pub const guest_quota_accounting = @import("core/guest/quota/accounting.zig");
pub const guest_quota_nodes = @import("core/guest/quota/nodes.zig");
pub const vcore = @import("core/vcore.zig");
pub const guest = @import("core/guest.zig");
pub const guest_dtb = @import("core/guest/dtb.zig");
pub const guest_failover = @import("core/guest/failover.zig");
pub const guest_failover_reparent =
    @import("core/guest/failover/reparent.zig");
pub const guest_golden = @import("core/guest/golden.zig");
pub const guest_golden_policy = @import("core/guest/golden/policy.zig");
pub const guest_lifecycle = @import("core/guest/lifecycle.zig");
pub const guest_lineage = @import("core/guest/lineage.zig");
pub const guest_lineage_table = @import("core/guest/lineage/table.zig");
pub const guest_manifest = @import("core/guest/manifest.zig");
pub const guest_manifest_exec = @import("core/guest/manifest/exec.zig");
pub const guest_net = @import("core/guest/net.zig");
pub const guest_net_policy = @import("core/guest/net/policy.zig");
pub const guest_net_inspect = @import("core/guest/net/inspect.zig");
pub const guest_net_inspect_policy =
    @import("core/guest/net/inspect/policy.zig");
pub const guest_tripwire = @import("core/guest/tripwire.zig");
pub const containment = @import("core/guest/containment.zig");
pub const containment_policy = @import("core/guest/containment/policy.zig");
pub const vmid = @import("core/guest/vmid.zig");
pub const child_mem_aperture = @import("core/sbi/ipc/child_mem/aperture.zig");
pub const child_mem_gate = @import("core/sbi/ipc/child_mem/gate.zig");
pub const charter_quorum = @import("core/sbi/charter/quorum.zig");
pub const mission_mldsa87 = @import("core/sbi/mission/mldsa87.zig");
pub const mission_policy = @import("core/sbi/mission/policy.zig");
pub const snapshot_policy = @import("core/sbi/snapshot/policy.zig");
pub const failover_plan = @import("core/guest/failover/plan.zig");
pub const dtb_filter = @import("core/guest/dtb/filter.zig");
pub const queues = @import("core/guest/queues.zig");
pub const queues_ctrl = @import("core/guest/queues/ctrl.zig");
pub const pmp = @import("hardware/native/cpu/riscv64/pmp.zig");
pub const pmp_encode = @import("hardware/native/cpu/riscv64/pmp/encode.zig");
pub const pmp_shield = @import("hardware/native/cpu/riscv64/pmp/shield.zig");
pub const sv39x4 = @import("hardware/native/cpu/riscv64/sv39x4.zig");
pub const clint = @import("hardware/native/drivers/clint.zig");
pub const discovery = @import("hardware/native/discovery.zig");
pub const fdt = @import("hardware/native/fdt.zig");
pub const fdt_node = @import("hardware/native/fdt/node.zig");
pub const dt_prop = @import("core/dt/prop.zig");
pub const dt_blob = @import("core/dt/blob.zig");
pub const dt_serialize = @import("core/dt/serialize.zig");
pub const metadata = @import("core/metadata.zig");
pub const hv_main = @import("main.zig");
pub const boot = @import("core/boot.zig");
pub const boot_init = @import("core/boot/init.zig");
pub const boot_policy = @import("core/boot/policy.zig");
pub const loader = @import("core/loader.zig");
pub const passthrough = @import("core/passthrough.zig");
pub const passthrough_iommu = @import("core/passthrough/iommu.zig");
pub const passthrough_plic = @import("core/passthrough/plic.zig");
pub const passthrough_plic_fdt = @import("core/passthrough/plic/fdt.zig");
pub const debug = @import("core/debug.zig");
pub const status = @import("core/status.zig");
