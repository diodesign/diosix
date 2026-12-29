// Verification surface facade for ziguard proof harnesses.
//
// Rooted at `hypervisor/` so relative imports stay inside the module path
// without pulling in `hypervisor/main.zig`'s exported M-mode entry point.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

pub const hal = @import("core/hal.zig");
pub const regions = @import("core/physmem/regions.zig");
pub const physmem = @import("core/physmem.zig");
pub const physmem_window = @import("core/physmem/window.zig");
pub const riscv = @import("hardware/native/cpu/riscv64/mod.zig");
pub const quota_pcpu = @import("core/guest/quota/pcpu.zig");
pub const quota_resources = @import("core/guest/quota/resources.zig");
pub const containment_policy = @import("core/guest/containment/policy.zig");
pub const vmid = @import("core/guest/vmid.zig");
pub const child_mem_aperture = @import("core/sbi/ipc/child_mem/aperture.zig");
pub const child_mem_gate = @import("core/sbi/ipc/child_mem/gate.zig");
pub const charter_quorum = @import("core/sbi/charter/quorum.zig");
pub const pmp = @import("hardware/native/cpu/riscv64/pmp.zig");
pub const pmp_encode = @import("hardware/native/cpu/riscv64/pmp/encode.zig");
pub const pmp_shield = @import("hardware/native/cpu/riscv64/pmp/shield.zig");
pub const sv39x4 = @import("hardware/native/cpu/riscv64/sv39x4.zig");
