// Verification surface facade for ziguard proof harnesses.
//
// Rooted at `hypervisor/` so relative imports stay inside the module path
// without pulling in `hypervisor/main.zig`'s exported M-mode entry point.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

pub const regions = @import("core/physmem/regions.zig");
pub const sv39x4 = @import("hardware/native/cpu/riscv64/sv39x4.zig");
