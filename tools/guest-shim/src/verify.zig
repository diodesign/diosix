// Verification surface facade for `guest-shim` ziguard proof harnesses.
//
// Rooted at `tools/guest-shim/src/` so proof harnesses import `loader`,
// `fdt`, `efi`, `initrd`, `fs`, `ext`, `storage`, and `integrity` without
// pulling in `main.zig`'s freestanding `_start` assembly entry point.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

pub const loader = @import("loader.zig");
pub const fdt = @import("fdt.zig");
pub const efi = @import("efi.zig");
pub const initrd = @import("initrd.zig");
pub const fs = @import("fs.zig");
pub const ext = @import("fs/ext.zig");
pub const storage = @import("storage.zig");
pub const integrity = @import("integrity.zig");
