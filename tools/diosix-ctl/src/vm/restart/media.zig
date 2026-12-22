// Pre-Stop Boot Media & Passthrough Validation for `dsx restart` (`GAP-051`).
//
// Resolves and validates ELF/shim images, DTB, initrd, media, SHA-384 digests,
// passthrough specs, and RAM bounds BEFORE stopping the running VM.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const loader = @import("../../loader.zig");
const sysconfig = @import("../../sysconfig.zig");
const fdt_patch = @import("../fdt_patch.zig");
const vm_passthrough = @import("../passthrough.zig");
const run_verify = @import("../run/verify.zig");
const vm_stage = @import("../stage.zig");
const sidecar = @import("sidecar.zig");

pub const ValidatedRestartMedia = struct {
    img_ref: []const u8,
    elf_data: []u8,
    swapped_shim: ?[]u8 = null,
    extra_payload: []const u8 = &.{},
    dtb_data: []u8,
    initrd_data: []u8 = &.{},
    media_data: []u8 = &.{},
    arch: api.TargetArch,
    ram_mb: usize,
    ram_bytes: usize,
    ram_pages: usize,
    quota_mb: usize,
    quota_pages: usize,
    is_shim: bool,
    kernel_sha384: ?[run_verify.SHA384_DIGEST_LEN]u8 = null,
    initrd_sha384: ?[run_verify.SHA384_DIGEST_LEN]u8 = null,
    mmios: [vm_passthrough.MAX_PASSTHROUGH_RANGES]vm_passthrough.MmioRangeSpec =
        undefined,
    mmio_count: usize = 0,
    irqs: [vm_passthrough.MAX_PASSTHROUGH_IRQS]vm_passthrough.IrqSpec =
        undefined,
    irq_count: usize = 0,
    keep_fdt: [vm_passthrough.MAX_KEEP_FDT_PREFIXES][]const u8 = undefined,
    keep_fdt_count: usize = 0,

    pub fn deinit(self: *ValidatedRestartMedia) void {
        common.unmapBinaryFile(self.media_data);
        common.unmapBinaryFile(self.initrd_data);
        common.unmapBinaryFile(self.dtb_data);
        if (self.swapped_shim) |s| common.unmapBinaryFile(s);
        common.unmapBinaryFile(self.elf_data);
    }
};

/// Resolves & validates ALL boot media, DTB, initrd, verified-boot digests,
/// passthrough specs, and RAM sizing BEFORE stopping the running VM.
pub fn prevalidateRestartMedia(
    saved: *const sidecar.SavedGuest,
    sys_cfg: sysconfig.SystemConfig,
) !ValidatedRestartMedia {
    const img_ref: []const u8 = if (saved.image.len > 0)
        saved.image
    else if (saved.disk.len > 0 or saved.cdrom.len > 0)
        "guest-shim"
    else
        "default";
    const elf_data = (try vm_stage.resolveElfImage(img_ref)) orelse
        return error.ImageNotFound;
    errdefer common.unmapBinaryFile(elf_data);
    var swapped_shim: ?[]u8 = null;
    errdefer if (swapped_shim) |s| common.unmapBinaryFile(s);
    var extra_payload: []const u8 = &.{};
    if (!std.mem.eql(u8, img_ref, "guest-shim") and
        loader.requiresShimBoot(img_ref, elf_data))
    {
        if (vm_stage.resolveElfImage("guest-shim") catch null) |sd| {
            extra_payload = elf_data;
            swapped_shim = sd;
        }
    }
    const kernel_data = swapped_shim orelse elf_data;
    const is_shim = std.mem.eql(u8, img_ref, "guest-shim") or
        swapped_shim != null;
    const dtb_data = try fdt_patch.loadHostOrCustomDtb(saved.dtb_path);
    errdefer common.unmapBinaryFile(dtb_data);

    var initrd_data: []u8 = &.{};
    errdefer common.unmapBinaryFile(initrd_data);
    if (saved.initrd_str) |ir_path| {
        initrd_data = (vm_stage.resolveElfImage(ir_path) catch null) orelse
            try common.readBinaryFileNoFollow(
                ir_path,
                common.MAX_ELF_FILE_SIZE,
            );
    }

    var media_data: []u8 = &.{};
    errdefer common.unmapBinaryFile(media_data);
    const mpath = if (saved.cdrom.len > 0) saved.cdrom else saved.disk;
    if (is_shim and extra_payload.len == 0 and mpath.len > 0) {
        const allow_dir = if (saved.cdrom.len > 0)
            sys_cfg.isoDir()
        else
            sys_cfg.disksDir();
        if (!common.isSafeStoragePath(mpath, allow_dir)) {
            return error.UnsafePath;
        }
        media_data = try common.readBinaryFileNoFollow(
            mpath,
            common.MAX_MEDIA_FILE_SIZE,
        );
    }

    const arch = loader.checkGuestArch(kernel_data, saved.target_arch) orelse
        return error.ArchMismatch;
    const ram_mb = common.parseMemorySizeMbStrict(saved.ram) orelse
        return error.InvalidRamSize;
    const ram_bytes = try std.math.mul(usize, ram_mb, 1024 * 1024);
    const ram_pages = (try std.math.mul(usize, ram_mb, common.KB_PER_MB)) /
        common.PAGE_SIZE_KB;
    const quota_mb = @max(ram_mb, saved.ram_quota_mb);
    const quota_pages = (try std.math.mul(usize, quota_mb, common.KB_PER_MB)) /
        common.PAGE_SIZE_KB;

    var out = ValidatedRestartMedia{
        .img_ref = img_ref,
        .elf_data = elf_data,
        .swapped_shim = swapped_shim,
        .extra_payload = extra_payload,
        .dtb_data = dtb_data,
        .initrd_data = initrd_data,
        .media_data = media_data,
        .arch = arch,
        .ram_mb = ram_mb,
        .ram_bytes = ram_bytes,
        .ram_pages = ram_pages,
        .quota_mb = quota_mb,
        .quota_pages = quota_pages,
        .is_shim = is_shim,
    };
    if (saved.kernel_sha384.len > 0) {
        out.kernel_sha384 = try run_verify.decodeSha384Hex(saved.kernel_sha384);
    }
    if (saved.initrd_sha384.len > 0) {
        out.initrd_sha384 = try run_verify.decodeSha384Hex(saved.initrd_sha384);
    }
    out.mmio_count = try sidecar.parseMmiosCsv(saved.mmios_csv, &out.mmios);
    out.irq_count = try sidecar.parseIrqsCsv(saved.irqs_csv, &out.irqs);
    out.keep_fdt_count = sidecar.parsePrefixesCsv(
        saved.keep_fdt_csv,
        &out.keep_fdt,
    );
    return out;
}

test "vm/restart/media: GAP-051 rejects missing image before stop" {
    std.testing.refAllDecls(@This());
    const missing = sidecar.SavedGuest{
        .cid = 2,
        .name = "missing",
        .image = "/nonexistent/diosix-missing-image.elf",
        .vcpus = 1,
        .ram = "256 MB",
    };
    const cfg = sysconfig.SystemConfig.initDefaults();
    try std.testing.expectError(
        error.ImageNotFound,
        prevalidateRestartMedia(&missing, cfg),
    );
}
