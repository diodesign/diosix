// Diosix SBI guest and hypervisor telemetry query handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const physmem = @import("../physmem.zig");
const boot = @import("../boot.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

extern const project_version: [*:0]const u8;
extern const git_branch: [*:0]const u8;
extern const git_revision: [*:0]const u8;
extern const build_date: [*:0]const u8;
extern const zig_version: [*:0]const u8;
extern const cpu_arch: [*:0]const u8;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Decoded arguments for `DIOSIX.GET_INFO` supporting both 2-arg legacy
/// `(gpa, len)` and 3-arg `(target_cid, gpa, len)` calling forms.
pub const GetInfoArgs = struct {
    target_cid: usize,
    info_gpa: usize,
    info_len: usize,
};

/// Decodes `DIOSIX.GET_INFO` registers `(a0, a1, a2)`.
pub fn decodeGetInfoArgs(a0: usize, a1: usize, a2: usize) GetInfoArgs {
    const is_cid = a0 < sbi_core.MAX_USER_CID_DISCRIMINATOR;
    return .{
        .target_cid = if (is_cid) a0 else guest.CID_SELF,
        .info_gpa = if (is_cid) a1 else a0,
        .info_len = if (is_cid) a2 else a1,
    };
}

/// Snapshot of a guest's telemetry scalars read by `handleGetInfoWith`.
pub const GuestTelemetry = struct {
    has_parent: bool = false,
    is_trusted: bool = false,
    is_pmp_fallback: bool = false,
    target_arch: u8 = 0,
    range_size: usize = 0,
    used_ram: usize = 0,
    max_ram: usize = 0,
    used_vcpus: usize = 0,
    max_vcpus: usize = 0,
    vcpus: usize = 0,
    del_pcpu: u32 = 0,
    del_ram: usize = 0,
    pcpu_quota_pct: u32 = 0,
    throttled: u32 = 0,
    stage2_faults: u64 = 0,
    mmio_traps: u64 = 0,
    active_ticks: u64 = 0,
    wait_ticks: u64 = 0,
};

/// Handles `DIOSIX.GET_INFO` parameterized over runtime operations.
pub fn handleGetInfoWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const args = decodeGetInfoArgs(a0, a1, a2);
    if (args.info_len != 0 and args.info_len < @sizeOf(interface.GuestInfo)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (args.info_gpa == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(usize, args.info_gpa, @sizeOf(interface.GuestInfo)) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (args.target_cid == guest.CID_PARENT) {
        Ops.recordViolation(g, interface.DIOSIX.GET_INFO, args.target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const target_cid_u32 = std.math.cast(u32, args.target_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const tg = Ops.acquireGuestByCid(g, args.target_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(tg);

    if (args.target_cid != guest.CID_SELF and !Ops.isDirectChild(g, tg)) {
        Ops.recordViolation(g, interface.DIOSIX.GET_INFO, args.target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const is_self = (tg == g);
    const snap = Ops.snapshotGuestTelemetry(tg);
    const has_parent = snap.has_parent;
    const max_u = std.math.maxInt(usize);
    const eff_ram: usize = if (snap.range_size > 0)
        snap.range_size / physmem.PageSize
    else if (!has_parent)
        sbi_core.DEFAULT_ROOT_RAM_BYTES / physmem.PageSize
    else if (snap.used_ram > 0 and snap.used_ram != max_u)
        snap.used_ram
    else if (snap.max_ram > 0 and snap.max_ram != max_u)
        snap.max_ram
    else
        sbi_core.DEFAULT_CHILD_RAM_BYTES / physmem.PageSize;

    const child_count: usize = if (is_self) Ops.countDirectChildren(tg) else 0;
    const max_u32: u64 = std.math.maxInt(u32);
    const cpu_khz: u32 = @intCast(@min(snap.active_ticks / 1_000, max_u32));
    const wait_khz: u32 = @intCast(@min(snap.wait_ticks / 1_000, max_u32));
    const self_parent_id = if (has_parent)
        guest.CID_PARENT
    else
        interface.NO_PARENT_CID;

    // DSX-073: Never expose global free RAM bytes to non-root VMs even if
    // max_ram == max_u.
    const free_ram_bytes: usize = if (!has_parent and snap.max_ram == max_u)
        Ops.getFreeRamBytes()
    else
        0;

    const info = interface.GuestInfo{
        .guest_id = if (is_self) guest.CID_SELF else args.target_cid,
        .parent_id = if (is_self) self_parent_id else guest.CID_SELF,
        .is_trusted = if (snap.is_trusted) 1 else 0,
        .has_parent = if (has_parent) 1 else 0,
        .target_arch = snap.target_arch,
        .assigned_cid = if (is_self)
            @intCast(guest.CID_SELF)
        else
            target_cid_u32,
        .cpu_khz_ticks = cpu_khz,
        .vcpus = snap.vcpus,
        .self_ram_pages = eff_ram,
        .used_vcpus = if (is_self and snap.used_vcpus > 0)
            snap.used_vcpus
        else
            snap.vcpus,
        .max_vcpus = if (snap.max_vcpus == max_u)
            guest.DEFAULT_ROOT_MAX_VCPUS
        else
            snap.max_vcpus,
        .used_ram_pages = if (snap.used_ram > 0 and snap.used_ram != max_u)
            snap.used_ram
        else if (has_parent and snap.is_pmp_fallback)
            eff_ram
        else
            0,
        .max_ram_pages = if (snap.max_ram == max_u)
            (if (free_ram_bytes > 0)
                free_ram_bytes / physmem.PageSize
            else
                eff_ram)
        else
            snap.max_ram,
        .child_count = child_count,
        .pcpu_quota_pct = snap.pcpu_quota_pct,
        .delegated_pcpu_pct = if (is_self) snap.del_pcpu else 0,
        .delegated_ram_pages = if (is_self) snap.del_ram else 0,
        .runqueue_wait_khz_ticks = wait_khz,
        .throttled_windows = snap.throttled,
        .stage2_faults = snap.stage2_faults,
        .mmio_traps = snap.mmio_traps,
    };

    Ops.writeGuestInfo(g, args.info_gpa, info) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

/// Formats `misa` into a NUL-terminated RISC-V ISA string in `out`.
pub fn formatIsaString(
    misa: usize,
    out: *[interface.HOST_CPU_ISA_LEN]u8,
) void {
    @memset(out, 0);
    var isa_buf: [interface.HOST_CPU_ISA_LEN - 1]u8 = undefined;
    const is_64 = (misa & arch.IsaExtension.MXL_64) != 0 or
        builtin.target.cpu.arch == .riscv64;
    const base_str = if (is_64) "RV64" else "RV32";
    for (base_str, 0..) |ch, i| isa_buf[i] = ch;
    var isa_len: usize = base_str.len;

    for ("IMAFDCSUH") |ch| {
        const bit = @as(usize, 1) << @intCast(ch - 'A');
        if ((misa & bit) != 0 and isa_len < isa_buf.len) {
            isa_buf[isa_len] = ch;
            isa_len += 1;
        }
    }
    if (isa_len == base_str.len) {
        const fallback = if (is_64) "RV64GC" else "RV32IMAFDC";
        for (fallback, 0..) |ch, i| out[i] = ch;
    } else {
        for (0..isa_len) |i| out[i] = isa_buf[i];
    }
}

/// Concatenates `segments` into `buf`, silently truncating at `buf.len`.
pub fn appendSegmentsTruncated(buf: []u8, segments: []const []const u8) void {
    var pos: usize = 0;
    for (segments) |seg| {
        if (pos >= buf.len) break;
        const avail = buf.len - pos;
        const copy_len: usize = @min(avail, seg.len);
        for (0..copy_len) |i| buf[pos + i] = seg[i];
        pos += copy_len;
    }
}

/// Handles `DIOSIX.GET_HV_INFO` parameterized over runtime operations.
pub fn handleGetHvInfoWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    buf_gpa: usize,
    buf_len: usize,
) void {
    if (!Ops.enforceDiosixCall(g, interface.DIOSIX.GET_HV_INFO, 0, 0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (buf_len < @sizeOf(interface.HypervisorInfo)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (buf_gpa == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    _ = std.math.add(
        usize,
        buf_gpa,
        @sizeOf(interface.HypervisorInfo),
    ) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };

    var info = interface.HypervisorInfo{};
    const is_root = !Ops.hasParent(g);
    const can_see_charter = is_root or
        Ops.isSteward(g) or
        Ops.hasVotingStake(g);

    const parsed_ver = Ops.parseVersion();
    info.version_major = parsed_ver.major;
    info.version_minor = parsed_ver.minor;
    info.version_patch = parsed_ver.patch;

    Ops.copyBuildCommit(&info.build_commit);

    const is_stable = (info.version_minor % 2) == 0;
    const channel = if (is_stable) "stable" else "beta";
    info.features = interface.HypervisorFeature.DYNAREC |
        interface.HypervisorFeature.VIRTIO_VSOCK;
    if (is_stable) info.features |= interface.HypervisorFeature.RELEASE_STABLE;
    if (can_see_charter and Ops.isCharterSealed()) {
        info.features |= interface.HypervisorFeature.CHARTER_SEALED;
    }
    if (Ops.hasHardwareVirt()) {
        info.features |= interface.HypervisorFeature.HARDWARE_VIRT |
            interface.HypervisorFeature.STAGE2_PAGING;
    }

    info.host_physical_cores = Ops.getOnlineCpuCount();
    info.host_timer_freq_hz = Ops.getHostTimerFreqHz();
    // DSX-073: Restrict live host RAM/heap metrics strictly to top-level Root
    // VM to eliminate cross-sibling memory-delta covert channels.
    if (is_root) {
        info.host_total_ram_kb = @intCast(Ops.getTotalRamBytes() / 1024);
        info.host_free_ram_kb = @intCast(Ops.getFreeRamBytes() / 1024);
        info.hv_reserved_bytes = @intCast(Ops.getHvReservedBytes());
        info.hv_heap_free_bytes = @intCast(Ops.getTotalFreeHeapBytes());
    }

    Ops.formatBuildDesc(&info.build_desc, channel);
    Ops.formatIsa(Ops.readMisa(), &info.host_cpu_isa);

    Ops.writeHvInfo(g, buf_gpa, info) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

const NativeInfoOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;
    const G = GuestPtr;
    const I = interface;

    pub const reply = @import("info.zig").reply;
    pub const enforceDiosixCall = guest.containment_mod.enforceDiosixCall;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const isCharterSealed = charter.isCharterSealed;
    pub const getTotalRamBytes = physmem.getTotalRamBytes;
    pub const getFreeRamBytes = physmem.getFreeRamBytes;
    pub const getTotalFreeHeapBytes = pcore.getTotalFreeHeapBytes;
    pub const getOnlineCpuCount = riscv.getOnlineCpuCount;
    pub const getHostTimerFreqHz = boot.getHostTimerFreqHz;
    pub const readMisa = riscv.readMisa;
    pub const formatIsa = formatIsaString;

    pub fn hasParent(g: G) bool {
        return g.hasParent();
    }
    pub fn isSteward(g: G) bool {
        return g.loadSteward();
    }
    pub fn hasVotingStake(g: G) bool {
        return g.loadVotingStake();
    }
    pub fn isDirectChild(parent: G, child: G) bool {
        return child.loadParent() == parent;
    }
    pub fn acquireGuestByCid(g: G, cid: usize) ?G {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: G) void {
        g.releaseRef();
    }
    pub fn countDirectChildren(tg: G) usize {
        const s = tg.tree_lock.lock();
        defer tg.tree_lock.unlock(s);
        return tg.children.count();
    }
    pub fn snapshotGuestTelemetry(tg: G) GuestTelemetry {
        const now = if (builtin.is_test) 0 else riscv.readTime();
        var active_ticks: u64 = 0;
        var wait_ticks: u64 = 0;
        {
            const vs = tg.vcores_lock.lock();
            defer tg.vcores_lock.unlock(vs);
            var vc_it = tg.vcores.start;
            while (vc_it) |node| : (vc_it = node.next) {
                const tvc = node.contents;
                active_ticks +|= @atomicLoad(
                    u64,
                    &tvc.active_ticks,
                    .monotonic,
                );
                wait_ticks +|= @atomicLoad(u64, &tvc.wait_ticks, .monotonic);
                const ld = @atomicLoad(
                    u64,
                    &tvc.last_dispatched_time,
                    .monotonic,
                );
                if (tvc.getRunningCpu() != null and
                    !@atomicLoad(bool, &tvc.wfi_blocked, .acquire) and
                    ld > 0 and now > ld)
                {
                    active_ticks +|= now -| ld;
                }
            }
        }
        const q = &tg.quotas;
        return .{
            .has_parent = tg.hasParent(),
            .is_trusted = tg.loadTrusted(),
            .is_pmp_fallback = tg.space.mode == .pmp_fallback,
            .target_arch = @backingInt(tg.target_arch),
            .range_size = tg.space.range_size,
            .used_ram = @atomicLoad(usize, &q.used_ram_pages, .acquire),
            .max_ram = @atomicLoad(usize, &q.max_ram_pages, .acquire),
            .used_vcpus = @atomicLoad(usize, &q.used_vcpus, .acquire),
            .max_vcpus = @atomicLoad(usize, &q.max_vcpus, .acquire),
            .vcpus = tg.getVcoreCount(),
            .del_pcpu = @atomicLoad(u32, &q.delegated_pcpu_pct, .acquire),
            .del_ram = @atomicLoad(usize, &q.delegated_ram_pages, .acquire),
            .pcpu_quota_pct = @atomicLoad(u32, &q.pcpu_quota_pct, .acquire),
            .throttled = @atomicLoad(u32, &q.throttled_windows, .acquire),
            .stage2_faults = @atomicLoad(u64, &q.stage2_faults, .acquire),
            .mmio_traps = @atomicLoad(u64, &q.mmio_traps, .acquire),
            .active_ticks = active_ticks,
            .wait_ticks = wait_ticks,
        };
    }
    pub fn writeGuestInfo(g: G, gpa: usize, out: I.GuestInfo) anyerror!void {
        return g.space.writeGuestStruct(I.GuestInfo, gpa, out);
    }
    pub fn writeHvInfo(g: G, gpa: usize, out: I.HypervisorInfo) anyerror!void {
        return g.space.writeGuestStruct(I.HypervisorInfo, gpa, out);
    }
    pub fn hasHardwareVirt() bool {
        return !builtin.is_test and riscv.hasHExtension();
    }
    pub fn getHvReservedBytes() usize {
        return physmem.getHvRegion().size;
    }
    pub fn parseVersion() sbi_core.ParsedVersion {
        return sbi_core.parseVersionString(
            std.mem.trim(u8, std.mem.span(project_version), " \t\r\n"),
        );
    }
    pub fn copyBuildCommit(out: *[I.BUILD_COMMIT_LEN]u8) void {
        const rev = std.mem.trim(u8, std.mem.span(git_revision), " \t\r\n");
        const n: usize = @min(rev.len, out.len - 1);
        for (0..n) |i| out[i] = rev[i];
    }
    pub fn formatBuildDesc(out: *[I.BUILD_DESC_LEN]u8, ch: []const u8) void {
        const ver = std.mem.trim(u8, std.mem.span(project_version), " \t\r\n");
        const rev = std.mem.trim(u8, std.mem.span(git_revision), " \t\r\n");
        const s = std.mem.span;
        appendSegmentsTruncated(out[0 .. out.len - 1], &.{
            "Version ", ver,           " (",     ch,
            ") ",       s(git_branch), "/",      rev,
            " ",        s(build_date), " (Zig ", s(zig_version),
            " ",        s(cpu_arch),   ")",
        });
    }
};

pub fn handleGetInfo(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    handleGetInfoWith(NativeInfoOps, vc, ctx, g, a0, a1, a2);
}

pub fn handleGetHvInfo(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    buf_gpa: usize,
    buf_len: usize,
) void {
    handleGetHvInfoWith(NativeInfoOps, vc, ctx, g, buf_gpa, buf_len);
}

test "sbi/info tests" {
    _ = @import("info/tests.zig");
    std.testing.refAllDecls(@This());
}
