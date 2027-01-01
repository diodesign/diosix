// Formal verification proofs for `DIOSIX.GET_INFO`, `DIOSIX.GET_HV_INFO`,
// `formatIsaString`, and DSX-073 covert-channel closure
// (`hypervisor/core/sbi/info.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const arch = @import("interface").riscv;
const sbi = hv.sbi;
const guest = hv.guest;
const physmem = hv.physmem;
const info = hv.sbi_info;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    caller_has_parent: bool = false,
    caller_is_steward: bool = false,
    caller_voting_stake: bool = false,
    charter_sealed: bool = false,
    hw_virt: bool = false,
    target_exists: bool = true,
    target_is_self: bool = true,
    target_direct: bool = true,
    child_count: usize = 3,
    snap: info.GuestTelemetry = .{},
    total_ram_bytes: usize = 64 * 1024 * 1024,
    free_ram_bytes: usize = 32 * 1024 * 1024,
    hv_reserved_bytes: usize = 4 * 1024 * 1024,
    heap_free_bytes: usize = 1024 * 1024,
    online_cpus: u32 = 4,
    timer_hz: u32 = 10_000_000,
    misa: usize = arch.IsaExtension.MXL_64 | arch.IsaExtension.gc,
    ver_minor_even: bool = true,
    fail_write: bool = false,
    expected_cid: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    free_ram_reads: u8 = 0,
    total_ram_reads: u8 = 0,
    hv_res_reads: u8 = 0,
    heap_reads: u8 = 0,
    wrote_ginfo: bool = false,
    out_ginfo: iface.GuestInfo = std.mem.zeroes(iface.GuestInfo),
    wrote_hvinfo: bool = false,
    out_hvinfo: iface.HypervisorInfo = .{},
    wrote_gpa: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockInfoOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, _: usize, _: usize) bool {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.GET_HV_INFO,
            "INV-INF-001: containment checked for GET_HV_INFO",
        );
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and cid == st.expected_cid,
            "INV-INF-001: violation forwards exact target_cid on caller",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-INF-001: hasParent on caller");
        return st.caller_has_parent;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 1, "INV-INF-001: isSteward on caller");
        return st.caller_is_steward;
    }
    pub fn hasVotingStake(g: u8) bool {
        ziguard.assert(g == 1, "INV-INF-001: votingStake on caller");
        return st.caller_voting_stake;
    }
    pub fn isCharterSealed() bool {
        return st.charter_sealed;
    }
    pub fn hasHardwareVirt() bool {
        return st.hw_virt;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.expected_cid,
            "INV-INF-001: acquireGuestByCid forwards exact target_cid",
        );
        if (!st.target_exists) return null;
        st.refs += 1;
        return if (st.target_is_self) 1 else 2;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 1 or target == 2) and st.refs == 1,
            "INV-INF-001: balanced target ref",
        );
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and st.refs == 1, "INV-INF-001: ref held");
        return c == 2 and st.target_direct;
    }
    pub fn countDirectChildren(tg: u8) usize {
        ziguard.assert(tg == 1 and st.refs == 1, "INV-INF-002: self only");
        return st.child_count;
    }
    pub fn snapshotGuestTelemetry(_: u8) info.GuestTelemetry {
        ziguard.assert(st.refs == 1, "INV-INF-002: telemetry under ref");
        return st.snap;
    }
    pub fn getTotalRamBytes() usize {
        st.total_ram_reads += 1;
        return st.total_ram_bytes;
    }
    pub fn getFreeRamBytes() usize {
        st.free_ram_reads += 1;
        return st.free_ram_bytes;
    }
    pub fn getHvReservedBytes() usize {
        st.hv_res_reads += 1;
        return st.hv_reserved_bytes;
    }
    pub fn getTotalFreeHeapBytes() usize {
        st.heap_reads += 1;
        return st.heap_free_bytes;
    }
    pub fn getOnlineCpuCount() u32 {
        return st.online_cpus;
    }
    pub fn getHostTimerFreqHz() u32 {
        return st.timer_hz;
    }
    pub fn readMisa() usize {
        return st.misa;
    }
    pub fn parseVersion() sbi.ParsedVersion {
        return .{
            .major = 1,
            .minor = if (st.ver_minor_even) 2 else 3,
            .patch = 0,
        };
    }
    pub fn copyBuildCommit(out: *[iface.BUILD_COMMIT_LEN]u8) void {
        out[0] = 'a';
    }
    pub fn formatBuildDesc(
        out: *[iface.BUILD_DESC_LEN]u8,
        channel: []const u8,
    ) void {
        const exp_ch: u8 = if (st.ver_minor_even) 's' else 'b';
        ziguard.assert(
            channel.len > 0 and channel[0] == exp_ch,
            "INV-INF-003: release channel matches version_minor parity",
        );
        out[0] = channel[0];
    }
    pub fn formatIsa(
        misa: usize,
        out: *[iface.HOST_CPU_ISA_LEN]u8,
    ) void {
        ziguard.assert(misa == st.misa, "INV-INF-003: misa forwarded");
        out[0] = 'R';
        out[1] = 'V';
    }
    pub fn writeGuestInfo(
        g: u8,
        gpa: usize,
        out: iface.GuestInfo,
    ) anyerror!void {
        ziguard.assert(g == 1, "INV-INF-002: writeGuestInfo on caller");
        st.wrote_gpa = gpa;
        if (st.fail_write) return error.Fault;
        st.wrote_ginfo = true;
        st.out_ginfo = out;
    }
    pub fn writeHvInfo(
        g: u8,
        gpa: usize,
        out: iface.HypervisorInfo,
    ) anyerror!void {
        ziguard.assert(g == 1, "INV-INF-003: writeHvInfo on caller");
        st.wrote_gpa = gpa;
        if (st.fail_write) return error.Fault;
        st.wrote_hvinfo = true;
        st.out_hvinfo = out;
    }
};

pub export fn proof_info_guest_telemetry_and_opacity() void {
    const use_legacy = ziguard.any(bool);
    const a0: usize = if (use_legacy)
        ziguard.anyRange(
            usize,
            sbi.MAX_USER_CID_DISCRIMINATOR,
            sbi.MAX_USER_CID_DISCRIMINATOR + 8,
        )
    else
        ziguard.anyRange(usize, 0, 3);
    const a1 = ziguard.any(usize);
    const a2 = ziguard.any(usize);
    const dec = info.decodeGetInfoArgs(a0, a1, a2);
    ziguard.assert(
        if (use_legacy)
            (dec.target_cid == guest.CID_SELF and dec.info_gpa == a0 and
                dec.info_len == a1)
        else
            (dec.target_cid == a0 and dec.info_gpa == a1 and
                dec.info_len == a2),
        "INV-INF-002: decodeGetInfoArgs discriminates 2-arg vs 3-arg",
    );

    const t_ex = ziguard.any(bool);
    const t_self = (dec.target_cid == guest.CID_SELF);
    const t_dir = ziguard.any(bool);
    const t_has_p = ziguard.any(bool);
    const max_u = std.math.maxInt(usize);
    const t_max_ram: usize = if (ziguard.any(bool)) max_u else 128;
    const f_write = ziguard.any(bool);
    const act_ticks: u64 = switch (ziguard.anyRange(u8, 0, 2)) {
        0 => 0,
        1 => 5_000,
        else => std.math.maxInt(u64),
    };
    const wait_ticks: u64 = switch (ziguard.anyRange(u8, 0, 2)) {
        0 => 0,
        1 => 3_500,
        else => std.math.maxInt(u64),
    };

    st = .{
        .target_exists = t_ex,
        .target_is_self = t_self,
        .target_direct = t_dir,
        .child_count = 5,
        .snap = .{
            .has_parent = t_has_p,
            .is_trusted = ziguard.any(bool),
            .range_size = 16 * physmem.PageSize,
            .used_ram = 12,
            .max_ram = t_max_ram,
            .vcpus = 2,
            .used_vcpus = 2,
            .max_vcpus = max_u,
            .del_pcpu = 40,
            .del_ram = 64,
            .active_ticks = act_ticks,
            .wait_ticks = wait_ticks,
        },
        .fail_write = f_write,
        .expected_cid = dec.target_cid,
    };

    info.handleGetInfoWith(MockInfoOps, 1, 1, 1, a0, a1, a2);
    ziguard.assert(
        st.replied and st.refs == 0,
        "INV-INF-001: GET_INFO balances refs and always replies",
    );

    const bad_len = dec.info_len != 0 and
        dec.info_len < @sizeOf(iface.GuestInfo);
    const bad_gpa = dec.info_gpa == 0 or
        (std.math.add(usize, dec.info_gpa, @sizeOf(iface.GuestInfo)) ==
            error.Overflow);

    if (bad_len) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and !st.wrote_ginfo,
            "INV-INF-002: undersized GuestInfo buffer rejected",
        );
    } else if (bad_gpa) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and !st.wrote_ginfo,
            "INV-INF-002: null/overflow GuestInfo GPA rejected",
        );
    } else if (dec.target_cid == guest.CID_PARENT) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.viol_fid == iface.DIOSIX.GET_INFO,
            "INV-INF-002: CID_PARENT GET_INFO denied + traps",
        );
    } else if (!t_ex) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM,
            "INV-INF-002: missing target returns INVALID_PARAM",
        );
    } else if (!t_self and !t_dir) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1,
            "INV-INF-002: non-child GET_INFO denied + traps",
        );
    } else if (f_write) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS,
            "INV-INF-002: writeGuestInfo fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.wrote_ginfo and
                st.wrote_gpa == dec.info_gpa,
            "INV-INF-002: authorized GET_INFO writes GuestInfo",
        );
        if (t_has_p) {
            ziguard.assert(
                st.free_ram_reads == 0,
                "INV-INF-005: DSX-073 non-root GET_INFO never reads free RAM",
            );
        }
        if (!t_self) {
            ziguard.assert(
                st.out_ginfo.child_count == 0 and
                    st.out_ginfo.delegated_pcpu_pct == 0 and
                    st.out_ginfo.delegated_ram_pages == 0 and
                    st.out_ginfo.parent_id == guest.CID_SELF and
                    st.out_ginfo.guest_id == dec.target_cid and
                    st.out_ginfo.assigned_cid == dec.target_cid,
                "INV-INF-002: child view enforces strict subtree opacity",
            );
        } else {
            const exp_pid = if (t_has_p)
                guest.CID_PARENT
            else
                iface.NO_PARENT_CID;
            ziguard.assert(
                st.out_ginfo.guest_id == guest.CID_SELF and
                    st.out_ginfo.assigned_cid == guest.CID_SELF and
                    st.out_ginfo.parent_id == exp_pid and
                    st.out_ginfo.child_count == 5,
                "INV-INF-002: self view uses relative CID 1 and own children",
            );
        }
    }

    ziguard.cover(!use_legacy and !bad_len and !bad_gpa and !t_self and t_ex and
        t_dir and !f_write);
    ziguard.cover(!bad_len and !bad_gpa and t_self and t_ex and t_has_p and
        t_max_ram == max_u and !f_write);
}

pub export fn proof_info_isa_and_segments() void {
    // Part A: `formatIsaString` NUL-termination & fallback on dirty buffer.
    var isa_out: [iface.HOST_CPU_ISA_LEN]u8 = @splat(0xff);
    const misa = ziguard.any(usize);
    info.formatIsaString(misa, &isa_out);
    ziguard.assert(
        isa_out[0] == 'R' and isa_out[1] == 'V' and
            isa_out[iface.HOST_CPU_ISA_LEN - 1] == 0,
        "INV-INF-004: formatIsaString always emits NUL-terminated RV string",
    );

    // Part B: `appendSegmentsTruncated` never writes out of bounds.
    var seg_buf: [8]u8 = @splat(0);
    const segs = [_][]const u8{ "abcd", "efgh", "ijkl" };
    info.appendSegmentsTruncated(&seg_buf, &segs);
    ziguard.assert(
        std.mem.eql(u8, &seg_buf, "abcdefgh"),
        "INV-INF-004: appendSegmentsTruncated truncates cleanly",
    );

    ziguard.cover((misa & arch.IsaExtension.gc) == 0);
    ziguard.cover((misa & arch.IsaExtension.gc) == arch.IsaExtension.gc);
}

pub export fn proof_info_hv_dsx073() void {
    // `handleGetHvInfoWith` DSX-073 isolation & feature gating.
    const hv_gpa = ziguard.any(usize);
    const hv_len = ziguard.any(usize);
    const hc_ok = ziguard.any(bool);
    const h_has_p = ziguard.any(bool);
    const h_stew = ziguard.any(bool);
    const h_vote = ziguard.any(bool);
    const h_sealed = ziguard.any(bool);
    const h_virt = ziguard.any(bool);
    const h_even = ziguard.any(bool);
    const h_fw = ziguard.any(bool);

    st = .{
        .containment_ok = hc_ok,
        .caller_has_parent = h_has_p,
        .caller_is_steward = h_stew,
        .caller_voting_stake = h_vote,
        .charter_sealed = h_sealed,
        .hw_virt = h_virt,
        .ver_minor_even = h_even,
        .fail_write = h_fw,
    };

    info.handleGetHvInfoWith(MockInfoOps, 1, 1, 1, hv_gpa, hv_len);
    const hv_bad_gpa = hv_gpa == 0 or
        (std.math.add(usize, hv_gpa, @sizeOf(iface.HypervisorInfo)) ==
            error.Overflow);

    ziguard.assert(st.replied, "INV-INF-003: GET_HV_INFO always replies");
    if (!hc_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and !st.wrote_hvinfo,
            "INV-INF-003: jailed GET_HV_INFO denied",
        );
    } else if (hv_len < @sizeOf(iface.HypervisorInfo)) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and !st.wrote_hvinfo,
            "INV-INF-003: undersized HypervisorInfo buffer rejected",
        );
    } else if (hv_bad_gpa) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and !st.wrote_hvinfo,
            "INV-INF-003: null/overflow HypervisorInfo GPA rejected",
        );
    } else if (h_fw) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS,
            "INV-INF-003: writeHvInfo fault returns INVALID_ADDRESS",
        );
    } else {
        const is_root = !h_has_p;
        const can_see = is_root or h_stew or h_vote;
        const F = iface.HypervisorFeature;
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.wrote_hvinfo and
                ((st.out_hvinfo.features & F.CHARTER_SEALED) != 0) ==
                    (can_see and h_sealed) and
                ((st.out_hvinfo.features & F.RELEASE_STABLE) != 0) == h_even and
                ((st.out_hvinfo.features & F.HARDWARE_VIRT) != 0) == h_virt,
            "INV-INF-003: feature bits match charter/release/virt policy",
        );
        if (!is_root) {
            ziguard.assert(
                st.total_ram_reads == 0 and st.free_ram_reads == 0 and
                    st.hv_res_reads == 0 and st.heap_reads == 0 and
                    st.out_hvinfo.host_total_ram_kb == 0 and
                    st.out_hvinfo.host_free_ram_kb == 0 and
                    st.out_hvinfo.hv_reserved_bytes == 0 and
                    st.out_hvinfo.hv_heap_free_bytes == 0,
                "INV-INF-005: DSX-073 non-root GET_HV_INFO zeros RAM/heap",
            );
        } else {
            ziguard.assert(
                st.out_hvinfo.host_total_ram_kb > 0 and
                    st.out_hvinfo.host_free_ram_kb > 0,
                "INV-INF-005: root GET_HV_INFO reports host RAM metrics",
            );
        }
    }

    ziguard.cover(hc_ok and hv_len >= @sizeOf(iface.HypervisorInfo) and
        !hv_bad_gpa and !h_fw and h_has_p and h_sealed and !h_stew and !h_vote);
    ziguard.cover(hc_ok and hv_len >= @sizeOf(iface.HypervisorInfo) and
        !hv_bad_gpa and !h_fw and !h_has_p and h_sealed);
}
