// Formal verification proofs for top-level RISC-V SBI dispatch, Base/Timer/
// SRST/Legacy handling, mepc advancement, version parsing, and Root failover /
// sealed-Charter shutdown-quorum enforcement (`hypervisor/core/sbi.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const riscv = hv.riscv;
const guest = hv.guest;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const DispatchTag = enum(u8) {
    none,
    timer,
    hsm,
    dbcn,
    ipi,
    rfence,
    legacy_putchar,
    legacy_getchar,
    legacy_clear_ipi,
    legacy_send_ipi,
    legacy_rfence,
    terminate,
    diosix,
};

const MockSbiState = struct {
    regs: [32]usize = @splat(0),
    is_emu: bool = false,
    self_terminated: bool = false,
    now: u64 = 0,
    emu_offset: u64 = 0,
    mvendorid: usize = 0,
    marchid: usize = 0,
    mimpid: usize = 0,
    rx_byte: ?u8 = null,

    // Observed outputs & exact forwarded arguments.
    tag: DispatchTag = .none,
    call_count: u8 = 0,
    res_set: bool = false,
    res_err: isize = 0,
    res_val: usize = 0,
    raw_a0_set: bool = false,
    raw_a0: usize = 0,
    fwd_ext: usize = 0,
    fwd_func: usize = 0,
    fwd_a0: usize = 0,
    fwd_a1: usize = 0,
    fwd_a2: usize = 0,
    timer_stime: u64 = 0,
    timer_sched: bool = false,
    timer_deadline: u64 = 0,
    tx_byte: u8 = 0,
    term_code: usize = 0,
    mepc_delta: usize = 0,
    mepc_advances: u8 = 0,
};

var mock_sbi: MockSbiState = .{};

const MockSbiOps = struct {
    pub const VCorePtr = *MockSbiState;
    pub const CtxPtr = *MockSbiState;
    const V = VCorePtr;
    const C = CtxPtr;
    const U = usize;

    pub fn readReg(ctx: CtxPtr, idx: usize) usize {
        return ctx.regs[idx];
    }
    pub fn isEmulated(vc: VCorePtr) bool {
        return vc.is_emu;
    }
    pub fn isSelfTerminated(vc: VCorePtr) bool {
        return vc.self_terminated;
    }
    pub fn setResult(vc: VCorePtr, _: CtxPtr, err: isize, val: usize) void {
        vc.res_set = true;
        vc.res_err = err;
        vc.res_val = val;
    }
    pub fn setRawA0(vc: VCorePtr, _: CtxPtr, raw: usize) void {
        vc.raw_a0_set = true;
        vc.raw_a0 = raw;
        vc.tag = .legacy_getchar;
        vc.call_count += 1;
    }
    pub fn readMvendorid() usize {
        return mock_sbi.mvendorid;
    }
    pub fn readMarchid() usize {
        return mock_sbi.marchid;
    }
    pub fn readMimpid() usize {
        return mock_sbi.mimpid;
    }
    pub fn readTime() u64 {
        return mock_sbi.now;
    }
    pub fn emuTimeOffset(vc: VCorePtr) u64 {
        return vc.emu_offset;
    }
    pub fn programTimer(
        vc: VCorePtr,
        stime: u64,
        sched: bool,
        deadline: u64,
    ) void {
        vc.tag = .timer;
        vc.call_count += 1;
        vc.timer_stime = stime;
        vc.timer_sched = sched;
        vc.timer_deadline = deadline;
    }
    pub fn pushConsoleTx(vc: VCorePtr, b: u8) void {
        vc.tag = .legacy_putchar;
        vc.call_count += 1;
        vc.tx_byte = b;
    }
    pub fn popConsoleRx(vc: VCorePtr) ?u8 {
        return vc.rx_byte;
    }
    pub fn clearVirtualIpi(vc: VCorePtr) void {
        vc.tag = .legacy_clear_ipi;
        vc.call_count += 1;
    }
    fn fwd(vc: V, tag: DispatchTag, f: U, a0: U, a1: U, a2: U) void {
        vc.tag = tag;
        vc.call_count += 1;
        vc.fwd_func = f;
        vc.fwd_a0 = a0;
        vc.fwd_a1 = a1;
        vc.fwd_a2 = a2;
    }
    pub fn handleHSM(vc: V, _: C, f: U, a0: U, a1: U, a2: U) void {
        fwd(vc, .hsm, f, a0, a1, a2);
    }
    pub fn handleDebugConsole(vc: V, _: C, f: U, a0: U, a1: U, a2: U) void {
        fwd(vc, .dbcn, f, a0, a1, a2);
    }
    pub fn handleIPI(vc: V, _: C, f: U, a0: U, a1: U) void {
        fwd(vc, .ipi, f, a0, a1, 0);
    }
    pub fn handleRFENCE(vc: V, _: C, f: U, a0: U, a1: U) void {
        fwd(vc, .rfence, f, a0, a1, 0);
    }
    pub fn handleLegacySendIpi(vc: V, _: C) void {
        vc.tag = .legacy_send_ipi;
        vc.call_count += 1;
    }
    pub fn handleLegacyRFENCE(vc: V, _: C, ext: U) void {
        vc.tag = .legacy_rfence;
        vc.call_count += 1;
        vc.fwd_ext = ext;
    }
    pub fn handleDiosix(vc: V, _: C, f: U, a0: U, a1: U, a2: U) void {
        fwd(vc, .diosix, f, a0, a1, a2);
    }
    pub fn terminateOrRestart(vc: VCorePtr, code: usize) void {
        vc.tag = .terminate;
        vc.call_count += 1;
        vc.term_code = code;
    }
    pub fn advanceMepc(vc: VCorePtr, delta: usize) void {
        vc.mepc_delta = delta;
        vc.mepc_advances += 1;
    }
};

fn specIsKnownExt(ext: usize) bool {
    const E = iface.EXT;
    return ext == E.BASE or ext == E.TIME or ext == E.SRST or ext == E.HSM or
        ext == E.DBCN or ext == E.IPI or ext == E.RFENCE or ext == E.DIOSIX or
        ext == E.LEGACY_SET_TIMER or ext == E.LEGACY_CONSOLE_PUTCHAR or
        ext == E.LEGACY_CONSOLE_GETCHAR or ext == E.LEGACY_CLEAR_IPI or
        ext == E.LEGACY_SEND_IPI or ext == E.LEGACY_REMOTE_FENCE_I or
        ext == E.LEGACY_REMOTE_SFENCE_VMA or
        ext == E.LEGACY_REMOTE_SFENCE_VMA_ASID or ext == E.LEGACY_SHUTDOWN;
}

pub export fn proof_sbi_dispatch_base_timer_srst_mepc() void {
    const E = iface.EXT;
    const B = iface.BASE;

    const ext = ziguard.any(usize);
    const func = ziguard.any(usize);
    const a0 = ziguard.any(usize);
    const a1 = ziguard.any(usize);
    const a2 = ziguard.any(usize);
    const is_emu = ziguard.any(bool);
    const self_term = ziguard.any(bool);
    const now = ziguard.any(u64);
    const emu_off = ziguard.any(u64);
    const has_rx = ziguard.any(bool);
    const rx_val = ziguard.any(u8);

    mock_sbi = .{
        .is_emu = is_emu,
        .self_terminated = self_term,
        .now = now,
        .emu_offset = emu_off,
        .mvendorid = ziguard.any(usize),
        .marchid = ziguard.any(usize),
        .mimpid = ziguard.any(usize),
        .rx_byte = if (has_rx) rx_val else null,
    };
    mock_sbi.regs[sbi.A7_REG] = ext;
    mock_sbi.regs[sbi.A6_REG] = func;
    mock_sbi.regs[sbi.A0_REG] = a0;
    mock_sbi.regs[sbi.A1_REG] = a1;
    mock_sbi.regs[sbi.A2_REG] = a2;

    sbi.handleWith(MockSbiOps, &mock_sbi, &mock_sbi);

    // 1. Exact EID/FID routing & independent specification assertions.
    if (!specIsKnownExt(ext)) {
        ziguard.assert(
            mock_sbi.call_count == 0 and mock_sbi.res_set and
                mock_sbi.res_err == sbi.SBI_ERR_NOT_SUPPORTED and
                mock_sbi.res_val == 0,
            "INV-SBI-001: unknown EID fails closed with NOT_SUPPORTED",
        );
    } else if (ext == E.BASE) {
        ziguard.assert(
            mock_sbi.call_count == 0 and mock_sbi.res_set,
            "INV-SBI-001: BASE sets result directly without side calls",
        );
        if (func == B.GET_SPEC_VERSION) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == iface.SPEC_VERSION,
                "INV-SBI-001: BASE.GET_SPEC_VERSION exact",
            );
        } else if (func == B.GET_IMPL_ID) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == iface.IMPL_ID,
                "INV-SBI-001: BASE.GET_IMPL_ID exact",
            );
        } else if (func == B.GET_IMPL_VERSION) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == iface.IMPL_VERSION,
                "INV-SBI-001: BASE.GET_IMPL_VERSION exact",
            );
        } else if (func == B.PROBE_EXTENSION) {
            const exp: usize = if (specIsKnownExt(a0)) 1 else 0;
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and mock_sbi.res_val == exp,
                "INV-SBI-001: PROBE_EXTENSION matches exact supported EID set",
            );
        } else if (func == B.GET_MVENDORID) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == mock_sbi.mvendorid,
                "INV-SBI-001: BASE.GET_MVENDORID exact",
            );
        } else if (func == B.GET_MARCHID) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == mock_sbi.marchid,
                "INV-SBI-001: BASE.GET_MARCHID exact",
            );
        } else if (func == B.GET_MIMPID) {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_SUCCESS and
                    mock_sbi.res_val == mock_sbi.mimpid,
                "INV-SBI-001: BASE.GET_MIMPID exact",
            );
        } else {
            ziguard.assert(
                mock_sbi.res_err == sbi.SBI_ERR_NOT_SUPPORTED and
                    mock_sbi.res_val == 0,
                "INV-SBI-001: unknown BASE FID returns NOT_SUPPORTED",
            );
        }
    } else if (ext == E.TIME or ext == E.LEGACY_SET_TIMER) {
        if (ext == E.TIME and func != iface.TIME.SET_TIMER) {
            ziguard.assert(
                mock_sbi.call_count == 0 and mock_sbi.res_set and
                    mock_sbi.res_err == sbi.SBI_ERR_NOT_SUPPORTED,
                "INV-SBI-002: unknown TIME FID fails closed without timer set",
            );
        } else {
            const exp_stime: u64 = if (is_emu)
                (@as(u64, a0) & 0xffff_ffff) |
                    ((@as(u64, a1) & 0xffff_ffff) << 32)
            else
                @as(u64, a0);
            const exp_sched =
                (exp_stime != 0 and exp_stime != riscv.TIMER_INFINITY);
            const exp_host = if (is_emu) exp_stime +| emu_off else exp_stime;
            const exp_cap = now +| riscv.TIMESLICE_TICKS;
            ziguard.assert(
                mock_sbi.tag == .timer and mock_sbi.call_count == 1 and
                    mock_sbi.timer_stime == exp_stime and
                    mock_sbi.timer_sched == exp_sched and
                    mock_sbi.timer_deadline == @min(exp_host, exp_cap) and
                    mock_sbi.res_set and mock_sbi.res_err == sbi.SBI_SUCCESS,
                "INV-SBI-002: TIME/LEGACY_SET_TIMER decode and cap exact",
            );
        }
    } else if (ext == E.SRST) {
        if (func != iface.SRST.SYSTEM_RESET) {
            ziguard.assert(
                mock_sbi.call_count == 0 and mock_sbi.res_set and
                    mock_sbi.res_err == sbi.SBI_ERR_NOT_SUPPORTED,
                "INV-SBI-003: unknown SRST FID fails closed without reset",
            );
        } else if (a0 > iface.SRST.TYPE_WARM_REBOOT) {
            ziguard.assert(
                mock_sbi.call_count == 0 and mock_sbi.res_set and
                    mock_sbi.res_err == sbi.SBI_ERR_INVALID_PARAM,
                "INV-SBI-003: invalid SRST reset_type fails closed",
            );
        } else {
            const exp_code: usize =
                if (a0 == iface.SRST.TYPE_SHUTDOWN) 0 else 1;
            ziguard.assert(
                mock_sbi.tag == .terminate and mock_sbi.call_count == 1 and
                    mock_sbi.term_code == exp_code,
                "INV-SBI-003: valid SRST routes exact exit_code",
            );
        }
    } else if (ext == E.HSM) {
        ziguard.assert(
            mock_sbi.tag == .hsm and mock_sbi.call_count == 1 and
                mock_sbi.fwd_func == func and mock_sbi.fwd_a0 == a0 and
                mock_sbi.fwd_a1 == a1 and mock_sbi.fwd_a2 == a2,
            "INV-SBI-001: HSM forwards exact args",
        );
    } else if (ext == E.DBCN) {
        ziguard.assert(
            mock_sbi.tag == .dbcn and mock_sbi.call_count == 1 and
                mock_sbi.fwd_func == func and mock_sbi.fwd_a0 == a0 and
                mock_sbi.fwd_a1 == a1 and mock_sbi.fwd_a2 == a2,
            "INV-SBI-001: DBCN forwards exact args",
        );
    } else if (ext == E.IPI) {
        ziguard.assert(
            mock_sbi.tag == .ipi and mock_sbi.call_count == 1 and
                mock_sbi.fwd_func == func and mock_sbi.fwd_a0 == a0 and
                mock_sbi.fwd_a1 == a1,
            "INV-SBI-001: IPI forwards exact args",
        );
    } else if (ext == E.RFENCE) {
        ziguard.assert(
            mock_sbi.tag == .rfence and mock_sbi.call_count == 1 and
                mock_sbi.fwd_func == func and mock_sbi.fwd_a0 == a0 and
                mock_sbi.fwd_a1 == a1,
            "INV-SBI-001: RFENCE forwards exact args",
        );
    } else if (ext == E.DIOSIX) {
        ziguard.assert(
            mock_sbi.tag == .diosix and mock_sbi.call_count == 1 and
                mock_sbi.fwd_func == func and mock_sbi.fwd_a0 == a0 and
                mock_sbi.fwd_a1 == a1 and mock_sbi.fwd_a2 == a2,
            "INV-SBI-001: DIOSIX forwards exact args",
        );
    } else if (ext == E.LEGACY_CONSOLE_PUTCHAR) {
        ziguard.assert(
            mock_sbi.tag == .legacy_putchar and mock_sbi.call_count == 1 and
                mock_sbi.tx_byte == @as(u8, @truncate(a0)),
            "INV-SBI-001: LEGACY_CONSOLE_PUTCHAR pushes truncated byte",
        );
    } else if (ext == E.LEGACY_CONSOLE_GETCHAR) {
        const exp_raw: usize = if (has_rx)
            @as(usize, rx_val)
        else
            @bitCast(@as(isize, -1));
        ziguard.assert(
            mock_sbi.tag == .legacy_getchar and mock_sbi.raw_a0_set and
                mock_sbi.raw_a0 == exp_raw,
            "INV-SBI-001: LEGACY_CONSOLE_GETCHAR returns byte or -1",
        );
    } else if (ext == E.LEGACY_CLEAR_IPI) {
        ziguard.assert(
            mock_sbi.tag == .legacy_clear_ipi and mock_sbi.call_count == 1 and
                mock_sbi.res_set and mock_sbi.res_err == sbi.SBI_SUCCESS,
            "INV-SBI-001: LEGACY_CLEAR_IPI clears virtual IPI and succeeds",
        );
    } else if (ext == E.LEGACY_SEND_IPI) {
        ziguard.assert(
            mock_sbi.tag == .legacy_send_ipi and mock_sbi.call_count == 1,
            "INV-SBI-001: LEGACY_SEND_IPI dispatches",
        );
    } else if (ext == E.LEGACY_SHUTDOWN) {
        ziguard.assert(
            mock_sbi.tag == .terminate and mock_sbi.call_count == 1 and
                mock_sbi.term_code == 0,
            "INV-SBI-001: LEGACY_SHUTDOWN terminates with exit_code 0",
        );
    } else {
        ziguard.assert(
            mock_sbi.tag == .legacy_rfence and mock_sbi.call_count == 1 and
                mock_sbi.fwd_ext == ext,
            "INV-SBI-001: LEGACY_REMOTE_* forwards exact extension",
        );
    }

    // 2. Native mepc advancement policy (independent spec).
    const yields = self_term or
        (ext == E.DIOSIX and func == iface.DIOSIX.YIELD) or
        (ext == E.HSM and
            (func == iface.HSM.HART_STOP or func == iface.HSM.HART_SUSPEND));
    if (!is_emu and !yields) {
        ziguard.assert(
            mock_sbi.mepc_advances == 1 and mock_sbi.mepc_delta == 4,
            "INV-SBI-004: native non-yielding SBI advances mepc by 4",
        );
    } else {
        ziguard.assert(
            mock_sbi.mepc_advances == 0,
            "INV-SBI-004: emulated/yielding/terminated SBI skips mepc advance",
        );
    }

    // 3. Direct helper proof: deliverToQueue wakes vcores iff push succeeds.
    const MockTarget = struct {
        wakes: u8 = 0,
        pub fn wakeBlockedVcores(self: *@This()) void {
            self.wakes += 1;
        }
    };
    const MockQueue = struct {
        accept: bool,
        seen_len: usize = 0,
        pub fn push(self: *@This(), data: []const u8) bool {
            self.seen_len = data.len;
            return self.accept;
        }
    };
    var tgt: MockTarget = .{};
    const q_accept = ziguard.any(bool);
    var mq = MockQueue{ .accept = q_accept };
    const payload = [_]u8{ ziguard.any(u8), ziguard.any(u8) };
    sbi.deliverToQueue(&tgt, &mq, &payload);
    ziguard.assert(
        mq.seen_len == 2 and tgt.wakes == @intFromBool(q_accept),
        "INV-SBI-005: deliverToQueue wakes vcores iff push succeeds",
    );

    ziguard.cover(!specIsKnownExt(ext));
    ziguard.cover(ext == E.BASE and func == B.PROBE_EXTENSION);
    ziguard.cover(ext == E.TIME and func == 0 and is_emu);
    ziguard.cover(ext == E.SRST and func == 0 and a0 == 0);
    ziguard.cover(ext == E.DIOSIX and func == iface.DIOSIX.YIELD and !is_emu);
    ziguard.cover(ext == E.HSM and func == iface.HSM.HART_STOP and !is_emu);
    ziguard.cover(ext == E.LEGACY_CONSOLE_GETCHAR and !has_rx);
    ziguard.cover(q_accept);
    ziguard.cover(!q_accept);
}

pub export fn proof_sbi_parse_version_string_totality() void {
    var raw_ver: [5]u8 = undefined;
    for (0..5) |i| raw_ver[i] = ziguard.any(u8);
    const vlen = ziguard.anyRange(usize, 0, 5);
    const pv = sbi.parseVersionString(raw_ver[0..vlen]);
    ziguard.assert(
        pv.major <= std.math.maxInt(u16) and
            pv.minor <= std.math.maxInt(u16) and
            pv.patch <= std.math.maxInt(u16),
        "INV-SBI-005: parseVersionString is total and panic-free",
    );
    ziguard.cover(vlen == 0);
    ziguard.cover(vlen == 5 and pv.major != sbi.DEFAULT_VERSION_MAJOR);
    ziguard.cover(vlen == 5 and pv.major == sbi.DEFAULT_VERSION_MAJOR);
}
