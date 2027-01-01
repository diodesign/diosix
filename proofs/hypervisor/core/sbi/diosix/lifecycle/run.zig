// Formal verification proofs for `DIOSIX.RUN` privilege/DMA/Charter gates,
// ELF overflow validation, non-premature quorum consumption, atomic role
// commit, refcount balance, exact arg forwarding, and new-child rollback
// (`hypervisor/core/sbi/diosix/lifecycle/run.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const loader = hv.loader;
const charter_quorum = hv.charter_quorum;
const run_mod = hv.sbi_diosix_lifecycle_run;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const U = usize;
const A = guest.TargetArch;
const F = iface.RunFlags;
const LoaderFault = enum(u8) { none, translation, invalid_elf };

const MockRunState = struct {
    expected_a0: U = 0,
    containment_ok: bool = true,
    fail_read: bool = false,
    args: iface.RunArgs = std.mem.zeroes(iface.RunArgs),
    upstream_exists: bool = false,
    sealed: bool = false,
    steward_sealed: bool = false,
    g_trusted: bool = false,
    g_can_delegate: bool = false,
    g_has_parent: bool = false,
    g_has_stake: bool = false,
    root_has_steward: bool = false,
    dma_permitted: bool = false,
    has_unisolated_dma: bool = false,
    detect_fault: LoaderFault = .none,
    detected_arch: A = .riscv64,
    child_exists: bool = false,
    create_ok: bool = false,
    child_cid: U = 2,
    child_steward: bool = false,
    child_standby: bool = false,
    child_conf: bool = false,
    child_dma: bool = false,
    child_stake: bool = false,
    child_started: bool = false,
    quorum_ok: bool = false,
    commit_roles_ok: bool = false,
    pmp_unconf: bool = false,
    load_fault: LoaderFault = .none,
    loaded_entry: U = 0x8000_0000,
    fail_golden: bool = false,
    fail_queue: bool = false,

    child_refs: i8 = 0,
    upstream_refs: i8 = 0,
    upstream_checked: bool = false,
    created_child: bool = false,
    auto_reap: bool = false,
    rolled_back_term: u8 = 0,
    rolled_back_deinit: u8 = 0,
    violations: u8 = 0,
    quorum_consumed: u8 = 0,
    roles_committed: u8 = 0,
    child_stopped: u8 = 0,
    trust_mutated: u8 = 0,
    passthrough_released: u8 = 0,
    leaf_clamped: u8 = 0,
    net_iso_set: u8 = 0,
    net_up_set: u8 = 0,
    target_arch_set: u8 = 0,
    conf_locking: bool = false,
    revoke_calls: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: U = 0,
};

var rst: MockRunState = .{};

fn reqUpstream() U {
    return @intCast(
        (rst.args.flags >> F.NET_UPSTREAM_SHIFT) & F.NET_UPSTREAM_MASK,
    );
}

fn expectedEffArch() A {
    if (rst.args.elf_size > 0) return rst.detected_arch;
    return std.enums.fromInt(A, rst.args.target_arch).?;
}

const MockRunOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: U) void {
        rst.replied = true;
        rst.reply_err = err;
        rst.reply_val = val;
    }
    pub fn enforceRunContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-RUN-001: caller handle");
        return rst.containment_ok;
    }
    pub fn readRunArgs(g: u8, a0: U) anyerror!iface.RunArgs {
        const ok = g == 1 and a0 == rst.expected_a0;
        ziguard.assert(ok, "INV-RUN-001: readRunArgs forwards exact a0");
        return if (rst.fail_read) error.Fault else rst.args;
    }
    pub fn acquireGuestByCid(g: u8, cid: U) ?u8 {
        ziguard.assert(g == 1, "INV-RUN-001: caller handle");
        const req_up = reqUpstream();
        if (req_up != 0 and cid == req_up and !rst.upstream_checked and
            rst.child_refs == 0)
        {
            rst.upstream_checked = true;
            if (!rst.upstream_exists) return null;
            rst.upstream_refs += 1;
            return 3;
        }
        ziguard.assert(
            cid == rst.args.child_id and cid >= guest.CID_FIRST_CHILD,
            "INV-RUN-001: child acquire forwards exact child_id",
        );
        if (!rst.child_exists) return null;
        rst.child_refs += 1;
        return 2;
    }
    pub fn createAndAcquireChild(g: u8, want_t: bool, eff_a: A) ?u8 {
        const exp_t = (rst.args.flags & F.TRUSTED) != 0;
        ziguard.assert(
            g == 1 and want_t == exp_t and eff_a == expectedEffArch(),
            "INV-RUN-001: createAndAcquireChild forwards exact trust & arch",
        );
        if (!rst.create_ok) return null;
        rst.created_child = true;
        rst.child_refs += 1;
        return 2;
    }
    pub fn releaseRef(g: u8) void {
        if (g == 3) {
            rst.upstream_refs -= 1;
        } else {
            ziguard.assert(g == 2, "INV-RUN-001: releaseRef handle");
            rst.child_refs -= 1;
        }
    }
    pub fn localCid(c: u8) U {
        ziguard.assert(c == 2 and rst.child_refs == 1, "INV-RUN-001: ref");
        return rst.child_cid;
    }
    pub fn isCharterSealed() bool {
        return rst.sealed;
    }
    pub fn isStewardCharterSealed() bool {
        return rst.steward_sealed;
    }
    pub fn isTrusted(_: u8) bool {
        return rst.g_trusted;
    }
    pub fn canDelegatePassthrough(_: u8) bool {
        return rst.g_can_delegate;
    }
    pub fn hasParent(_: u8) bool {
        return rst.g_has_parent;
    }
    pub fn rootHasStewardChild(_: u8) bool {
        return rst.root_has_steward;
    }
    pub fn hasVotingStake(g: u8) bool {
        return if (g == 1) rst.g_has_stake else rst.child_stake;
    }
    pub fn isSteward(c: u8) bool {
        ziguard.assert(c == 2, "INV-RUN-001: child handle");
        return rst.child_steward;
    }
    pub fn isStandbyRoot(c: u8) bool {
        ziguard.assert(c == 2, "INV-RUN-001: child handle");
        return rst.child_standby;
    }
    pub fn isConfidential(c: u8) bool {
        ziguard.assert(c == 2, "INV-RUN-001: child handle");
        return rst.child_conf;
    }
    pub fn isDmaTrusted(c: u8) bool {
        ziguard.assert(c == 2, "INV-RUN-001: child handle");
        return rst.child_dma;
    }
    pub fn hasAnyVcoreStarted(c: u8) bool {
        ziguard.assert(c == 2, "INV-RUN-001: child handle");
        return rst.child_started;
    }
    pub fn isDmaPassthroughPermitted(_: u8) bool {
        return rst.dma_permitted;
    }
    pub fn hasUnisolatedDmaGuest(_: u8) bool {
        return rst.has_unisolated_dma;
    }
    pub fn recordViolation(_: u8, fid: U, _: U) void {
        ziguard.assert(fid == iface.DIOSIX.RUN, "INV-RUN-002: RUN fid");
        rst.violations += 1;
    }
    pub fn detectArchFromGuest(g: u8, ptr: U, sz: U) loader.LoaderError!A {
        ziguard.assert(
            g == 1 and ptr == rst.args.elf_ptr and sz == rst.args.elf_size,
            "INV-RUN-002: detectArchFromGuest forwards exact elf_ptr/size",
        );
        return switch (rst.detect_fault) {
            .none => rst.detected_arch,
            .translation => loader.LoaderError.TranslationFailed,
            .invalid_elf => loader.LoaderError.InvalidElfHeader,
        };
    }
    pub fn setAutoReap(c: u8, v: bool) void {
        ziguard.assert(c == 2, "INV-RUN-003: auto_reap");
        rst.auto_reap = v;
    }
    pub fn terminateChild(c: u8) void {
        ziguard.assert(c == 2, "INV-RUN-003: terminateChild");
        rst.rolled_back_term += 1;
    }
    pub fn deinitChild(c: u8) void {
        ziguard.assert(c == 2, "INV-RUN-003: deinitChild");
        rst.rolled_back_deinit += 1;
    }
    pub fn checkAndConsumeQuorumOp(cid: U, op: iface.CharterRatifyOp) bool {
        const ok_q = cid == rst.child_cid and op == .root_run_steward;
        ziguard.assert(ok_q, "INV-RUN-004: quorum op bound to child_cid");
        rst.quorum_consumed += 1;
        const ok = rst.quorum_ok;
        rst.quorum_ok = false;
        return ok;
    }
    pub fn tryCommitGuestRoles(
        g: u8,
        c: u8,
        w_dma: bool,
        w_st: bool,
        w_sb: bool,
        w_cf: bool,
        w_sk: bool,
    ) bool {
        const fl = rst.args.flags;
        ziguard.assert(
            g == 1 and c == 2 and w_dma == ((fl & F.DMA_TRUSTED) != 0) and
                w_st == ((fl & F.STEWARD) != 0) and
                w_sb == ((fl & F.STANDBY_ROOT) != 0) and
                w_cf == ((fl & F.CONFIDENTIAL) != 0) and
                w_sk == (w_st or ((fl & F.DELEGATE_STAKE) != 0)),
            "INV-RUN-005: tryCommitGuestRoles forwards exact handles & roles",
        );
        if (!rst.commit_roles_ok) return false;
        rst.roles_committed += 1;
        rst.child_dma = w_dma;
        if (w_st) rst.child_steward = true;
        if (w_sb) rst.child_standby = true;
        if (w_cf or w_st or w_sb) rst.child_conf = true;
        if (w_sk) rst.child_stake = true;
        return true;
    }
    pub fn stopChild(c: u8) void {
        ziguard.assert(c == 2, "INV-RUN-005: stopChild");
        rst.child_stopped += 1;
    }
    pub fn storeTrusted(c: u8, v: bool) void {
        const want = (rst.args.flags & F.TRUSTED) != 0;
        ziguard.assert(c == 2 and v and want, "INV-RUN-005: storeTrusted");
        rst.trust_mutated += 1;
    }
    pub fn dropTrust(c: u8) void {
        const ok = c == 2 and (rst.args.flags & F.TRUSTED) == 0;
        ziguard.assert(ok, "INV-RUN-005: dropTrust matches !TRUSTED");
        rst.trust_mutated += 1;
    }
    pub fn releaseAllPassthrough(c: u8) void {
        const ok = c == 2 and rst.roles_committed == 1 and !rst.child_dma;
        ziguard.assert(ok, "INV-RUN-005: DMA flag cleared before MMIO release");
        rst.passthrough_released += 1;
    }
    pub fn clampLeafQuotas(c: u8) void {
        ziguard.assert(c == 2, "INV-RUN-006: clampLeafQuotas child");
        rst.leaf_clamped += 1;
    }
    pub fn setNetIsolated(c: u8, v: bool) void {
        const exp = (rst.args.flags & F.NET_ISOLATED) != 0;
        ziguard.assert(c == 2 and v == exp, "INV-RUN-006: setNetIsolated arg");
        rst.net_iso_set += 1;
    }
    pub fn setNetUpstreamCid(c: u8, up: U) void {
        const ok = c == 2 and up == reqUpstream();
        ziguard.assert(ok, "INV-RUN-006: setNetUpstreamCid exact arg");
        rst.net_up_set += 1;
    }
    pub fn isUnconfiguredUntrustedPmp(_: u8) bool {
        return rst.pmp_unconf;
    }
    pub fn invalidateRemoteStage2Tlbs() void {}
    pub fn setTargetArch(c: u8, a: A) void {
        const ok = c == 2 and rst.args.elf_size > 0 and a == rst.detected_arch;
        ziguard.assert(ok, "INV-RUN-006: setTargetArch detected_arch");
        rst.target_arch_set += 1;
    }
    pub fn loadFromGuest(c: u8, p: u8, ptr: U, sz: U) loader.LoaderError!U {
        ziguard.assert(
            c == 2 and p == 1 and ptr == rst.args.elf_ptr and
                sz == rst.args.elf_size,
            "INV-RUN-006: loadFromGuest forwards exact child, parent, elf",
        );
        return switch (rst.load_fault) {
            .none => rst.loaded_entry,
            .translation => loader.LoaderError.TranslationFailed,
            .invalid_elf => loader.LoaderError.InvalidElfHeader,
        };
    }
    pub fn setConfidentialLocking(c: u8, v: bool) void {
        ziguard.assert(c == 2, "INV-RUN-007: setConfidentialLocking child");
        rst.conf_locking = v;
    }
    pub fn revokeParentForeignMaps(p: u8, c: u8) void {
        const ok = p == 1 and c == 2 and rst.conf_locking;
        ziguard.assert(ok, "INV-RUN-007: revoke parent->child under conf_lock");
        rst.revoke_calls += 1;
    }
    pub fn probeBackingFromBootRam(c: u8) void {
        ziguard.assert(c == 2, "INV-RUN-007: probeBacking child");
    }
    pub fn captureStewardGolden(c: u8, entry: U, dtb: U) anyerror!void {
        ziguard.assert(
            c == 2 and entry == rst.loaded_entry and dtb == rst.args.dtb_ptr,
            "INV-RUN-007: captureStewardGolden forwards exact entry/dtb",
        );
        if (rst.fail_golden) return error.GoldenFailed;
    }
    pub fn tryResetAndQueuePrimary(c: u8, entry: U, dtb: U) bool {
        ziguard.assert(
            c == 2 and entry == rst.loaded_entry and dtb == rst.args.dtb_ptr,
            "INV-RUN-007: tryResetAndQueuePrimary forwards exact entry/dtb",
        );
        return !rst.fail_queue;
    }
};

pub export fn proof_lifecycle_run_security_and_rollback() void {
    const a0 = ziguard.any(U);
    const args = iface.RunArgs{
        .child_id = ziguard.any(u64),
        .elf_ptr = ziguard.any(u64),
        .elf_size = ziguard.any(u64),
        .dtb_ptr = ziguard.any(u64),
        .dtb_size = ziguard.any(u64),
        .target_arch = ziguard.any(u64),
        .flags = ziguard.any(u64),
    };
    const init_dma = ziguard.any(bool);
    const init_stake = ziguard.any(bool);
    const init_conf = ziguard.any(bool);
    const init_started = ziguard.any(bool);
    const init_stew = ziguard.any(bool);
    const init_stby = ziguard.any(bool);
    const c_cid = ziguard.any(U);

    rst = .{
        .expected_a0 = a0,
        .containment_ok = ziguard.any(bool),
        .fail_read = ziguard.any(bool),
        .args = args,
        .upstream_exists = ziguard.any(bool),
        .sealed = ziguard.any(bool),
        .steward_sealed = ziguard.any(bool),
        .g_trusted = ziguard.any(bool),
        .g_can_delegate = ziguard.any(bool),
        .g_has_parent = ziguard.any(bool),
        .g_has_stake = ziguard.any(bool),
        .root_has_steward = ziguard.any(bool),
        .dma_permitted = ziguard.any(bool),
        .has_unisolated_dma = ziguard.any(bool),
        .detect_fault = ziguard.any(LoaderFault),
        .detected_arch = ziguard.any(A),
        .child_exists = ziguard.any(bool),
        .create_ok = ziguard.any(bool),
        .child_cid = c_cid,
        .child_steward = init_stew,
        .child_standby = init_stby,
        .child_conf = init_conf,
        .child_dma = init_dma,
        .child_stake = init_stake,
        .child_started = init_started,
        .quorum_ok = ziguard.any(bool),
        .commit_roles_ok = ziguard.any(bool),
        .pmp_unconf = ziguard.any(bool),
        .load_fault = ziguard.any(LoaderFault),
        .loaded_entry = ziguard.any(U),
        .fail_golden = ziguard.any(bool),
        .fail_queue = ziguard.any(bool),
    };

    run_mod.handleRunWith(MockRunOps, 1, 1, 1, a0);

    ziguard.assert(
        rst.child_refs == 0 and rst.upstream_refs == 0 and rst.replied and
            (rst.reply_err == sbi.SBI_SUCCESS or !rst.conf_locking),
        "INV-RUN-001: refs balanced, replied, conf_locking cleared on error",
    );
    const ok = (rst.reply_err == sbi.SBI_SUCCESS);
    const rb_new = rst.created_child and !ok;
    ziguard.assert(
        rst.rolled_back_term == @intFromBool(rb_new) and
            rst.rolled_back_deinit == @intFromBool(rb_new) and
            (!rb_new or (!rst.auto_reap and rst.reply_val == 0)) and
            (!ok or rst.reply_val == c_cid),
        "INV-RUN-003: new child rolled back iff RUN failed; ok returns cid",
    );

    const want_dma = (args.flags & F.DMA_TRUSTED) != 0;
    const want_stew = (args.flags & F.STEWARD) != 0;
    const want_stby = (args.flags & F.STANDBY_ROOT) != 0;
    const want_conf = (args.flags & F.CONFIDENTIAL) != 0;
    const want_stake = want_stew or ((args.flags & F.DELEGATE_STAKE) != 0);
    const req_up = reqUpstream();
    const bad_reuse = args.child_id != 0 and ((init_conf and init_started) or
        (!init_dma and want_dma) or (!init_stake and want_stake));
    ziguard.assert(
        !bad_reuse or (rst.quorum_consumed == 0 and rst.roles_committed == 0 and
            !ok),
        "INV-RUN-004: invalid reuse escalation never burns Steward quorum",
    );
    ziguard.assert(
        rst.commit_roles_ok or (rst.child_stopped == 0 and
            rst.trust_mutated == 0 and rst.passthrough_released == 0 and !ok),
        "INV-RUN-005: failed role commit leaves child state untouched",
    );

    if (ok) {
        const eff_arch = expectedEffArch();
        const elf_sum = std.math.add(U, args.elf_ptr, args.elf_size) catch 0;
        const up_ok = req_up == 0 or (req_up >= guest.CID_FIRST_CHILD and
            (args.child_id == 0 or req_up != args.child_id) and
            rst.upstream_exists);
        const elf_ok = args.elf_size == 0 or
            (elf_sum >= args.elf_ptr and !rst.pmp_unconf);
        ziguard.assert(
            rst.containment_ok and !rst.fail_read and up_ok and elf_ok and
                (args.flags & ~F.VALID_MASK) == 0 and
                args.elf_size <= sbi.MAX_FOREIGN_MAP_SIZE_BYTES and
                eff_arch != .aarch64 and eff_arch != .x86_64 and
                rst.leaf_clamped ==
                    @intFromBool((args.flags & F.LEAF_NO_CHILDREN) != 0) and
                rst.net_iso_set == @intFromBool(
                    rst.created_child or (args.flags & F.NET_ISOLATED) != 0,
                ) and
                rst.net_up_set ==
                    @intFromBool(rst.created_child or req_up != 0) and
                rst.target_arch_set == @intFromBool(args.elf_size > 0),
            "INV-RUN-006: RUN success enforces args, upstream, ELF, arch, net",
        );
        const sybil_ok = !(want_stake and !want_stew) or
            (if (!rst.g_has_parent)
                (!rst.steward_sealed and !rst.root_has_steward)
            else
                rst.g_has_stake);
        const dma_ok = !want_dma or (rst.g_trusted and rst.g_can_delegate and
            rst.dma_permitted and !want_stew and !want_stby and !want_conf);
        const role_ok = (!(want_stew or want_stby) or
            (!rst.g_has_parent and !rst.sealed)) and
            (!(want_stew or want_stby or want_conf) or !rst.has_unisolated_dma);
        const cid_ok = !(want_stew or init_stew) or
            (c_cid >= guest.CID_FIRST_CHILD and
                c_cid < charter_quorum.MAX_STEWARD_CID_EXCL);
        const q_ok = !(args.child_id != 0 and (init_stew or init_stby) and
            rst.sealed) or rst.quorum_consumed == 1;
        const drop_ok = !(args.child_id != 0 and init_dma and !want_dma) or
            rst.passthrough_released == 1;
        const rev = rst.child_conf or rst.child_steward or rst.child_standby;
        const rev_ok = args.elf_size == 0 or
            (rst.revoke_calls == @intFromBool(rev) and rst.conf_locking == rev);
        ziguard.assert(
            ((args.flags & F.TRUSTED) == 0 or rst.g_trusted) and dma_ok and
                role_ok and sybil_ok and cid_ok and q_ok and drop_ok and rev_ok,
            "INV-RUN-006: trust, DMA, conf, Sybil, CID, quorum, drop, revoke",
        );
    }

    ziguard.cover(rst.created_child and rst.reply_err == sbi.SBI_ERR_FAILED and
        rst.fail_golden);
    ziguard.cover(rst.created_child and rst.reply_err == sbi.SBI_ERR_DENIED and
        rst.fail_queue);
    ziguard.cover(rst.created_child and ok and args.elf_size > 0);
    ziguard.cover(rst.created_child and ok and args.elf_size == 0);
    ziguard.cover(args.child_id != 0 and init_dma and !want_dma and ok);
    ziguard.cover(args.child_id != 0 and !init_dma and want_dma and
        rst.quorum_consumed == 0);
    ziguard.cover(args.child_id != 0 and init_stew and rst.sealed and ok);
}
