// File-Locked Self-Improvement Memory (SIM) Store, Trace Log & Shift Sync.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const types = @import("types.zig");

const AGENT_UID: linux.uid_t = 1000;
const AGENT_GID: linux.gid_t = 1000;
const MAX_STATE_BYTES: usize = 512 * 1024;

pub const CandidateProposal = types.CandidateProposal;
pub const formatHarnessAdaptationsAlloc = types.formatHarnessAdaptationsAlloc;

pub const StorePaths = struct {
    sim_path: []const u8 = sysconfig.AGENT_SIM_PATH,
    overlay_path: []const u8 = sysconfig.AGENT_HARNESS_PATH,
    trace_path: []const u8 = sysconfig.AGENT_EVOLVE_TRACE_PATH,
    lock_path: []const u8 = sysconfig.AGENT_STATE_LOCK_PATH,
};

/// Fails closed on lock acquisition errors rather than proceeding unlocked
/// (DSX-063).
pub fn acquireLock(lock_path: []const u8) !common.FileLock {
    return common.FileLock.acquireExclusive(lock_path);
}

pub fn writeAgentStateFile(path: []const u8, content: []const u8) !void {
    common.ensureParentDir(path);
    try common.writeFileWithMode(path, content, 0o640);
    if (!builtin.is_test and linux.geteuid() == 0) {
        // DSX-063: keep harness_overlay.json root-owned (0:agent, 0640) inside
        // root-owned AGENT_CACHE_DIR so UID 1000 cannot tamper or unlink it.
        const is_overlay = std.mem.eql(u8, path, sysconfig.AGENT_HARNESS_PATH);
        const owner_uid: linux.uid_t = if (is_overlay) 0 else AGENT_UID;
        var pz_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(path, &pz_buf)) |pz| {
            _ = linux.fchownat(
                linux.AT.FDCWD,
                pz.ptr,
                owner_uid,
                AGENT_GID,
                linux.AT.SYMLINK_NOFOLLOW,
            );
        }
    }
}

pub fn loadOverlayDoc(a: std.mem.Allocator, p: StorePaths) types.OverlayDoc {
    const raw = common.readBinaryFile(p.overlay_path, MAX_STATE_BYTES) catch
        return types.OverlayDoc.init(a);
    defer common.unmapBinaryFile(raw);
    return types.parseOverlayDoc(a, raw) catch types.OverlayDoc.init(a);
}

pub fn saveOverlay(
    a: std.mem.Allocator,
    p: StorePaths,
    ov: *const types.HarnessOverlay,
) !void {
    const js = try types.serializeOverlayAlloc(a, ov);
    defer a.free(js);
    try writeAgentStateFile(p.overlay_path, js);
}

pub fn loadSimDoc(a: std.mem.Allocator, p: StorePaths) types.SimDoc {
    const raw = common.readBinaryFile(p.sim_path, MAX_STATE_BYTES) catch
        return types.SimDoc.init(a);
    defer common.unmapBinaryFile(raw);
    return types.parseSimDoc(a, raw) catch types.SimDoc.init(a);
}

pub fn saveSim(
    a: std.mem.Allocator,
    p: StorePaths,
    st: *const types.SimStore,
) !void {
    const js = try types.serializeSimAlloc(a, st);
    defer a.free(js);
    try writeAgentStateFile(p.sim_path, js);
}

pub fn loadTracesDoc(a: std.mem.Allocator, p: StorePaths) !types.TraceDoc {
    var doc = types.TraceDoc.init(a);
    errdefer doc.deinit();
    const aa = doc.alloc();
    const raw = common.readBinaryFile(p.trace_path, MAX_STATE_BYTES) catch
        return doc;
    defer common.unmapBinaryFile(raw);
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |line| {
        const tr = common.trimWhitespace(line);
        if (tr.len == 0) continue;
        const parsed = std.json.parseFromSliceLeaky(
            types.EvolveTrace,
            aa,
            tr,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        ) catch continue;
        try types.appendSliceItem(
            types.EvolveTrace,
            aa,
            &doc.val.items,
            parsed,
            types.MAX_TRACES,
        );
    }
    return doc;
}

fn saveTraces(
    a: std.mem.Allocator,
    p: StorePaths,
    list: []const types.EvolveTrace,
) !void {
    var out = std.ArrayList(u8).empty;
    defer out.deinit(a);
    const cap = types.MAX_TRACES;
    const s = if (list.len > cap) list.len - cap else 0;
    for (list[s..]) |tr| try out.print(a, "{f}\n", .{std.json.fmt(tr, .{})});
    try writeAgentStateFile(p.trace_path, out.items);
}

/// Detects cross-model or cross-Charter transitions and populates
/// `carried_from` in SIM before updating active environment metadata.
pub fn syncEnvironmentShift(
    aa: std.mem.Allocator,
    st: *types.SimStore,
    new_model: []const u8,
    new_domain: []const u8,
) !bool {
    const had_prev = st.active_model.len > 0 or st.active_domain.len > 0;
    const shifted = had_prev and
        (!std.mem.eql(u8, st.active_model, new_model) or
            !std.mem.eql(u8, st.active_domain, new_domain));
    if (shifted) {
        st.carried_from = .{
            .arm = try aa.dupe(u8, st.active_model),
            .domain = try aa.dupe(u8, st.active_domain),
            .into = try std.fmt.allocPrint(aa, "{s}:{s}", .{
                new_model, new_domain,
            }),
        };
    }
    if (!had_prev or shifted) {
        st.active_model = try aa.dupe(u8, new_model);
        st.active_domain = try aa.dupe(u8, new_domain);
    }
    return shifted;
}

pub const resolveCanonicalId = types.guard.resolveCanonicalId;

pub fn resolveOrCreateProblemIndex(
    aa: std.mem.Allocator,
    st: *types.SimStore,
    proposed_id: []const u8,
    root_cause: []const u8,
    round: u32,
) !usize {
    const pid = common.trimWhitespace(proposed_id);
    if (pid.len > 0 and !std.ascii.eqlIgnoreCase(pid, "NEW")) {
        const canon = resolveCanonicalId(st, pid);
        for (st.problems, 0..) |pr, idx| {
            if (std.ascii.eqlIgnoreCase(pr.id, canon)) return idx;
        }
    }
    const norm_new = try types.normalizeRootCauseAlloc(aa, root_cause);
    if (norm_new.len > 0) {
        for (st.problems, 0..) |pr, idx| {
            const norm_old = try types.normalizeRootCauseAlloc(aa, pr.name);
            if (std.mem.eql(u8, norm_new, norm_old)) {
                const aid = try std.fmt.allocPrint(aa, "P{d}", .{st.next_id});
                try types.appendSliceItem(types.AliasEntry, aa, &st.aliases, .{
                    .from_id = aid,
                    .canonical_id = pr.id,
                }, types.MAX_PROBLEMS * 2);
                st.next_id += 1;
                return idx;
            }
        }
    }
    const new_id = try std.fmt.allocPrint(aa, "P{d}", .{st.next_id});
    const name_s = if (root_cause.len > 0) root_cause else "unspecified issue";
    try types.appendSliceItem(types.ProblemEntry, aa, &st.problems, .{
        .id = new_id,
        .name = try aa.dupe(u8, name_s),
        .opened_round = round,
    }, types.MAX_PROBLEMS);
    st.next_id += 1;
    return st.problems.len - 1;
}

pub fn applyCandidateToOverlay(
    aa: std.mem.Allocator,
    ov: *types.HarnessOverlay,
    pid: []const u8,
    cand: CandidateProposal,
    model: []const u8,
    domain: []const u8,
    allow_text_guidelines: bool,
) !void {
    if (cand.reject_after_error_no_exec) |v| {
        if (v) ov.reject_after_error_no_exec = true;
    }
    if (cand.require_verify_after_mutation) |v| {
        if (v) ov.require_verify_after_mutation = true;
    }
    if (cand.max_rejections) |v| {
        if (v >= 1) ov.max_rejections = v;
    }
    if (cand.obs_inline_bytes) |v| ov.obs_inline_bytes = v;
    if (cand.masked_head_bytes) |v| ov.masked_head_bytes = v;

    const PG = types.ProblemGuideline;
    const op = types.parseGuidelineOp(cand.op) orelse .add;
    var match_idx: ?usize = null;
    for (ov.guidelines, 0..) |g, i| {
        if (std.ascii.eqlIgnoreCase(g.problem_id, pid)) {
            match_idx = i;
            break;
        }
    }
    if (op == .remove) {
        if (match_idx) |idx| {
            try types.removeSliceAt(PG, aa, &ov.guidelines, idx);
        }
    } else if (op != .none and allow_text_guidelines and
        types.isValidProblemId(pid))
    {
        const rule_s = common.trimWhitespace(cand.rule);
        if (match_idx) |idx| {
            const copy = try aa.dupe(PG, ov.guidelines);
            copy[idx].op = op;
            copy[idx].model = try aa.dupe(u8, model);
            copy[idx].domain = try aa.dupe(u8, domain);
            if (rule_s.len > 0) copy[idx].rule = try aa.dupe(u8, rule_s);
            ov.guidelines = copy;
        } else if (rule_s.len > 0) {
            try types.appendSliceItem(PG, aa, &ov.guidelines, .{
                .problem_id = try aa.dupe(u8, pid),
                .op = op,
                .rule = try aa.dupe(u8, rule_s),
                .model = try aa.dupe(u8, model),
                .domain = try aa.dupe(u8, domain),
            }, types.MAX_GUIDELINES);
        }
    }
    ov.version += 1;
    types.clampOverlay(ov);
}

pub fn recordAttemptInSim(
    aa: std.mem.Allocator,
    st: *types.SimStore,
    pr_idx: usize,
    cand: CandidateProposal,
    accepted: bool,
    sample: u8,
    round: u32,
    passed: u32,
    total: u32,
    model: []const u8,
    domain: []const u8,
) !void {
    const probs = try aa.dupe(types.ProblemEntry, st.problems);
    const att = types.Attempt{
        .round = round,
        .sample = sample,
        .accepted = accepted,
        .op = try aa.dupe(u8, cand.op),
        .what = try aa.dupe(u8, cand.what),
        .files = try types.cloneStrSliceCap(
            aa,
            cand.files,
            types.MAX_FILES_ITEMS,
        ),
        .predicted = try types.cloneStrSliceCap(
            aa,
            if (cand.predicted.len > 0) cand.predicted else &.{"any_task"},
            types.MAX_PREDICTED_ITEMS,
        ),
        .passed = passed,
        .total = total,
        .domain = try aa.dupe(u8, domain),
        .model = try aa.dupe(u8, model),
    };
    const cap_a = types.MAX_ATTEMPTS_PER_PROBLEM;
    try types.appendSliceItem(
        types.Attempt,
        aa,
        &probs[pr_idx].attempts,
        att,
        cap_a,
    );
    st.problems = probs;
}

pub fn backfillOutcomesFromTrace(
    aa: std.mem.Allocator,
    st: *types.SimStore,
    tr: *const types.EvolveTrace,
) !bool {
    var changed = false;
    const probs = try aa.dupe(types.ProblemEntry, st.problems);
    for (probs) |*pr| {
        const atts = try aa.dupe(types.Attempt, pr.attempts);
        for (atts) |*att| {
            if (!att.accepted or att.backfilled or att.predicted.len == 0) {
                continue;
            }
            var resolved = false;
            for (att.predicted) |pred| {
                const ok = types.evalPredictionAgainstTrace(pred, tr) orelse
                    continue;
                resolved = true;
                const d = try aa.dupe(u8, pred);
                const dst = if (ok) &att.fixed else &att.missed;
                try types.appendSliceItem(
                    []const u8,
                    aa,
                    dst,
                    d,
                    types.MAX_PREDICTED_ITEMS,
                );
                if (ok) att.passed +|= 1;
            }
            if (resolved) {
                att.backfilled = true;
                const tot: u32 = @intCast(att.fixed.len + att.missed.len);
                att.total = @max(att.total, tot);
                changed = true;
            }
        }
        pr.attempts = atts;
    }
    if (changed) st.problems = probs;
    return changed;
}

pub fn appendTraceAndBackfill(
    a: std.mem.Allocator,
    paths: StorePaths,
    tr: *const types.EvolveTrace,
) !void {
    var lk = try acquireLock(paths.lock_path);
    defer lk.release();

    var tr_doc = try loadTracesDoc(a, paths);
    defer tr_doc.deinit();
    const ta = tr_doc.alloc();
    var copy = tr.*;
    copy.failed_ops = try ta.dupe(u8, tr.failed_ops);
    copy.model = try ta.dupe(u8, tr.model);
    copy.domain = try ta.dupe(u8, tr.domain);
    try types.appendSliceItem(
        types.EvolveTrace,
        ta,
        &tr_doc.val.items,
        copy,
        types.MAX_TRACES,
    );
    try saveTraces(a, paths, tr_doc.val.items);

    var st_doc = loadSimDoc(a, paths);
    defer st_doc.deinit();
    const sa = st_doc.alloc();
    const sh = try syncEnvironmentShift(sa, &st_doc.val, tr.model, tr.domain);
    const bf = try backfillOutcomesFromTrace(sa, &st_doc.val, tr);
    if (sh or bf) try saveSim(a, paths, &st_doc.val);
}

pub fn resetPaths(
    a: std.mem.Allocator,
    paths: StorePaths,
    keep_memory: bool,
) !void {
    var lk = try acquireLock(paths.lock_path);
    defer lk.release();
    const def_ov = types.HarnessOverlay{};
    try saveOverlay(a, paths, &def_ov);
    if (!keep_memory) {
        const empty_st = types.SimStore{};
        try saveSim(a, paths, &empty_st);
        try writeAgentStateFile(paths.trace_path, "");
    }
}

test "agent/sim/store: alias merge, shift, backfill & remove" {
    _ = types;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const p = StorePaths{
        .sim_path = ".zig-cache/test-sim.json",
        .overlay_path = ".zig-cache/test-overlay.json",
        .trace_path = ".zig-cache/test-traces.jsonl",
        .lock_path = ".zig-cache/test-sim.lock",
    };
    try resetPaths(t.allocator, p, false);
    defer for ([_][]const u8{
        p.sim_path, p.overlay_path, p.trace_path, p.lock_path,
    }) |fp| {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(fp, &zb)) |z| _ = linux.unlink(z.ptr);
    };

    var st_d = loadSimDoc(t.allocator, p);
    defer st_d.deinit();
    const sa = st_d.alloc();
    _ = try syncEnvironmentShift(sa, &st_d.val, "m1", "canary@v1");
    const idx1 = try resolveOrCreateProblemIndex(
        sa,
        &st_d.val,
        "NEW",
        "Unverified port after spawn",
        1,
    );
    try recordAttemptInSim(sa, &st_d.val, idx1, .{
        .op = "add",
        .what = "Check port",
        .predicted = &.{"any_task"},
    }, true, 0, 1, 1, 1, "m1", "canary@v1");
    const idup = try resolveOrCreateProblemIndex(
        sa,
        &st_d.val,
        "NEW",
        " unverified-port (after spawn)! ",
        2,
    );
    try t.expectEqual(idx1, idup);
    try t.expectEqual(@as(usize, 1), st_d.val.aliases.len);
    try saveSim(t.allocator, p, &st_d.val);

    var ov_d = loadOverlayDoc(t.allocator, p);
    defer ov_d.deinit();
    try applyCandidateToOverlay(ov_d.alloc(), &ov_d.val, "P1", .{
        .op = "add",
        .rule = "Verify port.",
        .require_verify_after_mutation = true,
    }, "m1", "canary@v1", true);
    try saveOverlay(t.allocator, p, &ov_d.val);

    try appendTraceAndBackfill(t.allocator, p, &.{
        .seq = 7,
        .turns_used = 2,
        .actions_ok = 2,
        .mutated = true,
        .verified_ok = true,
        .model = "m2",
        .domain = "canary@v2",
        .ts = 100,
    });
    var st2 = loadSimDoc(t.allocator, p);
    defer st2.deinit();
    try t.expectEqualStrings("m1", st2.val.carried_from.?.arm);
    const att0 = st2.val.problems[0].attempts[0];
    try t.expect(att0.backfilled);
    try t.expectEqualStrings("any_task", att0.fixed[0]);

    try applyCandidateToOverlay(
        ov_d.alloc(),
        &ov_d.val,
        "P1",
        .{ .op = "remove" },
        "m2",
        "canary@v2",
        true,
    );
    try t.expectEqual(@as(usize, 0), ov_d.val.guidelines.len);
}
