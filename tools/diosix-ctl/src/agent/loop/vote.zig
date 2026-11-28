// Child & Steward Charter Proposal Board Polling and Voting Logic.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const charter = @import("../../charter.zig");
const charter_crypto = @import("../../charter/crypto.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const gateway = @import("../gateway.zig");
const net_http = @import("../../net/http.zig");
const prompt_mod = @import("../autonomy/prompt.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

const AGENT_VOTED_PATH = sysconfig.AGENT_VOTED_PATH;
const PENDING_VOTE_PATH = sysconfig.AGENT_WORK_DIR ++ "/pending-vote.toml";
const MAX_VOTED_FILE_BYTES: usize = 64 * 1024;
const MAX_BOARD_LIST_BYTES: usize = 512 * 1024;

pub const StepReport = struct {
    proposals_seen: usize = 0,
    votes_cast: usize = 0,
    votes_approved: usize = 0,
    votes_rejected: usize = 0,
    sealed_version: u32 = 0,
    replicas_spawned: usize = 0,
    tasks_completed: usize = 0,
};

const BoardEntryJson = struct {
    seq: u64 = 0,
    author_cid: usize = 0,
    target_cid: usize = 0,
    topic: []const u8 = "",
    body: []const u8 = "",
};

const CharterProposalMsg = struct {
    kind: []const u8 = "",
    version: u32 = 0,
    sha256: []const u8 = "",
    toml: []const u8 = "",
};

fn hasVotedSha256InText(raw: []const u8, sha_hex: []const u8) bool {
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (std.mem.eql(u8, line, sha_hex)) return true;
    }
    return false;
}

fn hasVotedSha256(sha_hex: []const u8) bool {
    const raw = common.readBinaryFile(
        AGENT_VOTED_PATH,
        MAX_VOTED_FILE_BYTES,
    ) catch return false;
    defer common.unmapBinaryFile(raw);
    return hasVotedSha256InText(raw, sha_hex);
}

fn recordVotedSha256(allocator: std.mem.Allocator, sha_hex: []const u8) void {
    var lk = common.FileLock.acquireExclusive(
        sysconfig.AGENT_STATE_LOCK_PATH,
    ) catch return;
    defer lk.release();
    common.ensureParentDir(AGENT_VOTED_PATH);
    const old = common.readBinaryFile(
        AGENT_VOTED_PATH,
        MAX_VOTED_FILE_BYTES,
    ) catch null;
    defer if (old) |o| common.unmapBinaryFile(o);
    const prev = if (old) |o| o else "";
    if (hasVotedSha256InText(prev, sha_hex)) return;
    const next = allocator.print("{s}{s}\n", .{ prev, sha_hex }) catch return;
    defer allocator.free(next);
    common.writePrivateFile(AGENT_VOTED_PATH, next) catch {};
}

const VoteBrainJson = struct {
    decision: []const u8 = "",
    summary: []const u8 = "",
};

const BrainDecisionStr = enum {
    approve,
    reject,
};

pub fn parseVoteDecisionAnswer(
    allocator: std.mem.Allocator,
    raw_answer: []const u8,
) api.MissionVoteDecision {
    const obj_slice = common.extractJsonObject(raw_answer);
    const parsed = std.json.parseFromSlice(
        VoteBrainJson,
        allocator,
        obj_slice,
        .{ .ignore_unknown_fields = false },
    ) catch return .none;
    defer parsed.deinit();
    const mapped = std.meta.stringToEnum(
        BrainDecisionStr,
        common.trimWhitespace(parsed.value.decision),
    ) orelse return .none;
    return switch (mapped) {
        .approve => .approve,
        .reject => .reject,
    };
}

fn consultAgentBrain(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
) api.MissionVoteDecision {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    const rules_raw: ?[]u8 = common.readBinaryFile(
        sysconfig.MISSION_RULES_PATH,
        1024,
    ) catch null;
    defer if (rules_raw) |rr| common.unmapBinaryFile(rr);
    const rules_s: []const u8 = if (rules_raw) |rr| rr else "";
    const active_opt = charter_ops.loadActiveCharterFile();
    const prev_goal: []const u8 = if (active_opt) |*a| a.goal() else "";

    var conf_u: usize = 0;
    var wan_iso_u: usize = 0;
    var no_exp_u: usize = 0;
    for (parsed.units[0..parsed.unit_count]) |*u| {
        if (u.confidential_memory) conf_u += 1;
        if (!u.allow_wan_egress) wan_iso_u += 1;
        if (u.forbid_volume_export) no_exp_u += 1;
    }

    const prompt = allocator.print(
        "Review signed Mission v{d} (sha256={s}, goal=\"{s}\", " ++
            "prev_goal=\"{s}\", min={d}, units={d} [conf={d}, wan_iso={d}, " ++
            "no_export={d}], encrypt_volumes={}, wipe_volumes={}, " ++
            "deterministic_invariants=PASS).\n[PRINCIPAL_RULES]\n{s}\n" ++
            "[/PRINCIPAL_RULES]\nRespond JSON {{\"decision\":\"approve\"|" ++
            "\"reject\",\"summary\":\"...\"}}. Reject ONLY if it violates " ++
            "[PRINCIPAL_RULES] or weakens security/audit guarantees; " ++
            "approve if compliant.",
        .{
            parsed.version,
            &parsed.sha256_hex,
            parsed.goal(),
            prev_goal,
            parsed.totalMinReplicas(),
            parsed.unit_count,
            conf_u,
            wan_iso_u,
            no_exp_u,
            parsed.encrypt_volumes,
            parsed.wipe_volumes,
            rules_s,
        },
    ) catch return .none;
    defer allocator.free(prompt);

    const res = gateway.queryLocalGatewayOrDirect(
        allocator,
        client,
        "",
        prompt,
        null,
        cfg.max_tokens,
        "json",
    ) catch return .none;
    defer res.deinit(allocator);

    return parseVoteDecisionAnswer(allocator, res.answer);
}

fn runDoasCharterVote(
    toml_bytes: []const u8,
    flag: [*:0]const u8,
) bool {
    const dp = prompt_mod.resolveDoasPrefix() orelse return false;
    common.ensureParentDir(PENDING_VOTE_PATH);
    common.writeFileWithMode(PENDING_VOTE_PATH, toml_bytes, 0o644) catch
        return false;
    const dsx_bin = sysconfig.resolveDsxBin();
    const argv = [_:null]?[*:0]const u8{
        dp,
        dsx_bin.ptr,
        "charter",
        "vote",
        "--file",
        PENDING_VOTE_PATH,
        flag,
        "--json",
        null,
    };
    return spawnLoggedSubprocess(&argv) == 0;
}

pub fn processParentBoardProposals(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *StepReport,
) void {
    const p_ip = net_http.resolveParentIpv4(client);
    const resp = net_http.httpClientRequest(
        allocator,
        p_ip,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        "/v1/messages?topic=charter",
        null,
        "",
        MAX_BOARD_LIST_BYTES,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return;

    const msgs = std.json.parseFromSlice(
        []const BoardEntryJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    ) catch return;
    defer msgs.deinit();

    const self_info = client.getInfo(common.CID_SELF) catch
        std.mem.zeroes(api.GuestInfo);
    const mmode = client.getMission(null) catch
        std.mem.zeroes(api.MissionArgs);
    const lo = ssh.parseIpv4("127.0.0.1") orelse 0;

    for (msgs.value) |m| {
        if (m.author_cid >= common.CID_FIRST_CHILD) continue;
        const prop = std.json.parseFromSlice(
            CharterProposalMsg,
            allocator,
            m.body,
            .{ .ignore_unknown_fields = true },
        ) catch continue;
        defer prop.deinit();
        if (!std.mem.eql(u8, prop.value.kind, "charter_proposal")) continue;

        const parsed = charter.parseCharterToml(prop.value.toml) catch
            continue;
        report.proposals_seen += 1;

        const active_opt = charter_ops.loadActiveCharterFile();
        if (active_opt) |act| {
            if (std.mem.eql(u8, &act.sha256_bytes, &parsed.sha256_bytes)) {
                continue;
            }
        } else if (client.dev_fd == null and parsed.version == 1) {
            if (runDoasCharterVote(prop.value.toml, "--auto")) {
                if (charter_ops.loadActiveCharterFile()) |adopted| {
                    if (std.mem.eql(
                        u8,
                        &adopted.sha256_bytes,
                        &parsed.sha256_bytes,
                    )) continue;
                }
            }
        }

        if (mmode.is_sealed != 0 and std.mem.eql(
            u8,
            &parsed.sha256_bytes,
            &mmode.charter_hash,
        )) {
            const pk_ok = mmode.has_pubkey == 0 or
                charter_crypto.verifyCharterSignature(
                    &parsed,
                    mmode.principal_pubkey,
                );
            if (pk_ok) {
                charter_ops.saveActiveCharterFile(prop.value.toml);
                if (self_info.child_count > 0) {
                    charter_ops.postProposalToBoard(
                        allocator,
                        lo,
                        sysconfig.DEFAULT_BOARD_PORT,
                        prop.value.toml,
                        &parsed,
                    ) catch {};
                }
            }
            continue;
        }

        if (hasVotedSha256(&parsed.sha256_hex)) continue;
        if (mmode.is_sealed != 0 and parsed.version <= mmode.version) {
            recordVotedSha256(allocator, &parsed.sha256_hex);
            continue;
        }
        if (active_opt) |act| {
            if (parsed.version <= act.version) {
                recordVotedSha256(allocator, &parsed.sha256_hex);
                continue;
            }
        }

        if (client.dev_fd != null) {
            charter_ops.savePendingCharterFile(prop.value.toml);
            if (self_info.child_count > 0) {
                charter_ops.postProposalToBoard(
                    allocator,
                    lo,
                    sysconfig.DEFAULT_BOARD_PORT,
                    prop.value.toml,
                    &parsed,
                ) catch {};
            }
        }

        // Deterministic constitutional guardrail vetoes before LLM brain runs.
        // Fail closed (abstain without recording vote) on gateway/parse error.
        const chk = charter_ops.evaluateProposalAgainstState(client, &parsed);
        const mode: charter_ops.VoteMode = if (!chk.allowed)
            .reject
        else switch (consultAgentBrain(allocator, client, &parsed)) {
            .reject => .reject,
            .approve => .approve,
            .none => continue,
        };
        if (client.dev_fd == null) {
            const flag: [*:0]const u8 = if (mode == .approve)
                "--approve"
            else
                "--reject";
            if (!runDoasCharterVote(prop.value.toml, flag)) continue;
        } else {
            _ = charter_ops.castMissionVote(
                allocator,
                client,
                prop.value.toml,
                mode,
                sysconfig.DEFAULT_BOARD_PORT,
            ) catch continue;
        }
        recordVotedSha256(allocator, &parsed.sha256_hex);
        report.votes_cast += 1;
        if (mode == .approve) {
            report.votes_approved += 1;
        } else {
            report.votes_rejected += 1;
        }
    }
}

pub fn spawnLoggedSubprocess(argv: [*:null]const ?[*:0]const u8) usize {
    net_http.ensureParentDir(sysconfig.AGENT_LOG_PATH);
    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) return 1;
    if (pid_s == 0) {
        var lz_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(sysconfig.AGENT_LOG_PATH, &lz_buf)) |lz| {
            const wf: linux.O = .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
            };
            const fd_s: isize = @bitCast(linux.open(lz.ptr, wf, 0o600));
            if (fd_s >= 0) {
                const fd: i32 = @intCast(fd_s);
                _ = linux.dup2(fd, 1);
                _ = linux.dup2(fd, 2);
                if (fd > 2) _ = linux.close(fd);
            }
        }
        const envp = [_:null]?[*:0]const u8{
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin",
            null,
        };
        const prog = argv[0] orelse "/usr/sbin/dsx";
        _ = linux.execve(prog, argv, &envp);
        linux.exit_group(127);
    }
    const child_pid: i32 = @intCast(pid_s);
    var status: i32 = 0;
    while (true) {
        const w_s: isize = @bitCast(linux.waitpid(child_pid, &status, 0));
        if (w_s >= 0) break;
        if (w_s == -@as(isize, @backingInt(linux.E.INTR))) continue;
        return 1;
    }
    const st_u: u32 = @bitCast(status);
    if (linux.W.IFEXITED(st_u)) return linux.W.EXITSTATUS(st_u);
    return 1;
}

pub fn redirectDaemonStdio() void {
    net_http.ensureParentDir(sysconfig.AGENT_LOG_PATH);
    const dn: isize = @bitCast(
        linux.open(sysconfig.DEV_NULL_PATH, .{ .ACCMODE = .RDONLY }, 0),
    );
    if (dn >= 0) {
        const dfd: i32 = @intCast(dn);
        _ = linux.dup2(dfd, 0);
        if (dfd > 2) _ = linux.close(dfd);
    }
    var lz_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.AGENT_LOG_PATH, &lz_buf)) |lz| {
        const wf: linux.O = .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .APPEND = true,
        };
        const lfd_s: isize = @bitCast(linux.open(lz.ptr, wf, 0o600));
        if (lfd_s >= 0) {
            const lfd: i32 = @intCast(lfd_s);
            _ = linux.dup2(lfd, 1);
            _ = linux.dup2(lfd, 2);
            if (lfd > 2) _ = linux.close(lfd);
        }
    }
}

test "agent/loop/vote: StepReport defaults and proposal JSON decoding" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sample =
        "{\"kind\":\"charter_proposal\",\"version\":2," ++
        "\"sha256\":\"aa\",\"toml\":\"x\"}";
    const p = try std.json.parseFromSlice(
        CharterProposalMsg,
        t.allocator,
        sample,
        .{},
    );
    defer p.deinit();
    try t.expectEqual(@as(u32, 2), p.value.version);
    const r = StepReport{};
    try t.expectEqual(@as(usize, 0), r.votes_cast);

    try t.expectEqual(
        api.MissionVoteDecision.approve,
        parseVoteDecisionAnswer(t.allocator, "{\"decision\":\"approve\"}"),
    );
    try t.expectEqual(
        api.MissionVoteDecision.reject,
        parseVoteDecisionAnswer(
            t.allocator,
            "```json\n{\"decision\":\"reject\"}\n```",
        ),
    );
    try t.expectEqual(
        api.MissionVoteDecision.none,
        parseVoteDecisionAnswer(t.allocator, "not-json"),
    );
    try t.expectEqual(
        api.MissionVoteDecision.none,
        parseVoteDecisionAnswer(t.allocator, "{\"decision\":\"maybe\"}"),
    );
    try t.expectEqual(
        api.MissionVoteDecision.approve,
        parseVoteDecisionAnswer(
            t.allocator,
            "{\"decision\":\"approve\",\"summary\":\"ok\"} tail {\"x\":1}",
        ),
    );
    try t.expectEqual(
        api.MissionVoteDecision.none,
        parseVoteDecisionAnswer(
            t.allocator,
            "{\"decision\":\"approve\",\"rogue\":1}",
        ),
    );
}
