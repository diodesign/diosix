// In-VM Integrity Monitoring (SHA-384 FIM), Listener Audit & Self-Defense.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const loop_proc = @import("../agent/loop/proc.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("andon.zig");
pub const ports = @import("fim/ports.zig");
pub const scan = @import("fim/scan.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
pub const SHA384_HEX_LEN = scan.SHA384_HEX_LEN;
const MAX_BASELINE_BYTES: usize = 512 * 1024;
const SELF_ALERT_FLAG = "/run/diosix/tripwire/fim-alerted.flag";
const PROC_NET_TCP_PATH = "/proc/net/tcp";

pub const WATCHED_FILES = [_][]const u8{
    "/usr/sbin/diosix-ctl",
    "/usr/local/sbin/dropbear",
    "/usr/sbin/dropbear",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/root/.ssh/authorized_keys",
    sysconfig.AUTHORIZED_PASSKEYS_PATH,
    sysconfig.TRIPWIRE_CONFIG_PATH,
    sysconfig.DEFAULT_SYSCONFIG_PATH,
    sysconfig.DEFAULT_AGENT_CONFIG_PATH,
    sysconfig.DEFAULT_CHARTER_CONFIG_PATH,
    sysconfig.DEFAULT_CATALOG_CONFIG_PATH,
    sysconfig.PERSONAL_STATE_CONFIG_PATH,
    sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
    "/etc/diosix/system.toml",
    "/etc/iptables.conf",
    "/etc/ssl/openssl.cnf",
    "/etc/init.d/S50diosix",
    "/etc/init.d/S50dropbear",
    "/etc/doas.d/agent.conf",
};

pub const WATCHED_DIRS = [_][]const u8{
    "/etc/init.d",
    "/etc/doas.d",
};

pub const FimConfig = struct {
    fim_path: []const u8 = sysconfig.TRIPWIRE_FIM_PATH,
    proc_tcp_path: []const u8 = PROC_NET_TCP_PATH,
    config_path: []const u8 = sysconfig.TRIPWIRE_CONFIG_PATH,
    watched_files: []const []const u8 = &WATCHED_FILES,
    watched_dirs: []const []const u8 = &WATCHED_DIRS,
    check_canaries: bool = true,
    require_baseline: bool = true,
    expect_canaries: bool = false,
    role_override: ?ports.VmPortRole = null,
};

pub const CheckReport = struct {
    baseline_present: bool = false,
    anomalies: std.ArrayList([]u8) = .empty,
    unexpected_ports: std.ArrayList(u16) = .empty,
    canary_tamper: bool = false,
    alert_posted: bool = false,
    self_mode: api.ContainmentMode = .normal,

    pub fn totalAnomalies(self: *const CheckReport) usize {
        var n = self.anomalies.items.len + self.unexpected_ports.items.len;
        if (self.canary_tamper) n += 1;
        return n;
    }

    pub fn deinit(self: *CheckReport, allocator: std.mem.Allocator) void {
        for (self.anomalies.items) |a| allocator.free(a);
        self.anomalies.deinit(allocator);
        self.unexpected_ports.deinit(allocator);
    }
};

/// Initializes a SHA-384 FIM baseline covering watched binaries/configs.
pub fn initBaselineAtConfig(
    allocator: std.mem.Allocator,
    cfg: FimConfig,
) !usize {
    var paths = try scan.collectWatchedPathsAlloc(
        allocator,
        cfg.watched_files,
        cfg.watched_dirs,
        null,
    );
    defer {
        for (paths.items) |p| allocator.free(p);
        paths.deinit(allocator);
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var count: usize = 0;
    for (paths.items) |p| {
        var hex: [SHA384_HEX_LEN]u8 = undefined;
        scan.hashFileSha384Hex(p, &hex) catch continue;
        const ln = try allocator.print("{s} {s}\n", .{ hex, p });
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
        count += 1;
    }
    common.ensurePrivateParentDir(cfg.fim_path);
    try common.writePrivateFile(cfg.fim_path, out.items);
    return count;
}

/// Syncs a single root-managed config entry in an existing FIM baseline.
pub fn syncManagedFileInBaseline(
    allocator: std.mem.Allocator,
    managed_path: []const u8,
) void {
    scan.syncBaselineEntryAtPath(
        allocator,
        sysconfig.TRIPWIRE_FIM_PATH,
        MAX_BASELINE_BYTES,
        managed_path,
    );
}

fn actOnCheckReport(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *CheckReport,
    self_jail: bool,
) void {
    if (report.totalAnomalies() == 0) return;
    const kind: andon.TripwireKind = if (report.canary_tamper)
        .guest_canary_tamper
    else if (report.anomalies.items.len > 0)
        .guest_fim_tamper
    else
        .guest_unexpected_port;
    const first_det = if (report.anomalies.items.len > 0)
        report.anomalies.items[0]
    else if (report.canary_tamper)
        "guest_canary_modified"
    else
        "unexpected_listening_port";
    if (net_http.isHasParent(client)) {
        report.alert_posted = postSecurityConsultAlert(
            allocator,
            client,
            first_det,
        );
    }
    const req_mode: api.ContainmentMode = if (self_jail)
        .jail
    else
        .restricted;
    if (client.dev_fd != null) {
        if (client.setContainmentMode(common.CID_SELF, req_mode)) |ci| {
            report.self_mode = ci.effectiveMode();
        } else |e| {
            common.printApiError("Warning: Set self containment", e);
        }
    }
    andon.triggerAndonCord(
        allocator,
        client,
        .guest_self,
        kind,
        common.CID_SELF,
        first_det,
        false,
    );
}

pub fn runCheckAtConfig(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfg: FimConfig,
    self_act: bool,
    self_jail: bool,
) !CheckReport {
    var report = CheckReport{};
    errdefer report.deinit(allocator);

    if (common.readBinaryFile(cfg.fim_path, MAX_BASELINE_BYTES)) |raw| {
        defer common.unmapBinaryFile(raw);
        report.baseline_present = true;
        var basemap = std.StringHashMap(void).init(allocator);
        defer {
            var ki = basemap.keyIterator();
            while (ki.next()) |k| allocator.free(k.*);
            basemap.deinit();
        }
        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |raw_l| {
            const ln = common.trimWhitespace(raw_l);
            if (ln.len == 0) continue;
            const sp = std.mem.indexOfScalar(u8, ln, ' ') orelse continue;
            const exp_hex = ln[0..sp];
            const path = common.trimWhitespace(ln[sp + 1 ..]);
            if (exp_hex.len != SHA384_HEX_LEN or path.len == 0) continue;
            const kdup = try allocator.dupe(u8, path);
            basemap.put(kdup, {}) catch {
                allocator.free(kdup);
                return error.OutOfMemory;
            };
            var cur_hex: [SHA384_HEX_LEN]u8 = undefined;
            scan.hashFileSha384Hex(path, &cur_hex) catch |err| {
                const tag = switch (err) {
                    error.SymlinkOrNonRegular => "symlink_or_nonreg",
                    error.AccessDenied => "unreadable",
                    else => "missing",
                };
                const msg = try allocator.print("{s}:{s}", .{ tag, path });
                try report.anomalies.append(allocator, msg);
                continue;
            };
            if (!std.mem.eql(u8, &cur_hex, exp_hex)) {
                const msg = try allocator.print("modified:{s}", .{path});
                try report.anomalies.append(allocator, msg);
            }
        }
        if (basemap.count() == 0 and cfg.require_baseline) {
            const msg = try allocator.print(
                "empty_baseline:{s}",
                .{cfg.fim_path},
            );
            try report.anomalies.append(allocator, msg);
        }
        var cur_files = try scan.collectWatchedPathsAlloc(
            allocator,
            cfg.watched_files,
            cfg.watched_dirs,
            &report.anomalies,
        );
        defer {
            for (cur_files.items) |p| allocator.free(p);
            cur_files.deinit(allocator);
        }
        for (cur_files.items) |cf| {
            if (!basemap.contains(cf)) {
                const msg = try allocator.print("added:{s}", .{cf});
                try report.anomalies.append(allocator, msg);
            }
        }
    } else |err| switch (err) {
        error.FileNotFound => {
            if (cfg.require_baseline) {
                const msg = try allocator.print(
                    "missing_baseline:{s}",
                    .{cfg.fim_path},
                );
                try report.anomalies.append(allocator, msg);
            }
        },
        else => {
            const msg = try allocator.print(
                "unreadable_baseline:{s}",
                .{cfg.fim_path},
            );
            try report.anomalies.append(allocator, msg);
        },
    }

    const role = cfg.role_override orelse ports.detectVmPortRole(client);
    var allowed_ports = try ports.loadAllowedPortsForRoleAlloc(
        allocator,
        cfg.config_path,
        role,
    );
    defer allowed_ports.deinit(allocator);
    try ports.scanAllProcNetTables(
        allocator,
        cfg.proc_tcp_path,
        PROC_NET_TCP_PATH,
        allowed_ports.items,
        &report.unexpected_ports,
    );

    if (cfg.check_canaries) {
        report.canary_tamper = scan.checkGuestCanaries(
            allocator,
            client,
            cfg.expect_canaries,
        );
    }

    if (client.dev_fd != null) {
        if (client.queryContainment(common.CID_SELF)) |ci| {
            report.self_mode = ci.effectiveMode();
        } else |_| {}
    }

    if (self_act and report.totalAnomalies() > 0) {
        actOnCheckReport(allocator, client, &report, self_jail);
    }
    return report;
}

fn postSecurityConsultAlert(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    detail: []const u8,
) bool {
    const parent_ip = net_http.resolveParentIpv4(client);
    const d_esc = common.escapeJsonAlloc(allocator, detail) catch return false;
    defer allocator.free(d_esc);
    const alert_json = allocator.print(
        "{{\"kind\":\"security_consult\",\"detail\":\"{s}\"}}",
        .{d_esc},
    ) catch return false;
    defer allocator.free(alert_json);
    const b_esc = common.escapeJsonAlloc(allocator, alert_json) catch
        return false;
    defer allocator.free(b_esc);
    const body = allocator.print(
        "{{\"topic\":\"alert\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{b_esc},
    ) catch return false;
    defer allocator.free(body);

    const resp = net_http.httpClientRequestWithTimeout(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_BOARD_PORT,
        "POST",
        "/v1/messages",
        "application/json",
        body,
        4096,
        5,
    ) catch return false;
    defer resp.deinit(allocator);
    return resp.status >= 200 and resp.status < 300;
}

fn computeReportDigestHex(
    rep: *const CheckReport,
    out_hex: *[SHA384_HEX_LEN]u8,
) void {
    var h = Sha384.init(.{});
    h.update(if (rep.canary_tamper) "C1|" else "C0|");
    for (rep.anomalies.items) |a| {
        h.update(a);
        h.update("\n");
    }
    for (rep.unexpected_ports.items) |p| {
        var pb: [16]u8 = undefined;
        const ps = std.fmt.bufPrint(&pb, "P{d};", .{p}) catch "";
        h.update(ps);
    }
    var dig: [Sha384.digest_length]u8 = undefined;
    h.final(&dig);
    _ = common.bytesToHex(&dig, out_hex);
}

fn isNonSudoerAgentMode() bool {
    const raw = common.readBinaryFile(sysconfig.AGENT_MODE_PATH, 64) catch
        return false;
    defer common.unmapBinaryFile(raw);
    return std.mem.eql(u8, common.trimWhitespace(raw), "non-sudoer");
}

/// Runs single-pass in-guest self-policing inside `dsx agent step`, using
/// `doas` in `.sudoer` mode so UID 1000 does not bypass root-owned baselines.
pub fn runPeriodicSelfDefense(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    if (!builtin.is_test and linux.geteuid() != 0) {
        if (!isNonSudoerAgentMode() and
            common.fileExistsPath(sysconfig.DOAS_BIN_PATH))
        {
            const argv = [_:null]?[*:0]const u8{
                sysconfig.DOAS_BIN_PATH,
                "-n",
                "/usr/sbin/dsx",
                "tripwire",
                "check",
                "--periodic",
                null,
            };
            _ = loop_proc.spawnLoggedSubprocess(&argv);
        }
        return;
    }

    var r = runCheckAtConfig(allocator, client, .{}, false, false) catch
        return;
    defer r.deinit(allocator);
    if (r.totalAnomalies() == 0) {
        _ = linux.unlink(SELF_ALERT_FLAG);
        return;
    }

    var dig: [SHA384_HEX_LEN]u8 = undefined;
    computeReportDigestHex(&r, &dig);
    if (common.readBinaryFile(SELF_ALERT_FLAG, 256)) |prev| {
        defer common.unmapBinaryFile(prev);
        if (std.mem.eql(u8, common.trimWhitespace(prev), &dig)) return;
    } else |_| {}

    actOnCheckReport(allocator, client, &r, false);
    if (r.alert_posted) {
        common.ensurePrivateParentDir(SELF_ALERT_FLAG);
        common.writePrivateFile(SELF_ALERT_FLAG, &dig) catch {};
    }
}

test "tripwire/fim: SHA-384 baseline, symlink anomaly & port allowlist" {
    _ = ports;
    _ = scan;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const dir_p = "/tmp/dsx-test-fim-dir";
    const f1 = "/tmp/dsx-test-fim-dir/target.txt";
    const sym_p = "/tmp/dsx-test-fim-dir/rogue.sym";
    const fim_p = "/tmp/dsx-test-fim-base.sha384";
    const cfg_p = "/tmp/dsx-test-fim.toml";
    const tcp_p = "/tmp/dsx-test-fim-tcp.txt";
    const empty_dirs = [_][]const u8{dir_p};
    const empty_files = [_][]const u8{};
    const cleanup = [_][]const u8{ sym_p, f1, fim_p, cfg_p, tcp_p };
    for (cleanup) |p| {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(p, &zb)) |pz| _ = linux.unlink(pz.ptr);
    }
    _ = linux.rmdir(dir_p);
    _ = linux.mkdir(dir_p, 0o700);
    defer {
        for (cleanup) |p| {
            var zb: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(p, &zb)) |pz| _ = linux.unlink(pz.ptr);
        }
        _ = linux.rmdir(dir_p);
    }

    try common.writePrivateFile(f1, "clean-config-v1\n");
    try common.writePrivateFile(cfg_p, "allow_ports = \"8088\" # decoy\n");
    try common.writePrivateFile(
        tcp_p,
        "  sl  local_address rem_address st\n" ++
            "   0: 00000000:0016 00000000:0000 0A\n" ++
            "   1: 00000000:1f98 00000000:0000 0A\n" ++
            "   2: 00000000:7a69 00000000:0000 0A\n",
    );

    const fcfg = FimConfig{
        .fim_path = fim_p,
        .proc_tcp_path = tcp_p,
        .config_path = cfg_p,
        .watched_files = &empty_files,
        .watched_dirs = &empty_dirs,
        .check_canaries = false,
    };
    const init_n = try initBaselineAtConfig(t.allocator, fcfg);
    try t.expectEqual(@as(usize, 1), init_n);

    var client = api.DiosixClient.initWithPath("/nonexistent/diosix");
    defer client.deinit();
    var rep1 = try runCheckAtConfig(t.allocator, &client, fcfg, false, false);
    defer rep1.deinit(t.allocator);
    try t.expect(rep1.baseline_present);
    try t.expectEqual(@as(usize, 0), rep1.anomalies.items.len);
    try t.expectEqualSlices(u16, &[_]u16{31337}, rep1.unexpected_ports.items);

    try common.writePrivateFile(f1, "tampered-binary-v2\n");
    _ = linux.symlink(f1, sym_p);
    var rep2 = try runCheckAtConfig(t.allocator, &client, fcfg, false, false);
    defer rep2.deinit(t.allocator);
    try t.expectEqual(@as(usize, 2), rep2.anomalies.items.len);
    try t.expect(std.mem.startsWith(u8, rep2.anomalies.items[0], "modified:"));
    try t.expect(std.mem.startsWith(u8, rep2.anomalies.items[1], "symlink"));

    // DSX-046: Deleting fim.sha384 fails closed with missing_baseline anomaly.
    _ = linux.unlink(fim_p);
    var rep3 = try runCheckAtConfig(t.allocator, &client, fcfg, false, false);
    defer rep3.deinit(t.allocator);
    try t.expect(!rep3.baseline_present);
    try t.expect(rep3.anomalies.items.len >= 1);
    try t.expect(std.mem.startsWith(
        u8,
        rep3.anomalies.items[0],
        "missing_baseline:",
    ));
}
