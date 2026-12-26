// Cooperative Guest FIM Self-Defense Alerting & Periodic Check Helper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const broker_client = @import("../../agent/broker/client.zig");
const loop_proc = @import("../../agent/loop/proc.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const fim = @import("../fim.zig");
const scan = @import("scan.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
const SELF_ALERT_FLAG = "/run/diosix/tripwire/fim-alerted.flag";

pub fn postSecurityConsultAlert(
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

pub fn computeReportDigestHex(
    rep: *const fim.CheckReport,
    out_hex: *[scan.SHA384_HEX_LEN]u8,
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
        if (broker_client.isSocketPresent()) {
            _ = broker_client.selfSync(allocator);
            return;
        }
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

    var r = fim.runCheckAtConfig(allocator, client, .{}, false, false) catch
        return;
    defer r.deinit(allocator);
    if (r.totalAnomalies() == 0) {
        _ = linux.unlink(SELF_ALERT_FLAG);
        return;
    }

    var dig: [scan.SHA384_HEX_LEN]u8 = undefined;
    computeReportDigestHex(&r, &dig);
    if (common.readBinaryFile(SELF_ALERT_FLAG, 256)) |prev| {
        defer common.unmapBinaryFile(prev);
        if (std.mem.eql(u8, common.trimWhitespace(prev), &dig)) return;
    } else |_| {}

    fim.actOnCheckReport(allocator, client, &r, false);
    if (r.alert_posted) {
        common.ensurePrivateParentDir(SELF_ALERT_FLAG);
        common.writePrivateFile(SELF_ALERT_FLAG, &dig) catch {};
    }
}

test "tripwire/fim/alert: report digest changes on canary/port deltas" {
    std.testing.refAllDecls(@This());
    var r1 = fim.CheckReport{};
    var r2 = fim.CheckReport{ .canary_tamper = true };
    var d1: [scan.SHA384_HEX_LEN]u8 = undefined;
    var d2: [scan.SHA384_HEX_LEN]u8 = undefined;
    computeReportDigestHex(&r1, &d1);
    computeReportDigestHex(&r2, &d2);
    try std.testing.expect(!std.mem.eql(u8, &d1, &d2));
}
