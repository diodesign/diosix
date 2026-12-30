// IDS & Decoy Configuration Parser (`/etc/diosix/tripwire.toml`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

pub const IdsConfig = struct {
    egress_spike_kb: u64 = 102400,
    heartbeat_timeout_sec: i64 = 45,
    heartbeat_interval_sec: i64 = 10,
    auto_jail_lateral_scan: bool = true,
    auto_jail_egress_spike: bool = false,
    auto_jail_missing_heartbeat: bool = false,
    auto_jail_decoy: bool = true,
};

const IdsConfigKey = enum {
    egress_spike_kb,
    heartbeat_timeout_sec,
    heartbeat_interval_sec,
    auto_jail_lateral_scan,
    auto_jail_egress_spike,
    auto_jail_missing_heartbeat,
    auto_jail_decoy,
};

fn parseBoolVal(v: []const u8) ?bool {
    if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) return true;
    if (std.mem.eql(u8, v, "false") or std.mem.eql(u8, v, "0")) return false;
    return null;
}

pub fn parseIdsConfig(raw: []const u8) IdsConfig {
    var cfg = IdsConfig{};
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const stripped = common.stripTomlComment(line_raw);
        const line = common.trimWhitespace(stripped);
        if (line.len == 0 or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        const v = common.unquoteToml(line[eq + 1 ..]);
        const dk = std.meta.stringToEnum(IdsConfigKey, k) orelse continue;
        switch (dk) {
            .egress_spike_kb => {
                cfg.egress_spike_kb = std.fmt.parseInt(u64, v, 10) catch
                    cfg.egress_spike_kb;
            },
            .heartbeat_timeout_sec => {
                cfg.heartbeat_timeout_sec = std.fmt.parseInt(i64, v, 10) catch
                    cfg.heartbeat_timeout_sec;
            },
            .heartbeat_interval_sec => {
                cfg.heartbeat_interval_sec = std.fmt.parseInt(i64, v, 10) catch
                    cfg.heartbeat_interval_sec;
            },
            .auto_jail_lateral_scan => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_lateral_scan = b;
            },
            .auto_jail_egress_spike => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_egress_spike = b;
            },
            .auto_jail_missing_heartbeat => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_missing_heartbeat = b;
            },
            .auto_jail_decoy => {
                if (parseBoolVal(v)) |b| cfg.auto_jail_decoy = b;
            },
        }
    }
    return cfg;
}

pub fn loadIdsConfigFromPath(path: []const u8) IdsConfig {
    const raw = common.readBinaryFile(path, 65536) catch return IdsConfig{};
    defer common.unmapBinaryFile(raw);
    return parseIdsConfig(raw);
}

test "tripwire/ids/config: strips inline comments cleanly" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const p = "/tmp/diosix-ids-cfg-unit.toml";
    defer _ = std.os.linux.unlink(p);
    try common.writePrivateFile(
        p,
        "[ids]\nauto_jail_decoy = false # disable\nheartbeat_timeout_sec = 9\n",
    );
    const cfg = loadIdsConfigFromPath(p);
    try t.expect(!cfg.auto_jail_decoy);
    try t.expectEqual(@as(i64, 9), cfg.heartbeat_timeout_sec);
}
