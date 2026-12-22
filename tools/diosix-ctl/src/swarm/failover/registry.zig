// Authoritative M-Mode Child Registry Reconstruction on Standby Root Failover.
//
// Queries M-mode (`GET_INFO` + `GET_MANIFEST`) for every reparented direct
// child VM and rebuilds `/run/diosix/guests.toml` so peer CID attribution
// across `:8080`, `:8081`, `:8485`, `:53` and `dsx list` work immediately
// after Standby Root promotion (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

const MAX_PROBE_CHILD_CID: usize = 65;

pub const ChildReconstructInput = struct {
    cid: usize,
    vcpus: usize,
    ram_mb: usize,
    is_trusted: bool = false,
    manifest_text: []const u8 = "",
};

fn extractHeaderVal(manifest: []const u8, prefix: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, manifest, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (std.mem.startsWith(u8, line, prefix)) {
            const val = common.trimWhitespace(line[prefix.len..]);
            if (val.len > 0) return val;
        }
    }
    return null;
}

fn extractTomlName(manifest: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, manifest, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        if (!std.mem.eql(u8, k, "name")) continue;
        const v = common.unquoteToml(line[eq + 1 ..]);
        if (common.isSafeIdentifier(v)) return v;
    }
    return null;
}

fn isValidNetMode(s: []const u8) bool {
    return std.mem.eql(u8, s, "none") or
        std.mem.eql(u8, s, "local") or
        std.mem.eql(u8, s, "wan") or
        std.mem.eql(u8, s, "router");
}

/// Formats one canonical `[[guest]]` stanza from M-mode child metadata and
/// manifest headers, rejecting malformed or untrusted fields safely.
pub fn formatReconstructedGuestEntryAlloc(
    allocator: std.mem.Allocator,
    in: ChildReconstructInput,
) ![]u8 {
    var def_name_buf: [32]u8 = undefined;
    const def_name = try std.fmt.bufPrint(&def_name_buf, "vm-{d}", .{in.cid});
    const name = extractTomlName(in.manifest_text) orelse def_name;

    var def_ip_buf: [32]u8 = undefined;
    const oct: usize = @min(@max(in.cid, 2), 250);
    const def_ip = try std.fmt.bufPrint(&def_ip_buf, "10.0.3.{d}", .{oct});
    const raw_ip = extractHeaderVal(in.manifest_text, "# diosix-net-ip:");
    const ip = if (raw_ip) |cand|
        if (ssh.parseIpv4(cand) != null) cand else def_ip
    else
        def_ip;

    const raw_mode = extractHeaderVal(in.manifest_text, "# diosix-net-mode:");
    const net_mode = if (raw_mode) |m|
        if (isValidNetMode(m)) m else "local"
    else
        "local";

    const raw_up = extractHeaderVal(in.manifest_text, "# diosix-net-upstream:");
    const upstream_cid: usize = if (raw_up) |u|
        std.fmt.parseInt(usize, u, 10) catch 0
    else
        0;

    const raw_role = extractHeaderVal(in.manifest_text, "# diosix-vm-role:");
    const is_steward = if (raw_role) |r|
        std.mem.eql(u8, r, "steward")
    else
        false;
    const is_conf = if (raw_role) |r|
        std.mem.eql(u8, r, "confidential")
    else
        false;
    const is_leaf = if (raw_role) |r|
        std.mem.eql(u8, r, "leaf")
    else
        false;

    const eff_vcpus: usize = @max(@as(usize, 1), in.vcpus);
    const eff_ram_mb: usize = @max(@as(usize, 64), in.ram_mb);
    const trust_s: []const u8 = if (in.is_trusted) "trusted" else "untrusted";

    return allocator.print(
        \\[[guest]]
        \\cid = {d}
        \\name = "{s}"
        \\image = "diosix-node"
        \\vcpus = {d}
        \\ram = "{d}M"
        \\disk = "-"
        \\cdrom = "-"
        \\ip = "{s}"
        \\trust = "{s}"
        \\status = "running"
        \\confidential = {}
        \\steward = {}
        \\standby_root = false
        \\leaf = {}
        \\net_mode = "{s}"
        \\upstream_cid = {d}
        \\
        \\
    , .{
        in.cid,
        name,
        eff_vcpus,
        eff_ram_mb,
        ip,
        trust_s,
        is_conf,
        is_steward,
        is_leaf,
        net_mode,
        upstream_cid,
    });
}

/// Probes M-mode for all live direct children of the newly promoted Root VM
/// and atomically writes the reconstructed `guests.toml` (`0o600`).
pub fn reconstructGuestsRegistryFromMmode(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    out_path: []const u8,
) !usize {
    if (client.dev_fd == null) return 0;
    const self_info = try client.getInfo(common.CID_SELF);
    if (self_info.child_count == 0) return 0;

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    const mbuf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
    defer allocator.free(mbuf);

    var found: usize = 0;
    var cid: usize = common.CID_FIRST_CHILD;
    while (cid <= MAX_PROBE_CHILD_CID and
        found < self_info.child_count) : (cid += 1)
    {
        const info = client.getInfo(cid) catch continue;
        const mtext: []const u8 = if (client.getManifest(cid, mbuf)) |mlen|
            mbuf[0..mlen]
        else |_|
            "";
        const ram_mb = (info.self_ram_pages * common.PAGE_SIZE_KB) /
            common.KB_PER_MB;
        const entry = try formatReconstructedGuestEntryAlloc(allocator, .{
            .cid = cid,
            .vcpus = info.vcpus,
            .ram_mb = ram_mb,
            .is_trusted = info.is_trusted != 0,
            .manifest_text = mtext,
        });
        defer allocator.free(entry);
        try out.appendSlice(allocator, entry);
        found += 1;
    }

    if (found > 0) {
        common.ensureParentDir(sysconfig.GUESTS_LOCK_PATH);
        var lk = try common.FileLock.acquireExclusive(
            sysconfig.GUESTS_LOCK_PATH,
        );
        defer lk.release();
        common.ensureParentDir(out_path);
        try common.writePrivateFile(out_path, out.items);
    }
    return found;
}

test "swarm/failover/registry: DSX-007 reconstructs reparented guests.toml" {
    const t = std.testing;
    const alloc = t.allocator;
    const children = [_]ChildReconstructInput{
        .{
            .cid = 2,
            .vcpus = 2,
            .ram_mb = 256,
            .manifest_text = "# diosix-net-mode: local\n" ++
                "# diosix-net-ip: 10.0.3.2\n" ++
                "# diosix-vm-role: steward\n" ++
                "[vm]\nname = \"steward-a\"\n",
        },
        .{
            .cid = 3,
            .vcpus = 1,
            .ram_mb = 128,
            .manifest_text = "# diosix-net-mode: wan\n" ++
                "# diosix-net-ip: 10.0.3.3\n" ++
                "# diosix-vm-role: leaf\n" ++
                "[vm]\nname = \"worker-b\"\n",
        },
    };
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(alloc);
    for (children) |ch| {
        const ent = try formatReconstructedGuestEntryAlloc(alloc, ch);
        defer alloc.free(ent);
        try buf.appendSlice(alloc, ent);
    }
    const toml = buf.items;

    var it = common.GuestRegistryIter.init(toml);
    const e1 = it.next().?;
    try t.expectEqual(@as(usize, 2), e1.cid);
    try t.expectEqualStrings("steward-a", e1.name);
    try t.expectEqualStrings("10.0.3.2", e1.ip);
    try t.expectEqualStrings("local", e1.net_mode);
    try t.expect(e1.steward);

    const e2 = it.next().?;
    try t.expectEqual(@as(usize, 3), e2.cid);
    try t.expectEqualStrings("worker-b", e2.name);
    try t.expectEqualStrings("10.0.3.3", e2.ip);
    try t.expectEqualStrings("wan", e2.net_mode);
    try t.expect(e2.leaf);
    try t.expect(it.next() == null);
}
