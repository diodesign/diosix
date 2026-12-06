// Statx Mtime-Keyed Cache for DNS Guard Config, Hosts & Upstream Resolution.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const policy = @import("policy.zig");

pub fn detectSelfRouterMode(client: *api.DiosixClient) bool {
    if (builtin.is_test or client.dev_fd == null) return false;
    const alloc = std.heap.page_allocator;
    const buf = alloc.alloc(u8, common.MAX_MANIFEST_SIZE) catch return false;
    defer alloc.free(buf);
    const mlen = client.getManifest(common.CID_SELF, buf) catch return false;
    var lines = std.mem.splitScalar(u8, buf[0..mlen], '\n');
    while (lines.next()) |raw| {
        const line = common.trimWhitespace(raw);
        const pfx = "# diosix-net-mode:";
        if (std.mem.startsWith(u8, line, pfx)) {
            const val = common.trimWhitespace(line[pfx.len..]);
            if (std.mem.eql(u8, val, "router")) return true;
        }
    }
    return false;
}

const FileStamp = struct {
    exists: bool = false,
    sec: i64 = 0,
    nsec: u32 = 0,
    size: u64 = 0,

    fn eql(a: FileStamp, b: FileStamp) bool {
        if (!a.exists and !b.exists) return true;
        return a.exists == b.exists and a.sec == b.sec and
            a.nsec == b.nsec and a.size == b.size;
    }
};

fn statPath(path: []const u8) FileStamp {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return .{};
    var st: linux.Statx = undefined;
    const rc: isize = @bitCast(linux.statx(
        linux.AT.FDCWD,
        pz.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .MTIME = true, .SIZE = true },
        &st,
    ));
    if (rc < 0) return .{};
    return .{
        .exists = true,
        .sec = st.mtime.sec,
        .nsec = st.mtime.nsec,
        .size = st.size,
    };
}

pub const DnsCache = struct {
    bind_ip_be: u32 = 0,
    bind_port: u16 = sysconfig.DEFAULT_DNS_PORT,
    cfg: policy.DnsConfig = .{},
    cfg_stamp: FileStamp = .{},
    cfg_loaded: bool = false,
    resolv_stamp: FileStamp = .{},
    resolv_loaded: bool = false,
    upstream: policy.UpstreamAddr = .{ .ip_be = 0, .port = 0 },
    hosts_stamp: FileStamp = .{},
    hosts_loaded: bool = false,
    hosts_buf: [16384]u8 = undefined,
    hosts_len: usize = 0,

    pub fn config(
        self: *DnsCache,
        cfg_path: []const u8,
    ) *const policy.DnsConfig {
        const st = statPath(cfg_path);
        if (!self.cfg_loaded or !st.eql(self.cfg_stamp)) {
            self.cfg = policy.loadDnsConfigFromPath(cfg_path);
            self.cfg_stamp = st;
            self.cfg_loaded = true;
            self.resolv_loaded = false;
        }
        return &self.cfg;
    }

    pub fn upstreamAddr(
        self: *DnsCache,
        cfg_path: []const u8,
    ) policy.UpstreamAddr {
        _ = self.config(cfg_path);
        const st = statPath(sysconfig.RESOLV_CONF_PATH);
        if (!self.resolv_loaded or !st.eql(self.resolv_stamp)) {
            self.upstream = policy.resolveUpstreamAddrForBind(
                &self.cfg,
                self.bind_ip_be,
                self.bind_port,
            );
            self.resolv_stamp = st;
            self.resolv_loaded = true;
        }
        return self.upstream;
    }

    pub fn hostsSlice(
        self: *DnsCache,
        override_hosts: ?[]const u8,
    ) ?[]const u8 {
        if (override_hosts) |oh| return oh;
        const st = statPath(sysconfig.ETC_HOSTS_PATH);
        if (!self.hosts_loaded or !st.eql(self.hosts_stamp)) {
            self.hosts_len = 0;
            if (common.readBinaryFile(
                sysconfig.ETC_HOSTS_PATH,
                self.hosts_buf.len,
            )) |raw| {
                defer common.unmapBinaryFile(raw);
                @memcpy(self.hosts_buf[0..raw.len], raw);
                self.hosts_len = raw.len;
            } else |_| {}
            self.hosts_stamp = st;
            self.hosts_loaded = true;
        }
        return self.hosts_buf[0..self.hosts_len];
    }
};

test "dns/cache: statx cache reloads cleanly on file creation and edit" {
    const t = std.testing;
    const p = "/tmp/diosix-dns-cache-test.toml";
    defer _ = linux.unlink(p);
    _ = linux.unlink(p);

    var cache = DnsCache{};
    try t.expect(!cache.config(p).auto_jail_tunnel);
    try common.writePrivateFile(p, "auto_jail_dns_tunnel = true\n");
    try t.expect(cache.config(p).auto_jail_tunnel);
    std.testing.refAllDecls(@This());
}
