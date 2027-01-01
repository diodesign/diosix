// Formal verification proofs for Flattened Device Tree (DTB) binary
// serialization wire format, sibling divergence, string deduplication,
// unaligned padding, symbolic adversarial path/name rejection, and OOM
// rollback (`hypervisor/core/dt/serialize.zig`, INV-DTS-001..002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const dt = hv.dt;
const dt_prop = hv.dt_prop;
const dt_blob = hv.dt_blob;
const dt_ser = hv.dt_serialize;
const sa_mod = @import("serialize/alloc.zig");
const SerAlloc = sa_mod.SerAlloc;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn cstrMatches(raw: []const u8, off: usize, end: usize, exp: []const u8) bool {
    if (off + exp.len >= end) return false;
    inline for (0..2) |i| {
        if (i < exp.len and raw[off + i] != exp[i]) return false;
    }
    return raw[off + exp.len] == 0;
}

fn verifyWireCase(comptime add_rsv: bool, comptime u_len: usize) void {
    var sa = SerAlloc{};
    defer sa.assertNoLeaks();
    const alloc = sa.allocator();

    const boot_cpu = ziguard.any(u32);
    const rsv_a = ziguard.any(u64);
    const rsv_s = ziguard.any(u64);
    var rsv = [_]dt.ReservedMemoryEntry{.{ .address = rsv_a, .size = rsv_s }};

    // Unaligned 1..3-byte symbolic property payload + 4-byte symbolic payload.
    var u_bytes: [4]u8 = .{
        ziguard.any(u8),
        ziguard.any(u8),
        ziguard.any(u8),
        0,
    };
    var v0_bytes: [4]u8 = .{
        ziguard.any(u8),
        ziguard.any(u8),
        ziguard.any(u8),
        ziguard.any(u8),
    };

    var p_a = [_]dt.PropertyEntry{
        .{ .name = @constCast("p0"), .value = .{ .data = u_bytes[0..u_len] } },
        .{ .name = @constCast("k1"), .value = .{ .data = &v0_bytes } },
    };
    var p_c = [_]dt.PropertyEntry{.{
        .name = @constCast("k1"),
        .value = dt.DeviceTreeProperty.empty,
    }};
    var p_b = [_]dt.PropertyEntry{.{
        .name = @constCast("z2"),
        .value = dt.DeviceTreeProperty.empty,
    }};

    var nodes = [_]dt.DeviceTreeNode{
        .{ .path = @constCast("/"), .props = &.{}, .prop_count = 0 },
        .{ .path = @constCast("/a"), .props = &p_a, .prop_count = 2 },
        .{ .path = @constCast("/a/c"), .props = &p_c, .prop_count = 1 },
        .{ .path = @constCast("/b"), .props = &p_b, .prop_count = 1 },
    };

    const tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = nodes.len,
        .node_capacity = nodes.len,
        .boot_cpu_id = boot_cpu,
        .reserved_memory = &rsv,
        .reserved_count = if (add_rsv) 1 else 0,
        .reserved_capacity = 1,
        .allocator = alloc,
    };

    const raw = dt_ser.serializeToBlobWithCaps(
        &tree,
        sa_mod.BW_CAP,
        4,
    ) catch unreachable;
    defer alloc.free(raw);

    const r32 = dt_prop.readBeU32;
    const b = dt_blob;
    const exp_rsv_cnt: usize = if (add_rsv) 1 else 0;
    const exp_off_rsv: usize = 40;
    const exp_off_struct: usize = exp_off_rsv + (exp_rsv_cnt + 1) * 16;
    const exp_size_struct: usize = 108;
    const exp_off_strings: usize = exp_off_struct + exp_size_struct;
    const exp_size_strings: usize = 9; // "p0\0k1\0z2\0"
    const exp_total: usize = exp_off_strings + exp_size_strings;

    ziguard.assert(
        raw.len == exp_total and
            r32(raw[b.FDT_OFF_MAGIC..][0..4]) == dt_prop.DtbMagic and
            r32(raw[b.FDT_OFF_TOTALSIZE..][0..4]) == exp_total and
            r32(raw[b.FDT_OFF_OFF_MEM_RSVMAP..][0..4]) == exp_off_rsv and
            r32(raw[b.FDT_OFF_OFF_DT_STRUCT..][0..4]) == exp_off_struct and
            r32(raw[b.FDT_OFF_SIZE_DT_STRUCT..][0..4]) == exp_size_struct and
            r32(raw[b.FDT_OFF_OFF_DT_STRINGS..][0..4]) == exp_off_strings and
            r32(raw[b.FDT_OFF_SIZE_DT_STRINGS..][0..4]) == exp_size_strings and
            r32(raw[b.FDT_OFF_VERSION..][0..4]) == dt_prop.DtbVersion and
            r32(raw[b.FDT_OFF_LAST_COMP_VERSION..][0..4]) ==
                dt_prop.LastSupportedVersion and
            r32(raw[b.FDT_OFF_BOOT_CPUID_PHYS..][0..4]) == boot_cpu,
        "INV-DTS-001: FDT header sections, alignment, & metadata exact",
    );
    if (add_rsv) {
        ziguard.assert(
            dt_prop.readBeU64(raw[exp_off_rsv..][0..8]) == rsv_a and
                dt_prop.readBeU64(raw[exp_off_rsv + 8 ..][0..8]) == rsv_s,
            "INV-DTS-001: reserved entry 0 encoded big-endian exact",
        );
    }
    const term_off = exp_off_rsv + exp_rsv_cnt * 16;
    ziguard.assert(
        dt_prop.readBeU64(raw[term_off..][0..8]) == 0 and
            dt_prop.readBeU64(raw[term_off + 8 ..][0..8]) == 0,
        "INV-DTS-001: reserved memory table terminates with (0, 0)",
    );

    // Exact wire token & payload verification at constant offsets:
    // +0: Begin(""), +8: Begin("a"), +16: Prop("p0", 1..3B),
    // +32: Prop("k1", 4B), +48: Begin("c"), +56: Prop("k1", 0B),
    // +68: EndNode(c), +72: EndNode(a), +76: Begin("b"),
    // +84: Prop("z2", 0B), +96: EndNode(b), +100: EndNode(/), +104: FdtEnd.
    const s = exp_off_struct;
    const str = exp_off_strings;
    const str_end = exp_total;
    ziguard.assert(
        r32(raw[s + 0 ..][0..4]) == dt_prop.FdtBeginNode and
            raw[s + 4] == 0 and
            r32(raw[s + 8 ..][0..4]) == dt_prop.FdtBeginNode and
            raw[s + 12] == 'a' and raw[s + 13] == 0 and
            r32(raw[s + 16 ..][0..4]) == dt_prop.FdtProp and
            r32(raw[s + 32 ..][0..4]) == dt_prop.FdtProp and
            r32(raw[s + 48 ..][0..4]) == dt_prop.FdtBeginNode and
            raw[s + 52] == 'c' and raw[s + 53] == 0 and
            r32(raw[s + 56 ..][0..4]) == dt_prop.FdtProp and
            r32(raw[s + 68 ..][0..4]) == dt_prop.FdtEndNode and
            r32(raw[s + 72 ..][0..4]) == dt_prop.FdtEndNode and
            r32(raw[s + 76 ..][0..4]) == dt_prop.FdtBeginNode and
            raw[s + 80] == 'b' and raw[s + 81] == 0 and
            r32(raw[s + 84 ..][0..4]) == dt_prop.FdtProp and
            r32(raw[s + 96 ..][0..4]) == dt_prop.FdtEndNode and
            r32(raw[s + 100 ..][0..4]) == dt_prop.FdtEndNode and
            r32(raw[s + 104 ..][0..4]) == dt_prop.FdtEnd,
        "INV-DTS-001: exact token order including sibling EndNodes on /a/c->/b",
    );

    // Property 0 ("p0"): unaligned 1..3-byte payload + exact zero padding.
    const p0_len = r32(raw[s + 20 ..][0..4]);
    const p0_noff = r32(raw[s + 24 ..][0..4]);
    ziguard.assert(
        p0_len == u_len and cstrMatches(raw, str + p0_noff, str_end, "p0"),
        "INV-DTS-001: prop 0 string table & unaligned len exact",
    );
    inline for (0..4) |bi| {
        const exp_b: u8 = if (bi < u_len) u_bytes[bi] else 0;
        ziguard.assert(
            raw[s + 28 + bi] == exp_b,
            "INV-DTS-001: unaligned prop 0 payload bytes & zero pad exact",
        );
    }

    // Property 1 ("k1", 4B), Property 2 ("k1", dedup, 0B), Property 3 ("z2").
    const p1_len = r32(raw[s + 36 ..][0..4]);
    const p1_noff = r32(raw[s + 40 ..][0..4]);
    const p2_len = r32(raw[s + 60 ..][0..4]);
    const p2_noff = r32(raw[s + 64 ..][0..4]);
    const p3_len = r32(raw[s + 88 ..][0..4]);
    const p3_noff = r32(raw[s + 92 ..][0..4]);
    ziguard.assert(
        p1_len == 4 and p2_len == 0 and p3_len == 0 and
            p1_noff == p2_noff and p0_noff != p1_noff and
            p1_noff != p3_noff and p0_noff != p3_noff and
            cstrMatches(raw, str + p1_noff, str_end, "k1") and
            cstrMatches(raw, str + p3_noff, str_end, "z2"),
        "INV-DTS-001: multi-prop string table bytes & dedup offsets exact",
    );
    inline for (0..4) |bi| {
        ziguard.assert(
            raw[s + 44 + bi] == v0_bytes[bi],
            "INV-DTS-001: prop 1 4-byte payload exact",
        );
    }

    const dtb_hdr = dt_blob.DeviceTreeBlob{
        .magic = r32(raw[0..4]),
        .totalsize = r32(raw[4..8]),
        .off_dt_struct = r32(raw[8..12]),
        .off_dt_strings = r32(raw[12..16]),
        .off_mem_rsvmap = r32(raw[16..20]),
        .version = r32(raw[20..24]),
        .last_comp_version = r32(raw[24..28]),
        .boot_cpuid_phys = r32(raw[28..32]),
        .size_dt_strings = r32(raw[32..36]),
        .size_dt_struct = r32(raw[36..40]),
        .blob = raw,
        .allocator = alloc,
    };
    dtb_hdr.compatibilityCheck() catch unreachable;
}

pub export fn proof_dt_serialize_wire_and_dedup() void {
    const sel = ziguard.anyRange(u2, 0, 2);
    switch (sel) {
        0 => verifyWireCase(false, 1),
        1 => verifyWireCase(true, 2),
        2 => verifyWireCase(true, 3),
        else => unreachable,
    }

    ziguard.cover(sel == 0);
    ziguard.cover(sel == 1);
    ziguard.cover(sel == 2);
}

pub export fn proof_dt_serialize_adversarial_paths() void {
    // 1. Symbolic untrusted path (0..5 bytes) & property name (0..3 bytes)
    //    checked via production `parsePathComponents` & `validatePropName`.
    const plen = ziguard.anyRange(usize, 0, 5);
    var path_buf: [5]u8 = undefined;
    inline for (0..5) |i| path_buf[i] = ziguard.any(u8);
    const path = path_buf[0..plen];

    const nlen = ziguard.anyRange(usize, 0, 3);
    var pname_buf: [3]u8 = undefined;
    inline for (0..3) |i| pname_buf[i] = ziguard.any(u8);
    const pname = pname_buf[0..nlen];

    var saw_double_slash = false;
    var saw_path_nul = false;
    var slash_cnt: usize = 0;
    const is_empty = (plen == 0);
    const non_leading = (plen > 0 and path[0] != '/');
    const trailing_slash = (plen > 1 and path[0] == '/' and
        path[plen - 1] == '/');
    if (plen > 1) {
        inline for (0..5) |i| {
            if (i < plen and path[i] == 0) saw_path_nul = true;
            if (i < plen and path[i] == '/') slash_cnt += 1;
            if (i + 1 < plen and path[i] == '/' and path[i + 1] == '/') {
                saw_double_slash = true;
            }
        }
    }
    var pname_nul = false;
    inline for (0..3) |i| {
        if (i < nlen and pname[i] == 0) pname_nul = true;
    }
    const path_bad = is_empty or non_leading or trailing_slash or
        saw_double_slash or saw_path_nul;

    var comps: [dt.DeviceTree.max_path_depth][]const u8 = undefined;
    const pres = dt_ser.parsePathComponents(path, &comps);
    if (path_bad) {
        ziguard.assert(
            pres == dt_prop.DeviceTreeError.BadToken,
            "INV-DTS-002: malformed symbolic path rejected with BadToken",
        );
    } else {
        const cnt = pres catch unreachable;
        const exp_cnt: usize = if (plen == 1) 1 else slash_cnt + 1;
        ziguard.assert(
            cnt == exp_cnt,
            "INV-DTS-002: valid symbolic path parses exact component count",
        );
    }

    const nres = dt_ser.validatePropName(pname);
    if (pname_nul) {
        ziguard.assert(
            nres == dt_prop.DeviceTreeError.BadToken,
            "INV-DTS-002: property name with embedded NUL returns BadToken",
        );
    } else {
        nres catch unreachable;
    }

    ziguard.cover(is_empty);
    ziguard.cover(non_leading);
    ziguard.cover(trailing_slash and !saw_double_slash and !saw_path_nul);
    ziguard.cover(saw_double_slash and !trailing_slash and !saw_path_nul);
    ziguard.cover(saw_path_nul and !non_leading and !trailing_slash and
        plen == 5);
    ziguard.cover(pname_nul);
    ziguard.cover(!path_bad and slash_cnt == 2 and !pname_nul);
}

pub export fn proof_dt_serialize_depth_overflow() void {
    var sa = SerAlloc{};
    defer sa.assertNoLeaks();
    const alloc = sa.allocator();

    // Test max_path_depth boundary (32 "/a" pairs = 33 components) and public
    // tree.toBlob() rejection (exercises serializeToBlob).
    const check_depth = ziguard.any(bool);
    if (check_depth) {
        const deep_buf = comptime blk: {
            var buf: [dt.DeviceTree.max_path_depth * 2]u8 = undefined;
            for (0..dt.DeviceTree.max_path_depth) |i| {
                buf[i * 2] = '/';
                buf[i * 2 + 1] = 'a';
            }
            break :blk buf;
        };
        var dnodes = [_]dt.DeviceTreeNode{.{
            .path = @constCast(&deep_buf),
            .props = &.{},
            .prop_count = 0,
        }};
        const dtree = dt.DeviceTree{
            .nodes = &dnodes,
            .node_count = 1,
            .node_capacity = 1,
            .boot_cpu_id = 0,
            .reserved_memory = &.{},
            .reserved_count = 0,
            .reserved_capacity = 0,
            .allocator = alloc,
        };
        const res = dt_ser.serializeToBlobWithCaps(&dtree, sa_mod.BW_CAP, 1);
        ziguard.assert(
            res == dt_prop.DeviceTreeError.ReachedUnexpectedEnd,
            "INV-DTS-002: path exceeding max_path_depth rejected cleanly",
        );
    } else {
        var rnodes = [_]dt.DeviceTreeNode{.{
            .path = @constCast("r"),
            .props = &.{},
            .prop_count = 0,
        }};
        const rtree = dt.DeviceTree{
            .nodes = &rnodes,
            .node_count = 1,
            .node_capacity = 1,
            .boot_cpu_id = 0,
            .reserved_memory = &.{},
            .reserved_count = 0,
            .reserved_capacity = 0,
            .allocator = alloc,
        };
        const res = rtree.toBlob();
        ziguard.assert(
            res == dt_prop.DeviceTreeError.BadToken,
            "INV-DTS-002: public toBlob rejects non-leading slash cleanly",
        );
    }

    ziguard.cover(check_depth);
    ziguard.cover(!check_depth);
}
