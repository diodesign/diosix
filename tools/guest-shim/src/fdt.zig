// Freestanding Flattened Device Tree (FDT) `/chosen` initrd patcher,
// `/memory` bounds parser, and verified-boot policy checker for `guest-shim`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Sha384 = std.crypto.hash.sha2.Sha384;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const FDT_MAGIC: u32 = 0xd00d_feed;
pub const FDT_HEADER_SIZE: usize = 40;
pub const FDT_BEGIN_NODE: u32 = 1;
pub const FDT_END_NODE: u32 = 2;
pub const FDT_PROP: u32 = 3;
pub const FDT_NOP: u32 = 4;
pub const FDT_END: u32 = 9;
pub const TOKEN_BYTES: usize = 4;
const PROP_U64_BYTES: usize = 8;
const PROP_HEADER_BYTES: usize = 12;

pub const HDR_MAGIC: usize = 0;
pub const HDR_TOTALSIZE: usize = 4;
pub const HDR_OFF_DT_STRUCT: usize = 8;
pub const HDR_OFF_DT_STRINGS: usize = 12;
pub const HDR_OFF_MEM_RSVMAP: usize = 16;
pub const HDR_VERSION: usize = 20;
pub const HDR_LAST_COMP_VERSION: usize = 24;
pub const HDR_SIZE_DT_STRINGS: usize = 32;
pub const HDR_SIZE_DT_STRUCT: usize = 36;

pub const SHA384_DIGEST_LEN: usize = 48;
pub const MLDSA87_PUBKEY_LEN: usize = MLDSA87.PublicKey.encoded_length;
pub const MLDSA87_SIG_LEN: usize = MLDSA87.Signature.encoded_length;
pub const DTB_SLACK_BYTES: usize = 256;
pub const MAX_DTB_PATCH_BYTES: usize = 0x10_0000;
pub const KERNEL_SIG_DOMAIN = "diosix-guest-kernel-sha384-v1:";

pub const MemoryRange = struct { base: u64, size: u64 };

pub const BootIntegrityPolicy = struct {
    kernel_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
    initrd_sha384: ?[SHA384_DIGEST_LEN]u8 = null,
    kernel_pubkey: ?[]const u8 = null,
    kernel_sig: ?[]const u8 = null,
};

pub const VerifyError = error{
    MissingKernelDigest,
    KernelDigestMismatch,
    KernelSignatureInvalid,
    MissingInitrdDigest,
    InitrdDigestMismatch,
};

const FdtHeader = struct {
    total: usize,
    off_struct: usize,
    size_struct: usize,
    off_strings: usize,
    size_strings: usize,
};

const FdtEvent = union(enum) {
    begin_node: struct { name: []const u8, body_off: usize, depth: usize },
    end_node: usize,
    prop: struct { nameoff: usize, val_off: usize, val: []const u8 },
    done,
    invalid,
};

const FdtWalker = struct {
    dtb: []const u8,
    hdr: FdtHeader,
    cur: usize,
    s_end: usize,
    depth: usize = 0,

    fn init(dtb: []const u8) ?FdtWalker {
        const hdr = parseHeader(dtb) orelse return null;
        return .{
            .dtb = dtb,
            .hdr = hdr,
            .cur = hdr.off_struct,
            .s_end = hdr.off_struct + hdr.size_struct,
        };
    }

    fn propEq(self: FdtWalker, nameoff: usize, target: []const u8) bool {
        if (nameoff >= self.hdr.size_strings) return false;
        const start = self.hdr.off_strings + nameoff;
        const end = start + target.len;
        if (end >= self.dtb.len) return false;
        return std.mem.eql(u8, self.dtb[start..end], target) and
            self.dtb[end] == 0;
    }

    fn next(self: *FdtWalker) FdtEvent {
        while (self.cur + TOKEN_BYTES <= self.s_end) {
            const tok = readBe32(self.dtb, self.cur);
            self.cur += TOKEN_BYTES;
            switch (tok) {
                FDT_BEGIN_NODE => {
                    const ns = self.cur;
                    while (self.cur < self.s_end and self.dtb[self.cur] != 0) {
                        self.cur += 1;
                    }
                    if (self.cur >= self.s_end) return .invalid;
                    const name = self.dtb[ns..self.cur];
                    self.cur = align4(self.cur + 1);
                    self.depth += 1;
                    return .{ .begin_node = .{
                        .name = name,
                        .body_off = self.cur,
                        .depth = self.depth,
                    } };
                },
                FDT_END_NODE => {
                    const prev = self.depth;
                    if (self.depth > 0) self.depth -= 1;
                    return .{ .end_node = prev };
                },
                FDT_PROP => {
                    if (self.cur + 8 > self.s_end) return .invalid;
                    const plen: usize = readBe32(self.dtb, self.cur);
                    const noff: usize = readBe32(self.dtb, self.cur + 4);
                    self.cur += 8;
                    if (self.cur + plen > self.s_end) return .invalid;
                    const val_off = self.cur;
                    const val = self.dtb[val_off .. val_off + plen];
                    self.cur = align4(self.cur + plen);
                    return .{ .prop = .{
                        .nameoff = noff,
                        .val_off = val_off,
                        .val = val,
                    } };
                },
                FDT_NOP => {},
                FDT_END => return .done,
                else => return .invalid,
            }
        }
        return .done;
    }
};

fn align4(v: usize) usize {
    return (v + 3) & ~@as(usize, 3);
}

fn readBe32(buf: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, buf[off..][0..4], .big);
}

fn readBe64(buf: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, buf[off..][0..8], .big);
}

fn writeBe32(buf: []u8, off: usize, val: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], val, .big);
}

fn writeBe64(buf: []u8, off: usize, val: u64) void {
    std.mem.writeInt(u64, buf[off..][0..8], val, .big);
}

pub fn readValidTotalSize(hdr: *const [FDT_HEADER_SIZE]u8) ?usize {
    if (readBe32(hdr, HDR_MAGIC) != FDT_MAGIC) return null;
    const total: usize = readBe32(hdr, HDR_TOTALSIZE);
    if (total < FDT_HEADER_SIZE or total > MAX_DTB_PATCH_BYTES) return null;
    return total;
}

fn parseHeader(dtb: []const u8) ?FdtHeader {
    if (dtb.len < FDT_HEADER_SIZE) return null;
    if (readBe32(dtb, HDR_MAGIC) != FDT_MAGIC) return null;
    const total: usize = readBe32(dtb, HDR_TOTALSIZE);
    if (total < FDT_HEADER_SIZE or total > dtb.len) return null;
    const off_s: usize = readBe32(dtb, HDR_OFF_DT_STRUCT);
    const sz_s: usize = readBe32(dtb, HDR_SIZE_DT_STRUCT);
    const off_str: usize = readBe32(dtb, HDR_OFF_DT_STRINGS);
    const sz_str: usize = readBe32(dtb, HDR_SIZE_DT_STRINGS);
    const off_rsv: usize = readBe32(dtb, HDR_OFF_MEM_RSVMAP);
    const s_end = std.math.add(usize, off_s, sz_s) catch return null;
    const str_end = std.math.add(usize, off_str, sz_str) catch return null;
    if (off_s < FDT_HEADER_SIZE or off_rsv > off_s or off_str < s_end or
        s_end > total or str_end > total) return null;
    return .{
        .total = total,
        .off_struct = off_s,
        .size_struct = sz_s,
        .off_strings = off_str,
        .size_strings = sz_str,
    };
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

fn decodeSha384Prop(raw: []const u8) ?[SHA384_DIGEST_LEN]u8 {
    if (raw.len == SHA384_DIGEST_LEN) return raw[0..SHA384_DIGEST_LEN].*;
    const hex = if (raw.len == SHA384_DIGEST_LEN * 2 + 1 and
        raw[raw.len - 1] == 0) raw[0 .. raw.len - 1] else raw;
    if (hex.len != SHA384_DIGEST_LEN * 2) return null;
    var out: [SHA384_DIGEST_LEN]u8 = undefined;
    for (0..SHA384_DIGEST_LEN) |i| {
        const hi = hexNibble(hex[i * 2]) orelse return null;
        const lo = hexNibble(hex[i * 2 + 1]) orelse return null;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Parses the guest primary RAM range from `/memory` or `/memory@*` in `dtb`.
pub fn parseMemoryRange(dtb: []const u8) ?MemoryRange {
    var w = FdtWalker.init(dtb) orelse return null;
    var ac: usize = 2;
    var sc: usize = 2;
    var in_mem = false;
    while (true) switch (w.next()) {
        .begin_node => |n| {
            if (n.depth == 2 and (std.mem.eql(u8, n.name, "memory") or
                std.mem.startsWith(u8, n.name, "memory@")))
            {
                in_mem = true;
            }
        },
        .end_node => |d| if (in_mem and d == 2) {
            in_mem = false;
        },
        .prop => |p| {
            if (w.depth == 1 and p.val.len == 4) {
                if (w.propEq(p.nameoff, "#address-cells")) {
                    ac = readBe32(p.val, 0);
                } else if (w.propEq(p.nameoff, "#size-cells")) {
                    sc = readBe32(p.val, 0);
                }
            } else if (in_mem and w.propEq(p.nameoff, "reg")) {
                if ((ac != 1 and ac != 2) or (sc != 1 and sc != 2)) return null;
                if (p.val.len < (ac + sc) * 4) return null;
                const base: u64 = if (ac == 2)
                    readBe64(p.val, 0)
                else
                    readBe32(p.val, 0);
                const size: u64 = if (sc == 2)
                    readBe64(p.val, ac * 4)
                else
                    readBe32(p.val, ac * 4);
                if (size == 0) return null;
                _ = std.math.add(u64, base, size) catch return null;
                return .{ .base = base, .size = size };
            }
        },
        .done, .invalid => return null,
    };
}

/// Parses verified-boot digests and optional ML-DSA-87 policy from `/chosen`.
pub fn parseBootIntegrityPolicy(dtb: []const u8) BootIntegrityPolicy {
    var policy: BootIntegrityPolicy = .{};
    var w = FdtWalker.init(dtb) orelse return policy;
    var in_chosen = false;
    while (true) switch (w.next()) {
        .begin_node => |n| {
            if (n.depth == 2 and std.mem.eql(u8, n.name, "chosen")) {
                in_chosen = true;
            }
        },
        .end_node => |d| if (in_chosen and d == 2) {
            in_chosen = false;
        },
        .prop => |p| if (in_chosen) {
            if (w.propEq(p.nameoff, "diosix,kernel-sha384")) {
                policy.kernel_sha384 = decodeSha384Prop(p.val);
            } else if (w.propEq(p.nameoff, "diosix,initrd-sha384")) {
                policy.initrd_sha384 = decodeSha384Prop(p.val);
            } else if (w.propEq(p.nameoff, "diosix,kernel-pubkey") and
                p.val.len == MLDSA87_PUBKEY_LEN)
            {
                policy.kernel_pubkey = p.val;
            } else if (w.propEq(p.nameoff, "diosix,kernel-sig") and
                p.val.len == MLDSA87_SIG_LEN)
            {
                policy.kernel_sig = p.val;
            }
        },
        .done => return policy,
        .invalid => return .{},
    };
}

/// Fail-closed SHA-384 and optional ML-DSA-87 verification for a guest kernel.
pub fn verifyKernelIntegrity(
    kernel_bytes: []const u8,
    policy: BootIntegrityPolicy,
) VerifyError!void {
    var digest: [SHA384_DIGEST_LEN]u8 = undefined;
    Sha384.hash(kernel_bytes, &digest, .{});
    var verified = false;
    if (policy.kernel_sha384) |expected| {
        const eq = std.crypto.timing_safe.eql;
        if (!eq([SHA384_DIGEST_LEN]u8, digest, expected)) {
            return error.KernelDigestMismatch;
        }
        verified = true;
    }
    if (policy.kernel_pubkey != null or policy.kernel_sig != null) {
        const pk_raw = policy.kernel_pubkey orelse
            return error.KernelSignatureInvalid;
        const sig_raw = policy.kernel_sig orelse
            return error.KernelSignatureInvalid;
        if (pk_raw.len != MLDSA87_PUBKEY_LEN or sig_raw.len != MLDSA87_SIG_LEN)
            return error.KernelSignatureInvalid;
        const pk_arr: *const [MLDSA87_PUBKEY_LEN]u8 = @ptrCast(pk_raw.ptr);
        const pk = MLDSA87.PublicKey.fromBytes(pk_arr.*) catch
            return error.KernelSignatureInvalid;
        const sig_arr: *const [MLDSA87_SIG_LEN]u8 = @ptrCast(sig_raw.ptr);
        const sig = MLDSA87.Signature.fromBytes(sig_arr.*) catch
            return error.KernelSignatureInvalid;
        var msg: [KERNEL_SIG_DOMAIN.len + SHA384_DIGEST_LEN]u8 = undefined;
        @memcpy(msg[0..KERNEL_SIG_DOMAIN.len], KERNEL_SIG_DOMAIN);
        @memcpy(msg[KERNEL_SIG_DOMAIN.len..], &digest);
        sig.verify(&msg, pk) catch return error.KernelSignatureInvalid;
        verified = true;
    }
    if (!verified) return error.MissingKernelDigest;
}

/// Fail-closed SHA-384 verification for an attached guest initrd.
pub fn verifyInitrdIntegrity(
    initrd_bytes: []const u8,
    policy: BootIntegrityPolicy,
) VerifyError!void {
    const expected = policy.initrd_sha384 orelse
        return error.MissingInitrdDigest;
    var digest: [SHA384_DIGEST_LEN]u8 = undefined;
    Sha384.hash(initrd_bytes, &digest, .{});
    if (!std.crypto.timing_safe.eql([SHA384_DIGEST_LEN]u8, digest, expected)) {
        return error.InitrdDigestMismatch;
    }
}

/// Computes `hdr_total + slack` only if `[dtb_addr, dtb_addr + span)` stays
/// strictly inside guest RAM (`mem`) and `MAX_DTB_PATCH_BYTES`.
pub fn computeBoundedDtbSpan(
    dtb_addr: usize,
    hdr_total: usize,
    slack: usize,
    mem: MemoryRange,
) ?usize {
    if (hdr_total < FDT_HEADER_SIZE or hdr_total > MAX_DTB_PATCH_BYTES or
        slack > MAX_DTB_PATCH_BYTES - hdr_total) return null;
    const span = std.math.add(usize, hdr_total, slack) catch return null;
    _ = std.math.add(usize, dtb_addr, span) catch return null;
    const addr_u64: u64 = dtb_addr;
    if (addr_u64 < mem.base) return null;
    const ram_end = std.math.add(u64, mem.base, mem.size) catch return null;
    const dtb_end = std.math.add(u64, addr_u64, span) catch return null;
    return if (dtb_end <= ram_end) span else null;
}

/// Patches `/chosen` initrd bounds only if `dtb_addr + totalsize + slack` stays
/// strictly within the guest RAM range declared by `/memory`.
pub fn patchChosenInitrdBounded(
    dtb_mem: []u8,
    dtb_addr: usize,
    initrd_start: u64,
    initrd_end: u64,
) bool {
    if (dtb_mem.len < FDT_HEADER_SIZE) return false;
    const hdr_total = readValidTotalSize(dtb_mem[0..FDT_HEADER_SIZE]) orelse
        return false;
    if (hdr_total > dtb_mem.len) return false;
    const mem = parseMemoryRange(dtb_mem[0..hdr_total]) orelse return false;
    const sl = DTB_SLACK_BYTES;
    const span = computeBoundedDtbSpan(dtb_addr, hdr_total, sl, mem) orelse
        return false;
    if (span > dtb_mem.len) return false;
    return patchChosenInitrdInPlace(dtb_mem[0..span], initrd_start, initrd_end);
}

fn internStr(
    dtb: []u8,
    off_str: usize,
    sz_str: *usize,
    tot: *usize,
    target: []const u8,
) ?u32 {
    var pos: usize = 0;
    while (pos + target.len < sz_str.*) {
        const s = off_str + pos;
        if (std.mem.eql(u8, dtb[s .. s + target.len], target) and
            dtb[s + target.len] == 0) return @intCast(pos);
        while (pos < sz_str.* and dtb[off_str + pos] != 0) : (pos += 1) {}
        pos += 1;
    }
    const add_len = target.len + 1;
    const str_end = off_str + sz_str.*;
    if (str_end + add_len > dtb.len) return null;
    const new_off: u32 = @intCast(sz_str.*);
    @memcpy(dtb[str_end .. str_end + target.len], target);
    dtb[str_end + target.len] = 0;
    sz_str.* += add_len;
    if (off_str + sz_str.* > tot.*) tot.* = off_str + sz_str.*;
    return new_off;
}

/// Updates or inserts `linux,initrd-start` and `linux,initrd-end` (64-bit BE)
/// inside `/chosen` of `dtb_buf`.
pub fn patchChosenInitrdInPlace(
    dtb_buf: []u8,
    initrd_start: u64,
    initrd_end: u64,
) bool {
    var w = FdtWalker.init(dtb_buf) orelse return false;
    var total_size = w.hdr.total;
    const off_s = w.hdr.off_struct;
    var sz_s = w.hdr.size_struct;
    var off_str = w.hdr.off_strings;
    var sz_str = w.hdr.size_strings;
    var in_chosen = false;
    var chosen_insert_pos: ?usize = null;
    var start_val_off: ?usize = null;
    var end_val_off: ?usize = null;

    while (true) switch (w.next()) {
        .begin_node => |n| if (n.depth == 2 and
            std.mem.eql(u8, n.name, "chosen"))
        {
            in_chosen = true;
            chosen_insert_pos = n.body_off;
        },
        .end_node => |d| if (in_chosen and d == 2) {
            in_chosen = false;
        },
        .prop => |p| if (in_chosen and p.val.len == PROP_U64_BYTES) {
            if (w.propEq(p.nameoff, "linux,initrd-start")) {
                start_val_off = p.val_off;
            } else if (w.propEq(p.nameoff, "linux,initrd-end")) {
                end_val_off = p.val_off;
            }
        },
        .done => break,
        .invalid => return false,
    };

    if (start_val_off != null and end_val_off != null) {
        writeBe64(dtb_buf, start_val_off.?, initrd_start);
        writeBe64(dtb_buf, end_val_off.?, initrd_end);
        return true;
    }
    const ins = chosen_insert_pos orelse return false;
    const need: usize = 2 * (PROP_HEADER_BYTES + PROP_U64_BYTES);
    const tail = @max(off_s + sz_s, off_str + sz_str);
    if (tail + need + 64 > dtb_buf.len) return false;
    std.mem.copyBackwards(
        u8,
        dtb_buf[ins + need .. tail + need],
        dtb_buf[ins..tail],
    );
    sz_s += need;
    if (off_str >= ins) off_str += need;
    total_size = @max(total_size + need, off_str + sz_str);

    const sk = "linux,initrd-start";
    const ek = "linux,initrd-end";
    const sn = internStr(dtb_buf, off_str, &sz_str, &total_size, sk) orelse
        return false;
    const en = internStr(dtb_buf, off_str, &sz_str, &total_size, ek) orelse
        return false;
    writeBe32(dtb_buf, ins, FDT_PROP);
    writeBe32(dtb_buf, ins + 4, PROP_U64_BYTES);
    writeBe32(dtb_buf, ins + 8, sn);
    writeBe64(dtb_buf, ins + 12, initrd_start);
    const ins2 = ins + PROP_HEADER_BYTES + PROP_U64_BYTES;
    writeBe32(dtb_buf, ins2, FDT_PROP);
    writeBe32(dtb_buf, ins2 + 4, PROP_U64_BYTES);
    writeBe32(dtb_buf, ins2 + 8, en);
    writeBe64(dtb_buf, ins2 + 12, initrd_end);

    writeBe32(dtb_buf, HDR_TOTALSIZE, @intCast(align4(total_size)));
    writeBe32(dtb_buf, HDR_SIZE_DT_STRUCT, @intCast(sz_s));
    writeBe32(dtb_buf, HDR_OFF_DT_STRINGS, @intCast(off_str));
    writeBe32(dtb_buf, HDR_SIZE_DT_STRINGS, @intCast(sz_str));
    return true;
}

test {
    std.testing.refAllDecls(@This());
}
