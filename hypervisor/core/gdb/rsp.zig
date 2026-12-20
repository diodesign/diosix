// Embedded Multi-Target GDB Remote Serial Protocol (RSP) debugging engine.
//
// Provides interactive debugging for non-protected emulated guests in Debug
// builds when explicitly enabled (`-Dgdb=true`), while forbidding raw physical
// RAM access and disabling all debug hooks once a Charter or Mission seals.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const guest_mod = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const vcore = @import("../vcore.zig");
const charter = @import("../sbi/charter.zig");
const bp_mod = @import("breakpoints.zig");
pub const packets = @import("packets.zig");

pub const X86_64_TARGET_XML = bp_mod.X86_64_TARGET_XML;
pub const STATIC_BREAKPOINTS = bp_mod.STATIC_BREAKPOINTS;
pub const DYNAMIC_HASH_BUCKETS = bp_mod.DYNAMIC_HASH_BUCKETS;
pub const MAX_DYNAMIC_BREAKPOINTS = bp_mod.MAX_DYNAMIC_BREAKPOINTS;
pub const SwBreakpoint = bp_mod.SwBreakpoint;
pub const BreakpointTable = bp_mod.BreakpointTable;
pub const sw_breakpoints = &bp_mod.sw_breakpoints;

pub const PacketState = packets.PacketState;
pub const RSP_MAX_PACKET_BYTES = packets.RSP_MAX_PACKET_BYTES;
pub const RSP_MAX_MEM_READ_BYTES = packets.RSP_MAX_MEM_READ_BYTES;
pub const RSP_REG_HEX_BUF_LEN = packets.RSP_REG_HEX_BUF_LEN;
pub const RSP_STOP_PACKET_LEN = packets.RSP_STOP_PACKET_LEN;
pub const RSP_HEX_OUTPUT_BUF_LEN = packets.RSP_HEX_OUTPUT_BUF_LEN;
pub const readSerialByte = packets.readSerialByte;
pub const writeSerialByte = packets.writeSerialByte;
pub const sendAck = packets.sendAck;
pub const calcChecksum = packets.calcChecksum;
pub const computeChecksum = packets.computeChecksum;
pub const hexVal = packets.hexVal;
pub const encodeHexByte = packets.encodeHexByte;
pub const encodeHexBytes = packets.encodeHexBytes;
pub const decodeHexBytes = packets.decodeHexBytes;
pub const sendPacket = packets.sendPacket;
pub const sendOutputPacket = packets.sendOutputPacket;
pub const encodeHexLE = packets.encodeHexLE;
pub const parseHexAddr = packets.parseHexAddr;
pub const parseHexByte = packets.parseHexByte;
pub const parseAddrLen = packets.parseAddrLen;
pub const parseAddrAndLen = packets.parseAddrAndLen;
pub const readX86_64Registers = packets.readX86_64Registers;

var rsp_lock = atomic.SpinLock.init();
pub var active_thread: usize = 1;
pub var gdb_connected: bool = false;
var active_guest: ?*guest_mod.Guest = null;
var active_vcore_id: vcore.VirtualCoreID = 0;

var pkt_state: PacketState = .idle;
var payload_buf: [RSP_MAX_PACKET_BYTES]u8 = undefined;
var payload_len: usize = 0;
var checksum_hi: u8 = 0;

const TargetRef = struct {
    g: *guest_mod.Guest,
    vc: *vcore.VirtualCore,
};

/// GDB is unconditionally disabled once a Charter or Mission is sealed.
pub fn isGdbDisabled() bool {
    return charter.isCharterSealed();
}

/// Binds a refcounted guest + vCore ID as the active GDB debug target.
pub fn setActiveVcore(vc_opt: ?*vcore.VirtualCore) void {
    var old_g: ?*guest_mod.Guest = null;
    {
        const s = rsp_lock.lock();
        defer rsp_lock.unlock(s);
        old_g = active_guest;
        active_guest = null;
        active_vcore_id = 0;
        if (!isGdbDisabled()) {
            if (vc_opt) |vc| {
                if (!bp_mod.isProtectedGuest(vc) and vc.guest.tryAcquireRef()) {
                    active_guest = vc.guest;
                    active_vcore_id = vc.id;
                }
            }
        }
    }
    if (old_g) |g| g.releaseRef();
}

/// Drops any held GDB reference to `target` during guest teardown.
pub fn clearTargetGuest(target: *guest_mod.Guest) void {
    var drop_g: ?*guest_mod.Guest = null;
    {
        const s = rsp_lock.lock();
        defer rsp_lock.unlock(s);
        if (active_guest == target) {
            drop_g = active_guest;
            active_guest = null;
            active_vcore_id = 0;
        }
    }
    if (drop_g) |g| g.releaseRef();
}

fn acquireActiveTargetLocked() ?TargetRef {
    if (isGdbDisabled()) return null;
    const g = active_guest orelse return null;
    if (!g.tryAcquireRef()) return null;
    const vc = g.findVcore(active_vcore_id) orelse {
        g.releaseRef();
        return null;
    };
    if (bp_mod.isProtectedGuest(vc)) {
        g.releaseRef();
        return null;
    }
    return .{ .g = g, .vc = vc };
}

pub fn readRV64Registers(buf: []u8) usize {
    const s = rsp_lock.lock();
    defer rsp_lock.unlock(s);
    const t = acquireActiveTargetLocked() orelse
        return packets.readRV64RegistersForVcore(null, buf);
    defer t.g.releaseRef();
    return packets.readRV64RegistersForVcore(t.vc, buf);
}

fn handleMemoryReadLocked(payload: []const u8) void {
    // DSX-030: Forbid GDB after Charter/Mission seal and disable raw physical
    // RAM reads on thread 1 to protect Confidential, Steward, & M-mode memory.
    if (isGdbDisabled() or active_thread == 1) {
        sendPacket("E01");
        return;
    }
    const parsed = parseAddrLen(payload[1..]) orelse {
        sendPacket("E01");
        return;
    };
    var mem_buf: [RSP_MAX_MEM_READ_BYTES]u8 = undefined;
    var hex_res: [RSP_MAX_MEM_READ_BYTES * 2]u8 = undefined;
    const read_len: usize = @min(parsed.len, mem_buf.len);

    if (acquireActiveTargetLocked()) |t| {
        defer t.g.releaseRef();
        const gpa = std.math.cast(usize, parsed.addr) orelse {
            sendPacket("E01");
            return;
        };
        const dst = mem_buf[0..read_len];
        if (t.g.space.copyFromGuest(dst, gpa)) |_| {
            const hex_len = encodeHexBytes(dst, &hex_res);
            sendPacket(hex_res[0..hex_len]);
            return;
        } else |_| {}
    }
    sendPacket("E01");
}

fn handleMemoryWriteLocked(payload: []const u8) void {
    // DSX-030: Forbid GDB after Charter/Mission seal and disable raw physical
    // RAM writes on thread 1 to protect Confidential, Steward, & M-mode RAM.
    if (isGdbDisabled() or active_thread == 1) {
        sendPacket("E01");
        return;
    }
    const colon_idx = std.mem.indexOfScalar(u8, payload[1..], ':') orelse {
        sendPacket("E01");
        return;
    };
    const parsed = parseAddrLen(payload[1 .. 1 + colon_idx]) orelse {
        sendPacket("E01");
        return;
    };
    const hex_payload = payload[1 + colon_idx + 1 ..];
    if (parsed.len > hex_payload.len / 2) {
        sendPacket("E01");
        return;
    }

    var write_buf: [RSP_MAX_MEM_READ_BYTES]u8 = undefined;
    const write_len: usize = @min(parsed.len, write_buf.len);
    if (!decodeHexBytes(hex_payload, write_buf[0..write_len])) {
        sendPacket("E01");
        return;
    }

    if (acquireActiveTargetLocked()) |t| {
        defer t.g.releaseRef();
        const gpa = std.math.cast(usize, parsed.addr) orelse {
            sendPacket("E01");
            return;
        };
        const src = write_buf[0..write_len];
        if (t.g.space.copyToGuest(gpa, src)) |_| {
            sendPacket("OK");
            return;
        } else |_| {}
    }
    sendPacket("E01");
}

fn handleQueryLocked(payload: []const u8) void {
    if (isGdbDisabled()) {
        sendPacket("E01");
        return;
    }
    if (acquireActiveTargetLocked()) |t| {
        defer t.g.releaseRef();
        packets.handleQueryPacket(t.vc, payload);
    } else {
        packets.handleQueryPacket(null, payload);
    }
}

fn handlePacketPayloadLocked(payload: []const u8) void {
    if (payload.len == 0) return;
    if (isGdbDisabled() and payload[0] != 'D') {
        sendPacket("E01");
        return;
    }

    switch (payload[0]) {
        '?' => sendPacket("S05"),
        'g' => {
            var reg_buf: [RSP_REG_HEX_BUF_LEN]u8 = undefined;
            const t = acquireActiveTargetLocked() orelse {
                sendPacket("E01");
                return;
            };
            defer t.g.releaseRef();
            if (active_thread == 1) {
                const len = packets.readRV64RegistersForVcore(t.vc, &reg_buf);
                sendPacket(reg_buf[0..len]);
                return;
            }
            switch (t.vc.exec_path) {
                .emulated => |emu| {
                    if (emu.vcpu) |vcpu| {
                        const len = readX86_64Registers(vcpu, &reg_buf);
                        sendPacket(reg_buf[0..len]);
                        return;
                    }
                },
                .native => {
                    const len = packets.readRV64RegistersForVcore(
                        t.vc,
                        &reg_buf,
                    );
                    sendPacket(reg_buf[0..len]);
                    return;
                },
            }
            sendPacket("E01");
        },
        'P' => {
            const eq_idx = std.mem.indexOfScalar(u8, payload[1..], '=') orelse {
                sendPacket("E01");
                return;
            };
            const reg_str = payload[1 .. 1 + eq_idx];
            const val_str = payload[1 + eq_idx + 1 ..];
            const reg_num = std.fmt.parseInt(usize, reg_str, 16) catch {
                sendPacket("E01");
                return;
            };
            const t = acquireActiveTargetLocked() orelse {
                sendPacket("E01");
                return;
            };
            defer t.g.releaseRef();
            switch (t.vc.exec_path) {
                .emulated => |emu| if (reg_num == 16) {
                    if (emu.vcpu) |vcpu| {
                        var bytes: [8]u8 = @splat(0);
                        const max_bytes: usize =
                            @min(bytes.len, val_str.len / 2);
                        _ = decodeHexBytes(val_str, bytes[0..max_bytes]);
                        const raw_pc = std.mem.readInt(u64, &bytes, .little);
                        vcpu.pc = @truncate(raw_pc);
                    }
                },
                .native => {},
            }
            sendPacket("OK");
        },
        'm' => handleMemoryReadLocked(payload),
        'M' => handleMemoryWriteLocked(payload),
        'q' => handleQueryLocked(payload),
        'v' => sendPacket(""),
        'D' => {
            if (acquireActiveTargetLocked()) |t| {
                defer t.g.releaseRef();
                bp_mod.removeAllBreakpoints(t.vc);
            }
            gdb_connected = false;
            sendPacket("OK");
        },
        'H' => {
            if (payload.len >= 3 and (payload[1] == 'g' or payload[1] == 'c')) {
                if (std.fmt.parseInt(usize, payload[2..], 10)) |tid| {
                    active_thread = tid;
                } else |_| {}
            }
            sendPacket("OK");
        },
        'c' => gdb_connected = true,
        'Z', 'z' => {
            if (payload.len > 3 and payload[1] == '0' and payload[2] == ',') {
                if (parseHexAddr(payload[3..])) |addr| {
                    const t = acquireActiveTargetLocked() orelse {
                        sendPacket("E01");
                        return;
                    };
                    defer t.g.releaseRef();
                    const ok = if (payload[0] == 'Z')
                        bp_mod.insertSwBreakpoint(t.vc, addr)
                    else
                        bp_mod.removeSwBreakpoint(t.vc, addr);
                    sendPacket(if (ok) "OK" else "E01");
                } else {
                    sendPacket("E01");
                }
            } else {
                sendPacket("");
            }
        },
        's' => {
            const t = acquireActiveTargetLocked() orelse {
                sendPacket("E01");
                return;
            };
            defer t.g.releaseRef();
            switch (t.vc.exec_path) {
                .emulated => |emu| {
                    if (emu.vcpu != null) {
                        if (emu.engine) |eng| _ = eng.step();
                    }
                },
                .native => {},
            }
            sendPacket("S05");
        },
        else => sendPacket(""),
    }
}

/// Dispatch incoming RSP packet payload under `rsp_lock`.
pub fn handlePacketPayload(payload: []const u8) void {
    const s = rsp_lock.lock();
    defer rsp_lock.unlock(s);
    handlePacketPayloadLocked(payload);
}

pub fn removeAllBreakpoints() void {
    const s = rsp_lock.lock();
    defer rsp_lock.unlock(s);
    if (acquireActiveTargetLocked()) |t| {
        defer t.g.releaseRef();
        bp_mod.removeAllBreakpoints(t.vc);
    }
}

pub fn notifyTrap(sig: u8) void {
    const s = rsp_lock.lock();
    defer rsp_lock.unlock(s);
    if (!gdb_connected or isGdbDisabled()) return;
    var buf: [RSP_STOP_PACKET_LEN]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "T{x:0>2}thread:3;", .{sig}) catch
        "T05thread:3;";
    sendPacket(msg);
}

pub fn init() void {
    var old_g: ?*guest_mod.Guest = null;
    {
        const s = rsp_lock.lock();
        defer rsp_lock.unlock(s);
        pkt_state = .idle;
        payload_len = 0;
        active_thread = 1;
        gdb_connected = false;
        old_g = active_guest;
        active_guest = null;
        active_vcore_id = 0;
        bp_mod.sw_breakpoints.reset();
    }
    if (old_g) |g| g.releaseRef();
}

pub fn handleSerialByte(ch: u8) void {
    const s = rsp_lock.lock();
    defer rsp_lock.unlock(s);
    if (isGdbDisabled()) {
        pkt_state = .idle;
        payload_len = 0;
        if (ch == 0x03) sendPacket("E01");
        return;
    }
    gdb_connected = true;
    if (acquireActiveTargetLocked()) |t| {
        defer t.g.releaseRef();
        @atomicStore(bool, &t.vc.wfi_blocked, false, .release);
    }

    if (ch == 0x03) {
        if (acquireActiveTargetLocked()) |t| {
            defer t.g.releaseRef();
            switch (t.vc.exec_path) {
                .emulated => |emu| {
                    if (emu.vcpu) |vcpu| vcpu.running = false;
                },
                .native => {},
            }
            sendPacket("S02");
        } else {
            sendPacket("E01");
        }
        pkt_state = .idle;
        return;
    }

    switch (pkt_state) {
        .idle => {
            if (ch == '$') {
                payload_len = 0;
                pkt_state = .reading_payload;
            }
        },
        .reading_payload => {
            if (ch == '#') {
                pkt_state = .reading_checksum_hi;
            } else if (payload_len < payload_buf.len) {
                payload_buf[payload_len] = ch;
                payload_len += 1;
            } else {
                pkt_state = .idle;
            }
        },
        .reading_checksum_hi => {
            checksum_hi = ch;
            pkt_state = .reading_checksum_lo;
        },
        .reading_checksum_lo => {
            const sum_chars = [2]u8{ checksum_hi, ch };
            pkt_state = .idle;

            const received_sum = parseHexByte(&sum_chars) orelse {
                sendAck(false);
                return;
            };
            const payload_slice = payload_buf[0..payload_len];
            if (received_sum == computeChecksum(payload_slice)) {
                sendAck(true);
                handlePacketPayloadLocked(payload_slice);
            } else {
                sendAck(false);
            }
        },
    }
}

pub fn pollSerialInput() void {
    if (!builtin.is_test and pcore.this().cpu_core_id != 0) return;
    if (isGdbDisabled()) {
        setActiveVcore(null);
        return;
    }
    while (true) {
        const ch = readSerialByte();
        if (ch < 0) break;
        handleSerialByte(@as(u8, @intCast(ch)));
    }
}

pub inline fn onException(context: anytype) void {
    _ = context;
}

test "RSP checksum, hex encoding, and address parsing" {
    _ = bp_mod;
    _ = packets;
    _ = @import("tests.zig");
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    try testing.expectEqual(@as(u8, 'O' + 'K'), calcChecksum("OK"));
    var hex_out: [4]u8 = undefined;
    const hex_len = encodeHexBytes("\xab\xcd", &hex_out);
    try testing.expectEqual(@as(usize, 4), hex_len);
    try testing.expectEqualStrings("abcd", &hex_out);
    try testing.expectEqual(@as(?u8, 0xab), parseHexByte("ab"));
    try testing.expectEqual(@as(?u64, 0x80001000), parseHexAddr("80001000,4"));
}
