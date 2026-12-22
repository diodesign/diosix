// Diosix Charter TOML Field Parsers & Section Key Appliers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const charter_mod = @import("../../charter.zig");
const common = @import("../../common.zig");

const ParsedCharter = charter_mod.ParsedCharter;
const WorkloadUnit = charter_mod.WorkloadUnit;
const SpecMode = charter_mod.SpecMode;

const setFixedBuf = common.setFixedBuf;
const unquote = common.unquoteToml;

fn clampU16(v: u64) u16 {
    return @intCast(@min(v, std.math.maxInt(u16)));
}

fn clampU32(v: u64) u32 {
    return @intCast(@min(v, std.math.maxInt(u32)));
}

fn parseClampedU16(s: []const u8, fallback: u16) u16 {
    const v = std.fmt.parseInt(u64, s, 10) catch return fallback;
    return clampU16(v);
}

fn parseClampedU32(s: []const u8, fallback: u32) u32 {
    const v = std.fmt.parseInt(u64, s, 10) catch return fallback;
    return clampU32(v);
}

fn parseInlineIntField(
    inline_table: []const u8,
    field_name: []const u8,
) ?u32 {
    const inner = std.mem.trim(u8, inline_table, " \t\r\n{}");
    var it = std.mem.splitScalar(u8, inner, ',');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const k = std.mem.trim(u8, pair[0..eq], " \t");
        const v = unquote(pair[eq + 1 ..]);
        if (std.mem.eql(u8, k, field_name)) {
            const n = std.fmt.parseInt(u64, v, 10) catch return null;
            return clampU32(n);
        }
    }
    return null;
}

fn parseSizeMb(raw: []const u8) u32 {
    const s = unquote(raw);
    if (std.mem.endsWith(u8, s, "GiB") or
        std.mem.endsWith(u8, s, "GB") or
        std.mem.endsWith(u8, s, "G"))
    {
        const num_end = std.mem.indexOfAny(u8, s, "Gg") orelse s.len;
        const trimmed = std.mem.trim(u8, s[0..num_end], " \t");
        const g = std.fmt.parseInt(u64, trimmed, 10) catch return 256;
        const mb = std.math.mul(u64, g, 1024) catch std.math.maxInt(u32);
        return clampU32(mb);
    }
    if (std.mem.endsWith(u8, s, "MiB") or
        std.mem.endsWith(u8, s, "MB") or
        std.mem.endsWith(u8, s, "M"))
    {
        const num_end = std.mem.indexOfAny(u8, s, "Mm") orelse s.len;
        const trimmed = std.mem.trim(u8, s[0..num_end], " \t");
        return parseClampedU32(trimmed, 256);
    }
    return parseClampedU32(s, 256);
}

fn mergeUnitFields(dst: *WorkloadUnit, src: *const WorkloadUnit) void {
    if (src.artifact_len > 0) {
        setFixedBuf(&dst.artifact_buf, &dst.artifact_len, src.artifact());
    }
    if (src.packages_len > 0) {
        setFixedBuf(
            &dst.packages_buf,
            &dst.packages_len,
            src.packages_buf[0..src.packages_len],
        );
    }
    if (src.skills_len > 0) {
        setFixedBuf(
            &dst.skills_buf,
            &dst.skills_len,
            src.skills_buf[0..src.skills_len],
        );
    }
    if (src.min_instances != 1) dst.min_instances = src.min_instances;
    if (src.target_instances != 1) dst.target_instances = src.target_instances;
    if (src.max_instances != 4) dst.max_instances = src.max_instances;
    if (src.vcpus != 1) dst.vcpus = src.vcpus;
    if (src.ram_mb != 256) dst.ram_mb = src.ram_mb;
    if (src.confidential_memory) dst.confidential_memory = true;
    if (!src.allow_wan_egress) dst.allow_wan_egress = false;
    if (src.forbid_volume_export) dst.forbid_volume_export = true;
}

pub const ISO_BIT_CONF: u8 = 1 << 0;
pub const ISO_BIT_WAN: u8 = 1 << 1;
pub const ISO_BIT_NO_EXPORT: u8 = 1 << 2;

pub fn applyIsolationKeyTracked(
    u: *WorkloadUnit,
    iso_mask: *u8,
    key: []const u8,
    val: []const u8,
) void {
    const IsoKey = enum {
        confidential_memory,
        allow_wan_egress,
        forbid_volume_export,
    };
    const is_t = std.mem.eql(u8, val, "true");
    const k = std.meta.stringToEnum(IsoKey, key) orelse return;
    switch (k) {
        .confidential_memory => {
            u.confidential_memory = is_t;
            iso_mask.* |= ISO_BIT_CONF;
        },
        .allow_wan_egress => {
            u.allow_wan_egress = is_t;
            iso_mask.* |= ISO_BIT_WAN;
        },
        .forbid_volume_export => {
            u.forbid_volume_export = is_t;
            iso_mask.* |= ISO_BIT_NO_EXPORT;
        },
    }
}

fn checkUnitIsoNotLoosened(
    u: *const WorkloadUnit,
    iso_mask: u8,
    loosened_mask: u8,
) !void {
    if ((iso_mask & ISO_BIT_CONF) != 0 and u.confidential_memory and
        (loosened_mask & ISO_BIT_CONF) != 0)
    {
        return error.IsolationDowngrade;
    }
    if ((iso_mask & ISO_BIT_WAN) != 0 and !u.allow_wan_egress and
        (loosened_mask & ISO_BIT_WAN) != 0)
    {
        return error.IsolationDowngrade;
    }
    if ((iso_mask & ISO_BIT_NO_EXPORT) != 0 and u.forbid_volume_export and
        (loosened_mask & ISO_BIT_NO_EXPORT) != 0)
    {
        return error.IsolationDowngrade;
    }
}

pub fn applyUnitKey(
    charter: *ParsedCharter,
    active_unit_idx: *?usize,
    defined_mask: *u32,
    unit_has_id: *bool,
    iso_masks: *[charter_mod.MAX_CHARTER_UNITS]u8,
    unit_loosened_mask: *u8,
    key: []const u8,
    val: []const u8,
) !void {
    const UnitKey = enum {
        id,
        artifact,
        packages,
        skills,
        min_instances,
        target_instances,
        max_instances,
        instances,
        vcpus,
        ram,
        quota,
    };
    const idx = active_unit_idx.* orelse return;
    var u = &charter.units[idx];
    const k = std.meta.stringToEnum(UnitKey, key) orelse {
        // DSX-100: reject [[units]] keys weakening [invariants.isolation].
        const IsoKey = enum {
            confidential_memory,
            allow_wan_egress,
            forbid_volume_export,
        };
        const ik = std.meta.stringToEnum(IsoKey, key) orelse return;
        const is_t = std.mem.eql(u8, val, "true");
        switch (ik) {
            .confidential_memory => {
                if (!is_t) {
                    if ((iso_masks[idx] & ISO_BIT_CONF) != 0 and
                        u.confidential_memory) return error.IsolationDowngrade;
                    unit_loosened_mask.* |= ISO_BIT_CONF;
                }
                u.confidential_memory = is_t;
            },
            .allow_wan_egress => {
                if (is_t) {
                    if ((iso_masks[idx] & ISO_BIT_WAN) != 0 and
                        !u.allow_wan_egress) return error.IsolationDowngrade;
                    unit_loosened_mask.* |= ISO_BIT_WAN;
                }
                u.allow_wan_egress = is_t;
            },
            .forbid_volume_export => {
                if (!is_t) {
                    if ((iso_masks[idx] & ISO_BIT_NO_EXPORT) != 0 and
                        u.forbid_volume_export) return error.IsolationDowngrade;
                    unit_loosened_mask.* |= ISO_BIT_NO_EXPORT;
                }
                u.forbid_volume_export = is_t;
            },
        }
        return;
    };
    switch (k) {
        .id => {
            if (val.len == 0 or val.len > charter_mod.MAX_UNIT_ID_LEN) {
                return error.InvalidUnitId;
            }
            // DSX-100: forbid repeated id key inside one [[units]] block and
            // scan all 0..unit_count slots (skipping idx) for duplicates.
            if (unit_has_id.*) return error.DuplicateUnitId;
            for (0..charter.unit_count) |other_i| {
                if (other_i == idx) continue;
                if (std.mem.eql(u8, charter.units[other_i].id(), val)) {
                    const bit = @as(u32, 1) << @intCast(other_i);
                    if ((defined_mask.* & bit) != 0) {
                        return error.DuplicateUnitId;
                    }
                    try checkUnitIsoNotLoosened(
                        &charter.units[other_i],
                        iso_masks[other_i],
                        unit_loosened_mask.*,
                    );
                    mergeUnitFields(&charter.units[other_i], u);
                    active_unit_idx.* = other_i;
                    defined_mask.* |= bit;
                    unit_has_id.* = true;
                    if (idx + 1 == charter.unit_count) {
                        charter.unit_count = idx;
                    }
                    return;
                }
            }
            setFixedBuf(&u.id_buf, &u.id_len, val);
            defined_mask.* |= @as(u32, 1) << @intCast(idx);
            unit_has_id.* = true;
        },
        .artifact => setFixedBuf(&u.artifact_buf, &u.artifact_len, val),
        .packages => setFixedBuf(&u.packages_buf, &u.packages_len, val),
        .skills => setFixedBuf(&u.skills_buf, &u.skills_len, val),
        .min_instances => u.min_instances = parseClampedU16(val, 1),
        .target_instances => u.target_instances = parseClampedU16(val, 1),
        .max_instances => u.max_instances = parseClampedU16(val, 4),
        .instances => {
            if (parseInlineIntField(val, "min")) |v| {
                u.min_instances = clampU16(v);
            }
            if (parseInlineIntField(val, "target")) |v| {
                u.target_instances = clampU16(v);
            }
            if (parseInlineIntField(val, "max")) |v| {
                u.max_instances = clampU16(v);
            }
        },
        .vcpus => u.vcpus = parseClampedU16(val, 1),
        .ram => u.ram_mb = parseSizeMb(val),
        .quota => {
            if (parseInlineIntField(val, "vcpus")) |v| {
                u.vcpus = clampU16(v);
            }
        },
    }
}

pub fn applyCharterSectionKey(
    charter: *ParsedCharter,
    saw_signature: *bool,
    key: []const u8,
    val: []const u8,
) !void {
    const CharterKey = enum {
        id,
        version,
        quorum_required,
        quorum_total,
        stake_quorum_pct,
        quorum,
        standby_replicas,
        root_failover,
        principal_pubkey,
        signature,
    };
    const k = std.meta.stringToEnum(CharterKey, key) orelse return;
    switch (k) {
        .id => setFixedBuf(&charter.id_buf, &charter.id_len, val),
        .version => charter.version = parseClampedU32(val, 1),
        .quorum_required => charter.quorum_required = parseClampedU16(val, 2),
        .quorum_total => charter.quorum_total = parseClampedU16(val, 3),
        .stake_quorum_pct => {
            const pct = std.fmt.parseInt(u64, val, 10) catch 67;
            charter.stake_quorum_pct = @intCast(std.math.clamp(pct, 1, 100));
        },
        .quorum => {
            if (parseInlineIntField(val, "required")) |req| {
                charter.quorum_required = @intCast(@min(req, 62));
            }
            if (parseInlineIntField(val, "total")) |tot| {
                charter.quorum_total = @intCast(@min(tot, 62));
            }
        },
        .standby_replicas => {
            charter.standby_replicas = parseClampedU16(val, 1);
        },
        .root_failover => {
            if (parseInlineIntField(val, "standby_replicas")) |r| {
                charter.standby_replicas = @intCast(@min(r, 8));
            }
        },
        .principal_pubkey => setFixedBuf(
            &charter.principal_pubkey_buf,
            &charter.principal_pubkey_len,
            val,
        ),
        .signature => {
            if (saw_signature.*) return error.DuplicateSignature;
            saw_signature.* = true;
            setFixedBuf(&charter.signature_buf, &charter.signature_len, val);
        },
    }
}

pub fn applySpecKey(
    charter: *ParsedCharter,
    key: []const u8,
    val: []const u8,
) void {
    const SpecKey = enum {
        goal,
        mode,
        fleet_hosts,
        encrypt_volumes,
        wipe_volumes,
    };
    const k = std.meta.stringToEnum(SpecKey, key) orelse return;
    switch (k) {
        .goal => setFixedBuf(&charter.goal_buf, &charter.goal_len, val),
        .mode => {
            charter.mode = std.meta.stringToEnum(SpecMode, val) orelse .swarm;
        },
        .fleet_hosts => {
            const n = parseClampedU16(val, 1);
            charter.fleet_hosts = @max(@as(u16, 1), n);
        },
        .encrypt_volumes => {
            charter.encrypt_volumes = std.mem.eql(u8, val, "true");
        },
        .wipe_volumes => charter.wipe_volumes = std.mem.eql(u8, val, "true"),
    }
}

pub fn applyInvariantsKey(
    charter: *ParsedCharter,
    key: []const u8,
    val: []const u8,
) void {
    const InvariantKey = enum {
        min_stewards,
        max_simultaneous_unit_termination_pct,
        require_quorum_for_volume_deletion,
        volume_deletion_timelock_sec,
        forbid_zero_replicas,
        forbid_unratified_encryption,
        max_host_stake_pages,
    };
    const k = std.meta.stringToEnum(InvariantKey, key) orelse return;
    switch (k) {
        .min_stewards => charter.min_stewards = parseClampedU16(val, 3),
        .max_simultaneous_unit_termination_pct => {
            const pct = std.fmt.parseInt(u64, val, 10) catch 33;
            charter.max_simultaneous_unit_termination_pct =
                @intCast(@min(pct, 100));
        },
        .require_quorum_for_volume_deletion => {
            charter.require_quorum_for_volume_deletion =
                std.mem.eql(u8, val, "true");
        },
        .volume_deletion_timelock_sec => charter.volume_deletion_timelock_sec =
            parseClampedU32(val, 86400),
        .forbid_zero_replicas => charter.forbid_zero_replicas =
            std.mem.eql(u8, val, "true"),
        .forbid_unratified_encryption => charter.forbid_unratified_encryption =
            std.mem.eql(u8, val, "true"),
        .max_host_stake_pages => {
            const p = std.fmt.parseInt(u64, val, 10) catch 1_048_576;
            charter.max_host_stake_pages = if (p > 0) p else 1_048_576;
        },
    }
}

test "charter/toml/fields: parses clamped sizes and inline fields" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(u32, 2048), parseSizeMb("\"2GiB\""));
    try t.expectEqual(@as(u32, 512), parseSizeMb("512M"));
    try t.expectEqual(
        @as(?u32, 3),
        parseInlineIntField("{ min = 1, max = 3 }", "max"),
    );
    var u = WorkloadUnit{};
    var mask: u8 = 0;
    applyIsolationKeyTracked(&u, &mask, "confidential_memory", "true");
    try t.expect(u.confidential_memory);
    try t.expect((mask & ISO_BIT_CONF) != 0);
}
