// Diosix Constitutional Charter TOML Parser & SHA-384 Sealing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const charter_mod = @import("../charter.zig");
const common = @import("../common.zig");
const contract = @import("contract.zig");
const fields = @import("toml/fields.zig");

const ParsedCharter = charter_mod.ParsedCharter;
const MAX_CHARTER_UNITS = charter_mod.MAX_CHARTER_UNITS;
const MAX_UNIT_ID_LEN = charter_mod.MAX_UNIT_ID_LEN;
const SHA384_DIGEST_LEN = charter_mod.SHA384_DIGEST_LEN;
const SHA384_HEX_LEN = charter_mod.SHA384_HEX_LEN;

const setFixedBuf = common.setFixedBuf;
const unquote = common.unquoteToml;

/// Compute the 384-bit SHA-384 digest and lowercase hex string of a Charter,
/// excluding any `[charter]` `signature = ...` line so signing is invariant.
pub fn computeCharterSha384(
    content: []const u8,
    out_bytes: *[SHA384_DIGEST_LEN]u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) void {
    if (std.mem.indexOf(u8, content, "signature") == null) {
        std.crypto.hash.sha2.Sha384.hash(content, out_bytes, .{});
        _ = common.bytesToHex(out_bytes, out_hex);
        return;
    }
    var hasher = std.crypto.hash.sha2.Sha384.init(.{});
    var in_charter = false;
    var skipped_sig = false;
    var pos: usize = 0;
    while (pos < content.len) {
        const nl = std.mem.indexOfScalarPos(u8, content, pos, '\n');
        const next_pos = if (nl) |idx| idx + 1 else content.len;
        const raw_slice = content[pos..next_pos];
        const line = std.mem.trim(
            u8,
            common.stripTomlComment(raw_slice),
            " \t\r\n",
        );
        var skip = false;
        if (line.len > 1 and line[0] == '[' and line[line.len - 1] == ']') {
            if (!std.mem.startsWith(u8, line, "[[")) {
                const hdr = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
                in_charter = std.mem.eql(u8, hdr, "charter");
            } else {
                in_charter = false;
            }
        } else if (in_charter and !skipped_sig and line.len > 0) {
            if (std.mem.indexOfScalar(u8, line, '=')) |eq| {
                const key = std.mem.trim(u8, line[0..eq], " \t");
                if (std.mem.eql(u8, key, "signature")) {
                    skip = true;
                    skipped_sig = true;
                }
            }
        }
        if (!skip) hasher.update(raw_slice);
        pos = next_pos;
    }
    hasher.final(out_bytes);
    _ = common.bytesToHex(out_bytes, out_hex);
}

pub fn parseCharterTomlInto(
    content: []const u8,
    charter: *ParsedCharter,
) !void {
    charter.* = .{};
    computeCharterSha384(content, &charter.sha384_bytes, &charter.sha384_hex);

    const Section = enum {
        none,
        charter,
        spec,
        invariants,
        isolation_unit,
        unit,
        bundle,
        contract_principal,
        contract_agent,
    };
    var section: Section = .none;
    var saw_sig = false;
    var iso_unit_buf: [MAX_UNIT_ID_LEN]u8 = @splat(0);
    var iso_unit_len: usize = 0;
    var active_unit_idx: ?usize = null;
    var units_defined_mask: u32 = 0;
    var unit_has_id = false;
    var unit_loosened_mask: u8 = 0;
    var iso_masks: [MAX_CHARTER_UNITS]u8 = @splat(0);

    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(
            u8,
            common.stripTomlComment(raw_line),
            " \t\r",
        );
        if (line.len == 0) continue;

        if (std.mem.eql(u8, line, "[[units]]")) {
            section = .unit;
            if (charter.unit_count >= MAX_CHARTER_UNITS) {
                return error.TooManyCharterUnits;
            }
            active_unit_idx = charter.unit_count;
            unit_has_id = false;
            unit_loosened_mask = 0;
            charter.units[charter.unit_count] = .{};
            charter.unit_count += 1;
            continue;
        }

        const HeaderSection = enum { charter, spec, invariants, bundle };
        if (line[0] == '[' and line[line.len - 1] == ']') {
            const header = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
            if (std.meta.stringToEnum(HeaderSection, header)) |hdr| {
                section = switch (hdr) {
                    .charter => .charter,
                    .spec => .spec,
                    .invariants => .invariants,
                    .bundle => .bundle,
                };
            } else if (std.mem.eql(u8, header, "contract.principal_provides")) {
                section = .contract_principal;
            } else if (std.mem.eql(u8, header, "contract.agent_delivers")) {
                section = .contract_agent;
            } else if (std.mem.startsWith(
                u8,
                header,
                "invariants.isolation.",
            )) {
                section = .isolation_unit;
                const uname = unquote(header["invariants.isolation.".len..]);
                if (uname.len == 0 or uname.len > MAX_UNIT_ID_LEN) {
                    return error.InvalidUnitId;
                }
                setFixedBuf(&iso_unit_buf, &iso_unit_len, uname);
                // DSX-100: fail closed instead of dropping > 16 units.
                if (charter.findOrCreateUnit(
                    iso_unit_buf[0..iso_unit_len],
                ) == null) return error.TooManyCharterUnits;
            } else {
                return error.UnknownCharterSection;
            }
            continue;
        }

        const eq_idx = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = std.mem.trim(u8, line[0..eq_idx], " \t");
        const val = unquote(std.mem.trim(u8, line[eq_idx + 1 ..], " \t"));
        if (section != .charter and std.mem.eql(u8, key, "signature")) {
            return error.MisplacedSignature;
        }

        switch (section) {
            .none => return error.MisplacedCharterKey,
            .charter => try fields.applyCharterSectionKey(
                charter,
                &saw_sig,
                key,
                val,
            ),
            .spec => fields.applySpecKey(charter, key, val),
            .invariants => fields.applyInvariantsKey(charter, key, val),
            .isolation_unit => {
                const iso_name = iso_unit_buf[0..iso_unit_len];
                const u = charter.findOrCreateUnit(iso_name) orelse
                    return error.TooManyCharterUnits;
                const base = @intFromPtr(&charter.units[0]);
                const u_idx = (@intFromPtr(u) - base) /
                    @sizeOf(charter_mod.WorkloadUnit);
                fields.applyIsolationKeyTracked(u, &iso_masks[u_idx], key, val);
            },
            .unit => try fields.applyUnitKey(
                charter,
                &active_unit_idx,
                &units_defined_mask,
                &unit_has_id,
                &iso_masks,
                &unit_loosened_mask,
                key,
                val,
            ),
            .bundle => try contract.applyBundleEntry(
                &charter.bundle_files,
                &charter.bundle_file_count,
                key,
                val,
            ),
            .contract_principal => contract.applyPrincipalKey(
                &charter.principal_contract,
                key,
                val,
            ),
            .contract_agent => contract.applyAgentKey(
                &charter.agent_contract,
                key,
                val,
            ),
        }
    }

    if (charter.quorum_required == 0 or
        charter.quorum_required > charter.quorum_total or
        charter.quorum_total > 62)
    {
        return error.InvalidQuorumConfig;
    }
}

/// Parse a `charter.toml` configuration into a validated `ParsedCharter`.
pub fn parseCharterToml(content: []const u8) !ParsedCharter {
    var charter: ParsedCharter = undefined;
    try parseCharterTomlInto(content, &charter);
    return charter;
}

test "charter/toml: clamps overflowing ints and ignores signature hash" {
    std.testing.refAllDecls(@This());
    const unsigned =
        \\[charter]
        \\id = "clamp-test"
        \\version = 9999999999999
        \\quorum = { required = 2, total = 3 }
        \\[[units]]
        \\id = "u1"
        \\instances = { min = 999999, target = 999999, max = 999999 }
        \\quota = { vcpus = 999999 }
    ;
    const signed =
        \\[charter]
        \\signature = "abab"
        \\id = "clamp-test"
        \\version = 9999999999999
        \\quorum = { required = 2, total = 3 }
        \\[[units]]
        \\id = "u1"
        \\instances = { min = 999999, target = 999999, max = 999999 }
        \\quota = { vcpus = 999999 }
    ;
    const parsed = try parseCharterToml(unsigned);
    const parsed_s = try parseCharterToml(signed);
    try std.testing.expectEqualSlices(
        u8,
        &parsed.sha384_bytes,
        &parsed_s.sha384_bytes,
    );
    try std.testing.expectEqual(std.math.maxInt(u32), parsed.version);
    const u = parsed.findUnit("u1").?;
    try std.testing.expectEqual(std.math.maxInt(u16), u.min_instances);
    try std.testing.expectEqual(std.math.maxInt(u16), u.target_instances);
    try std.testing.expectEqual(std.math.maxInt(u16), u.max_instances);
    try std.testing.expectEqual(std.math.maxInt(u16), u.vcpus);
}

test "charter/toml: rejects duplicate sig, duplicate unit, and bad sections" {
    _ = fields;
    const t = std.testing;
    const dup_sig =
        \\[charter]
        \\signature = "aa"
        \\signature = "bb"
        \\quorum = { required = 2, total = 3 }
    ;
    try t.expectError(error.DuplicateSignature, parseCharterToml(dup_sig));

    const misplaced_sig =
        \\[spec]
        \\signature = "aa"
        \\[charter]
        \\quorum = { required = 2, total = 3 }
    ;
    try t.expectError(
        error.MisplacedSignature,
        parseCharterToml(misplaced_sig),
    );

    const unknown_sec =
        \\[evil]
        \\foo = "bar"
    ;
    try t.expectError(
        error.UnknownCharterSection,
        parseCharterToml(unknown_sec),
    );

    const misplaced_key =
        \\version = 9
        \\[charter]
        \\quorum = { required = 2, total = 3 }
    ;
    try t.expectError(
        error.MisplacedCharterKey,
        parseCharterToml(misplaced_key),
    );

    const dup_unit =
        \\[charter]
        \\quorum = { required = 2, total = 3 }
        \\[[units]]
        \\id = "web"
        \\[[units]]
        \\id = "web"
    ;
    try t.expectError(error.DuplicateUnitId, parseCharterToml(dup_unit));

    // DSX-100: repeated id inside one [[units]] block rejected.
    const repeat_id =
        \\[charter]
        \\quorum = { required = 2, total = 3 }
        \\[invariants.isolation."u0"]
        \\forbid_volume_export = true
        \\[invariants.isolation."u1"]
        \\forbid_volume_export = true
        \\[[units]]
        \\id = "u0"
        \\id = "u1"
    ;
    try t.expectError(error.DuplicateUnitId, parseCharterToml(repeat_id));

    // DSX-100: [[units]] cannot loosen stricter [invariants.isolation].
    const loosen_iso =
        \\[charter]
        \\quorum = { required = 2, total = 3 }
        \\[invariants.isolation."db"]
        \\forbid_volume_export = true
        \\allow_wan_egress = false
        \\[[units]]
        \\id = "db"
        \\allow_wan_egress = true
    ;
    try t.expectError(error.IsolationDowngrade, parseCharterToml(loosen_iso));

    // DSX-100: >16 [invariants.isolation] units fail closed.
    var many = std.ArrayList(u8).empty;
    defer many.deinit(t.allocator);
    try many.appendSlice(
        t.allocator,
        "[charter]\nquorum = { required = 2, total = 3 }\n",
    );
    for (0..17) |idx| {
        try many.print(
            t.allocator,
            "[invariants.isolation.\"u{d}\"]\nforbid_volume_export = true\n",
            .{idx},
        );
    }
    try t.expectError(
        error.TooManyCharterUnits,
        parseCharterToml(many.items),
    );

    // Unit IDs > 64 bytes return error.InvalidUnitId instead of truncating.
    const long_a: [65]u8 = @splat('a');
    const long_id_unit = "[charter]\nquorum = { required = 2, total = 3 }\n" ++
        "[[units]]\nid = \"" ++ long_a ++ "\"\n";
    try t.expectError(error.InvalidUnitId, parseCharterToml(long_id_unit));

    const long_b: [65]u8 = @splat('b');
    const long_id_iso = "[charter]\nquorum = { required = 2, total = 3 }\n" ++
        "[invariants.isolation.\"" ++ long_b ++ "\"]\n" ++
        "allow_wan_egress = false\n";
    try t.expectError(error.InvalidUnitId, parseCharterToml(long_id_iso));

    const bad_bundle =
        "[charter]\nquorum = { required = 2, total = 3 }\n" ++
        "[bundle]\n\"../bad\" = \"deadbeef\"\n";
    try t.expectError(error.InvalidBundlePath, parseCharterToml(bad_bundle));
}
