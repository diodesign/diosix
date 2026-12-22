// Bilateral Mission Contracts ([contract.*]) & Deterministic Principal Audit.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const cfg_mod = @import("../agent/config.zig");
const ledger = @import("../agent/ledger.zig");
const board_store = @import("../board/store.zig");
const charter_mod = @import("../charter.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
pub const board = @import("contract/board.zig");

pub const MAX_BUNDLE_FILES: usize = 64;
pub const SHA384_HEX_LEN: usize = 96;

pub const reconcileContractOnBoard = board.reconcileContractOnBoard;
pub const cmdCharterContract = board.cmdCharterContract;

const setFixedBuf = common.setFixedBuf;
const unquote = common.unquoteToml;

pub const BundleDigestEntry = struct {
    path_buf: [128]u8 = @splat(0),
    path_len: usize = 0,
    sha384_hex: [SHA384_HEX_LEN]u8 = @splat('0'),

    pub fn path(self: *const BundleDigestEntry) []const u8 {
        return self.path_buf[0..self.path_len];
    }

    pub fn hex(self: *const BundleDigestEntry) []const u8 {
        return &self.sha384_hex;
    }
};

pub const PrincipalContract = struct {
    llm_provider_configured: bool = false,
    min_daily_tokens: u64 = 0,
    min_daily_budget_usd_micros: u64 = 0,
    required_packages_buf: [256]u8 = @splat(0),
    required_packages_len: usize = 0,
    required_images_buf: [256]u8 = @splat(0),
    required_images_len: usize = 0,
    wan_uplink_required: bool = false,

    pub fn requiredPackages(self: *const PrincipalContract) []const u8 {
        return self.required_packages_buf[0..self.required_packages_len];
    }

    pub fn requiredImages(self: *const PrincipalContract) []const u8 {
        return self.required_images_buf[0..self.required_images_len];
    }

    pub fn hasClauses(self: *const PrincipalContract) bool {
        return self.llm_provider_configured or
            self.min_daily_tokens > 0 or
            self.min_daily_budget_usd_micros > 0 or
            self.required_packages_len > 0 or
            self.required_images_len > 0 or
            self.wan_uplink_required;
    }
};

pub const AgentDeliveryContract = struct {
    summary_buf: [256]u8 = @splat(0),
    summary_len: usize = 0,
    target_workloads_buf: [128]u8 = @splat(0),
    target_workloads_len: usize = 0,
    health_topic_buf: [64]u8 = @splat(0),
    health_topic_len: usize = 0,
    report_interval_sec: u64 = 300,
    health_port: u16 = 0,
    health_expect_buf: [64]u8 = @splat(0),
    health_expect_len: usize = 0,

    pub fn summary(self: *const AgentDeliveryContract) []const u8 {
        return self.summary_buf[0..self.summary_len];
    }

    pub fn targetWorkloads(self: *const AgentDeliveryContract) []const u8 {
        return self.target_workloads_buf[0..self.target_workloads_len];
    }

    pub fn healthTopic(self: *const AgentDeliveryContract) []const u8 {
        if (self.health_topic_len == 0) return "ops";
        return self.health_topic_buf[0..self.health_topic_len];
    }

    pub fn healthExpect(self: *const AgentDeliveryContract) []const u8 {
        return self.health_expect_buf[0..self.health_expect_len];
    }
};

pub fn applyPrincipalKey(
    pc: *PrincipalContract,
    key: []const u8,
    val: []const u8,
) void {
    const Key = enum {
        llm_provider_configured,
        min_daily_tokens,
        min_daily_budget_usd,
        min_daily_budget_usd_micros,
        required_packages,
        required_images,
        wan_uplink_required,
    };
    const k = std.meta.stringToEnum(Key, key) orelse return;
    switch (k) {
        .llm_provider_configured => {
            pc.llm_provider_configured = std.mem.eql(u8, val, "true");
        },
        .min_daily_tokens => {
            const parsed = ledger.parseTokenAmount(val) catch
                ledger.ParsedAmount{};
            pc.min_daily_tokens = parsed.value;
        },
        .min_daily_budget_usd => {
            const parsed = ledger.parseUsdToMicros(val) catch
                ledger.ParsedAmount{};
            pc.min_daily_budget_usd_micros = parsed.value;
        },
        .min_daily_budget_usd_micros => {
            pc.min_daily_budget_usd_micros =
                std.fmt.parseInt(u64, val, 10) catch 0;
        },
        .required_packages => {
            setFixedBuf(
                &pc.required_packages_buf,
                &pc.required_packages_len,
                val,
            );
        },
        .required_images => {
            setFixedBuf(&pc.required_images_buf, &pc.required_images_len, val);
        },
        .wan_uplink_required => {
            pc.wan_uplink_required = std.mem.eql(u8, val, "true");
        },
    }
}

pub fn applyAgentKey(
    ac: *AgentDeliveryContract,
    key: []const u8,
    val: []const u8,
) void {
    const Key = enum {
        summary,
        target_workloads,
        health_topic,
        report_interval_sec,
        health_port,
        health_expect,
    };
    const k = std.meta.stringToEnum(Key, key) orelse return;
    switch (k) {
        .summary => setFixedBuf(&ac.summary_buf, &ac.summary_len, val),
        .target_workloads => {
            setFixedBuf(
                &ac.target_workloads_buf,
                &ac.target_workloads_len,
                val,
            );
        },
        .health_topic => {
            // DSX-120: validate health_topic as a safe board topic.
            if (board_store.isValidTopic(val)) {
                setFixedBuf(&ac.health_topic_buf, &ac.health_topic_len, val);
            }
        },
        .report_interval_sec => {
            const iv = std.fmt.parseInt(u64, val, 10) catch 300;
            ac.report_interval_sec = if (iv == 0) 300 else iv;
        },
        .health_port => {
            ac.health_port = std.fmt.parseInt(u16, val, 10) catch 0;
        },
        .health_expect => {
            setFixedBuf(&ac.health_expect_buf, &ac.health_expect_len, val);
        },
    }
}

fn isValidSha384Hex(hex: []const u8) bool {
    if (hex.len != SHA384_HEX_LEN) return false;
    for (hex) |c| {
        const is_hex = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!is_hex) return false;
    }
    return true;
}

pub fn isSafeBundleRelPath(rel: []const u8) bool {
    if (rel.len == 0 or rel.len > 128 or rel[0] == '/') return false;
    if (std.mem.indexOf(u8, rel, "..") != null) return false;
    var it = std.mem.splitScalar(u8, rel, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or seg[0] == '.') {
            return false;
        }
        for (seg) |c| {
            const ok = std.ascii.isAlphanumeric(c) or
                c == '.' or c == '_' or c == '-';
            if (!ok) return false;
        }
    }
    return true;
}

pub fn applyBundleEntry(
    entries: *[MAX_BUNDLE_FILES]BundleDigestEntry,
    count: *usize,
    raw_key: []const u8,
    raw_val: []const u8,
) !void {
    const rel = unquote(raw_key);
    const hex = unquote(raw_val);
    if (!isSafeBundleRelPath(rel)) return error.InvalidBundlePath;
    if (!isValidSha384Hex(hex)) return error.InvalidBundleDigest;
    for (entries[0..count.*]) |*e| {
        if (std.mem.eql(u8, e.path(), rel)) {
            return error.DuplicateBundleEntry;
        }
    }
    if (count.* >= MAX_BUNDLE_FILES) return error.TooManyBundleEntries;
    var item = &entries[count.*];
    item.* = .{};
    setFixedBuf(&item.path_buf, &item.path_len, rel);
    @memcpy(&item.sha384_hex, hex);
    count.* += 1;
}

pub const ContractAudit = struct {
    fulfilled: bool = true,
    reason_code_buf: [64]u8 = @splat(0),
    reason_code_len: usize = 0,
    details_buf: [512]u8 = @splat(0),
    details_len: usize = 0,

    pub fn reasonCode(self: *const ContractAudit) []const u8 {
        if (self.reason_code_len == 0) return "ok";
        return self.reason_code_buf[0..self.reason_code_len];
    }

    pub fn details(self: *const ContractAudit) []const u8 {
        return self.details_buf[0..self.details_len];
    }
};

fn setBreach(
    audit: *ContractAudit,
    code: []const u8,
    comptime fmt: []const u8,
    args: anytype,
) ContractAudit {
    audit.fulfilled = false;
    setFixedBuf(&audit.reason_code_buf, &audit.reason_code_len, code);
    const msg = std.fmt.bufPrint(&audit.details_buf, fmt, args) catch
        code;
    audit.details_len = msg.len;
    return audit.*;
}

pub const EvalInputs = struct {
    provider_configured: bool,
    remaining_tokens: u64,
    remaining_cost_micros: u64,
    images_dir: []const u8 = sysconfig.DEFAULT_IMAGES_DIR,
    resolv_conf_path: []const u8 = sysconfig.RESOLV_CONF_PATH,
    apk_installed_path: []const u8 = "/lib/apk/db/installed",
};

fn isPackageProvisioned(pkg: []const u8, installed_path: []const u8) bool {
    if (common.readBinaryFile(installed_path, 512 * 1024)) |db| {
        defer common.unmapBinaryFile(db);
        var needle_buf: [96]u8 = undefined;
        if (std.fmt.bufPrint(&needle_buf, "\nP:{s}\n", .{pkg})) |ndl| {
            if (std.mem.indexOf(u8, db, ndl) != null) return true;
        } else |_| {}
    } else |_| {}
    return false;
}

pub fn evaluateContractWithInputs(
    pc: *const PrincipalContract,
    inp: EvalInputs,
) ContractAudit {
    var out = ContractAudit{};
    setFixedBuf(&out.reason_code_buf, &out.reason_code_len, "ok");
    setFixedBuf(
        &out.details_buf,
        &out.details_len,
        "All Principal contract provisions satisfied.",
    );
    if (!pc.hasClauses()) return out;

    if (pc.llm_provider_configured and !inp.provider_configured) {
        return setBreach(
            &out,
            "llm_provider_unconfigured",
            "Missing upstream LLM credentials for Root VM " ++
                "(expected configured openrouter/opencode/local provider)",
            .{},
        );
    }
    if (pc.min_daily_tokens > 0 and
        inp.remaining_tokens < pc.min_daily_tokens)
    {
        return setBreach(
            &out,
            "daily_tokens_insufficient",
            "Remaining daily tokens ({d}) below contracted minimum ({d})",
            .{ inp.remaining_tokens, pc.min_daily_tokens },
        );
    }
    if (pc.min_daily_budget_usd_micros > 0 and
        inp.remaining_cost_micros < pc.min_daily_budget_usd_micros)
    {
        return setBreach(
            &out,
            "daily_budget_insufficient",
            "Remaining daily USD micros ({d}) below contracted minimum ({d})",
            .{ inp.remaining_cost_micros, pc.min_daily_budget_usd_micros },
        );
    }
    if (pc.required_images_len > 0) {
        var it = std.mem.splitScalar(u8, pc.requiredImages(), ',');
        while (it.next()) |raw_img| {
            const img = common.trimWhitespace(raw_img);
            if (img.len == 0 or std.mem.eql(u8, img, "none")) continue;
            if (!isSafeBundleRelPath(img) or
                std.mem.indexOfScalar(u8, img, '/') != null)
            {
                return setBreach(
                    &out,
                    "required_image_missing",
                    "Invalid contracted image name: {s}",
                    .{img},
                );
            }
            var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
            const pz = std.mem.printSentinel(
                &pbuf,
                "{s}/{s}",
                .{ inp.images_dir, img },
                0,
            ) catch return setBreach(
                &out,
                "required_image_missing",
                "Contracted guest image path too long: {s}",
                .{img},
            );
            if (!common.fileExistsPath(pz.ptr)) {
                return setBreach(
                    &out,
                    "required_image_missing",
                    "Contracted guest image missing: {s}/{s}",
                    .{ inp.images_dir, img },
                );
            }
        }
    }
    if (pc.required_packages_len > 0) {
        var pk_it = std.mem.splitScalar(u8, pc.requiredPackages(), ',');
        while (pk_it.next()) |raw_pkg| {
            const pkg = common.trimWhitespace(raw_pkg);
            if (pkg.len == 0 or std.mem.eql(u8, pkg, "none")) continue;
            if (!isPackageProvisioned(pkg, inp.apk_installed_path)) {
                return setBreach(
                    &out,
                    "required_package_missing",
                    "Contracted package missing from rootfs: {s}",
                    .{pkg},
                );
            }
        }
    }
    if (pc.wan_uplink_required) {
        var rbuf: [common.MAX_PATH_LEN]u8 = undefined;
        const rz = common.toPathZ(inp.resolv_conf_path, &rbuf) orelse
            return setBreach(
                &out,
                "wan_uplink_missing",
                "Invalid WAN resolver/uplink path",
                .{},
            );
        if (!common.fileExistsPath(rz.ptr)) {
            return setBreach(
                &out,
                "wan_uplink_missing",
                "WAN resolver/uplink file unavailable: {s}",
                .{inp.resolv_conf_path},
            );
        }
    }
    return out;
}

pub fn evaluatePrincipalContract(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    parsed: *const charter_mod.ParsedCharter,
) ContractAudit {
    var cfg = cfg_mod.loadAgentConfig(allocator, false);
    defer cfg.deinit();
    const qv = ledger.queryLocalQuotaHttp(allocator, cfg.proxy_port) orelse
        (ledger.queryQuotaView(
            allocator,
            client,
            &cfg,
            false,
            common.CID_SELF,
            null,
        ) catch ledger.QuotaView{});
    const prov_ok = (cfg.resolved_provider != .policy) or
        (qv.provider != .policy);
    return evaluateContractWithInputs(&parsed.principal_contract, .{
        .provider_configured = prov_ok,
        .remaining_tokens = qv.remaining_tokens,
        .remaining_cost_micros = qv.remaining_cost_micros,
    });
}

test "charter/contract: principal audit detects missing LLM key and budget" {
    std.testing.refAllDecls(@This());
    _ = board;
    const t = std.testing;
    var pc = PrincipalContract{
        .llm_provider_configured = true,
        .min_daily_tokens = 10_000,
        .min_daily_budget_usd_micros = 500_000,
    };
    const miss_llm = evaluateContractWithInputs(&pc, .{
        .provider_configured = false,
        .remaining_tokens = 50_000,
        .remaining_cost_micros = 1_000_000,
    });
    try t.expect(!miss_llm.fulfilled);
    try t.expectEqualStrings(
        "llm_provider_unconfigured",
        miss_llm.reasonCode(),
    );

    const low_tok = evaluateContractWithInputs(&pc, .{
        .provider_configured = true,
        .remaining_tokens = 100,
        .remaining_cost_micros = 1_000_000,
    });
    try t.expect(!low_tok.fulfilled);
    try t.expectEqualStrings("daily_tokens_insufficient", low_tok.reasonCode());

    const ok = evaluateContractWithInputs(&pc, .{
        .provider_configured = true,
        .remaining_tokens = 50_000,
        .remaining_cost_micros = 1_000_000,
    });
    try t.expect(ok.fulfilled);
    try t.expectEqualStrings("ok", ok.reasonCode());

    // DSX-120: invalid health_topic with quotes/injection is rejected.
    var ac = AgentDeliveryContract{};
    applyAgentKey(&ac, "health_topic", "bad\"topic\\x");
    try t.expectEqualStrings("ops", ac.healthTopic());
    applyAgentKey(&ac, "health_topic", "mesh.health");
    try t.expectEqualStrings("mesh.health", ac.healthTopic());

    // applyBundleEntry returns explicit errors on malformed/duplicate entries.
    var ents: [MAX_BUNDLE_FILES]BundleDigestEntry = @splat(.{});
    var cnt: usize = 0;
    const valid_hex: [SHA384_HEX_LEN]u8 = @splat('a');
    try t.expectError(
        error.InvalidBundlePath,
        applyBundleEntry(&ents, &cnt, "\"../evil\"", &valid_hex),
    );
    try t.expectError(
        error.InvalidBundleDigest,
        applyBundleEntry(&ents, &cnt, "\"RULES.md\"", "\"nothex\""),
    );
    try applyBundleEntry(&ents, &cnt, "\"RULES.md\"", &valid_hex);
    try t.expectError(
        error.DuplicateBundleEntry,
        applyBundleEntry(&ents, &cnt, "\"RULES.md\"", &valid_hex),
    );
}
