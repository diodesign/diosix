// Diosix Hypervisor Guest Management CLI — `dsx run` Option Parser.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net = @import("../net.zig");
const ssh = @import("../ssh.zig");
const manifest = @import("../manifest.zig");
const owned = @import("owned.zig");
const passthrough = @import("passthrough.zig");

pub const RunOption = enum {
    @"--name",
    @"-n",
    @"--domain",
    @"--manifest",
    @"-m",
    @"--vcpus",
    @"--ram",
    @"--pcpu",
    @"--pcpu-quota",
    @"--ram-quota",
    @"--disk",
    @"-d",
    @"--cdrom",
    @"--iso",
    @"--media",
    @"--initrd",
    @"--initramfs",
    @"--cmdline",
    @"--append",
    @"--bootargs",
    @"--ip",
    @"--trusted",
    @"--untrusted",
    @"--steward",
    @"--standby-root",
    @"--confidential",
    @"--dtb",
    @"--arch",
    @"-a",
    @"--net",
    @"--net-via",
    @"--init-from",
    @"--packages",
    @"--leaf",
    @"--max-children",
    @"--max-depth",
    @"--delegate-stake",
    @"--no-stake",
    @"--tokens",
    @"--budget-usd",
    @"--max-thinking",
    @"--agent-mode",
    @"--dma-trusted",
    @"--mmio",
    @"--irq",
    @"--keep-fdt",
    @"--user",
};

pub const ParsedRunOptions = struct {
    elf_path: ?[]const u8 = null,
    vm_name: ?[]const u8 = null,
    domain_name: ?[]const u8 = null,
    manifest_path: ?[]const u8 = null,
    vcpus: usize = 1,
    ram_str: []const u8 = "256 MB",
    pcpu_pct: usize = 0,
    ram_quota_str: ?[]const u8 = null,
    disk_str: ?[]const u8 = null,
    cdrom_str: ?[]const u8 = null,
    initrd_str: ?[]const u8 = null,
    cmdline_str: ?[]const u8 = null,
    ip_str: []const u8 = "",
    trusted: bool = false,
    is_steward: bool = false,
    is_standby_root: bool = false,
    is_confidential: bool = false,
    arch_str: []const u8 = "riscv64",
    dtb_path: ?[]const u8 = null,
    net_mode: ?net.NetMode = null,
    net_via_str: ?[]const u8 = null,
    init_from_snap: ?[]const u8 = null,
    packages_str: ?[]const u8 = null,
    is_leaf: bool = false,
    max_children: ?usize = null,
    max_depth: ?usize = null,
    delegate_stake: bool = false,
    tokens_str: ?[]const u8 = null,
    budget_usd_str: ?[]const u8 = null,
    max_thinking_str: ?[]const u8 = null,
    agent_mode_str: ?[]const u8 = null,
    dma_trusted: bool = false,
    mmios: [passthrough.MAX_PASSTHROUGH_RANGES]passthrough.MmioRangeSpec =
        undefined,
    mmio_count: usize = 0,
    irqs: [passthrough.MAX_PASSTHROUGH_IRQS]passthrough.IrqSpec = undefined,
    irq_count: usize = 0,
    keep_fdt_prefixes: [passthrough.MAX_KEEP_FDT_PREFIXES][]const u8 =
        undefined,
    keep_fdt_count: usize = 0,
};

pub fn isValidGuestIpv4(ip: []const u8) bool {
    if (ip.len == 0 or ip[0] == '-') return false;
    if (ssh.parseIpv4(ip) == null) return false;
    if (std.mem.eql(u8, ip, "0.0.0.0") or
        std.mem.eql(u8, ip, "255.255.255.255"))
    {
        return false;
    }
    return true;
}

fn takeOpt(
    args: []const [*:0]const u8,
    idx: *usize,
    flag: []const u8,
) ?[]const u8 {
    if (idx.* + 1 >= args.len) {
        common.printFmt("Error: Option '{s}' requires a value.\n", .{flag});
        return null;
    }
    idx.* += 1;
    return std.mem.span(args[idx.*]);
}

pub fn parseRunArgs(
    args: []const [*:0]const u8,
    default_vcpus: usize,
    default_ram: []const u8,
    default_arch: []const u8,
    exe_name: []const u8,
) ?ParsedRunOptions {
    var opts = ParsedRunOptions{
        .vcpus = default_vcpus,
        .ram_str = default_ram,
        .arch_str = default_arch,
    };

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(RunOption, span)) |opt| {
            switch (opt) {
                .@"--name", .@"-n" => {
                    const vn = takeOpt(args, &i, "--name") orelse return null;
                    if (!common.isValidVmIdentifier(vn)) {
                        common.printFmt(
                            "Error: Invalid VM name '{s}'.\n",
                            .{vn},
                        );
                        return null;
                    }
                    opts.vm_name = vn;
                },
                .@"--domain" => {
                    const dn = takeOpt(args, &i, "--domain") orelse
                        return null;
                    if (!common.isValidVmIdentifier(dn)) {
                        common.printFmt(
                            "Error: Invalid domain name '{s}'.\n",
                            .{dn},
                        );
                        return null;
                    }
                    opts.domain_name = dn;
                },
                .@"--manifest", .@"-m" => {
                    opts.manifest_path = takeOpt(args, &i, "--manifest") orelse
                        return null;
                },
                .@"--vcpus" => {
                    const v_str = takeOpt(args, &i, "--vcpus") orelse
                        return null;
                    opts.vcpus = std.fmt.parseInt(usize, v_str, 10) catch {
                        common.printStr("Error: Invalid '--vcpus' value.\n");
                        return null;
                    };
                    if (opts.vcpus == 0 or opts.vcpus > api.MAX_GUEST_VCPUS) {
                        common.printStr(
                            "Error: '--vcpus' must be between 1 and 4096.\n",
                        );
                        return null;
                    }
                },
                .@"--ram" => {
                    opts.ram_str = takeOpt(args, &i, "--ram") orelse
                        return null;
                },
                .@"--pcpu", .@"--pcpu-quota" => {
                    const p_str = takeOpt(args, &i, "--pcpu") orelse
                        return null;
                    const trimmed = std.mem.trimEnd(u8, p_str, "%");
                    opts.pcpu_pct = std.fmt.parseInt(usize, trimmed, 10) catch {
                        common.printStr("Error: Invalid '--pcpu' value.\n");
                        return null;
                    };
                    if (opts.pcpu_pct == 0 or
                        opts.pcpu_pct > api.MAX_CHILD_PCPU_QUOTA_PCT)
                    {
                        common.printStr(
                            "Error: '--pcpu' must be between 1 and 90%.\n",
                        );
                        return null;
                    }
                },
                .@"--ram-quota" => {
                    opts.ram_quota_str = takeOpt(args, &i, "--ram-quota") orelse
                        return null;
                },
                .@"--disk", .@"-d" => {
                    opts.disk_str = takeOpt(args, &i, "--disk") orelse
                        return null;
                },
                .@"--cdrom", .@"--iso", .@"--media" => {
                    opts.cdrom_str = takeOpt(args, &i, "--cdrom") orelse
                        return null;
                },
                .@"--initrd", .@"--initramfs" => {
                    opts.initrd_str = takeOpt(args, &i, "--initrd") orelse
                        return null;
                },
                .@"--cmdline", .@"--append", .@"--bootargs" => {
                    opts.cmdline_str = takeOpt(args, &i, "--cmdline") orelse
                        return null;
                },
                .@"--ip" => {
                    const ip = takeOpt(args, &i, "--ip") orelse return null;
                    if (!isValidGuestIpv4(ip)) {
                        common.printFmt(
                            "Error: Invalid '--ip' address '{s}'.\n",
                            .{ip},
                        );
                        return null;
                    }
                    opts.ip_str = ip;
                },
                .@"--trusted" => opts.trusted = true,
                .@"--untrusted" => opts.trusted = false,
                .@"--steward" => opts.is_steward = true,
                .@"--standby-root" => opts.is_standby_root = true,
                .@"--confidential" => opts.is_confidential = true,
                .@"--dtb" => {
                    opts.dtb_path = takeOpt(args, &i, "--dtb") orelse
                        return null;
                },
                .@"--arch", .@"-a" => {
                    const arch = takeOpt(args, &i, "--arch") orelse return null;
                    if (!common.isArch(arch)) {
                        common.printFmt(
                            "Error: Invalid '--arch' value '{s}'.\n",
                            .{arch},
                        );
                        return null;
                    }
                    opts.arch_str = arch;
                },
                .@"--net" => {
                    const m_str = takeOpt(args, &i, "--net") orelse return null;
                    opts.net_mode = net.parseNetMode(m_str) orelse {
                        common.printFmt(
                            "Error: Invalid '--net' mode '{s}'.\n",
                            .{m_str},
                        );
                        return null;
                    };
                },
                .@"--net-via" => {
                    opts.net_via_str = takeOpt(args, &i, "--net-via") orelse
                        return null;
                },
                .@"--init-from" => {
                    const sid = takeOpt(args, &i, "--init-from") orelse
                        return null;
                    if (!common.isSafeIdentifier(sid)) {
                        common.printStr("Error: Invalid '--init-from' ID.\n");
                        return null;
                    }
                    opts.init_from_snap = sid;
                },
                .@"--packages" => {
                    opts.packages_str = takeOpt(args, &i, "--packages") orelse
                        return null;
                },
                .@"--leaf" => {
                    opts.is_leaf = true;
                    opts.max_children = 0;
                },
                .@"--max-children" => {
                    const v = takeOpt(args, &i, "--max-children") orelse
                        return null;
                    const n = std.fmt.parseInt(usize, v, 10) catch {
                        common.printStr("Error: Invalid '--max-children'.\n");
                        return null;
                    };
                    opts.max_children = n;
                    if (n == 0) opts.is_leaf = true;
                },
                .@"--max-depth" => {
                    const v = takeOpt(args, &i, "--max-depth") orelse
                        return null;
                    opts.max_depth = std.fmt.parseInt(usize, v, 10) catch {
                        common.printStr("Error: Invalid '--max-depth'.\n");
                        return null;
                    };
                },
                .@"--delegate-stake" => opts.delegate_stake = true,
                .@"--no-stake" => opts.delegate_stake = false,
                .@"--tokens" => {
                    opts.tokens_str = takeOpt(args, &i, "--tokens") orelse
                        return null;
                },
                .@"--budget-usd" => {
                    opts.budget_usd_str =
                        takeOpt(args, &i, "--budget-usd") orelse return null;
                },
                .@"--max-thinking" => {
                    opts.max_thinking_str =
                        takeOpt(args, &i, "--max-thinking") orelse return null;
                },
                .@"--agent-mode" => {
                    opts.agent_mode_str =
                        takeOpt(args, &i, "--agent-mode") orelse return null;
                },
                .@"--dma-trusted" => opts.dma_trusted = true,
                .@"--mmio" => {
                    const spec_s = takeOpt(args, &i, "--mmio") orelse
                        return null;
                    if (opts.mmio_count >= opts.mmios.len) {
                        common.printStr("Error: Too many '--mmio' ranges.\n");
                        return null;
                    }
                    opts.mmios[opts.mmio_count] = passthrough.parseMmioSpec(
                        spec_s,
                    ) catch {
                        common.printFmt(
                            "Error: Invalid '--mmio' '{s}' " ++
                                "(<hpa:size[:ro]>).\n",
                            .{spec_s},
                        );
                        return null;
                    };
                    opts.mmio_count += 1;
                },
                .@"--irq" => {
                    const spec_s = takeOpt(args, &i, "--irq") orelse
                        return null;
                    if (opts.irq_count >= opts.irqs.len) {
                        common.printStr("Error: Too many '--irq' bindings.\n");
                        return null;
                    }
                    opts.irqs[opts.irq_count] = passthrough.parseIrqSpec(
                        spec_s,
                    ) catch {
                        common.printFmt(
                            "Error: Invalid '--irq' '{s}' (<phys[:virt]>).\n",
                            .{spec_s},
                        );
                        return null;
                    };
                    opts.irq_count += 1;
                },
                .@"--keep-fdt" => {
                    const pfx = takeOpt(args, &i, "--keep-fdt") orelse
                        return null;
                    if (opts.keep_fdt_count >= opts.keep_fdt_prefixes.len) {
                        common.printStr(
                            "Error: Too many '--keep-fdt' prefixes.\n",
                        );
                        return null;
                    }
                    opts.keep_fdt_prefixes[opts.keep_fdt_count] = pfx;
                    opts.keep_fdt_count += 1;
                },
                .@"--user" => {
                    common.printStr(
                        "Error: Unrecognized option '--user'. " ++
                            "To specify a VM name, use '--name <name>'.\n",
                    );
                    return null;
                },
            }
        } else if (common.isArch(span)) {
            opts.arch_str = span;
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt(
                "Error: Unknown option '{s}'. Use '{s} run' for usage.\n",
                .{ span, exe_name },
            );
            return null;
        } else if (opts.elf_path == null) {
            opts.elf_path = span;
        }
    }
    return opts;
}

pub fn copyDomainBootExtras(
    strings: *owned.OwnedStrings,
    dom: manifest.DomainSpec,
    initrd_str: *?[]const u8,
    cmdline_str: *?[]const u8,
) !void {
    if (initrd_str.* == null and dom.initrd.len > 0) {
        initrd_str.* = try strings.dupe(dom.initrd);
    }
    if (cmdline_str.* == null and dom.cmdline.len > 0) {
        cmdline_str.* = try strings.dupe(dom.cmdline);
    }
}

test "vm/run_opts: parses Phase 3 leaf, stake, and LLM budget flags" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        RunOption.@"--leaf",
        std.meta.stringToEnum(RunOption, "--leaf").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--delegate-stake",
        std.meta.stringToEnum(RunOption, "--delegate-stake").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--budget-usd",
        std.meta.stringToEnum(RunOption, "--budget-usd").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--dma-trusted",
        std.meta.stringToEnum(RunOption, "--dma-trusted").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--mmio",
        std.meta.stringToEnum(RunOption, "--mmio").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--irq",
        std.meta.stringToEnum(RunOption, "--irq").?,
    );
    try std.testing.expectEqual(
        RunOption.@"--keep-fdt",
        std.meta.stringToEnum(RunOption, "--keep-fdt").?,
    );
    try std.testing.expect(isValidGuestIpv4("10.0.3.10"));
    try std.testing.expect(!isValidGuestIpv4("10.0.3.10/24"));
    try std.testing.expect(!isValidGuestIpv4("0.0.0.0"));
    try std.testing.expect(!isValidGuestIpv4("255.255.255.255"));
    try std.testing.expect(!isValidGuestIpv4("-evil"));
    try std.testing.expect(
        parseRunArgs(
            &.{ "diosix-node", "--arch", "mips" },
            1,
            "256 MB",
            "riscv64",
            "dsx",
        ) == null,
    );
}
