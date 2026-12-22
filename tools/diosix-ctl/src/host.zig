// Diosix Hypervisor Guest Management CLI — Host & Bare-Metal Installer.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const installer = @import("installer.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const host_info = @import("host/info.zig");
const host_pqc = @import("host/pqc.zig");

pub const MAX_VERSION_STR_LEN = host_info.MAX_VERSION_STR_LEN;
pub const formatVersionChannel = host_info.formatVersionChannel;
pub const extractBuildBranch = host_info.extractBuildBranch;
pub const allocHostInfo = host_info.allocHostInfo;

const CID_SELF = common.CID_SELF;
const printStr = common.printStr;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const fileExistsPath = common.fileExistsPath;
const detectSeatProfile = common.detectSeatProfile;
const loadRuntimeSystemConfig = common.loadRuntimeSystemConfig;

const HostSubcommand = enum {
    info,
    pqc,
    install,
    reboot,
    poweroff,
    shutdown,
};

const HostInstallOption = enum {
    @"--mode",
    @"-m",
    @"--disk",
    @"--target",
    @"-d",
    @"--config",
    @"-c",
    @"--hostname",
    @"--edition",
    @"--personal-image",
    @"--llm-key-file",
    @"--dma-trusted",
    @"--auto-start",
    @"--stewards",
    @"--standby-root",
    @"--dry-run",
    @"--json",
    @"-j",
    @"--help",
    @"-h",
};

pub fn cmdHost(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const exe_name = common.getExeName();
    if (args.len == 0) {
        common.printFmt(
            "Usage: {s} host <info|pqc|install|reboot|poweroff|shutdown> " ++
                "[--json]\n",
            .{exe_name},
        );
        return;
    }
    const subcmd = std.mem.span(args[0]);
    const cmd = std.meta.stringToEnum(HostSubcommand, subcmd) orelse {
        common.printFmt(
            "Error: Unknown host subcommand '{s}'. " ++
                "Use '{s} host <info|pqc|install|reboot|poweroff>'.\n",
            .{ subcmd, exe_name },
        );
        return common.failExit();
    };
    if (cmd == .install) {
        try cmdHostInstall(client, args[1..]);
        return;
    }
    var json_mode = false;
    for (args[1..]) |arg| {
        const span = std.mem.span(arg);
        if (common.isJsonFlag(span)) {
            json_mode = true;
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        }
    }
    switch (cmd) {
        .info => try cmdHostInfo(client, json_mode),
        .pqc => try host_pqc.cmdHostPqc(client, json_mode),
        .install => unreachable,
        .reboot => try cmdReboot(client),
        .poweroff, .shutdown => try cmdPoweroff(client),
    }
}

fn requireTopLevelHostVm(client: *api.DiosixClient, op: []const u8) bool {
    if (client.getInfo(1)) |info| {
        if (info.has_parent != 0) {
            common.printFmt(
                "Error: Command '{s}' is only available on a top-level " ++
                    "host VM (use 'dsx stop self').\n",
                .{op},
            );
            return false;
        }
        return true;
    } else |err| {
        printApiError("Query VM info", err);
        return false;
    }
}

pub fn cmdPoweroff(client: *api.DiosixClient) !void {
    if (!requireTopLevelHostVm(client, "poweroff")) return common.failExit();
    printStr("Powering off host...\n");
    client.terminate(CID_SELF, 0) catch |err| {
        printApiError("Poweroff", err);
        return common.failExit();
    };
}

pub fn cmdReboot(client: *api.DiosixClient) !void {
    if (!requireTopLevelHostVm(client, "reboot")) return common.failExit();
    client.terminate(CID_SELF, 1) catch |err| {
        printApiError("Reboot", err);
        return common.failExit();
    };
}

/// Largest installer configuration file read by `host install`.
const MAX_INSTALL_CONFIG_BYTES: usize = 64 * 1024;

pub fn cmdHostInfo(client: *api.DiosixClient, json_mode: bool) !void {
    const info = client.getHypervisorInfo() catch |err| {
        printApiError("Query host hypervisor info", err);
        return common.failExit();
    };

    const allocator = std.heap.page_allocator;
    const out = try allocHostInfo(allocator, info, json_mode);
    defer allocator.free(out);
    printStr(out);
}

/// Validates host installation target disk and config paths uniformly across
/// CLI flags and `--config` TOML files (DSX-121): rejects `/tmp/` targets and
/// `..` / control-char traversal in `personal_image` and `llm_key_file`.
pub fn validateHostInstallPlan(plan: *const installer.InstallPlan) !void {
    if (!installer.isValidBlockDevicePath(plan.target_disk) or
        std.mem.startsWith(u8, plan.target_disk, sysconfig.TMP_SLASH_PREFIX))
    {
        return error.InvalidTargetDisk;
    }
    if (!installer.isValidHostname(plan.hostname)) return error.InvalidHostname;
    if (!installer.isValidEdition(plan.edition)) return error.InvalidEdition;
    if (plan.personal_image.len > 0) {
        if (!common.isSafeTomlBasicStr(plan.personal_image) or
            std.mem.indexOf(u8, plan.personal_image, "..") != null or
            std.mem.indexOfAny(u8, plan.personal_image, "\r\n") != null)
        {
            return error.InvalidPersonalImage;
        }
    }
    if (plan.llm_key_file.len > 0) {
        if (!common.isSafeTomlBasicStr(plan.llm_key_file) or
            std.mem.indexOf(u8, plan.llm_key_file, "..") != null or
            std.mem.indexOfAny(u8, plan.llm_key_file, "\r\n") != null)
        {
            return error.InvalidLlmKeyFile;
        }
    }
}

pub fn cmdHostInstall(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const allocator = std.heap.page_allocator;
    var mode_opt: installer.InstallMode = .basic;
    var disk_opt: ?[]const u8 = null;
    var config_opt: ?[]const u8 = null;
    var hostname_opt: ?[]const u8 = null;
    var edition_opt: ?[]const u8 = null;
    var personal_img_opt: ?[]const u8 = null;
    var llm_key_file_opt: ?[]const u8 = null;
    var personal_dma_trusted = false;
    var personal_auto_start = false;
    var enable_stewards = false;
    var standby_root = false;
    var dry_run = false;
    var json_mode = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(HostInstallOption, span)) |opt| {
            switch (opt) {
                .@"--mode", .@"-m" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--mode' requires " ++
                                "'basic' or 'expert'.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const m_str = std.mem.span(args[i]);
                    mode_opt = installer.InstallMode.fromStr(m_str) orelse {
                        printStr(
                            "Error: Invalid installer mode. " ++
                                "Use '--mode basic' or '--mode expert'.\n",
                        );
                        return common.failExit();
                    };
                },
                .@"--disk", .@"--target", .@"-d" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--disk' requires a block " ++
                                "device path (e.g. /dev/nvme0n1).\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    disk_opt = std.mem.span(args[i]);
                },
                .@"--config", .@"-c" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--config' requires a path " ++
                                "to diosix-install.toml.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    config_opt = std.mem.span(args[i]);
                    mode_opt = .expert;
                },
                .@"--hostname" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--hostname' requires " ++
                                "a hostname string.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    hostname_opt = std.mem.span(args[i]);
                },
                .@"--edition" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--edition' requires " ++
                                "'core', 'swarm', or 'personal'.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const ed = std.mem.span(args[i]);
                    if (!installer.isValidEdition(ed)) {
                        printStr(
                            "Error: '--edition' must be core|swarm|personal.\n",
                        );
                        return common.failExit();
                    }
                    edition_opt = ed;
                },
                .@"--personal-image" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--personal-image' requires " ++
                                "an image path.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    personal_img_opt = std.mem.span(args[i]);
                },
                .@"--llm-key-file" => {
                    if (i + 1 >= args.len) {
                        printStr(
                            "Error: Option '--llm-key-file' requires " ++
                                "a credential file path.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    llm_key_file_opt = std.mem.span(args[i]);
                },
                .@"--dma-trusted" => personal_dma_trusted = true,
                .@"--auto-start" => personal_auto_start = true,
                .@"--stewards" => enable_stewards = true,
                .@"--standby-root" => standby_root = true,
                .@"--dry-run" => dry_run = true,
                .@"--json", .@"-j" => json_mode = true,
                .@"--help", .@"-h" => {
                    common.printFmt(
                        \\Usage: {s} host install [--mode basic|expert]
                        \\  [--disk <dev>] [--config <diosix-install.toml>]
                        \\  [--hostname <name>]
                        \\  [--edition core|swarm|personal]
                        \\  [--personal-image <path>] [--llm-key-file <path>]
                        \\  [--dma-trusted] [--auto-start] [--stewards]
                        \\  [--standby-root] [--dry-run] [--json]
                        \\
                    , .{exe_name});
                    return;
                },
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        }
    }

    // GAP-049: restrict host install to top-level VM (has_parent == 0).
    if (!requireTopLevelHostVm(client, "host install")) {
        return common.failExit();
    }

    const sys_cfg = loadRuntimeSystemConfig();
    var cfg_mapped: ?[]u8 = null;
    defer if (cfg_mapped) |m| unmapBinaryFile(m);
    var loaded_config_file = false;
    const detected_seat = detectSeatProfile();
    var plan = installer.InstallPlan{
        .mode = mode_opt,
        .seat_profile = detected_seat,
        .enable_stewards = enable_stewards,
        .standby_root_vm = standby_root,
        .dry_run = dry_run,
    };

    if (config_opt) |cfg_path| {
        if (readBinaryFile(cfg_path, MAX_INSTALL_CONFIG_BYTES)) |cbytes| {
            cfg_mapped = cbytes;
            plan = installer.parseInstallConfigTomlWithSeat(
                cbytes,
                detected_seat,
            );
            plan.mode = mode_opt;
            if (enable_stewards) plan.enable_stewards = true;
            if (standby_root) plan.standby_root_vm = true;
            plan.dry_run = dry_run;
            loaded_config_file = true;
        } else |_| {
            printStr("Error: Could not read installer configuration file.\n");
            common.failExit();
            return;
        }
    } else if (mode_opt == .expert) {
        if (readBinaryFile(
            sys_cfg.installConfigPath(),
            MAX_INSTALL_CONFIG_BYTES,
        )) |def_bytes| {
            cfg_mapped = def_bytes;
            plan = installer.parseInstallConfigTomlWithSeat(
                def_bytes,
                detected_seat,
            );
            plan.mode = mode_opt;
            if (enable_stewards) plan.enable_stewards = true;
            if (standby_root) plan.standby_root_vm = true;
            plan.dry_run = dry_run;
            loaded_config_file = true;
        } else |_| {}
    }

    if (disk_opt) |d| {
        plan.target_disk = d;
    } else if (!loaded_config_file or
        std.mem.eql(u8, plan.target_disk, sysconfig.DEFAULT_TARGET_DISK))
    {
        for (sysconfig.CANDIDATE_HOST_DISKS) |cand| {
            var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(cand, &z_buf)) |cz| {
                if (fileExistsPath(cz.ptr)) {
                    plan.target_disk = cand;
                    break;
                }
            }
        }
    }

    if (hostname_opt) |hn| plan.hostname = hn;
    if (edition_opt) |ed| plan.edition = ed;
    if (personal_img_opt) |img| plan.personal_image = img;
    if (llm_key_file_opt) |kf| plan.llm_key_file = kf;
    if (personal_dma_trusted) plan.personal_dma_trusted = true;
    if (personal_auto_start) plan.personal_auto_start = true;

    validateHostInstallPlan(&plan) catch |err| {
        switch (err) {
            error.InvalidTargetDisk => printStr(
                "Error: Invalid target disk path (must be /dev/<disk> or " ++
                    "/var/lib/diosix/<img>; /tmp/ is forbidden).\n",
            ),
            error.InvalidHostname => printStr(
                "Error: Invalid hostname (must be 1..64 RFC-1123 chars).\n",
            ),
            error.InvalidEdition => printStr(
                "Error: Invalid edition (must be core|swarm|personal).\n",
            ),
            error.InvalidPersonalImage => printStr(
                "Error: Invalid 'personal_image' path.\n",
            ),
            error.InvalidLlmKeyFile => printStr(
                "Error: Invalid 'llm_key_file' path.\n",
            ),
        }
        common.failExit();
        return;
    };

    if (!plan.dry_run) {
        const rec_toml = try installer.allocInstallReceiptToml(allocator, plan);
        defer allocator.free(rec_toml);
        installer.applyInstallPlan(allocator, plan, rec_toml) catch |err| {
            printApiError("Apply host installation plan", err);
            common.failExit();
            return;
        };
    }

    const out = try installer.allocInstallPlanOutput(
        allocator,
        plan,
        json_mode,
    );
    defer allocator.free(out);
    if (out.len > 0) printStr(out);
}

test "host: submodules and DSX-121 install plan validation" {
    std.testing.refAllDecls(@This());
    _ = host_info;
    _ = host_pqc;
    const t = std.testing;
    var ok_plan = installer.InstallPlan{
        .target_disk = "/dev/nvme0n1",
        .personal_image = "/var/lib/diosix/images/desktop.img",
    };
    try validateHostInstallPlan(&ok_plan);
    var tmp_plan = ok_plan;
    tmp_plan.target_disk = "/tmp/fake.img";
    try t.expectError(
        error.InvalidTargetDisk,
        validateHostInstallPlan(&tmp_plan),
    );
    var trav_plan = ok_plan;
    trav_plan.personal_image = "/var/lib/diosix/images/../../etc/shadow";
    try t.expectError(
        error.InvalidPersonalImage,
        validateHostInstallPlan(&trav_plan),
    );
    // GAP-049: requireTopLevelHostVm fails closed without /dev/diosix.
    var cli = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(!requireTopLevelHostVm(&cli, "host install"));
}
