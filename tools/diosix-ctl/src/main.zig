// Diosix Hypervisor Guest Management CLI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
pub const api = @import("api.zig");
pub const manifest = @import("manifest.zig");
pub const catalog = @import("catalog.zig");
pub const passkey = @import("passkey.zig");
pub const installer = @import("installer.zig");
pub const charter = @import("charter.zig");
pub const sysconfig = @import("sysconfig.zig");
pub const registry = @import("registry.zig");
pub const common = @import("common.zig");
pub const loader = @import("loader.zig");
pub const ssh = @import("ssh.zig");
pub const storage = @import("storage.zig");
pub const vm = @import("vm.zig");
pub const net = @import("net.zig");
pub const host = @import("host.zig");
pub const governance = @import("governance.zig");
pub const pkg = @import("pkg.zig");
pub const board = @import("board.zig");
pub const agent = @import("agent.zig");
pub const swarm = @import("swarm.zig");
pub const personal = @import("personal.zig");
pub const tripwire = @import("tripwire.zig");
pub const dns = @import("dns.zig");
pub const vm_clone = @import("vm/clone.zig");
const main_tests = @import("tests/main.zig");

pub const CID_PARENT = common.CID_PARENT;
pub const CID_SELF = common.CID_SELF;
pub const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
pub const MAX_POSITIONAL_ARGS = common.MAX_POSITIONAL_ARGS;
pub const MAX_IPC_BUF_LEN = common.MAX_IPC_BUF_LEN;
pub const MAX_PATH_LEN = common.MAX_PATH_LEN;
pub const MAX_ELF_FILE_SIZE = common.MAX_ELF_FILE_SIZE;
pub const MAX_DTB_FILE_SIZE = common.MAX_DTB_FILE_SIZE;
pub const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
pub const PAGE_SIZE_KB = common.PAGE_SIZE_KB;
pub const KB_PER_MB = common.KB_PER_MB;

pub const formatVersionChannel = host.formatVersionChannel;
pub const sanitizeJsonStr = common.sanitizeJsonStr;
pub const parseIpv4 = common.parseIpv4;

const printStr = common.printStr;
const printFmt = common.printFmt;
const parseCid = common.parseCid;
const getExeName = common.getExeName;

pub const Command = enum {
    host,
    info,
    run,
    create,
    @"install-guest",
    list,
    ps,
    ls,
    ssh,
    login,
    ctrl,
    console,
    exec,
    stop,
    kill,
    terminate,
    restart,
    disk,
    storage,
    image,
    iso,
    snapshot,
    manifest,
    net,
    network,
    auth,
    passkey,
    charter,
    steward,
    resolve,
    pkg,
    package,
    apk,
    board,
    agent,
    swarm,
    personal,
    tripwire,
    watchdog,
    @"diosix-watchdog",
    dns,
    quota,
    @"reseed-entropy",
    @"drop-trust",
    poweroff,
    shutdown,
    reboot,
    help,
    @"--help",
    @"-h",
};

const ResolveOption = enum {
    @"--manifest",
    @"-m",
};

fn resolveQuotaTargetCid(span: []const u8) ?usize {
    if (std.meta.stringToEnum(common.TargetAlias, span)) |al| {
        return switch (al) {
            .parent, .@"0" => {
                printStr(
                    "Error: Cannot query or set quotas on parent VM (CID 0).\n",
                );
                return null;
            },
            .self, .root, .current => CID_SELF,
        };
    }
    if (parseCid(span)) |cid| {
        if (cid == CID_PARENT) {
            printStr(
                "Error: Cannot query or set quotas on parent VM (CID 0).\n",
            );
            return null;
        }
        return cid;
    } else |_| {}
    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        var iter = common.GuestRegistryIter.init(raw);
        while (iter.next()) |e| {
            if (common.matchTarget(span, 0, e.cid, e.name)) return e.cid;
        }
    } else |_| {}
    printFmt("Error: Unknown or invalid target VM '{s}'.\n", .{span});
    return null;
}

pub fn main(init: std.process.Init.Minimal) !void {
    const linux = std.os.linux;
    const sigpipe_ign: linux.Sigaction = .{
        .handler = .{ .handler = linux.SIG.IGN },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.PIPE, &sigpipe_ign, null);

    const argv = init.args.vector;
    if (argv.len > 0) {
        common.setExeName(argv[0]);
    }

    if (argv.len < 2) {
        printUsage();
        return;
    }

    var client = api.DiosixClient.init();
    defer client.deinit();

    const command_raw = std.mem.span(argv[1]);

    if (std.meta.stringToEnum(Command, command_raw)) |cmd| {
        switch (cmd) {
            .host => try host.cmdHost(&client, argv[2..]),
            .info => try vm.cmdInfo(&client, argv[2..]),
            .run, .create => try vm.cmdRun(&client, argv[2..]),
            .@"install-guest" => try vm.cmdInstallGuest(&client, argv[2..]),
            .list, .ps, .ls => try vm.cmdList(&client),
            .ssh, .login, .exec => {
                try ssh.cmdSsh(&client, argv[2..]);
            },
            .ctrl => try agent.vsock_ctrl.cmdCtrl(&client, argv[2..]),
            .console => try vm.cmdConsole(&client, argv[2..]),
            .stop, .kill, .terminate => {
                if (!(try vm.cmdStop(&client, argv[2..])) and
                    !@import("builtin").is_test)
                {
                    std.process.exit(1);
                }
            },
            .restart => try vm.cmdRestart(&client, argv[2..]),
            .disk, .storage => try storage.cmdDisk(&client, argv[2..]),
            .image, .iso => try storage.cmdImage(&client, argv[2..]),
            .snapshot => try storage.cmdSnapshot(&client, argv[2..]),
            .manifest => try governance.cmdManifest(&client, argv[2..]),
            .net, .network => try net.cmdNet(&client, argv[2..]),
            .auth, .passkey => try governance.cmdAuth(&client, argv[2..]),
            .charter, .steward => {
                try governance.cmdCharter(&client, argv[2..]);
            },
            .resolve => {
                if (argv.len < 3) {
                    printFmt(
                        "Usage: {s} manifest resolve <service_alias> " ++
                            "[--manifest <file.toml>]\n",
                        .{getExeName()},
                    );
                    return common.failExit();
                }
                const service_name = std.mem.span(argv[2]);
                var m_path: ?[]const u8 = null;
                var ri: usize = 3;
                while (ri < argv.len) : (ri += 1) {
                    const span = std.mem.span(argv[ri]);
                    if (std.meta.stringToEnum(ResolveOption, span) != null) {
                        if (ri + 1 >= argv.len) {
                            printStr("Error: '--manifest' requires a path.\n");
                            return common.failExit();
                        }
                        ri += 1;
                        m_path = std.mem.span(argv[ri]);
                    } else if (std.mem.startsWith(u8, span, "-")) {
                        printFmt("Error: Unknown option '{s}'.\n", .{span});
                        return common.failExit();
                    }
                }
                try governance.cmdResolve(&client, service_name, m_path);
            },
            .pkg, .package, .apk => try pkg.cmdPkg(&client, argv[2..]),
            .board => try board.cmdBoard(&client, argv[2..]),
            .agent => try agent.cmdAgent(&client, argv[2..]),
            .swarm => try swarm.cmdSwarm(&client, argv[2..]),
            .personal => try personal.cmdPersonal(&client, argv[2..]),
            .tripwire => try tripwire.cmdTripwire(&client, argv[2..]),
            .watchdog, .@"diosix-watchdog" => {
                try tripwire.watchdog.cmdWatchdog(&client, argv[2..]);
            },
            .dns => try dns.cmdDns(&client, argv[2..]),
            .quota => {
                var target_cid: usize = 1;
                if (argv.len >= 3 and
                    !std.mem.startsWith(u8, std.mem.span(argv[2]), "-"))
                {
                    const span = std.mem.span(argv[2]);
                    target_cid = resolveQuotaTargetCid(span) orelse
                        return common.failExit();
                }
                try vm.cmdQuota(&client, target_cid, argv);
            },
            .@"reseed-entropy" => try vm_clone.cmdReseedEntropy(
                &client,
                argv[2..],
            ),
            .@"drop-trust" => try vm.cmdDropTrust(&client),
            .poweroff, .shutdown => try host.cmdPoweroff(&client),
            .reboot => try host.cmdReboot(&client),
            .help, .@"--help", .@"-h" => printUsage(),
        }
    } else {
        printFmt(
            "Unknown command '{s}'. Use '{s} help' for available commands.\n",
            .{ command_raw, getExeName() },
        );
        common.failExit();
    }
}

fn printUsage() void {
    const allocator = std.heap.page_allocator;
    const usage = formatUsage(allocator, getExeName()) catch {
        printStr("Error: Out of memory while printing help.\n");
        return;
    };
    defer allocator.free(usage);
    printStr(usage);
}

/// Formats the help text. The caller owns the returned slice.
pub fn formatUsage(
    allocator: std.mem.Allocator,
    exe_name: []const u8,
) ![]u8 {
    const tmpl =
        \\{s}: Diosix type-1 hypervisor guest management CLI
        \\
        \\Usage:
        \\  {s} run <image|name> [options]       Launch child VM
        \\      [--name <name>]                  Assign human-friendly VM name
        \\      [--vcpus <N>]                    Allocate virtual CPUs
        \\      [--ram <size>] [--ram-quota <sz>] Allocate RAM & child pool
        \\      [--pcpu <1-90>]                  Delegate pCPU quota (%)
        \\      [--disk <name|size>]             Attach or create virtual disk
        \\      [--cdrom <iso|path>]             Attach installer ISO (RO)
        \\      [--initrd <path>] [--dtb <path>] Attach initrd or custom DTB
        \\      [--cmdline <args>]               Append guest kernel bootargs
        \\      [--ip <addr>]                    Assign private IP address
        \\      [--net <none|local|wan|router>]  Network access policy
        \\      [--net-via <vm|cid>]             Route via router VM
        \\      [--init-from <snap_id>]          Clone state from snapshot
        \\      [--manifest <file.toml>]         Stage attenuated manifest
        \\      [--domain <name>]                Extract domain from manifest
        \\      [--packages <*|none|pkg1,pkg2>]  Restrict child APK packages
        \\      [--leaf] [--max-children <N>]    Limit child VM tree
        \\      [--max-depth <D>]                Limit nested VM depth
        \\      [--delegate-stake|--no-stake]    Delegate Mission voting stake
        \\      [--tokens <N>] [--budget-usd $]  Child LLM quota & USD budget
        \\      [--max-thinking <tier>]          Cap child reasoning tier
        \\      [--agent-mode <mode>]            off|root|sudoer|non-sudoer
        \\      [--trusted|--untrusted]          Hardware trust level
        \\      [--steward|--standby-root]       Governance / failover role
        \\      [--confidential]                 Confidential isolated child
        \\      [--dma-trusted]                  Allow writable DMA passthrough
        \\      [--mmio <hpa:size[:ro]>]         Map MMIO window to child
        \\      [--irq <phys[:virt]>]            Delegate PLIC IRQ to child
        \\      [--keep-fdt <prefix>]            Preserve host DTB node prefix
        \\      [--kernel-sha384 <hex>]          Pin guest-shim kernel SHA-384
        \\      [--initrd-sha384 <hex>]          Pin guest-shim initrd SHA-384
        \\      [--arch <riscv64|riscv32>]       Target guest architecture
        \\  {s} personal <status|start|stop|switch|configure>
        \\                                       Manage Personal desktop VMs
        \\  {s} install-guest <os|iso> [options] Provision disk & boot ISO
        \\      [--name <name>]                  Assign VM name
        \\      [--disk <name>]                  Target virtual disk name
        \\      [--size <size>]                  Virtual disk capacity (4GiB)
        \\      [--vcpus <N>] [--ram <size>]     Override vCPU and RAM limits
        \\  {s} list / {s} ps                    List active VMs & endpoints
        \\  {s} ctrl <vm|cid> <op>               Typed M-mode child control RPC
        \\  {s} console <name|cid> [--dump]      Attach to guest serial console
        \\  {s} stop <name|cid|self>             Stop and terminate guest VM
        \\  {s} kill <name|cid|self>             Alias for stop
        \\  {s} restart <name|cid>               Restart a running guest VM
        \\  {s} info [name|cid|self] [--json]    Display guest VM status
        \\  {s} net <status|grant|revoke|route>  Manage VM network routing
        \\  {s} quota <name|cid|self> [options]  Set VM resource quotas
        \\
        \\  {s} disk <subcmd> [options]          Manage persistent VM disks
        \\      create|list|delete|resize|seed   Create, inspect, or seed disks
        \\
        \\  {s} image <subcmd> [options]         Manage kernels, Stewards & ISOs
        \\      list|catalog|pull|import|verify  Manage & verify images/ISOs
        \\      delete <name>                    Delete image or ISO
        \\
        \\  {s} auth <subcmd> [options]          Manage passkey authentication
        \\      status|list|revoke [--json]      Inspect or revoke passkeys
        \\      enroll [--pqc|--tpm|--fido2|--qr|--file <p>] [--allow-classical]
        \\      challenge|sign|verify [--policy pqc|cnsa|any]
        \\
        \\  {s} snapshot <subcmd> [options]      Manage VM state snapshots
        \\      save|list|restore|delete         Checkpoint & restore VM state
        \\
        \\  {s} host <info|pqc|install|reboot|poweroff> [--json]
        \\
        \\  {s} charter <subcmd> [options]       Manage Constitutional Charter
        \\      status|deploy|propose|ratify     Seal & amend Charter in M-mode
        \\      whisper|reset-steward|failover|audit
        \\
        \\  {s} manifest <subcmd> [options]      Manage system & VM manifests
        \\      show|validate|prune|resolve|set  Inspect, prune & stage
        \\  {s} resolve <service_alias> [--manifest <file.toml>]
        \\
        \\  {s} pkg <status|policy|sync|serve|allow|deny> [options]
        \\  {s} board <post|list|status|policy|serve> [options]
        \\  {s} agent <status|ask|step|run|proxy|set-key|clear-key|sim>
        \\  {s} swarm <status|join|propose|sync|serve|validate-appliance>
        \\  {s} tripwire <status|seed|verify|check|fim|poll|events|siem>
        \\      ids | decoy | dns                Flow/heartbeat IDS, decoy & DNS
        \\  {s} dns <serve|status|policy|allow|canary|query> [options]
        \\  {s} watchdog <serve|--daemon|--once|status>
        \\  {s} reseed-entropy [--strict|--watch <id>]
        \\  {s} drop-trust                       Relinquish hardware trust
        \\  {s} help                             Show this help message
        \\
    ;
    return std.mem.replaceOwned(u8, allocator, tmpl, "{s}", exe_name);
}

test "help text is formatted in full and is not truncated" {
    const usage = try formatUsage(std.testing.allocator, "dsx");
    defer std.testing.allocator.free(usage);

    try std.testing.expect(usage.len > 3000);
    try std.testing.expect(std.mem.startsWith(u8, usage, "dsx: Diosix"));
    try std.testing.expect(std.mem.indexOf(u8, usage, "dsx help") != null);
    try std.testing.expect(
        std.mem.indexOf(u8, usage, "dsx reseed-entropy") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, usage, "dsx resolve") != null);
    try std.testing.expect(
        std.mem.indexOf(u8, usage, "--kernel-sha384") != null,
    );
    try std.testing.expect(std.mem.indexOf(u8, usage, "{s}") == null);
    try std.testing.expectEqual(
        @as(?usize, CID_SELF),
        resolveQuotaTargetCid("self"),
    );
    try std.testing.expectEqual(
        @as(?usize, CID_SELF),
        resolveQuotaTargetCid("current"),
    );
    try std.testing.expectEqual(
        @as(?usize, CID_SELF),
        resolveQuotaTargetCid("root"),
    );
    try std.testing.expectEqual(@as(?usize, null), resolveQuotaTargetCid("0"));
}

test {
    std.testing.refAllDecls(@This());
    _ = main_tests;
}
