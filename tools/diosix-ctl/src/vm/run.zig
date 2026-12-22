// Diosix Hypervisor Guest Management CLI — VM Spawn (dsx run).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const manifest = @import("../manifest.zig");
const common = @import("../common.zig");
const loader = @import("../loader.zig");
const net = @import("../net.zig");
const pkg_policy = @import("../pkg/policy.zig");
const run_policy = @import("run/policy.zig");
const run_verify = @import("run/verify.zig");
const ssh = @import("../ssh.zig");
const clone = @import("clone.zig");
const vm_disk = @import("disk.zig");
const vm_stage = @import("stage.zig");
const vm_passthrough = @import("passthrough.zig");
const fdt_patch = @import("fdt_patch.zig");
const sysconfig = @import("../sysconfig.zig");
const owned = @import("owned.zig");
const run_opts = @import("run_opts.zig");

const MAX_PATH_LEN = common.MAX_PATH_LEN;
const MAX_ELF_FILE_SIZE = common.MAX_ELF_FILE_SIZE;
const MAX_MEDIA_FILE_SIZE = common.MAX_MEDIA_FILE_SIZE;
const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const OwnedStrings = owned.OwnedStrings;
const OOM_MSG = owned.OOM_MSG;
const printStr = common.printStr;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;

fn failMsg(msg: []const u8) void {
    printStr(msg);
    common.failExit();
}

fn abortChildRun(client: *api.DiosixClient, child_cid: usize) void {
    _ = client.terminate(child_cid, 1) catch {};
    run_policy.purgeChildLifecycleState(std.heap.page_allocator, child_cid);
    common.failExit();
}

fn imageStem(ep: []const u8) []const u8 {
    const base = if (std.mem.lastIndexOfScalar(u8, ep, '/')) |s|
        ep[s + 1 ..]
    else
        ep;
    return if (base.len > 4) base[0 .. base.len - 4] else base;
}

pub fn cmdRun(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const exe_name = common.getExeName();
    const allocator = std.heap.page_allocator;
    if (args.len == 0) {
        common.printFmt(
            \\Usage: {s} run <image|name> [--name <name>] [--vcpus <N>]
            \\       [--ram <size>] [--pcpu <1-90>] [--ram-quota <size>]
            \\       [--disk <disk>] [--cdrom <iso>] [--initrd <path>]
            \\       [--dtb <path>] [--cmdline <args>] [--ip <ip>]
            \\       [--net <none|local|wan|router>] [--net-via <vm|cid>]
            \\       [--init-from <snap>] [--packages <csv>]
            \\       [--leaf] [--max-children <N>] [--max-depth <D>]
            \\       [--delegate-stake|--no-stake] [--tokens <N>]
            \\       [--budget-usd <USD>] [--max-thinking <tier>]
            \\       [--agent-mode <off|root|sudoer|non-sudoer>]
            \\       [--manifest <path>] [--domain <domain>]
            \\       [--trusted|--untrusted] [--steward] [--standby-root]
            \\       [--confidential] [--dma-trusted] [--mmio <hpa:sz[:ro]>]
            \\       [--irq <phys[:virt]>] [--keep-fdt <prefix>]
            \\       [--kernel-sha384 <hex>] [--initrd-sha384 <hex>]
            \\       [--arch <arch>]
            \\
        , .{exe_name});
        return;
    }

    var vboot = run_verify.extractVerifiedBootFlags(allocator, args) catch |e| {
        run_verify.reportFlagError(e);
        return common.failExit();
    };
    defer vboot.deinit(allocator);

    const sys_cfg = common.loadRuntimeSystemConfig();
    var opts = run_opts.parseRunArgs(
        vboot.filtered_args.items,
        sys_cfg.default_vcpus,
        sys_cfg.defaultRam(),
        sys_cfg.defaultArch(),
        exe_name,
    ) orelse return common.failExit();
    if (!run_policy.validateRunPolicyOpts(opts)) return common.failExit();

    var domain_strings = OwnedStrings.init(allocator);
    defer domain_strings.deinit();

    if (opts.domain_name) |dname| {
        if (opts.vm_name == null) opts.vm_name = dname;
        const m_file = opts.manifest_path orelse sys_cfg.systemManifestPath();
        const m_content = readBinaryFile(m_file, MAX_MANIFEST_SIZE) catch {
            return failMsg("Error: Failed to read manifest file.\n");
        };
        defer unmapBinaryFile(m_content);
        var sm = manifest.parseSystemManifest(allocator, m_content) catch {
            return failMsg("Error: Failed to parse manifest file.\n");
        };
        defer sm.deinit();
        const dom = sm.domains.get(dname) orelse {
            common.printFmt(
                "Error: Domain '{s}' not found in manifest.\n",
                .{dname},
            );
            return common.failExit();
        };
        vm_stage.copyDomainFields(
            &domain_strings,
            dom,
            &opts.elf_path,
            &opts.ram_str,
            &opts.disk_str,
            &opts.cdrom_str,
            &opts.ip_str,
        ) catch return failMsg(OOM_MSG);
        run_opts.copyDomainBootExtras(
            &domain_strings,
            dom,
            &opts.initrd_str,
            &opts.cmdline_str,
        ) catch return failMsg(OOM_MSG);
        if (dom.vcpus > 0 and opts.vcpus == 1) opts.vcpus = dom.vcpus;
        if (opts.net_mode == null) opts.net_mode = net.inferDomainNetMode(dom);
    } else if (opts.manifest_path) |mp| {
        const m_check = readBinaryFile(mp, MAX_MANIFEST_SIZE) catch {
            return failMsg("Error: Specified manifest file not found.\n");
        };
        unmapBinaryFile(m_check);
    }

    var direct_shim_payload_path: ?[]const u8 = null;
    if (opts.elf_path) |ep| {
        if (std.mem.endsWith(u8, ep, ".iso")) {
            if (opts.cdrom_str == null) opts.cdrom_str = ep;
            if (opts.vm_name == null) opts.vm_name = imageStem(ep);
            opts.elf_path = "guest-shim";
        } else if (std.mem.endsWith(u8, ep, ".img") or
            std.mem.endsWith(u8, ep, ".raw"))
        {
            if (opts.disk_str == null) opts.disk_str = ep;
            if (opts.vm_name == null) opts.vm_name = imageStem(ep);
            opts.elf_path = "guest-shim";
        } else if (std.mem.endsWith(u8, ep, ".efi")) {
            direct_shim_payload_path = ep;
            if (opts.vm_name == null) opts.vm_name = imageStem(ep);
            opts.elf_path = "guest-shim";
        }
    } else if (opts.cdrom_str != null or opts.disk_str != null) {
        opts.elf_path = "guest-shim";
    }

    if (opts.elf_path == null and opts.init_from_snap != null) {
        opts.elf_path = "diosix-node";
    }
    const ep0 = opts.elf_path orelse {
        common.printFmt("Error: No ELF binary specified ({s} run).\n", .{
            exe_name,
        });
        return common.failExit();
    };
    if (opts.vm_name == null) {
        opts.vm_name = if (std.mem.lastIndexOfScalar(u8, ep0, '/')) |s|
            ep0[s + 1 ..]
        else
            ep0;
    }
    if (!common.isValidVmIdentifier(opts.vm_name.?)) {
        return failMsg("Error: Invalid VM name identifier.\n");
    }
    common.printFmt("[10%] Resolving guest image '{s}'...\n", .{ep0});
    const elf_data = (vm_stage.resolveElfImage(ep0) catch
        return failMsg(OOM_MSG)) orelse {
        common.printFmt(
            "Error: Guest ELF binary '{s}' not found (checked current dir, " ++
                "{s}/).\n",
            .{ opts.elf_path.?, sys_cfg.imagesDir() },
        );
        return common.failExit();
    };
    var swapped_shim_data: ?[]u8 = null;
    defer if (swapped_shim_data) |s| unmapBinaryFile(s);
    defer unmapBinaryFile(elf_data);

    var extra_shim_payload: []const u8 = &.{};
    if (!std.mem.eql(u8, opts.elf_path.?, "guest-shim") and
        loader.requiresShimBoot(opts.elf_path.?, elf_data))
    {
        const shim_found = vm_stage.resolveElfImage("guest-shim") catch null;
        if (shim_found) |s_data| {
            extra_shim_payload = elf_data;
            swapped_shim_data = s_data;
        }
    }
    const active_kernel_data = swapped_shim_data orelse elf_data;

    const dtb_data = fdt_patch.loadHostOrCustomDtb(opts.dtb_path) catch {
        return failMsg("Error: Failed to load host or custom DTB.\n");
    };
    defer unmapBinaryFile(dtb_data);

    var initrd_data: []u8 = &[_]u8{};
    if (opts.initrd_str) |ir_path| {
        initrd_data = vm_stage.resolveElfImage(ir_path) catch null orelse
            (common.readBinaryFileNoFollow(ir_path, MAX_ELF_FILE_SIZE) catch {
                common.printFmt(
                    "Error: Initrd file '{s}' not found or unsafe.\n",
                    .{ir_path},
                );
                return common.failExit();
            });
    }
    defer unmapBinaryFile(initrd_data);

    var final_disk_buf: [MAX_PATH_LEN]u8 = undefined;
    const final_disk = vm_stage.resolveRunDisk(
        opts.disk_str,
        opts.vm_name.?,
        &final_disk_buf,
    ) catch |err| {
        return failMsg(switch (err) {
            error.PathTooLong => "Error: Virtual disk path is too long.\n",
            error.OutOfMemory => OOM_MSG,
            error.UnsafePath => "Error: Unsafe or symlink '--disk' path.\n",
            error.DiskProvisionFailed => "Error: Failed to provision disk.\n",
            error.InvalidDiskSize => "Error: Invalid disk size or " ++
                "digit-prefixed disk name.\n",
        });
    };

    var joined_cdrom: ?[]u8 = null;
    defer if (joined_cdrom) |owned_path| allocator.free(owned_path);
    const final_cdrom = vm_disk.resolveRunCdromPath(
        allocator,
        opts.cdrom_str,
        sys_cfg.isoDir(),
        &joined_cdrom,
    ) catch |err| {
        return failMsg(switch (err) {
            error.UnsafePath => "Error: Unsafe '--cdrom' path rejected.\n",
            error.OutOfMemory => OOM_MSG,
        });
    };

    const is_shim_boot = std.mem.eql(u8, opts.elf_path.?, "guest-shim") or
        swapped_shim_data != null;
    var shim_payload_data: []u8 = &[_]u8{};
    const payload_path = direct_shim_payload_path orelse
        if (final_cdrom.len > 0) final_cdrom else final_disk;
    if (is_shim_boot and extra_shim_payload.len == 0 and payload_path.len > 0) {
        shim_payload_data = common.readBinaryFileNoFollow(
            payload_path,
            MAX_MEDIA_FILE_SIZE,
        ) catch {
            return failMsg(
                "Error: Failed to read staged media (missing or symlink).\n",
            );
        };
    }
    defer unmapBinaryFile(shim_payload_data);
    const eff_shim_payload = if (extra_shim_payload.len > 0)
        extra_shim_payload
    else
        shim_payload_data;

    const req_arch = std.meta.stringToEnum(api.TargetArch, opts.arch_str) orelse
        return failMsg("Error: Invalid '--arch' value.\n");
    const arch_enum = loader.checkGuestArch(active_kernel_data, req_arch) orelse
        return common.failExit();
    const ram_mb = common.parseMemorySizeMbStrict(opts.ram_str) orelse
        return failMsg("Error: Invalid '--ram' size.\n");
    const ram_bytes = std.math.mul(usize, ram_mb, 1024 * 1024) catch
        return failMsg("Error: Requested '--ram' size overflows.\n");
    const ram_kb = std.math.mul(usize, ram_mb, common.KB_PER_MB) catch
        return failMsg("Error: Requested '--ram' size overflows.\n");
    const raw_quota_mb = if (opts.ram_quota_str) |rq|
        common.parseMemorySizeMbStrict(rq) orelse
            return failMsg("Error: Invalid '--ram-quota' size.\n")
    else
        ram_mb;
    const ram_quota_mb = @max(ram_mb, raw_quota_mb);
    const ram_quota_kb = std.math.mul(
        usize,
        ram_quota_mb,
        common.KB_PER_MB,
    ) catch return failMsg("Error: Requested '--ram-quota' size overflows.\n");
    if (opts.ip_str.len > 0 and !run_opts.isValidGuestIpv4(opts.ip_str)) {
        return failMsg("Error: Invalid IPv4 address for guest VM.\n");
    }
    const eff_pcpu = vm_stage.checkChildResourceQuota(
        client,
        opts.vm_name.?,
        opts.vcpus,
        ram_mb,
        opts.pcpu_pct,
        ram_quota_mb,
    ) orelse return common.failExit();
    const final_ram_str = allocator.print("{d} MB", .{ram_mb}) catch
        return failMsg(OOM_MSG);
    defer allocator.free(final_ram_str);
    const eff_net_mode = opts.net_mode orelse .local;
    const upstream_cid: usize = if (opts.net_via_str) |vs|
        net.resolveUpstreamCid(vs) orelse {
            common.printFmt("Error: Unknown router VM '{s}'.\n", .{vs});
            return common.failExit();
        }
    else
        0;
    const run_flags = run_policy.buildRunFlags(
        opts,
        eff_net_mode,
        upstream_cid,
    );
    pkg_policy.checkRunPackagesCeiling(
        allocator,
        client,
        opts.packages_str,
    ) catch return common.failExit();
    const child_cid = client.run(
        0,
        &.{},
        &.{},
        @backingInt(arch_enum),
        run_flags,
    ) catch |err| {
        printApiError("Create child VM", err);
        return common.failExit();
    };
    run_policy.purgeChildLifecycleState(allocator, child_cid);

    const ram_pages = ram_kb / common.PAGE_SIZE_KB;
    const ram_quota_pages = ram_quota_kb / common.PAGE_SIZE_KB;
    client.setQuotaWithPcpu(
        child_cid,
        ram_quota_pages,
        opts.vcpus,
        run_policy.computeDepthQuota(opts),
        run_policy.computeDescendantQuota(opts),
        eff_pcpu,
        ram_pages,
    ) catch |err| {
        printApiError("Configure child VM quota", err);
        return abortChildRun(client, child_cid);
    };

    const default_ip: ?[]u8 = if (opts.ip_str.len > 0) null else blk: {
        break :blk allocator.print(
            "{s}{d}",
            .{ sys_cfg.subnetPrefix(), child_cid },
        ) catch {
            printStr(OOM_MSG);
            return abortChildRun(client, child_cid);
        };
    };
    defer if (default_ip) |ip| allocator.free(ip);
    const final_ip: []const u8 = default_ip orelse opts.ip_str;
    ssh.pruneKnownHost(final_ip);

    const propagate_dev = !@import("builtin").is_test and
        std.mem.eql(u8, common.detectBootMode(), "dev") and
        !opts.is_confidential and !opts.is_steward and
        !opts.is_standby_root;
    run_policy.applyChildPoliciesAndQuotas(
        allocator,
        client,
        child_cid,
        opts,
        final_ip,
        eff_net_mode,
        upstream_cid,
        ram_quota_mb,
        eff_pcpu,
        .{
            .image_path = opts.elf_path.?,
            .kernel_sha384 = vboot.kernel_sha384,
            .initrd_sha384 = vboot.initrd_sha384,
            .propagate_dev_mode = propagate_dev,
        },
    ) catch |err| {
        printApiError("Configure child VM LLM/agent policy", err);
        return abortChildRun(client, child_cid);
    };

    const ip_autoconfig = run_policy.buildIpAutoconfig(
        allocator,
        is_shim_boot,
        eff_net_mode,
        final_ip,
        upstream_cid,
        sys_cfg,
        opts.vm_name.?,
    );
    defer if (ip_autoconfig) |ipa| allocator.free(ipa);

    const default_base_gpa: usize = switch (arch_enum) {
        .x86_64 => 0,
        .aarch64 => 0x40000000,
        .riscv64, .riscv32 => 0xe0000000,
    };
    const base_gpa = vm_passthrough.configureChildPassthrough(
        client,
        child_cid,
        opts.dma_trusted,
        opts.mmios[0..opts.mmio_count],
        opts.irqs[0..opts.irq_count],
        default_base_gpa,
    ) catch |err| {
        vm_passthrough.reportPassthroughError(err);
        return abortChildRun(client, child_cid);
    };
    const boot_res = loader.loadGuestImageViaForeignMapping(
        client,
        child_cid,
        active_kernel_data,
        dtb_data,
        eff_shim_payload,
        .{
            .initrd_data = initrd_data,
            .cmdline = opts.cmdline_str,
            .is_shim_boot = is_shim_boot,
            .ip_autoconfig = ip_autoconfig,
            .keep_fdt_prefixes = opts.keep_fdt_prefixes[0..opts.keep_fdt_count],
            .kernel_sha384 = vboot.kernel_sha384,
            .initrd_sha384 = vboot.initrd_sha384,
            .start_vcpus = (opts.init_from_snap == null),
            .propagate_dev_mode = propagate_dev,
        },
        base_gpa,
        ram_bytes,
        opts.vcpus,
    ) catch |err| {
        printApiError("Load guest ELF", err);
        return abortChildRun(client, child_cid);
    };
    if (opts.init_from_snap) |snap_id| {
        _ = clone.applyInitFromSnapshot(
            allocator,
            client,
            child_cid,
            snap_id,
            final_ip,
            ram_bytes,
            boot_res.entry_gpa,
            boot_res.dtb_gpa,
        ) catch |err| {
            printApiError("Clone snapshot state", err);
            return abortChildRun(client, child_cid);
        };
    }

    const raw_img = opts.elf_path.?;
    const img_name = if (std.mem.lastIndexOfScalar(u8, raw_img, '/')) |slash|
        raw_img[slash + 1 ..]
    else
        raw_img;
    common.saveGuestRegistry(
        child_cid,
        opts.vm_name.?,
        img_name,
        opts.vcpus,
        final_ram_str,
        final_disk,
        final_cdrom,
        final_ip,
        if (opts.trusted) "trusted" else "untrusted",
        "running",
        run_policy.securityFlagsFromOpts(opts, eff_net_mode, upstream_cid),
    );
    vm_stage.printRunSuccess(
        opts.vm_name.?,
        child_cid,
        opts.vcpus,
        final_ram_str,
        final_disk,
        final_cdrom,
        final_ip,
    );
}

test "vm_run: RunOption enum and run_policy compile cleanly" {
    std.testing.refAllDecls(@This());
    _ = run_opts;
    _ = run_policy;
    _ = run_verify;
    try std.testing.expectEqual(
        run_opts.RunOption.@"--domain",
        std.meta.stringToEnum(run_opts.RunOption, "--domain").?,
    );
}
