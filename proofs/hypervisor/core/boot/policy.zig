// Formal verification proofs for Root VM RAM/vCPU sizing and DSX-076 bootargs
// sanitization (`mmode-rootvm-boot`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const boot = hv.boot;
const policy = hv.boot_policy;

pub const diosix_proof_harness = true;
pub const panic = ziguard.panic;

pub export fn proof_boot_sizing_ram_and_vcpus() void {
    const align_2mb: usize = 2 * 1024 * 1024;
    const ram_a = ziguard.any(usize);
    const ram_b = ziguard.any(usize);

    const out_a = policy.computeRootVmRamBytes(ram_a);
    const out_b = policy.computeRootVmRamBytes(ram_b);

    ziguard.assert(
        out_a >= align_2mb and (out_a % align_2mb) == 0,
        "INV-BOT-001: Root VM RAM is always non-zero and 2 MiB aligned",
    );
    if (ram_a == 0) {
        ziguard.assert(
            out_a == boot.MIN_ROOT_VM_RAM_SIZE_BYTES,
            "INV-BOT-001: zero host RAM falls back to minimum Root VM RAM",
        );
    } else if (ram_a < boot.MIN_HOST_RAM_SIZE_BYTES) {
        ziguard.assert(
            out_a >= align_2mb and out_a <= boot.MIN_HOST_RAM_SIZE_BYTES / 2,
            "INV-BOT-001: low-RAM host scales to at most half host RAM",
        );
    } else {
        ziguard.assert(
            out_a >= boot.MIN_ROOT_VM_RAM_SIZE_BYTES and
                out_a <= boot.MAX_ROOT_VM_RAM_SIZE_BYTES,
            "INV-BOT-001: normal host RAM clamps within [min, max] Root RAM",
        );
    }
    if (ram_a >= boot.MIN_HOST_RAM_SIZE_BYTES and ram_a <= ram_b) {
        ziguard.assert(
            out_a <= out_b,
            "INV-BOT-001: Root VM RAM scaling is monotonic above min host RAM",
        );
    }

    const cpus_a = ziguard.any(usize);
    const cpus_b = ziguard.any(usize);
    const vc_a = policy.computeRootVmVcpuCount(cpus_a);
    const vc_b = policy.computeRootVmVcpuCount(cpus_b);

    ziguard.assert(
        vc_a >= boot.MIN_ROOT_VM_VCPU_COUNT and
            vc_a <= boot.MAX_ROOT_VM_VCPU_COUNT,
        "INV-BOT-002: Root VM vCPU count always lies within [min, max]",
    );
    if (cpus_a == 0) {
        ziguard.assert(
            vc_a == boot.MAX_ROOT_VM_VCPU_COUNT,
            "INV-BOT-002: zero discovered CPUs falls back to max Root vCPUs",
        );
    }
    if (cpus_a >= 1 and cpus_a <= cpus_b) {
        ziguard.assert(
            vc_a <= vc_b,
            "INV-BOT-002: Root VM vCPU count is monotonic for cpus >= 1",
        );
    }

    ziguard.cover(ram_a == 0);
    ziguard.cover(ram_a > 0 and ram_a < boot.MIN_HOST_RAM_SIZE_BYTES);
    ziguard.cover(ram_a >= boot.MIN_HOST_RAM_SIZE_BYTES and
        out_a == boot.MIN_ROOT_VM_RAM_SIZE_BYTES);
    ziguard.cover(ram_a >= boot.MIN_HOST_RAM_SIZE_BYTES and
        out_a == boot.MAX_ROOT_VM_RAM_SIZE_BYTES);
    ziguard.cover(cpus_a == 0);
    ziguard.cover(cpus_a >= 1 and cpus_a < boot.MAX_ROOT_VM_VCPU_COUNT);
    ziguard.cover(cpus_a > boot.MAX_ROOT_VM_VCPU_COUNT);
}

pub export fn proof_boot_bootargs_allowlist() void {
    // 1. Symbolic single character in boolean key `diosix.swarm=<ch>` and
    // safe-value key `diosix.mgmt_ip=<ch>`.
    const ch = ziguard.any(u8);
    const swarm_tok = [_]u8{
        'd', 'i', 'o', 's', 'i', 'x', '.', 's', 'w', 'a', 'r', 'm', '=', ch,
    };
    const swarm_ok = policy.isAllowedBootarg(&swarm_tok);
    ziguard.assert(
        swarm_ok == (ch == '0' or ch == '1'),
        "INV-BOT-003: boolean diosix.swarm accepts only '0' or '1'",
    );

    const ip_tok = [_]u8{
        'd', 'i', 'o', 's', 'i', 'x', '.', 'm', 'g', 'm', 't', '_', 'i', 'p',
        '=', ch,
    };
    const ip_ok = policy.isAllowedBootarg(&ip_tok);
    if (ip_ok) {
        ziguard.assert(
            !std.ascii.isControl(ch) and ch != ' ' and ch != ';' and
                ch != '$' and ch != '|' and ch != '`' and ch != '\'' and
                ch != '"',
            "INV-BOT-003: safe-value allowlist blocks shell metacharacters",
        );
    }

    // 2. Unknown keys, non-diosix tokens, and invalid modes fail closed.
    ziguard.assert(
        !policy.isAllowedBootarg("init=/bin/sh") and
            !policy.isAllowedBootarg("diosix.ui=gui") and
            !policy.isAllowedBootarg("diosix.mode=root") and
            !policy.isAllowedBootarg("diosix.swarm=") and
            !policy.isAllowedBootarg("diosix.sums_digest=sha256:abcd"),
        "INV-BOT-003: unallowlisted or malformed bootargs fail closed",
    );
    ziguard.assert(
        policy.isAllowedBootarg("diosix.mode=dev") and
            policy.isAllowedBootarg("diosix.demo=cli") and
            policy.isAllowedBootarg("diosix.agent_mode=non-sudoer"),
        "INV-BOT-003: documented DSX-076 bootargs are permitted",
    );

    ziguard.cover(swarm_ok);
    ziguard.cover(!swarm_ok);
    ziguard.cover(ip_ok);
    ziguard.cover(!ip_ok);
}

pub export fn proof_boot_sanitize_bootargs() void {
    // Allowlisted vs disallowed token preceded by control/space delimiter and
    // bounded by symbolic output capacity: proves control stripping, allowlist
    // enforcement, and zero buffer overflow in `sanitizeBootargs`.
    const mode = ziguard.anyRange(u8, 0, 3);
    const cap = ziguard.anyRange(usize, 0, 16);
    var out_buf: [16]u8 = @splat(0);
    const out = switch (mode) {
        0 => policy.sanitizeBootargs(out_buf[0..cap], " diosix.swarm=1"),
        1 => policy.sanitizeBootargs(out_buf[0..cap], "\x1bdiosix.swarm=1"),
        2 => policy.sanitizeBootargs(out_buf[0..cap], "x\tdiosix.swarm=1"),
        else => policy.sanitizeBootargs(out_buf[0..cap], "\x07init=1"),
    };

    ziguard.assert(
        out.len <= cap and out.len <= 14,
        "INV-BOT-004: sanitizeBootargs never exceeds buffer capacity",
    );
    if (mode < 3 and cap >= 14) {
        ziguard.assert(
            out.len == 14 and out[0] == 'd' and out[13] == '1',
            "INV-BOT-004: allowlisted token emitted cleanly after stripping",
        );
    } else {
        ziguard.assert(
            out.len == 0,
            "INV-BOT-004: disallowed or oversized token produces empty output",
        );
    }

    ziguard.cover(mode == 0 and cap >= 14);
    ziguard.cover(mode == 1 and cap >= 14);
    ziguard.cover(mode == 2 and cap >= 14);
    ziguard.cover(mode < 3 and cap < 14);
    ziguard.cover(mode == 3);
}
