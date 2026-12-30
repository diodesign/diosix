// Formal verification proofs for libdiosix ioctl/errno mapping & ABI layouts.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const ziguard = @import("ziguard");
const lib = @import("libdiosix");

pub const panic = ziguard.panic;

fn negErrno(e: linux.E) isize {
    return -@as(isize, @backingInt(e));
}

pub export fn proof_check_ioctl_rc_total_and_exact() void {
    const rc = ziguard.any(usize);
    const signed: isize = @bitCast(rc);
    const res = lib.checkIoctlRc(rc);

    if (signed >= 0) {
        if (res) |val| {
            ziguard.assert(
                val == signed,
                "INV-LIB-001: non-negative ioctl rc returned verbatim",
            );
        } else |_| {
            ziguard.assert(
                false,
                "INV-LIB-001: non-negative ioctl rc never returns error",
            );
        }
    } else {
        if (res) |_| {
            ziguard.assert(
                false,
                "INV-LIB-001: negative ioctl rc never returns success",
            );
        } else |err| {
            if (signed == negErrno(.PERM) or signed == negErrno(.ACCES)) {
                ziguard.assert(
                    err == error.PermissionDenied,
                    "INV-LIB-001: EPERM/EACCES map to PermissionDenied",
                );
            } else if (signed == negErrno(.AGAIN)) {
                ziguard.assert(
                    err == error.WouldBlock,
                    "INV-LIB-001: EAGAIN maps to WouldBlock",
                );
            } else if (signed == negErrno(.INTR)) {
                ziguard.assert(
                    err == error.Interrupted,
                    "INV-LIB-001: EINTR maps to Interrupted",
                );
            } else if (signed == negErrno(.BUSY)) {
                ziguard.assert(
                    err == error.Busy,
                    "INV-LIB-001: EBUSY maps to Busy",
                );
            } else if (signed == negErrno(.FAULT)) {
                ziguard.assert(
                    err == error.BadAddress,
                    "INV-LIB-001: EFAULT maps to BadAddress",
                );
            } else if (signed == negErrno(.EXIST)) {
                ziguard.assert(
                    err == error.AlreadyExists,
                    "INV-LIB-001: EEXIST maps to AlreadyExists",
                );
            } else if (signed == negErrno(.INVAL)) {
                ziguard.assert(
                    err == error.InvalidArg,
                    "INV-LIB-001: EINVAL maps to InvalidArg",
                );
            } else if (signed == negErrno(.NOMEM)) {
                ziguard.assert(
                    err == error.OutOfMemory,
                    "INV-LIB-001: ENOMEM maps to OutOfMemory",
                );
            } else if (signed == negErrno(.OPNOTSUPP) or
                signed == negErrno(.NOTTY))
            {
                ziguard.assert(
                    err == error.NotSupported,
                    "INV-LIB-001: EOPNOTSUPP/ENOTTY map to NotSupported",
                );
            } else {
                ziguard.assert(
                    err == error.HypercallFailed,
                    "INV-LIB-001: unknown negative rc maps to HypercallFailed",
                );
            }
        }
    }

    ziguard.cover(signed >= 0);
    ziguard.cover(signed == negErrno(.PERM));
    ziguard.cover(signed == negErrno(.INVAL));
    ziguard.cover(signed == negErrno(.NOTTY));
    ziguard.cover(signed == -99);
}

pub export fn proof_mmap_errno_and_abi_layouts() void {
    const pick = ziguard.anyRange(u8, 0, 8);
    const e: linux.E = switch (pick) {
        0 => .INVAL,
        1 => .PERM,
        2 => .ACCES,
        3 => .BUSY,
        4 => .AGAIN,
        5 => .NOMEM,
        6 => .IO,
        7 => .FAULT,
        else => .NOTTY,
    };
    const mapped = lib.passthrough.mmapErrnoToError(e);
    switch (pick) {
        0 => ziguard.assert(
            mapped == error.InvalidArg,
            "INV-LIB-002: mmap EINVAL maps to InvalidArg",
        ),
        1, 2 => ziguard.assert(
            mapped == error.PermissionDenied,
            "INV-LIB-002: mmap EPERM/EACCES map to PermissionDenied",
        ),
        3 => ziguard.assert(
            mapped == error.Busy,
            "INV-LIB-002: mmap EBUSY maps to Busy",
        ),
        4 => ziguard.assert(
            mapped == error.WouldBlock,
            "INV-LIB-002: mmap EAGAIN maps to WouldBlock",
        ),
        5 => ziguard.assert(
            mapped == error.OutOfMemory,
            "INV-LIB-002: mmap ENOMEM maps to OutOfMemory",
        ),
        else => ziguard.assert(
            mapped == error.HypercallFailed,
            "INV-LIB-002: mmap fallback errnos map to HypercallFailed",
        ),
    }

    // Verify DiosixClient.getFd mapping for open/closed clients.
    const has_fd = ziguard.any(bool);
    const fd_val = ziguard.anyRange(i32, 0, 1024);
    const open_err = ziguard.any(isize);
    var client = lib.DiosixClient{
        .dev_fd = if (has_fd) fd_val else null,
        .open_err = if (has_fd) null else open_err,
    };
    if (client.getFd()) |fd| {
        ziguard.assert(
            has_fd and fd == fd_val,
            "INV-LIB-003: getFd returns open fd iff dev_fd is present",
        );
    } else |err| {
        ziguard.assert(
            !has_fd,
            "INV-LIB-003: getFd errors only when dev_fd is null",
        );
        if (open_err == negErrno(.PERM) or open_err == negErrno(.ACCES)) {
            ziguard.assert(
                err == error.PermissionDenied,
                "INV-LIB-003: getFd preserves PermissionDenied open_err",
            );
        } else if (open_err == negErrno(.NOMEM)) {
            ziguard.assert(
                err == error.OutOfMemory,
                "INV-LIB-003: getFd preserves OutOfMemory open_err",
            );
        } else {
            ziguard.assert(
                err == error.DeviceNotFound,
                "INV-LIB-003: getFd maps other open errors to DeviceNotFound",
            );
        }
    }

    // Verify fixed-width ABI struct sizes and alignments match C contract.
    ziguard.assert(
        @sizeOf(lib.GuestInfo) == 128 and @alignOf(lib.GuestInfo) == 8,
        "INV-LIB-003: GuestInfo ABI layout is 128B aligned to 8",
    );
    ziguard.assert(
        @sizeOf(lib.MissionArgs) == 7320 and @alignOf(lib.MissionArgs) == 8,
        "INV-LIB-003: MissionArgs ABI layout is 7320B aligned to 8",
    );
    ziguard.assert(
        @sizeOf(lib.ChildSummary) == 48 and
            @sizeOf(lib.ListChildrenArgs) == 32 and
            @sizeOf(lib.EntropyArgs) == 24,
        "INV-LIB-003: children/entropy ABI structs match exact byte sizes",
    );
    ziguard.assert(
        @sizeOf(lib.MapChildMmioArgs) == 40 and
            @sizeOf(lib.DelegateChildIrqArgs) == 24,
        "INV-LIB-003: passthrough ABI structs match exact byte sizes",
    );

    ziguard.cover(pick == 0 and has_fd);
    ziguard.cover(pick == 1 and !has_fd and open_err == negErrno(.PERM));
    ziguard.cover(pick == 5 and !has_fd and open_err == negErrno(.NOMEM));
    ziguard.cover(pick == 6 and !has_fd and open_err == -2);
}
