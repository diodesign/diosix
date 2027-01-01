// Compile-time generated metadata exported as linker symbols.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const root = @import("root");

const is_proof = @hasDecl(root, "diosix_proof_harness") and
    root.diosix_proof_harness;

const metadata = if (is_proof) struct {
    pub const banner = "";
    pub const project_version = "";
    pub const git_branch = "";
    pub const git_revision = "";
    pub const build_date = "";
    pub const build_user = "dev-user";
    pub const build_hostname = "dev-host";
    pub const zig_version = "";
    pub const cpu_arch = "";
} else @import("metadata");

pub const RELEASE_BUILD_USER: [:0]const u8 = "release";
pub const RELEASE_BUILD_HOSTNAME: [:0]const u8 = "reproducible";

/// Returns true iff `mode` requires reproducible metadata (redacting host
/// user and hostname to prevent build-environment PII leakage).
pub fn isReproducibleMode(mode: std.builtin.OptimizeMode) bool {
    return mode != .debug;
}

/// Selects the exported build user string for `mode`, redacting host identity
/// in all non-debug build modes.
pub fn selectBuildUser(
    mode: std.builtin.OptimizeMode,
    raw_user: [*:0]const u8,
) [*:0]const u8 {
    return if (isReproducibleMode(mode))
        RELEASE_BUILD_USER.ptr
    else
        raw_user;
}

/// Selects the exported build hostname string for `mode`, redacting host
/// identity in all non-debug build modes.
pub fn selectBuildHostname(
    mode: std.builtin.OptimizeMode,
    raw_hostname: [*:0]const u8,
) [*:0]const u8 {
    return if (isReproducibleMode(mode))
        RELEASE_BUILD_HOSTNAME.ptr
    else
        raw_hostname;
}

/// Validates that a raw metadata byte slice contains no embedded NUL bytes
/// that would truncate the exported C-string early.
pub fn isValidMetadataSlice(raw: []const u8) bool {
    return std.mem.indexOfScalar(u8, raw, 0) == null;
}

comptime {
    std.debug.assert(isValidMetadataSlice(metadata.banner));
    std.debug.assert(isValidMetadataSlice(metadata.project_version));
    std.debug.assert(isValidMetadataSlice(metadata.git_branch));
    std.debug.assert(isValidMetadataSlice(metadata.git_revision));
    std.debug.assert(isValidMetadataSlice(metadata.build_date));
    std.debug.assert(isValidMetadataSlice(metadata.build_user));
    std.debug.assert(isValidMetadataSlice(metadata.build_hostname));
    std.debug.assert(isValidMetadataSlice(metadata.zig_version));
    std.debug.assert(isValidMetadataSlice(metadata.cpu_arch));
    std.debug.assert(isValidMetadataSlice(RELEASE_BUILD_USER));
    std.debug.assert(isValidMetadataSlice(RELEASE_BUILD_HOSTNAME));
}

pub export const banner: [*:0]const u8 = metadata.banner ++ "\x00";
pub export const project_version: [*:0]const u8 =
    metadata.project_version ++ "\x00";
pub export const git_branch: [*:0]const u8 = metadata.git_branch ++ "\x00";
pub export const git_revision: [*:0]const u8 = metadata.git_revision ++ "\x00";
pub export const build_date: [*:0]const u8 = metadata.build_date ++ "\x00";
pub export const build_user: [*:0]const u8 =
    selectBuildUser(builtin.mode, metadata.build_user ++ "\x00");
pub export const build_hostname: [*:0]const u8 =
    selectBuildHostname(builtin.mode, metadata.build_hostname ++ "\x00");
pub export const zig_version: [*:0]const u8 = metadata.zig_version ++ "\x00";
pub export const cpu_arch: [*:0]const u8 = metadata.cpu_arch ++ "\x00";

test {
    std.testing.refAllDecls(@This());
}
