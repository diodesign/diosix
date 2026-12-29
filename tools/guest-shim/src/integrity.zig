// Pure fail-closed verified-boot decision kernels for `guest-shim`.
//
// Splits cryptographic hashing and ML-DSA-87 verification from the
// allow/deny policy decision so formal verification exhaustively proves
// fail-closed behavior over all policy and verification states.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const VerifyError = error{
    MissingKernelDigest,
    KernelDigestMismatch,
    KernelSignatureInvalid,
    MissingInitrdDigest,
    InitrdDigestMismatch,
};

pub const KernelIntegrityCheck = struct {
    has_expected_digest: bool = false,
    digest_matches: bool = false,
    has_pubkey: bool = false,
    has_sig: bool = false,
    sig_valid: bool = false,
};

pub const InitrdIntegrityCheck = struct {
    has_expected_digest: bool = false,
    digest_matches: bool = false,
};

/// Decides fail-closed whether a guest kernel satisfies verified-boot policy.
/// Requires at least one configured authenticator (SHA-384 digest and/or
/// ML-DSA-87 pubkey+signature), and rejects if any configured check fails.
pub fn decideKernelIntegrity(in: KernelIntegrityCheck) VerifyError!void {
    var verified = false;
    if (in.has_expected_digest) {
        if (!in.digest_matches) return error.KernelDigestMismatch;
        verified = true;
    }
    if (in.has_pubkey or in.has_sig) {
        if (!in.has_pubkey or !in.has_sig or !in.sig_valid) {
            return error.KernelSignatureInvalid;
        }
        verified = true;
    }
    if (!verified) return error.MissingKernelDigest;
}

/// Decides fail-closed whether an attached initrd satisfies SHA-384 policy.
pub fn decideInitrdIntegrity(in: InitrdIntegrityCheck) VerifyError!void {
    if (!in.has_expected_digest) return error.MissingInitrdDigest;
    if (!in.digest_matches) return error.InitrdDigestMismatch;
}

test "guest-shim/integrity: fail-closed kernel and initrd decision kernels" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectError(
        error.MissingKernelDigest,
        decideKernelIntegrity(.{}),
    );
    try t.expectError(
        error.KernelDigestMismatch,
        decideKernelIntegrity(.{
            .has_expected_digest = true,
            .digest_matches = false,
            .has_pubkey = true,
            .has_sig = true,
            .sig_valid = true,
        }),
    );
    try t.expectError(
        error.KernelSignatureInvalid,
        decideKernelIntegrity(.{
            .has_expected_digest = true,
            .digest_matches = true,
            .has_pubkey = true,
            .has_sig = false,
            .sig_valid = false,
        }),
    );
    try decideKernelIntegrity(.{
        .has_expected_digest = true,
        .digest_matches = true,
    });
    try decideKernelIntegrity(.{
        .has_pubkey = true,
        .has_sig = true,
        .sig_valid = true,
    });
    try t.expectError(
        error.MissingInitrdDigest,
        decideInitrdIntegrity(.{}),
    );
    try t.expectError(
        error.InitrdDigestMismatch,
        decideInitrdIntegrity(.{
            .has_expected_digest = true,
            .digest_matches = false,
        }),
    );
    try decideInitrdIntegrity(.{
        .has_expected_digest = true,
        .digest_matches = true,
    });
}
