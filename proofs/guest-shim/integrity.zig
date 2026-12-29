// Formal verification proofs for guest-shim kernel & initrd integrity kernels.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const integrity = @import("shim").integrity;

pub const panic = ziguard.panic;

pub export fn proof_kernel_integrity_fail_closed() void {
    const in = integrity.KernelIntegrityCheck{
        .has_expected_digest = ziguard.any(bool),
        .digest_matches = ziguard.any(bool),
        .has_pubkey = ziguard.any(bool),
        .has_sig = ziguard.any(bool),
        .sig_valid = ziguard.any(bool),
    };

    const res = integrity.decideKernelIntegrity(in);
    const has_any_sig_field = in.has_pubkey or in.has_sig;
    const sig_pair_ok = in.has_pubkey and in.has_sig and in.sig_valid;
    const expected_ok = (in.has_expected_digest or has_any_sig_field) and
        (!in.has_expected_digest or in.digest_matches) and
        (!has_any_sig_field or sig_pair_ok);

    var ok = false;
    var err_missing = false;
    var err_digest = false;
    var err_sig = false;

    if (res) |_| {
        ok = true;
        ziguard.assert(
            expected_ok,
            "INV-SHIM-003: kernel accepted only when configured checks pass",
        );
        ziguard.assert(
            in.has_expected_digest or (in.has_pubkey and in.has_sig),
            "INV-SHIM-003: empty boot integrity policy never allows kernel",
        );
        if (in.has_expected_digest) {
            ziguard.assert(
                in.digest_matches,
                "INV-SHIM-003: SHA-384 digest mismatch never allows kernel",
            );
        }
        if (has_any_sig_field) {
            ziguard.assert(
                sig_pair_ok,
                "INV-SHIM-003: partial or invalid ML-DSA-87 sig never allows",
            );
        }
    } else |err| {
        ziguard.assert(
            !expected_ok,
            "INV-SHIM-003: valid configured kernel checks are never rejected",
        );
        err_missing = err == error.MissingKernelDigest;
        err_digest = err == error.KernelDigestMismatch;
        err_sig = err == error.KernelSignatureInvalid;
        if (err_missing) {
            ziguard.assert(
                !in.has_expected_digest and !has_any_sig_field,
                "INV-SHIM-003: MissingKernelDigest only when unconfigured",
            );
        }
        if (err_digest) {
            ziguard.assert(
                in.has_expected_digest and !in.digest_matches,
                "INV-SHIM-003: KernelDigestMismatch requires digest failure",
            );
        }
        if (err_sig) {
            ziguard.assert(
                has_any_sig_field and !sig_pair_ok,
                "INV-SHIM-003: KernelSignatureInvalid requires sig failure",
            );
        }
    }

    ziguard.cover(ok and in.has_expected_digest and !has_any_sig_field);
    ziguard.cover(ok and !in.has_expected_digest and sig_pair_ok);
    ziguard.cover(ok and in.has_expected_digest and sig_pair_ok);
    ziguard.cover(err_missing);
    ziguard.cover(err_digest and sig_pair_ok);
    ziguard.cover(err_sig and in.has_pubkey and !in.has_sig);
    ziguard.cover(err_sig and !in.has_pubkey and in.has_sig);
    ziguard.cover(err_sig and in.has_expected_digest and in.digest_matches);
}

pub export fn proof_initrd_integrity_fail_closed() void {
    const in = integrity.InitrdIntegrityCheck{
        .has_expected_digest = ziguard.any(bool),
        .digest_matches = ziguard.any(bool),
    };

    const res = integrity.decideInitrdIntegrity(in);
    var ok = false;
    var err_missing = false;
    var err_mismatch = false;

    if (res) |_| {
        ok = true;
        ziguard.assert(
            in.has_expected_digest and in.digest_matches,
            "INV-SHIM-003: initrd allowed iff expected SHA-384 matches",
        );
    } else |err| {
        err_missing = err == error.MissingInitrdDigest;
        err_mismatch = err == error.InitrdDigestMismatch;
        ziguard.assert(
            !in.has_expected_digest or !in.digest_matches,
            "INV-SHIM-003: matching configured initrd digest is not rejected",
        );
        if (err_missing) {
            ziguard.assert(
                !in.has_expected_digest,
                "INV-SHIM-003: MissingInitrdDigest iff digest absent",
            );
        }
        if (err_mismatch) {
            ziguard.assert(
                in.has_expected_digest and !in.digest_matches,
                "INV-SHIM-003: InitrdDigestMismatch iff digest mismatches",
            );
        }
    }

    ziguard.cover(ok);
    ziguard.cover(err_missing);
    ziguard.cover(err_mismatch);
}
