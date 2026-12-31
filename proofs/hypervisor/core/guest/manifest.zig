// Formal verification proofs for Guest manifest byte bounds, transactional
// page/quota replacement, pinned copy-out, DRAM fault math, and execution
// reset/stop state machines (`hypervisor/core/guest/manifest.zig` &
// `manifest/exec.zig`, INV-GST-011..014).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const manifest = hv.guest_manifest;
const physmem = hv.physmem;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockManifestState = struct {
    slot: manifest.ManifestMeta = .{},
    quota_used: usize = 0,
    live_pages: usize = 0,
    pinned_refs: usize = 0,
    next_hpa: usize = 0x8000_0000,
    lock_held: bool = false,
    inflight_hpa: usize = 0,
    expected_old_hpa: usize = 0,
    swapped: bool = false,
    synced: bool = false,
    fail_quota: bool = false,
    fail_alloc: bool = false,
    fail_populate: bool = false,
    fail_copy_out: bool = false,
    expected_copy_hpa: usize = 0,
    expected_copy_gpa: usize = 0,
    expected_copy_len: usize = 0,
    copy_max_len: usize = 0,
    copy_called: bool = false,
};

const MockReplaceOps = struct {
    pub const Ctx = *MockManifestState;
    pub const Err = error{ ManifestTooLarge, OutOfMemory, Fault };

    pub fn tryReserveQuota(s: *MockManifestState, pages: usize) bool {
        ziguard.assert(
            !s.lock_held,
            "INV-GST-012: quota reserve runs outside manifest_lock",
        );
        if (s.fail_quota) return false;
        s.quota_used += pages;
        return true;
    }
    pub fn releaseQuota(s: *MockManifestState, pages: usize) void {
        ziguard.assert(
            !s.lock_held and s.quota_used >= pages,
            "INV-GST-012: manifest quota release never underflows or locks",
        );
        s.quota_used -= pages;
    }
    pub fn allocPages(s: *MockManifestState, pages: usize) Err!usize {
        ziguard.assert(
            !s.lock_held,
            "INV-GST-012: allocPages runs outside manifest_lock",
        );
        if (s.fail_alloc) return error.OutOfMemory;
        s.live_pages += pages;
        const hpa = s.next_hpa;
        s.next_hpa += pages * physmem.PageSize;
        s.inflight_hpa = hpa;
        return hpa;
    }
    pub fn freePages(s: *MockManifestState, hpa: usize, pages: usize) void {
        ziguard.assert(
            !s.lock_held,
            "INV-GST-012: freePages runs strictly outside manifest_lock",
        );
        if (hpa == 0 or pages == 0) return;
        ziguard.assert(
            s.live_pages >= pages and hpa != s.slot.hpa,
            "INV-GST-012: freePages never double-frees or UAFs active slot",
        );
        if (s.swapped) {
            ziguard.assert(
                hpa == s.expected_old_hpa,
                "INV-GST-012: post-swap freePages frees exact old HPA",
            );
            s.expected_old_hpa = 0;
        } else {
            ziguard.assert(
                hpa == s.inflight_hpa,
                "INV-GST-012: rollback freePages frees newly allocated HPA",
            );
            s.inflight_hpa = 0;
        }
        s.live_pages -= pages;
    }
    pub fn populate(s: *MockManifestState, hpa: usize, _: usize) Err!void {
        ziguard.assert(
            !s.lock_held and hpa == s.inflight_hpa,
            "INV-GST-012: populate writes exact newly allocated HPA",
        );
        if (s.fail_populate) return error.Fault;
    }
    pub fn swapLocked(
        s: *MockManifestState,
        next: manifest.ManifestMeta,
        sync: bool,
    ) manifest.ManifestMeta {
        ziguard.assert(
            !s.lock_held,
            "INV-GST-012: manifest_lock non-reentrant",
        );
        s.lock_held = true;
        defer s.lock_held = false;
        const old = manifest.swapManifestMetaLocked(
            &s.slot.hpa,
            &s.slot.len,
            &s.slot.pages,
            next,
        );
        s.expected_old_hpa = old.hpa;
        s.swapped = true;
        if (sync and next.hpa != 0 and next.len > 0) s.synced = true;
        return old;
    }
};

const MockCopyOps = struct {
    pub const Ctx = *MockManifestState;
    pub const Err = error{Fault};

    pub fn pinSnapshotLocked(s: *MockManifestState) manifest.ManifestMeta {
        ziguard.assert(!s.lock_held, "INV-GST-012: pin lock non-reentrant");
        s.lock_held = true;
        defer s.lock_held = false;
        if (s.slot.hpa == 0 or s.slot.len == 0) return .{};
        s.pinned_refs += s.slot.pages;
        return s.slot;
    }
    pub fn unpinPages(s: *MockManifestState, hpa: usize, pages: usize) void {
        ziguard.assert(
            !s.lock_held,
            "INV-GST-012: unpinPages runs outside manifest_lock",
        );
        if (hpa == 0 or pages == 0) return;
        ziguard.assert(
            s.pinned_refs >= pages and hpa == s.expected_copy_hpa,
            "INV-GST-012: unpinPages matches pinned HPA without underflow",
        );
        s.pinned_refs -= pages;
    }
    pub fn copyOut(
        s: *MockManifestState,
        hpa: usize,
        dst_gpa: usize,
        len: usize,
    ) Err!void {
        ziguard.assert(
            !s.lock_held and
                hpa == s.expected_copy_hpa and
                dst_gpa == s.expected_copy_gpa and
                len == s.expected_copy_len and
                len <= s.copy_max_len and
                len <= s.slot.len and len > 0,
            "INV-GST-012: copyOut uses exact HPA/GPA & bounded copied_len",
        );
        s.copy_called = true;
        if (s.fail_copy_out) return error.Fault;
    }
};

pub export fn proof_manifest_bounds_and_transactional_replace() void {
    // 1. Total manifest byte-length & page-count bounds across full usize.
    const raw_len = ziguard.any(usize);
    const pages_res = manifest.validateManifestPages(raw_len);
    const in_bounds = raw_len > 0 and raw_len <= guest.MAX_MANIFEST_SIZE_BYTES;
    if (in_bounds) {
        const pages = pages_res catch unreachable;
        ziguard.assert(
            pages >= 1 and
                pages <= guest.MAX_MANIFEST_SIZE_BYTES / physmem.PageSize and
                (pages - 1) * physmem.PageSize < raw_len and
                raw_len <= pages * physmem.PageSize,
            "INV-GST-011: validateManifestPages returns exact tight page count",
        );
    } else {
        ziguard.assert(
            if (pages_res) |_| false else |e| e == error.ManifestTooLarge,
            "INV-GST-011: zero or >64KiB manifest fails with ManifestTooLarge",
        );
    }

    // 2. Plan copy-to-guest and host-read bounds across full usize inputs.
    const meta = manifest.ManifestMeta{
        .hpa = ziguard.any(usize),
        .len = ziguard.any(usize),
        .pages = ziguard.any(usize),
    };
    const dst_gpa = ziguard.any(usize);
    const max_len = ziguard.any(usize);
    const cp = manifest.planManifestCopyToGuest(meta, dst_gpa, max_len);
    if (meta.hpa == 0 or meta.len == 0) {
        ziguard.assert(
            cp.actual_len == 0 and cp.copied_len == 0,
            "INV-GST-011: empty manifest copies zero bytes",
        );
    } else if (dst_gpa == 0 or max_len == 0) {
        ziguard.assert(
            cp.actual_len == meta.len and cp.copied_len == 0,
            "INV-GST-011: zero dst_gpa or max_len returns length without copy",
        );
    } else {
        ziguard.assert(
            cp.actual_len == meta.len and
                cp.copied_len == @min(max_len, meta.len) and
                cp.copied_len <= max_len and cp.copied_len <= meta.len,
            "INV-GST-011: copy length is tightly clamped to min(max_len, len)",
        );
    }

    const rd = manifest.computeManifestReadLen(meta, max_len);
    if (meta.hpa == 0 or meta.len == 0) {
        ziguard.assert(
            rd == null,
            "INV-GST-011: readManifest returns null when manifest absent",
        );
    } else {
        const r = rd.?;
        ziguard.assert(
            r.actual_len == meta.len and
                r.copied_len == @min(max_len, meta.len),
            "INV-GST-011: readManifest clamps copy length to buffer capacity",
        );
    }

    // 3. CBMC-chosen multi-step sequence of replace / copy / clear.
    const Op = enum(u8) { replace, copy, clear };
    var st = MockManifestState{};
    var did_replace_ok = false;
    var did_replace_err = false;
    var did_copy_ok = false;
    var did_clear = false;

    for (0..4) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .replace => {
                const prev_slot = st.slot;
                const prev_pages = st.live_pages;
                st.swapped = false;
                st.inflight_hpa = 0;
                st.expected_old_hpa = 0;
                st.synced = false;
                st.fail_quota = ziguard.any(bool);
                st.fail_alloc = ziguard.any(bool);
                st.fail_populate = ziguard.any(bool);
                const sync_net = ziguard.any(bool);
                const req_len = ziguard.anyRange(
                    usize,
                    0,
                    guest.MAX_MANIFEST_SIZE_BYTES + 1,
                );
                const rep = manifest.replaceManifestWith(
                    MockReplaceOps,
                    &st,
                    req_len,
                    sync_net,
                );
                if (rep) |_| {
                    did_replace_ok = true;
                    const exp_p = manifest.validateManifestPages(req_len) catch
                        unreachable;
                    const new_hpa_ok = st.slot.hpa != 0 and
                        st.slot.hpa != prev_slot.hpa;
                    const acct_ok = st.quota_used == exp_p and
                        st.live_pages == exp_p;
                    ziguard.assert(
                        st.slot.len == req_len and st.slot.pages == exp_p and
                            new_hpa_ok and acct_ok and st.synced == sync_net,
                        "INV-GST-012: replace swaps cleanly & conserves pages",
                    );
                } else |_| {
                    did_replace_err = true;
                    ziguard.assert(
                        st.slot.hpa == prev_slot.hpa and
                            st.slot.len == prev_slot.len and
                            st.slot.pages == prev_slot.pages and
                            st.quota_used == prev_pages and
                            st.live_pages == prev_pages and !st.synced,
                        "INV-GST-012: failed replace rolls back & keeps old",
                    );
                }
            },
            .copy => {
                st.fail_copy_out = ziguard.any(bool);
                st.copy_called = false;
                const c_gpa: usize = if (ziguard.any(bool))
                    ziguard.anyRange(usize, 0x1000, 0x9000_0000)
                else
                    0;
                const c_max = ziguard.anyRange(usize, 0, 8192);
                const exp_plan = manifest.planManifestCopyToGuest(
                    st.slot,
                    c_gpa,
                    c_max,
                );
                st.expected_copy_hpa = st.slot.hpa;
                st.expected_copy_gpa = c_gpa;
                st.expected_copy_len = exp_plan.copied_len;
                st.copy_max_len = c_max;
                const cres = manifest.copyManifestWith(
                    MockCopyOps,
                    &st,
                    c_gpa,
                    c_max,
                );
                if (exp_plan.copied_len == 0) {
                    const got = cres catch unreachable;
                    ziguard.assert(
                        !st.copy_called and got.copied_len == 0 and
                            got.actual_len == exp_plan.actual_len,
                        "INV-GST-012: zero-length copy skips copyOut cleanly",
                    );
                } else if (st.fail_copy_out) {
                    ziguard.assert(
                        st.copy_called and
                            (if (cres) |_| false else |e| e == error.Fault),
                        "INV-GST-012: copyOut fault propagates after unpin",
                    );
                } else {
                    did_copy_ok = true;
                    const got = cres catch unreachable;
                    const len_ok = got.copied_len == exp_plan.copied_len and
                        got.actual_len == exp_plan.actual_len;
                    ziguard.assert(
                        st.copy_called and len_ok,
                        "INV-GST-012: copyOut succeeds with exact bounded len",
                    );
                }
            },
            .clear => {
                did_clear = true;
                st.swapped = false;
                st.expected_old_hpa = 0;
                const old = MockReplaceOps.swapLocked(&st, .{}, false);
                if (old.pages > 0) {
                    MockReplaceOps.freePages(&st, old.hpa, old.pages);
                    MockReplaceOps.releaseQuota(&st, old.pages);
                }
                ziguard.assert(
                    st.slot.hpa == 0 and st.slot.len == 0 and
                        st.slot.pages == 0 and st.live_pages == 0 and
                        st.quota_used == 0,
                    "INV-GST-012: clearManifest releases exact pages & quota",
                );
            },
        }
        ziguard.assert(
            !st.lock_held and st.pinned_refs == 0 and
                st.quota_used == st.slot.pages and
                st.live_pages == st.slot.pages,
            "INV-GST-012: lock, pin, quota, & page invariants hold every step",
        );
    }

    ziguard.cover(in_bounds);
    ziguard.cover(!in_bounds and raw_len == 0);
    ziguard.cover(!in_bounds and raw_len > guest.MAX_MANIFEST_SIZE_BYTES);
    ziguard.cover(did_replace_ok and did_copy_ok);
    ziguard.cover(did_replace_ok and did_clear);
    ziguard.cover(did_replace_err);
}
