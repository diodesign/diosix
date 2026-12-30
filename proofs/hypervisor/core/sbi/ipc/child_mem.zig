// Formal verification proofs for GAP-001 foreign-map aperture & revocation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const aperture = hv.child_mem_aperture;
const gate = hv.child_mem_gate;
const interleave = @import("models").interleave;

pub const panic = ziguard.panic;

pub export fn proof_foreign_map_aperture_and_flags() void {
    const p_ram = aperture.RamWindow{
        .base_gpa = ziguard.any(usize),
        .range_size = ziguard.any(usize),
        .base_hpa = ziguard.any(usize),
    };
    const c_ram = aperture.RamWindow{
        .base_gpa = ziguard.any(usize),
        .range_size = ziguard.any(usize),
        .base_hpa = ziguard.any(usize),
    };
    const p_gpa = ziguard.any(usize);
    const c_gpa = ziguard.any(usize);
    const sz = ziguard.any(usize);
    const flags = ziguard.any(u64);

    const ap_ok = aperture.isValidParentAperture(p_ram, p_gpa, sz);
    const cr_ok = aperture.isValidChildRange(c_ram, c_gpa, sz);
    const fl_ok = aperture.isValidMapFlags(flags);
    const all_ok = aperture.satisfiesApertureInvariant(
        p_ram,
        c_ram,
        p_gpa,
        c_gpa,
        sz,
        flags,
    );

    ziguard.assert(
        all_ok == (ap_ok and cr_ok and fl_ok),
        "INV-MEM-002: satisfiesApertureInvariant matches component checks",
    );

    if (ap_ok) {
        const p_end = p_gpa + sz;
        const ap_end = aperture.DIOSIX_CHILD_MEM_BASE +
            aperture.DIOSIX_CHILD_MEM_MAX_SIZE;
        ziguard.assert(
            sz > 0 and (sz % aperture.PAGE_SIZE) == 0 and
                (p_gpa % aperture.PAGE_SIZE) == 0,
            "INV-MEM-002: valid parent aperture is non-empty and page-aligned",
        );
        ziguard.assert(
            p_end > p_gpa and p_end <= aperture.MAX_GPA and
                p_gpa >= aperture.DIOSIX_CHILD_MEM_BASE and p_end <= ap_end,
            "INV-MEM-002: valid parent aperture fits in 256 MiB & MAX_GPA",
        );
        ziguard.assert(
            !aperture.overlapsOwnRam(p_ram, p_gpa, p_end),
            "INV-MEM-002: valid parent aperture is disjoint from own RAM",
        );
    }

    if (cr_ok) {
        const c_end = c_gpa + sz;
        ziguard.assert(
            c_end > c_gpa and c_end <= aperture.MAX_GPA and
                c_gpa >= c_ram.base_gpa and
                c_end <= c_ram.base_gpa + c_ram.range_size,
            "INV-MEM-002: valid child range stays within child RAM & MAX_GPA",
        );
    }

    const F = sbi.MapChildMemFlags;
    if ((flags & ~F.VALID_MASK) != 0 or
        ((flags & F.READ_ONLY_NO_ALLOC) != 0 and (flags & F.WRITE) != 0))
    {
        ziguard.assert(
            !fl_ok,
            "INV-MEM-002: invalid or conflicting RO_NO_ALLOC|WRITE rejected",
        );
    }

    // Blocked predicate completeness.
    const c_locked = ziguard.any(bool);
    const c_locking = ziguard.any(bool);
    const protected_role = ziguard.any(bool);
    const sealing = ziguard.any(bool);
    const blk = gate.isBlocked(c_locked, c_locking, protected_role, sealing);
    if (c_locked or c_locking or (protected_role and sealing)) {
        ziguard.assert(
            blk,
            "INV-MEM-002: locked/locking/sealing protected child is blocked",
        );
    } else {
        ziguard.assert(
            !blk,
            "INV-MEM-002: unprotected unlocked child is not blocked",
        );
    }

    ziguard.cover(all_ok and (flags & F.READ_ONLY_NO_ALLOC) != 0);
    ziguard.cover(all_ok and (flags & F.WRITE) != 0);
    ziguard.cover(!ap_ok and sz > 0 and
        p_gpa >= aperture.DIOSIX_CHILD_MEM_BASE);
    ziguard.cover(!fl_ok and (flags & F.READ_ONLY_NO_ALLOC) != 0 and
        (flags & F.WRITE) != 0);
    ziguard.cover(blk and protected_role and sealing and !c_locked);
}

const MapperPc = enum(u8) {
    idle,
    announced,
    check_barrier,
    check_locked,
    mapped,
    bumped,
    done,
};

const RevokerPc = enum(u8) {
    idle,
    locking,
    draining,
    swept,
    publishing,
    clearing_barrier,
    done,
};

/// Multi-hart interleaving model directly stepping production `gate.Gate`.
/// Splits the revoker's seal publication (`confidential_locked = true`, then
/// `sealing_in_progress = false`) and the mapper's pre-map block check
/// (transient barrier flags first, then `confidential_locked`) into separate
/// interleavable steps matching production's reverse-order read protocol.
fn ForeignMapSys(comptime num_mappers: u8) type {
    return struct {
        const Self = @This();
        pub const ACTORS: u8 = num_mappers + 1;

        gate_state: gate.Gate = .{},
        mappers: [num_mappers]MapperPc = @splat(.idle),
        mapper_saw_sealing: [num_mappers]bool = @splat(false),
        mapper_saw_conf_locking: [num_mappers]bool = @splat(false),
        revoker: RevokerPc = .idle,

        // Child protection flags & revocation mode (confidential vs seal).
        seal_mode: bool = false,
        protected_role: bool = false,
        confidential_locking: bool = false,
        confidential_locked: bool = false,
        sealing_in_progress: bool = false,

        // Ghost & production alias counters.
        live_aliases: u8 = 0,
        active_foreign_maps: u8 = 0,
        child_mapped_pages: u8 = 0,

        // Reachability witnesses for `ziguard.cover`.
        saw_dekker_retry: bool = false,
        saw_post_rollback: bool = false,
        saw_revoker_sweep: bool = false,
        saw_barrier_handoff: bool = false,

        fn childBlocked(self: *const Self) bool {
            return gate.isBlocked(
                self.confidential_locked,
                self.confidential_locking,
                self.protected_role,
                self.sealing_in_progress,
            );
        }

        pub fn allDone(self: *const Self) bool {
            if (self.revoker != .done) return false;
            inline for (0..num_mappers) |i| {
                if (self.mappers[i] != .done) return false;
            }
            return true;
        }

        pub fn canStep(self: *const Self, actor: u8) bool {
            const gr: gate.GateRef = @constCast(&self.gate_state).ref();
            if (actor < num_mappers) {
                return switch (self.mappers[actor]) {
                    .idle => !gr.revokePending(),
                    .announced, .check_barrier, .check_locked => true,
                    .mapped, .bumped => true,
                    .done => false,
                };
            }
            return switch (self.revoker) {
                .idle, .locking, .swept => true,
                .publishing, .clearing_barrier => true,
                .draining => gr.isDrained(),
                .done => false,
            };
        }

        pub fn step(self: *Self, actor: u8) void {
            const gr: gate.GateRef = self.gate_state.ref();
            if (actor < num_mappers) {
                switch (self.mappers[actor]) {
                    .idle => {
                        gr.announce();
                        self.mappers[actor] = .announced;
                    },
                    .announced => {
                        if (gr.confirmNoRevoke()) {
                            self.mappers[actor] = .check_barrier;
                        } else {
                            gr.retract();
                            self.saw_dekker_retry = true;
                            self.mappers[actor] = .idle;
                        }
                    },
                    .check_barrier => {
                        // Production reads transient barriers before sealed.
                        self.mapper_saw_sealing[actor] =
                            self.sealing_in_progress;
                        self.mapper_saw_conf_locking[actor] =
                            self.confidential_locking;
                        if (self.seal_mode and self.confidential_locked and
                            self.sealing_in_progress)
                        {
                            self.saw_barrier_handoff = true;
                        }
                        self.mappers[actor] = .check_locked;
                    },
                    .check_locked => {
                        const blocked = gate.isBlocked(
                            self.confidential_locked,
                            self.mapper_saw_conf_locking[actor],
                            self.protected_role,
                            self.mapper_saw_sealing[actor],
                        );
                        if (blocked) {
                            gr.retract();
                            self.mappers[actor] = .done;
                        } else {
                            self.live_aliases += 1;
                            self.mappers[actor] = .mapped;
                        }
                    },
                    .mapped => {
                        if (self.childBlocked()) {
                            self.live_aliases -= 1;
                            self.saw_post_rollback = true;
                            gr.retract();
                            self.mappers[actor] = .done;
                        } else {
                            self.child_mapped_pages += 1;
                            self.active_foreign_maps += 1;
                            self.mappers[actor] = .bumped;
                        }
                    },
                    .bumped => {
                        gr.retract();
                        self.mappers[actor] = .done;
                    },
                    .done => {},
                }
                return;
            }
            switch (self.revoker) {
                .idle => {
                    if (self.seal_mode) {
                        self.sealing_in_progress = true;
                    } else {
                        self.confidential_locking = true;
                    }
                    self.revoker = .locking;
                },
                .locking => {
                    if (gr.tryClaimRevoke()) {
                        self.revoker = .draining;
                    }
                },
                .draining => {
                    const need_sweep = self.active_foreign_maps > 0 or
                        self.child_mapped_pages > 0 or
                        self.seal_mode;
                    if (need_sweep) {
                        if (self.live_aliases > 0) {
                            self.saw_revoker_sweep = true;
                        }
                        self.live_aliases = 0;
                        self.active_foreign_maps = 0;
                        self.child_mapped_pages = 0;
                    }
                    self.revoker = .swept;
                },
                .swept => {
                    gr.releaseRevoke();
                    self.revoker = .publishing;
                },
                .publishing => {
                    self.confidential_locked = true;
                    self.revoker = if (self.seal_mode)
                        .clearing_barrier
                    else
                        .done;
                },
                .clearing_barrier => {
                    self.sealing_in_progress = false;
                    self.revoker = .done;
                },
                .done => {},
            }
        }

        pub fn invariant(self: *const Self) bool {
            const rev = self.gate_state.revoke_in_progress.load(.acquire);
            const inf = self.gate_state.in_flight.load(.acquire);
            if (rev > 1 or inf > num_mappers) return false;

            // Once confidential_locked is published, zero live aliases remain.
            if (self.confidential_locked and self.live_aliases != 0) {
                return false;
            }
            // During post-drain revocation sweep, no mapper may be inside CS.
            if (self.revoker == .swept) {
                if (inf != 0 or self.live_aliases != 0) return false;
                inline for (0..num_mappers) |i| {
                    const m = self.mappers[i];
                    if (m == .check_barrier or m == .check_locked or
                        m == .mapped or m == .bumped)
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    };
}

pub export fn proof_foreign_map_revoke_two_hart() void {
    const seal_mode = ziguard.any(bool);
    var sys = ForeignMapSys(1){
        .seal_mode = seal_mode,
        .protected_role = seal_mode,
    };

    interleave.runInterleaved(
        ForeignMapSys(1),
        &sys,
        17,
        "INV-MEM-002: 2-hart foreign-map revocation preserves zero live alias",
    );

    if (sys.allDone()) {
        ziguard.assert(
            sys.live_aliases == 0 and
                sys.gate_state.ref().inFlightCount() == 0 and
                !sys.gate_state.ref().revokePending(),
            "INV-MEM-002: 2-hart revoke completes with zero aliases",
        );
    }

    ziguard.cover(sys.allDone() and sys.saw_dekker_retry);
    ziguard.cover(sys.allDone() and sys.saw_post_rollback);
    ziguard.cover(sys.allDone() and sys.saw_revoker_sweep);
    ziguard.cover(sys.allDone() and sys.seal_mode);
    ziguard.cover(sys.allDone() and sys.saw_barrier_handoff);
}

pub export fn proof_foreign_map_revoke_three_hart() void {
    const seal_mode = ziguard.any(bool);
    var sys = ForeignMapSys(2){
        .seal_mode = seal_mode,
        .protected_role = seal_mode,
    };

    interleave.runInterleaved(
        ForeignMapSys(2),
        &sys,
        16,
        "INV-MEM-002: 3-hart foreign-map revocation preserves zero live alias",
    );

    if (sys.allDone()) {
        ziguard.assert(
            sys.live_aliases == 0 and
                sys.gate_state.ref().inFlightCount() == 0 and
                !sys.gate_state.ref().revokePending(),
            "INV-MEM-002: 3-hart revoke completes with zero aliases",
        );
    }

    ziguard.cover(sys.allDone() and sys.saw_post_rollback);
    ziguard.cover(sys.allDone() and sys.saw_revoker_sweep);
    ziguard.cover(sys.allDone() and sys.saw_dekker_retry);
    ziguard.cover(sys.allDone() and sys.saw_barrier_handoff);
}
