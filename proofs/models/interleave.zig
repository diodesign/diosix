// Bounded N-actor sequential interleaving driver for SMP concurrency proofs.
//
// Nondeterministically picks an enabled actor at each step, executes one
// atomic transition, and asserts both the caller's safety invariant and
// deadlock freedom (while any actor remains unfinished, at least one actor
// must be enabled to step).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");

/// Steps `sys` for at most `max_steps` nondeterministic actor transitions.
///
/// `Sys` must expose:
/// - `pub const ACTORS: u8` (>= 1)
/// - `pub fn allDone(self: *const Sys) bool`
/// - `pub fn canStep(self: *const Sys, actor: u8) bool`
/// - `pub fn step(self: *Sys, actor: u8) void`
/// - `pub fn invariant(self: *const Sys) bool`
pub fn runInterleaved(
    comptime Sys: type,
    sys: *Sys,
    comptime max_steps: usize,
    comptime inv_msg: []const u8,
) void {
    comptime {
        std.debug.assert(Sys.ACTORS >= 1);
    }

    ziguard.assert(sys.invariant(), inv_msg);

    var step_idx: usize = 0;
    while (step_idx < max_steps) : (step_idx += 1) {
        if (sys.allDone()) break;

        var enabled: [Sys.ACTORS]bool = @splat(false);
        var any_enabled = false;
        inline for (0..Sys.ACTORS) |i| {
            const ok = sys.canStep(@intCast(i));
            enabled[i] = ok;
            if (ok) any_enabled = true;
        }
        ziguard.assert(any_enabled, inv_msg);

        const actor = ziguard.anyRange(u8, 0, Sys.ACTORS - 1);
        // ASSUME(model): Interleaving scheduler steps only an enabled actor
        // after deadlock freedom has already been asserted.
        ziguard.assume(enabled[actor]);
        sys.step(actor);
        ziguard.assert(sys.invariant(), inv_msg);
    }
}
