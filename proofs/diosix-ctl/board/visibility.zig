// Formal verification proofs for message board anti-collusion visibility.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const common = ctl.common;
const vis = ctl.board.visibility;

pub const panic = ziguard.panic;

pub export fn proof_board_visibility_anti_collusion() void {
    const caller_cid = ziguard.any(usize);
    const author_cid = ziguard.any(usize);
    const target_cid = ziguard.any(usize);
    const tb_pick = ziguard.anyRange(u8, 0, 4);

    const seen = switch (tb_pick) {
        0 => vis.canCallerSeeEntry(
            caller_cid,
            author_cid,
            target_cid,
            "ops",
            "tripwire_fired",
        ),
        1 => vis.canCallerSeeEntry(
            caller_cid,
            author_cid,
            target_cid,
            "ops",
            "ok",
        ),
        2 => vis.canCallerSeeEntry(
            caller_cid,
            author_cid,
            target_cid,
            "charter-vote",
            "charter_vote",
        ),
        3 => vis.canCallerSeeEntry(
            caller_cid,
            author_cid,
            target_cid,
            "charter",
            "charter_vote",
        ),
        else => vis.canCallerSeeEntry(
            caller_cid,
            author_cid,
            target_cid,
            "general",
            "ok",
        ),
    };

    const is_tripwire = tb_pick == 0;
    const is_vote = tb_pick == 2 or tb_pick == 3;

    if (caller_cid == common.CID_PARENT) {
        ziguard.assert(
            seen,
            "INV-BRD-001: parent CID 0 observes every board entry",
        );
    } else if (is_tripwire) {
        ziguard.assert(
            !seen,
            "INV-BRD-001: ops tripwire_fired hidden from CID_SELF and children",
        );
    } else if (caller_cid == common.CID_SELF) {
        ziguard.assert(
            seen,
            "INV-BRD-001: CID_SELF sees all non-tripwire board entries",
        );
    } else if (author_cid == caller_cid) {
        ziguard.assert(
            seen,
            "INV-BRD-001: child sees its own non-tripwire posts",
        );
    } else if (is_vote) {
        ziguard.assert(
            !seen,
            "INV-BRD-001: peer charter_vote transcripts hidden from children",
        );
    } else {
        const direct_to_child = target_cid == caller_cid;
        const parent_bcast =
            target_cid == 0 and author_cid == common.CID_PARENT;
        ziguard.assert(
            seen == (direct_to_child or parent_bcast),
            "INV-BRD-001: sibling broadcasts & lateral msgs strictly blocked",
        );
    }

    ziguard.cover(caller_cid == 0 and is_tripwire);
    ziguard.cover(caller_cid == 1 and is_tripwire);
    ziguard.cover(caller_cid == 2 and author_cid == 3 and target_cid == 0);
    ziguard.cover(caller_cid == 2 and author_cid == 0 and target_cid == 0);
    ziguard.cover(caller_cid == 2 and author_cid != 2 and is_vote);
    ziguard.cover(caller_cid == 2 and author_cid == 2 and is_vote);
}

fn specPlainVisible(caller: usize, author: usize, target: usize) bool {
    if (caller == common.CID_PARENT or caller == common.CID_SELF) return true;
    if (author == caller or target == caller) return true;
    return target == 0 and author == common.CID_PARENT;
}

pub export fn proof_board_visibility_filter_and_count() void {
    const caller_cid = ziguard.anyRange(usize, 0, 4);
    const since_seq = ziguard.anyRange(u64, 0, 8);
    const f_pick = ziguard.anyRange(u8, 0, 2);

    const z_hash: [vis.SHA256_HEX_LEN]u8 = @splat('0');
    const a0 = ziguard.anyRange(usize, 0, 4);
    const t0 = ziguard.anyRange(usize, 0, 4);
    const a1 = ziguard.anyRange(usize, 0, 4);
    const t1 = ziguard.anyRange(usize, 0, 4);

    const e0 = vis.BoardEntry{
        .seq = 5,
        .ts = 10,
        .author_cid = a0,
        .target_cid = t0,
        .topic = "net",
        .prev_hash = z_hash,
        .hash = z_hash,
        .body = "ok",
    };
    const e1 = vis.BoardEntry{
        .seq = 6,
        .ts = 20,
        .author_cid = a1,
        .target_cid = t1,
        .topic = "cmd",
        .prev_hash = z_hash,
        .hash = z_hash,
        .body = "hi",
    };
    const entries = [_]vis.BoardEntry{ e0, e1 };

    const v0 = switch (f_pick) {
        0 => vis.isEntryVisibleToCaller(e0, caller_cid, null, since_seq),
        1 => vis.isEntryVisibleToCaller(e0, caller_cid, "", since_seq),
        else => vis.isEntryVisibleToCaller(e0, caller_cid, "cmd", since_seq),
    };
    const c0 = specPlainVisible(caller_cid, a0, t0);
    const c1 = specPlainVisible(caller_cid, a1, t1);
    ziguard.assert(
        v0 == (e0.seq > since_seq and f_pick != 2 and c0),
        "INV-BRD-001: isEntryVisibleToCaller enforces seq, topic, & ACL",
    );

    const cnt = vis.countVisibleEntries(&entries, caller_cid);
    const exp_cnt: u64 = @as(u64, @intFromBool(c0)) +
        @as(u64, @intFromBool(c1));
    ziguard.assert(
        cnt == exp_cnt and cnt <= entries.len,
        "INV-BRD-001: countVisibleEntries matches exact visible count",
    );
    if (caller_cid == common.CID_PARENT) {
        ziguard.assert(
            cnt == entries.len,
            "INV-BRD-001: parent CID 0 count equals total entries",
        );
    }

    ziguard.cover(v0 and f_pick == 0);
    ziguard.cover(!v0 and f_pick == 2);
    ziguard.cover(!v0 and since_seq >= 5);
    ziguard.cover(caller_cid == 0 and cnt == 2);
    ziguard.cover(caller_cid >= 2 and cnt == 0);
    ziguard.cover(caller_cid >= 2 and cnt == 1);
}
