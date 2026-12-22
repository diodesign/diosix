// Diosix Hypervisor Guest Management CLI — Unit & Integration Tests.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const testing = std.testing;
const main = @import("../main.zig");
const api = main.api;
const manifest = main.manifest;
const catalog = main.catalog;
const passkey = main.passkey;
const installer = main.installer;
const charter = main.charter;
const sysconfig = main.sysconfig;
const common = main.common;
const loader = main.loader;
const ssh = main.ssh;
const storage = main.storage;
const vm = main.vm;
const host = main.host;
const governance = main.governance;

const CID_PARENT = common.CID_PARENT;
const CID_SELF = common.CID_SELF;
const MAX_PATH_LEN = common.MAX_PATH_LEN;
const parseCid = common.parseCid;
const isArch = common.isArch;
const parseMemorySizeMb = common.parseMemorySizeMb;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const matchTarget = common.matchTarget;

const TEST_SHORT_BUF_LEN: usize = 32;
const TEST_VERSION_MAX_SIZE: usize = 1024;
const TEST_MISSING_MAX_SIZE: usize = 4096;

test {
    inline for (.{
        @This(),
        api,
        manifest,
        catalog,
        passkey,
        installer,
        charter,
        sysconfig,
        common,
        loader,
        ssh,
        storage,
        vm,
        host,
        governance,
        main.pkg,
        main.board,
        main.agent,
        main.swarm,
        main.personal,
        main.tripwire,
        @import("../personal/config.zig"),
        @import("../personal/launch.zig"),
        @import("../vm/passthrough.zig"),
        @import("../agent/admin.zig"),
        @import("../agent/admin/key_input.zig"),
        @import("../agent/admin/models.zig"),
        @import("../agent/admin/quota.zig"),
        @import("../agent/autonomy.zig"),
        @import("../agent/autonomy/actions.zig"),
        @import("../agent/autonomy/actions/vm_ops.zig"),
        @import("../agent/autonomy/alert.zig"),
        @import("../agent/autonomy/capture.zig"),
        @import("../agent/autonomy/drift.zig"),
        @import("../agent/autonomy/exec.zig"),
        @import("../agent/autonomy/prompt.zig"),
        @import("../agent/autonomy/telemetry.zig"),
        @import("../agent/chat.zig"),
        @import("../agent/chat/compact.zig"),
        @import("../agent/chat/context.zig"),
        @import("../agent/chat/editor.zig"),
        @import("../agent/chat/render.zig"),
        @import("../agent/chat/tools.zig"),
        @import("../agent/chat/tui.zig"),
        @import("../agent/chat/turn.zig"),
        @import("../agent/daemon.zig"),
        @import("../agent/skills.zig"),
        @import("../agent/skills/loader.zig"),
        @import("../agent/config.zig"),
        @import("../agent/config/byom.zig"),
        @import("../agent/config/creds.zig"),
        @import("../agent/config/parser.zig"),
        @import("../agent/fence.zig"),
        @import("../agent/fence/store.zig"),
        @import("../agent/gateway.zig"),
        @import("../agent/gateway/backend.zig"),
        @import("../agent/gateway/diversity.zig"),
        @import("../agent/gateway/stream.zig"),
        @import("../agent/gateway/stream/client.zig"),
        @import("../agent/gateway/stream/sse.zig"),
        @import("../agent/gateway/upstream.zig"),
        @import("../agent/ledger.zig"),
        @import("../agent/ledger/store.zig"),
        @import("../agent/llm.zig"),
        @import("../agent/llm/policy.zig"),
        @import("../agent/loop.zig"),
        @import("../agent/loop/history.zig"),
        @import("../agent/loop/proc.zig"),
        @import("../agent/loop/vote.zig"),
        @import("../agent/proxy.zig"),
        @import("../auth.zig"),
        @import("../auth/enroll.zig"),
        @import("../board/admin.zig"),
        @import("../board/provenance.zig"),
        @import("../board/server.zig"),
        @import("../board/store.zig"),
        @import("../board/store/policy.zig"),
        @import("../board/visibility.zig"),
        @import("../catalog/format.zig"),
        @import("../console.zig"),
        @import("../charter/amend.zig"),
        @import("../charter/bundle.zig"),
        @import("../charter/bundle/reader.zig"),
        @import("../charter/cmd.zig"),
        @import("../charter/contract.zig"),
        @import("../charter/contract/board.zig"),
        @import("../charter/crypto.zig"),
        @import("../charter/ops.zig"),
        @import("../charter/ops/cmd.zig"),
        @import("../charter/sign.zig"),
        @import("../charter/status.zig"),
        @import("../charter/toml.zig"),
        @import("../charter/toml/fields.zig"),
        @import("../charter/whisper.zig"),
        @import("../swarm/client.zig"),
        @import("../swarm/enroll.zig"),
        @import("../swarm/envelope.zig"),
        @import("../swarm/envelope/keys.zig"),
        @import("../swarm/envelope/open.zig"),
        @import("../swarm/envelope/replay.zig"),
        @import("../swarm/fencing.zig"),
        @import("../swarm/protocol.zig"),
        @import("../swarm/server.zig"),
        @import("../common/output.zig"),
        @import("../dns.zig"),
        @import("../dns/cache.zig"),
        @import("../dns/fanout.zig"),
        @import("../dns/inspect.zig"),
        @import("../dns/packet.zig"),
        @import("../dns/policy.zig"),
        @import("../dns/report.zig"),
        @import("../dns/secret_exfil.zig"),
        @import("../dns/server.zig"),
        @import("../dns/store.zig"),
        @import("../dns/transport.zig"),
        @import("../host/info.zig"),
        @import("../image.zig"),
        @import("../image/import.zig"),
        @import("../image/pull.zig"),
        @import("../loader/pe.zig"),
        @import("../manifest/cmd.zig"),
        @import("../manifest/cmd/ops.zig"),
        @import("../manifest/lexer.zig"),
        @import("../manifest/policy.zig"),
        @import("../net.zig"),
        @import("../net/http.zig"),
        @import("../net/http/peer.zig"),
        @import("../pkg/acl.zig"),
        @import("../pkg/index.zig"),
        @import("../pkg/mission.zig"),
        @import("../pkg/mission/io.zig"),
        @import("../pkg/policy.zig"),
        @import("../pkg/server.zig"),
        @import("../registry.zig"),
        @import("../snapshot.zig"),
        @import("../snapshot/restore.zig"),
        @import("../ssh/sync.zig"),
        @import("../storage/disk.zig"),
        @import("../sysconfig/parser.zig"),
        @import("../tripwire.zig"),
        @import("../tripwire/andon.zig"),
        @import("../tripwire/andon/forensics.zig"),
        @import("../tripwire/andon/ledger.zig"),
        @import("../tripwire/andon/ledger_rotate.zig"),
        @import("../tripwire/andon/rate_limit.zig"),
        @import("../tripwire/canary.zig"),
        @import("../tripwire/canary/nonce.zig"),
        @import("../tripwire/decoy.zig"),
        @import("../tripwire/decoy/policy.zig"),
        @import("../tripwire/fim.zig"),
        @import("../tripwire/fim/alert.zig"),
        @import("../tripwire/fim/ports.zig"),
        @import("../tripwire/fim/scan.zig"),
        @import("../tripwire/http_trap.zig"),
        @import("../tripwire/http_trap/child_dlp.zig"),
        @import("../tripwire/http_trap/decode.zig"),
        @import("../tripwire/http_trap/dlp.zig"),
        @import("../tripwire/ids.zig"),
        @import("../tripwire/ids/config.zig"),
        @import("../tripwire/ids/store.zig"),
        @import("../tripwire/siem.zig"),
        @import("../tripwire/siem/cli.zig"),
        @import("../tripwire/siem/cursor.zig"),
        @import("../tripwire/siem/format.zig"),
        @import("../tripwire/siem/pipe.zig"),
        @import("../tripwire/siem/sink.zig"),
        @import("../tripwire/siem/ssrf.zig"),
        @import("../tripwire/siem/taxonomy.zig"),
        @import("../tripwire/siem/tls.zig"),
        @import("../tripwire/views.zig"),
        @import("../vm/clone.zig"),
        @import("../vm/fdt_patch.zig"),
        @import("../vm/info.zig"),
        @import("../vm/install.zig"),
        @import("../vm/owned.zig"),
        @import("../vm/restart.zig"),
        @import("../vm/run.zig"),
        @import("../vm/run/policy.zig"),
        @import("../vm/stage.zig"),
        @import("../whisper.zig"),
        @import("board_http.zig"),
        @import("cli.zig"),
    }) |mod| testing.refAllDecls(mod);
    testing.refAllDecls(@This());
}

test "parseCid resolution" {
    try testing.expectEqual(CID_SELF, try parseCid("self"));
    try testing.expectEqual(CID_PARENT, try parseCid("parent"));
    try testing.expectEqual(@as(usize, 2), try parseCid("2"));
    try testing.expectEqual(@as(usize, 42), try parseCid("42"));
    try testing.expectError(error.InvalidCharacter, parseCid("invalid"));
}

test "isArch target detection" {
    try testing.expect(isArch("riscv64"));
    try testing.expect(isArch("riscv32"));
    try testing.expect(isArch("aarch64"));
    try testing.expect(isArch("x86_64"));
    try testing.expect(!isArch("x86"));
    try testing.expect(!isArch("arm"));
    try testing.expect(!isArch("mips"));
    try testing.expect(!isArch("other"));
}

test "parseMemorySizeMb unit conversions" {
    try testing.expectEqual(@as(usize, 256), parseMemorySizeMb("256 MB"));
    try testing.expectEqual(@as(usize, 256), parseMemorySizeMb("256MB"));
    try testing.expectEqual(@as(usize, 256), parseMemorySizeMb("256M"));
    try testing.expectEqual(@as(usize, 2048), parseMemorySizeMb("2GiB"));
    try testing.expectEqual(@as(usize, 2048), parseMemorySizeMb("2GB"));
    try testing.expectEqual(@as(usize, 2048), parseMemorySizeMb("2G"));
    try testing.expectEqual(@as(usize, 1), parseMemorySizeMb("1024KB"));
    try testing.expectEqual(@as(usize, 1), parseMemorySizeMb("1024K"));
    try testing.expectEqual(@as(usize, 512), parseMemorySizeMb("512"));
}

test "readBinaryFile error handling" {
    try testing.expectError(
        error.FileNotFound,
        readBinaryFile(
            "/nonexistent/file/path/here.bin",
            TEST_MISSING_MAX_SIZE,
        ),
    );

    const content = try readBinaryFile("VERSION", TEST_VERSION_MAX_SIZE);
    defer unmapBinaryFile(content);
    try testing.expect(content.len > 0);
}

test "guest registry serialization and query parsing" {
    const test_registry =
        \\[[guests]]
        \\cid = 2
        \\name = "user"
        \\vcpus = 2
        \\ram = "256 MB"
        \\ip = "10.0.3.2"
        \\trust = "untrusted"
        \\status = "running"
        \\
        \\[[guests]]
        \\cid = 3
        \\name = "sys-domain"
        \\vcpus = 4
        \\ram = "2GiB"
        \\ip = "10.0.3.3"
        \\trust = "trusted"
        \\status = "running"
        \\
    ;

    var iter = common.GuestRegistryIter.init(test_registry);
    var guest_count: usize = 0;
    var found_user = false;
    var found_sys = false;

    while (iter.next()) |entry| {
        guest_count += 1;
        if (std.mem.eql(u8, entry.name, "user")) found_user = true;
        if (std.mem.eql(u8, entry.name, "sys-domain")) found_sys = true;
    }

    try testing.expectEqual(@as(usize, 2), guest_count);
    try testing.expect(found_user);
    try testing.expect(found_sys);
}

test "matchTarget resolution" {
    try testing.expect(matchTarget("user", 0, 2, "user"));
    try testing.expect(matchTarget("user", 2, 2, "user"));
    try testing.expect(matchTarget("2", 2, 2, "user"));
    try testing.expect(!matchTarget("sys", 0, 3, "sys-domain"));
    try testing.expect(matchTarget("sys-domain", 0, 3, "sys-domain"));
    try testing.expect(!matchTarget("other", 0, 2, "user"));
}

test "RAM string formatting normalization" {
    var buf1: [TEST_SHORT_BUF_LEN]u8 = undefined;
    var buf2: [TEST_SHORT_BUF_LEN]u8 = undefined;
    var buf3: [TEST_SHORT_BUF_LEN]u8 = undefined;

    const s1 = try std.fmt.bufPrint(
        &buf1,
        "{d} MB",
        .{parseMemorySizeMb("256M")},
    );
    const s2 = try std.fmt.bufPrint(
        &buf2,
        "{d} MB",
        .{parseMemorySizeMb("512 MB")},
    );
    const s3 = try std.fmt.bufPrint(
        &buf3,
        "{d} MB",
        .{parseMemorySizeMb("2GiB")},
    );

    try testing.expectEqualStrings("256 MB", s1);
    try testing.expectEqualStrings("512 MB", s2);
    try testing.expectEqualStrings("2048 MB", s3);
}

test "disk name validation and memory size negative cases" {
    const disk = @import("../storage/disk.zig");
    try testing.expect(
        disk.isSafeNameUnderDir("user-data", sysconfig.DEFAULT_DISKS_DIR),
    );
    try testing.expect(
        !disk.isSafeNameUnderDir("../escape", sysconfig.DEFAULT_DISKS_DIR),
    );
    try testing.expect(
        !disk.isSafeNameUnderDir("/etc/passwd", sysconfig.DEFAULT_DISKS_DIR),
    );
    try testing.expectEqual(@as(usize, 2048), parseMemorySizeMb("2G"));
    try testing.expectEqual(@as(usize, 512), parseMemorySizeMb("512M"));
    try testing.expectEqual(
        @as(?usize, null),
        common.parseMemorySizeMbStrict(""),
    );
    try testing.expectEqual(
        @as(?usize, null),
        common.parseMemorySizeMbStrict("bogus"),
    );
    try testing.expectEqual(
        @as(?usize, null),
        common.parseMemorySizeMbStrict("999999999999999999999G"),
    );
}

test "snapshot path resolution and traversal rejection" {
    const snap = @import("../snapshot.zig");
    var snap_buf: [MAX_PATH_LEN]u8 = undefined;
    const ok = snap.resolveSnapshotPath("leenix_checkpoint-1", &snap_buf).?;
    try testing.expectEqualStrings(
        "/var/lib/diosix/snapshots/leenix_checkpoint-1.snap",
        ok,
    );
    try testing.expect(
        snap.resolveSnapshotPath("../../etc/shadow", &snap_buf) == null,
    );
    try testing.expect(snap.resolveSnapshotPath("", &snap_buf) == null);
}

test "catalog image lookup and digest validation negative cases" {
    const cat = &catalog.OFFICIAL_CATALOG;
    try testing.expect(catalog.findEntryInSlice(cat, "diosix-node") != null);
    try testing.expect(
        catalog.findEntryInSlice(cat, "nonexistent-os-99") == null,
    );
    try testing.expect(!catalog.isValidSha256Hex("short"));
    try testing.expect(!catalog.isValidSha384Hex("short"));
    const good64 =
        "0123456789abcdef0123456789abcdef" ++
        "0123456789abcdef0123456789abcdef";
    const good96 =
        "0123456789abcdef0123456789abcdef0123456789abcdef" ++
        "0123456789abcdef0123456789abcdef0123456789abcdef";
    try testing.expect(catalog.isValidSha256Hex(good64));
    try testing.expect(catalog.isValidSha384Hex(good96));
    const bad96: [96]u8 = @splat('z');
    try testing.expect(!catalog.isValidSha384Hex(&bad96));
}
