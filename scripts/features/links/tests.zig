// Unit tests for offline Markdown link and anchor verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const model = @import("../model.zig");
const links = @import("../links.zig");

const DocHeading = model.DocHeading;
const MarkdownDoc = links.MarkdownDoc;

test "links: validates badges, anchors, code fences, and broken targets" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const readme =
        \\[![CI][ci-badge]][ci-url]
        \\[ci-badge]: https://example.org/badge.svg
        \\[ci-url]: https://example.org/ci
        \\# Diosix
        \\See [Getting started](docs/run.md#booting) and `#ignored` or
        \\`[code](missing.md)`.
        \\```markdown
        \\[fenced](also-missing.md)
        \\```
        \\> [!NOTE]
        \\> Email [security](mailto:security@diosix.org).
    ;
    const run_md =
        \\# Run
        \\## Booting
        \\Back to [README](../README.md#diosix).
    ;

    var existing: std.StringHashMapUnmanaged(void) = .empty;
    try existing.put(arena, "README.md", {});
    try existing.put(arena, "docs/run.md", {});

    var headings: std.StringHashMapUnmanaged([]const DocHeading) = .empty;
    try headings.put(
        arena,
        "README.md",
        try model.parseMarkdownHeadings(arena, readme),
    );
    try headings.put(
        arena,
        "docs/run.md",
        try model.parseMarkdownHeadings(arena, run_md),
    );

    const ok_docs: []const MarkdownDoc = &.{
        .{ .path = "README.md", .content = readme },
        .{ .path = "docs/run.md", .content = run_md },
    };
    const ok_errs = try links.verifyMarkdownLinks(
        arena,
        ok_docs,
        &existing,
        &headings,
        null,
    );
    try std.testing.expectEqual(@as(usize, 0), ok_errs.len);

    const bad_md =
        \\# Broken
        \\* [Typo](LICENSE,md)
        \\* [Bad anchor](docs/run.md#nope)
        \\* [Missing ref][ghost]
        \\* [Local scheme](file:///etc/hosts)
    ;
    try existing.put(arena, "BAD.md", {});
    try headings.put(
        arena,
        "BAD.md",
        try model.parseMarkdownHeadings(arena, bad_md),
    );
    const bad_errs = try links.verifyMarkdownLinks(
        arena,
        &.{.{ .path = "BAD.md", .content = bad_md }},
        &existing,
        &headings,
        null,
    );
    try std.testing.expectEqual(@as(usize, 4), bad_errs.len);
}
