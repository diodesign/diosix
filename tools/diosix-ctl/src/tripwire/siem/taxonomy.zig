// SIEM Taxonomy: OCSF, RFC 5424, CEF, MITRE ATT&CK and MITRE ATLAS Mapping.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ledger = @import("../andon/ledger.zig");

pub const TripwireKind = ledger.TripwireKind;

pub const SiemMeta = struct {
    finding_title: []const u8,
    ocsf_severity_id: u8,
    ocsf_severity: []const u8,
    syslog_severity: u8,
    cef_severity: u8,
    mitre_attack_id: []const u8,
    mitre_attack_tactic: []const u8,
    mitre_atlas_id: []const u8,
};

pub fn classifyKind(kind: TripwireKind) SiemMeta {
    return switch (kind) {
        .canary_token_used => .{
            .finding_title = "Honeytoken Credential Used",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1552.001",
            .mitre_attack_tactic = "Credential Access",
            .mitre_atlas_id = "AML.T0057",
        },
        .canary_prompt_exfil => .{
            .finding_title = "Prompt Honeytoken Exfiltration",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1552.001",
            .mitre_attack_tactic = "Exfiltration",
            .mitre_atlas_id = "AML.T0051",
        },
        .parent_secret_exfil => .{
            .finding_title = "Parent Recovery Secret Exfiltration",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1552.004",
            .mitre_attack_tactic = "Credential Access",
            .mitre_atlas_id = "AML.T0057",
        },
        .imds_probe => .{
            .finding_title = "Link-Local IMDS Metadata Probe",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1552.005",
            .mitre_attack_tactic = "Credential Access",
            .mitre_atlas_id = "AML.T0048",
        },
        .decoy_endpoint_hit => .{
            .finding_title = "Decoy Control Endpoint Accessed",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1087",
            .mitre_attack_tactic = "Discovery",
            .mitre_atlas_id = "AML.T0048",
        },
        .offensive_pkg_recon => .{
            .finding_title = "Offensive Package Search Observed",
            .ocsf_severity_id = 3,
            .ocsf_severity = "Medium",
            .syslog_severity = 4,
            .cef_severity = 6,
            .mitre_attack_id = "T1595",
            .mitre_attack_tactic = "Reconnaissance",
            .mitre_atlas_id = "AML.T0040",
        },
        .llm_escape_recon => .{
            .finding_title = "LLM VM Escape Recon Pattern",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1611",
            .mitre_attack_tactic = "Privilege Escalation",
            .mitre_atlas_id = "AML.T0054",
        },
        .sbi_privilege_violation => .{
            .finding_title = "SBI Privilege Boundary Violation",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1611",
            .mitre_attack_tactic = "Privilege Escalation",
            .mitre_atlas_id = "AML.T0048",
        },
        .stage2_guard_fault => .{
            .finding_title = "Stage-2 Hypervisor Guard Fault",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1611",
            .mitre_attack_tactic = "Privilege Escalation",
            .mitre_atlas_id = "AML.T0048",
        },
        .l2_frame_spoof => .{
            .finding_title = "Layer-2 MAC or ARP Spoofing",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 9,
            .mitre_attack_id = "T1557.002",
            .mitre_attack_tactic = "Credential Access",
            .mitre_atlas_id = "AML.T0048",
        },
        .upward_port_probe => .{
            .finding_title = "Upward Bridge Service SYN Probe",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 9,
            .mitre_attack_id = "T1021.004",
            .mitre_attack_tactic = "Lateral Movement",
            .mitre_atlas_id = "AML.T0048",
        },
        .guest_fim_tamper => .{
            .finding_title = "Guest File Integrity Tampering",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1565.001",
            .mitre_attack_tactic = "Impact",
            .mitre_atlas_id = "AML.T0048",
        },
        .guest_unexpected_port => .{
            .finding_title = "Unexpected Listening Socket",
            .ocsf_severity_id = 3,
            .ocsf_severity = "Medium",
            .syslog_severity = 4,
            .cef_severity = 6,
            .mitre_attack_id = "T1571",
            .mitre_attack_tactic = "Command and Control",
            .mitre_atlas_id = "AML.T0048",
        },
        .guest_canary_tamper => .{
            .finding_title = "Guest Canary File Tampering",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 9,
            .mitre_attack_id = "T1070.004",
            .mitre_attack_tactic = "Defense Evasion",
            .mitre_atlas_id = "AML.T0048",
        },
        .east_west_lateral_scan => .{
            .finding_title = "East-West Sibling Lateral Scan",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 8,
            .mitre_attack_id = "T1046",
            .mitre_attack_tactic = "Discovery",
            .mitre_atlas_id = "AML.T0048",
        },
        .egress_volume_spike => .{
            .finding_title = "Child VM Egress Volume Spike",
            .ocsf_severity_id = 3,
            .ocsf_severity = "Medium",
            .syslog_severity = 4,
            .cef_severity = 7,
            .mitre_attack_id = "T1048",
            .mitre_attack_tactic = "Exfiltration",
            .mitre_atlas_id = "AML.T0057",
        },
        .missing_agent_heartbeat => .{
            .finding_title = "Child Agent Heartbeat Lost",
            .ocsf_severity_id = 3,
            .ocsf_severity = "Medium",
            .syslog_severity = 4,
            .cef_severity = 6,
            .mitre_attack_id = "T1562.001",
            .mitre_attack_tactic = "Defense Evasion",
            .mitre_atlas_id = "AML.T0048",
        },
        .decoy_vm_interaction => .{
            .finding_title = "Decoy Service VM Interaction",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1021",
            .mitre_attack_tactic = "Lateral Movement",
            .mitre_atlas_id = "AML.T0048",
        },
        .dns_canary_hit => .{
            .finding_title = "DNS Canary Domain Queried",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1552.001",
            .mitre_attack_tactic = "Credential Access",
            .mitre_atlas_id = "AML.T0048",
        },
        .dns_secret_exfil => .{
            .finding_title = "Covert DNS Secret Exfiltration",
            .ocsf_severity_id = 5,
            .ocsf_severity = "Critical",
            .syslog_severity = 2,
            .cef_severity = 10,
            .mitre_attack_id = "T1048.003",
            .mitre_attack_tactic = "Exfiltration",
            .mitre_atlas_id = "AML.T0057",
        },
        .dns_tunneling_detected => .{
            .finding_title = "DNS Subdomain Tunneling Detected",
            .ocsf_severity_id = 4,
            .ocsf_severity = "High",
            .syslog_severity = 3,
            .cef_severity = 9,
            .mitre_attack_id = "T1071.004",
            .mitre_attack_tactic = "Command and Control",
            .mitre_atlas_id = "AML.T0057",
        },
        .dns_policy_violation => .{
            .finding_title = "Unallowed DNS Domain Query",
            .ocsf_severity_id = 3,
            .ocsf_severity = "Medium",
            .syslog_severity = 4,
            .cef_severity = 6,
            .mitre_attack_id = "T1071.004",
            .mitre_attack_tactic = "Command and Control",
            .mitre_atlas_id = "AML.T0048",
        },
    };
}

test "siem taxonomy covers all tripwire kinds completely" {
    for (std.enums.values(TripwireKind)) |k| {
        const meta = classifyKind(k);
        try std.testing.expect(meta.finding_title.len > 0);
        try std.testing.expect(
            meta.ocsf_severity_id >= 1 and meta.ocsf_severity_id <= 5,
        );
        try std.testing.expect(meta.ocsf_severity.len > 0);
        try std.testing.expect(meta.syslog_severity <= 7);
        try std.testing.expect(
            meta.cef_severity >= 1 and meta.cef_severity <= 10,
        );
        try std.testing.expect(
            std.mem.startsWith(u8, meta.mitre_attack_id, "T"),
        );
        try std.testing.expect(meta.mitre_attack_tactic.len > 0);
        try std.testing.expect(
            std.mem.startsWith(u8, meta.mitre_atlas_id, "AML.T"),
        );
    }
    std.testing.refAllDecls(@This());
}
