// Diosix Runtime System & CLI Configuration (/etc/diosix/diosix.toml).
//
// Separates implementation mechanisms from user- and maintainer-tunable policy
// defaults: default VM vCPUs/RAM/disk/subnet, repository directory paths,
// configuration file locations, and system binaries.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("common.zig");
const parser = @import("sysconfig/parser.zig");

pub const DEFAULT_SYSCONFIG_PATH = "/etc/diosix/diosix.toml";
pub const DEFAULT_DEVICE_PATH = "/dev/diosix";

// Ephemeral runtime state paths (/run/diosix).
pub const RUN_DIOSIX_DIR = "/run/diosix";
pub const GUEST_REGISTRY_PATH = "/run/diosix/guests.toml";
pub const CHARTER_SECRETS_DIR = "/run/diosix/charter";
pub const CHALLENGE_STATE_PATH = "/run/diosix/auth_challenge.state";
pub const TOUCH_SEAT_PATH = "/run/diosix/touch_seat";
pub const DISK_STAGING_PREFIX = "/run/diosix/staging";
pub const PKG_PROXY_PID_PATH = "/run/diosix/pkg-proxy.pid";
pub const PKG_PROXY_LOG_PATH = "/var/log/diosix-pkg.log";
pub const BOARD_STORE_PATH = "/run/diosix/board.jsonl";
pub const BOARD_POLICY_PATH = "/run/diosix/board-policy.toml";
pub const BOARD_PID_PATH = "/run/diosix/board.pid";
pub const BOARD_LOG_PATH = "/var/log/diosix-board.log";
pub const CHARTER_PENDING_PATH = "/run/diosix/charter/pending.toml";
pub const CHARTER_BUNDLE_LOCK_PATH = "/run/diosix/charter/bundle.lock";
pub const SWARM_BOOTSTRAP_STAMP_PATH = "/run/diosix/swarm-bootstrapped";
pub const SWARM_TASK_SEEDED_STAMP_PATH =
    "/run/diosix/agent/state/swarm-task-seeded";
pub const CHILD_STARTUP_STAMP_PATH = "/run/diosix/startup-ran";
pub const CHILD_VERIFIED_STARTUP_PATH = "/run/diosix/verified-startup.sh";
pub const STARTUP_LOG_PATH = "/var/log/diosix-startup.log";
pub const NODE_ENV_PATH = "/run/diosix/node-env";
pub const AGENT_RUNTIME_DIR = "/run/diosix/agent";
pub const AGENT_STATE_DIR = "/run/diosix/agent/state";
pub const AGENT_PID_PATH = "/run/diosix/agent/agent.pid";
pub const AGENT_VOTED_PATH = "/run/diosix/agent/state/voted.txt";
pub const AGENT_DONE_TASKS_PATH = "/run/diosix/agent/state/done-tasks.txt";
pub const AGENT_ALERT_SEQ_PATH = "/run/diosix/agent/state/last-alert-seq.txt";
pub const AGENT_LOG_PATH = "/var/log/diosix-agent.log";
pub const CONTAINMENT_HOLDS_PATH = "/run/diosix/agent/containment-holds.txt";
pub const CONTAINMENT_LOCK_PATH = "/run/diosix/agent/containment-holds.lock";
pub const SWARM_EPOCHS_PATH = "/run/diosix/swarm-epochs.txt";
pub const GATEWAY_LEDGER_RUN_PATH = "/run/diosix/gateway-ledger.json";
pub const LLM_PROXY_PID_PATH = "/run/diosix/llm-proxy.pid";
pub const LLM_PROXY_LOG_PATH = "/var/log/diosix-llm.log";
pub const SWARM_PID_PATH = "/run/diosix/swarm.pid";
pub const SWARM_LOG_PATH = "/var/log/diosix-swarm.log";
pub const SWARM_PEERS_PATH = "/run/diosix/swarm-peers.json";
pub const SWARM_REPLAY_CACHE_PATH = "/run/diosix/swarm-replay.cache";
pub const PERSONAL_CID_PATH = "/run/diosix/personal.cid";
pub const GUESTS_LOCK_PATH = "/run/diosix/guests.lock";
pub const GATEWAY_LEDGER_LOCK_PATH = "/run/diosix/gateway-ledger.lock";
pub const BOARD_LOCK_PATH = "/run/diosix/board.lock";
pub const SWARM_LOCK_PATH = "/run/diosix/swarm.lock";
pub const KNOWN_HOSTS_LOCK_PATH = "/root/.ssh/known_hosts.lock";
pub const AGENT_STATE_LOCK_PATH = "/run/diosix/agent/state/state.lock";
pub const STAGED_HOST_RC_PATH = "/run/diosix/host.diosixrc";
pub const AGENT_MODE_PATH = "/run/diosix/agent/mode";
pub const AGENT_DRIFT_STATE_PATH =
    "/run/diosix/agent/state/drift-cooldown.txt";
pub const DOAS_AGENT_CONF_PATH = "/etc/doas.d/agent.conf";
pub const DOAS_BIN_PATH = "/usr/bin/doas";
pub const LLM_PROXY_SOCK_PATH = "/run/diosix/llm.sock";
pub const BOARD_SOCK_PATH = "/run/diosix/board.sock";
pub const PKG_PROXY_SOCK_PATH = "/run/diosix/pkg.sock";
pub const KV_DATA_DIR = "/var/lib/diosix-kv/data";
pub const KV_PID_PATH = "/run/diosix/kv.pid";
pub const KV_LOG_PATH = "/var/log/diosix-kv.log";
pub const KV_TOKEN_PATH = "/run/diosix/kv.token";
pub const VSOCK_CTRL_PID_PATH = "/run/diosix/vsock-ctrl.pid";
pub const VSOCK_CTRL_LOG_PATH = "/var/log/diosix-ctrl.log";
pub const CTRL_LOCK_PATH = "/run/diosix/ctrl.lock";
pub const VAR_LOG_DIOSIX_PREFIX = "/var/log/diosix";
pub const VSOCK_CTRL_PORT: u32 = 8490;

// System configuration paths (/etc/diosix & /etc).
pub const PERSONAL_CONFIG_PATH = "/etc/diosix/personal.toml";
pub const ETC_DIOSIXRC_PATH = "/etc/diosix/diosixrc";
pub const ROOT_DIOSIXRC_PATH = "/root/.diosixrc";
pub const RESOLV_CONF_PATH = "/etc/resolv.conf";
pub const ETC_HOSTS_PATH = "/etc/hosts";
const DEFAULT_SYSTEM_MANIFEST_PATH = "/etc/diosix/system.toml";
pub const DEFAULT_LOCAL_MANIFEST_PATH = "/etc/diosix/manifest.toml";
pub const DEFAULT_CATALOG_CONFIG_PATH = "/etc/diosix/catalog.toml";
pub const DEFAULT_CHARTER_CONFIG_PATH = "/etc/diosix/charter.toml";
const DEFAULT_CONSTITUTION_DOC_PATH = "/etc/diosix/constitution.md";
const DEFAULT_INSTALL_CONFIG_PATH = "/etc/diosix/install.toml";
pub const ETC_MANAGEMENT_PUBKEY_PATH = "/etc/diosix/management_ed25519.pub";
pub const DEFAULT_AGENT_CONFIG_PATH = "/etc/diosix/agent.toml";
pub const PRINCIPAL_PRIVKEY_PATH = "/etc/diosix/keys/principal_mldsa87";
pub const PRINCIPAL_PUBKEY_PATH = "/etc/diosix/keys/principal_mldsa87.pub";
pub const SWARM_TRUSTED_PRINCIPAL_PUB_PATH = "/etc/diosix/principal.pub";
pub const SWARM_ALLOWLIST_PATH = "/etc/diosix/swarm-allowlist.txt";
pub const SWARM_ENROLL_SIG_PATH = "/etc/diosix/swarm-enroll.sig";

// Persistent storage & state paths (/var/lib/diosix).
pub const VAR_LIB_DIOSIX_DIR = "/var/lib/diosix";
pub const VAR_LIB_DIOSIX_PREFIX = "/var/lib/diosix/";
pub const DEFAULT_IMAGES_DIR = "/var/lib/diosix/images";
pub const DEFAULT_ISO_DIR = "/var/lib/diosix/iso";
pub const DEFAULT_APK_SEED_DIR = "/var/lib/diosix/apk";
pub const DEFAULT_PKG_CACHE_DIR = "/var/cache/diosix/pkg";
pub const DEFAULT_DISKS_DIR = "/var/lib/diosix/disks";
pub const DEFAULT_SNAPSHOTS_DIR = "/var/lib/diosix/snapshots";
pub const DEFAULT_KEYS_DIR = "/var/lib/diosix/keys";
pub const ACTIVE_CHARTER_STATE_PATH = "/var/lib/diosix/charter/active.toml";
pub const MISSION_BUNDLE_DIR = "/var/lib/diosix/charter/bundle";
pub const MISSION_BUNDLE_TMP_DIR = "/var/lib/diosix/charter/bundle.new";
pub const MISSION_BUNDLE_OLD_DIR = "/var/lib/diosix/charter/bundle.old";
pub const MISSION_INSTRUCTIONS_PATH =
    "/var/lib/diosix/charter/bundle/INSTRUCTIONS.md";
pub const MISSION_RULES_PATH = "/var/lib/diosix/charter/bundle/RULES.md";
pub const MISSION_SWARM_TOML_PATH =
    "/var/lib/diosix/charter/bundle/swarm.toml";
pub const MISSION_ROOT_PROMPT_PATH =
    "/var/lib/diosix/charter/bundle/prompts/root.md";
pub const MISSION_PROMPTS_DIR = "/var/lib/diosix/charter/bundle/prompts";
pub const MISSION_STARTUP_DIR = "/var/lib/diosix/charter/bundle/startup";
pub const MISSION_SKILLS_DIR = "/var/lib/diosix/charter/bundle/skills";
pub const BUILTIN_SKILLS_DIR = "/usr/share/diosix/skills";
pub const CHARTER_AUDIT_LOG_PATH = "/var/lib/diosix/charter/audit.log";
pub const WHISPER_SPOOL_PATH = "/var/lib/diosix/charter/whispers.log";
pub const AGENT_CACHE_DIR = "/var/lib/diosix/cache";
pub const CONTRACT_STATE_PATH = "/var/lib/diosix/cache/contract_state.toml";
pub const AGENT_CHAT_HISTORY_PATH =
    "/var/lib/diosix/agent/chat_history.jsonl";
pub const AGENT_CHAT_SUMMARY_PATH =
    "/var/lib/diosix/agent/chat_summary.md";
pub const AGENT_OBS_DIR = "/var/lib/diosix/agent/obs";
pub const AGENT_MODELS_CACHE_PATH =
    "/var/lib/diosix/cache/resolved_models.toml";
pub const LEGACY_AGENT_MODELS_CACHE_PATH =
    "/var/lib/diosix/agent/resolved_models.toml";
pub const AGENT_SIM_PATH = "/var/lib/diosix/agent/sim.json";
pub const AGENT_HARNESS_PATH =
    "/var/lib/diosix/cache/harness_overlay.json";
pub const LEGACY_AGENT_HARNESS_PATH =
    "/var/lib/diosix/agent/harness_overlay.json";
pub const AGENT_EVOLVE_TRACE_PATH =
    "/var/lib/diosix/agent/evolve_traces.jsonl";
pub const INSTALL_RECEIPT_PATH = "/var/lib/diosix/install.receipt";
pub const AUTHORIZED_PASSKEYS_PATH =
    "/var/lib/diosix/keys/authorized_passkeys";
pub const DEV_AUTHORIZED_KEYS_PATH =
    "/var/lib/diosix/keys/dev_authorized_keys";
pub const NODE_PRIVKEY_PATH = "/var/lib/diosix/keys/swarm_mldsa87";
pub const NODE_PUBKEY_PATH = "/var/lib/diosix/keys/swarm_mldsa87.pub";
pub const SWARM_KEM_PRIVKEY_PATH = "/var/lib/diosix/keys/swarm_mlkem1024";
pub const SWARM_KEM_PUBKEY_PATH = "/var/lib/diosix/keys/swarm_mlkem1024.pub";
pub const LLM_SECRET_KEY_PATH = "/var/lib/diosix/keys/llm.secret";
pub const GATEWAY_LEDGER_PATH = "/var/lib/diosix/gateway-ledger.json";
pub const AGENT_WORK_DIR = "/var/lib/diosix/agent";
pub const PERSONAL_STATE_CONFIG_PATH = "/var/lib/diosix/etc/personal.toml";
pub const TRIPWIRE_SECRET_PATH = "/var/lib/diosix/keys/tripwire.secret";
pub const TRIPWIRE_DIR = "/var/lib/diosix/tripwire";
pub const TRIPWIRE_EVENTS_PATH = "/var/lib/diosix/tripwire/events.jsonl";
pub const TRIPWIRE_FIM_PATH = "/var/lib/diosix/tripwire/fim.sha384";
pub const TRIPWIRE_CANARY_META_PATH =
    "/var/lib/diosix/tripwire/guest-canaries.meta";
pub const TRIPWIRE_CONFIG_PATH = "/etc/diosix/tripwire.toml";
pub const TRIPWIRE_LOCK_PATH = "/run/diosix/tripwire.lock";
pub const TRIPWIRE_SIEM_LOCK_PATH = "/run/diosix/tripwire-siem.lock";
pub const TRIPWIRE_CANARY_NONCE_DIR = "/run/diosix/tripwire/canaries";
pub const TRIPWIRE_SIEM_CURSOR_PATH =
    "/var/lib/diosix/tripwire/siem.cursor";
pub const TRIPWIRE_WEBHOOK_SECRET_PATH =
    "/var/lib/diosix/keys/tripwire-webhook.secret";
pub const TRIPWIRE_HEARTBEATS_PATH = "/run/diosix/tripwire-heartbeats.tab";
pub const TRIPWIRE_FLOW_STATE_PATH = "/run/diosix/tripwire-flow.tab";
pub const TRIPWIRE_DECOYS_PATH = "/run/diosix/tripwire-decoys.tab";
pub const DECOY_PID_PATH = "/run/diosix/decoy.pid";
pub const DECOY_LOG_PATH = "/var/log/diosix-decoy.log";
pub const DNS_PID_PATH = "/run/diosix/dns.pid";
pub const DNS_LOG_PATH = "/var/log/diosix-dns.log";
pub const DNS_LOCK_PATH = "/run/diosix/tripwire-dns.lock";
pub const DNS_STATS_PATH = "/run/diosix/dns-stats.tab";
pub const DNS_POLICY_PATH = "/var/lib/diosix/tripwire/dns-policy.tab";
pub const DNS_CANARIES_PATH = "/var/lib/diosix/tripwire/dns-canaries.txt";
pub const PARENT_RECOVERY_ENV_PATH = "/etc/diosix/.parent_recovery.env";
pub const PARENT_MAINT_SSH_KEY_PATH = "/root/.ssh/id_ecdsa_parent_maint";
pub const IMDS_LINK_LOCAL_IP = "169.254.169.254";

// Root SSH key paths.
pub const ROOT_SSH_DIR = "/root/.ssh";
pub const ROOT_AUTHORIZED_KEYS_PATH = "/root/.ssh/authorized_keys";
pub const ROOT_KNOWN_HOSTS_PATH = "/root/.ssh/known_hosts";

// Boot, shim, and default guest image paths.
pub const GUEST_SHIM_DIR = "/usr/share/diosix";
pub const GUEST_SHIM_PATH = "/usr/share/diosix/guest-shim.bin";
pub const GUEST_SHIM_PATHS = [_][]const u8{
    "/boot/guest-shim.bin",
    "/usr/share/diosix/guest-shim.bin",
    "zig-out/bin/guest-shim.bin",
};
pub const DEFAULT_GUEST_IMAGE_PATH =
    "/var/lib/diosix/images/diosix-node.elf";
pub const DEFAULT_CLI_IMAGE_PATH =
    "/var/lib/diosix/images/linux-cli.elf";
pub const DEFAULT_DESKTOP_IMAGE_PATH =
    "/var/lib/diosix/images/linux-desktop.elf";
pub const LEGACY_GUEST_IMAGE_PATH =
    "/var/lib/diosix/images/diosix-base-linux.elf";
pub const FALLBACK_GUEST_IMAGE_PATH = "/boot/guest-default.bin";
pub const FALLBACK_GUEST_ISO_PATH = "/boot/guest-default.iso";

// Kernel, procfs, sysfs, and device nodes.
pub const SYS_FIRMWARE_FDT_PATH = "/sys/firmware/fdt";
pub const PROC_CMDLINE_PATH = "/proc/cmdline";
pub const PROC_MOUNTS_PATH = "/proc/mounts";
pub const PROC_NET_ARP_PATH = "/proc/net/arp";
pub const DEV_NULL_PATH = "/dev/null";
pub const DEV_URANDOM_PATH = "/dev/urandom";
pub const DEV_DRI_CARD0_PATH = "/dev/dri/card0";
pub const DEV_TOUCHSCREEN0_PATH = "/dev/input/touchscreen0";
pub const DEV_HIDRAW0_PATH = "/dev/hidraw0";
pub const DEV_HIDRAW1_PATH = "/dev/hidraw1";
pub const DEV_TPMRM0_PATH = "/dev/tpmrm0";
pub const DEV_TPM0_PATH = "/dev/tpm0";
pub const DEFAULT_TARGET_DISK = "/dev/vda";
pub const CANDIDATE_HOST_DISKS = [_][]const u8{
    "/dev/nvme0n1",
    "/dev/vdb",
    "/dev/vda",
    "/dev/sda",
};
pub const TMP_DIR_PREFIX = "/tmp";
pub const TMP_SLASH_PREFIX = "/tmp/";
pub const DEV_DIR_PREFIX = "/dev/";

// System utility binary search paths and canonical tool paths.
pub const MKFS_EXT4_BIN: [:0]const u8 = "/sbin/mkfs.ext4";
pub const MKFS_EXT4_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/mkfs.ext4";
pub const MKFS_VFAT_BIN: [:0]const u8 = "/sbin/mkfs.vfat";
pub const MKFS_VFAT_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/mkfs.vfat";
pub const SFDISK_BIN: [:0]const u8 = "/sbin/sfdisk";
pub const SFDISK_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/sfdisk";
pub const LOSETUP_BIN: [:0]const u8 = "/sbin/losetup";
pub const LOSETUP_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/losetup";
pub const RESIZE2FS_BIN: [:0]const u8 = "/sbin/resize2fs";
pub const RESIZE2FS_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/resize2fs";
pub const MOUNT_BIN = "/bin/mount";
pub const UMOUNT_BIN = "/bin/umount";
pub const CP_BIN = "/bin/cp";
pub const SH_BIN_PATH: [:0]const u8 = "/bin/sh";
pub const IP_BIN: [:0]const u8 = "/sbin/ip";
pub const IP_FALLBACK_BIN: [:0]const u8 = "/bin/ip";
pub const IP_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/ip";
pub const IPTABLES_BIN: [:0]const u8 = "/usr/sbin/iptables";
pub const IPTABLES_SBIN: [:0]const u8 = "/sbin/iptables";
pub const IPTABLES_LOCAL_BIN: [:0]const u8 = "/usr/local/sbin/iptables";
pub const SSH_KEYGEN_BIN = "/usr/bin/ssh-keygen";
pub const SSH_CLIENT_BINS = [_][]const u8{
    "/usr/bin/ssh",
    "/bin/ssh",
};
pub const WGET_BIN: [:0]const u8 = "/usr/bin/wget";
pub const WGET_LOCAL_BIN: [:0]const u8 = "/usr/local/bin/wget";
pub const CURL_BIN: [:0]const u8 = "/usr/bin/curl";
pub const CURL_LOCAL_BIN: [:0]const u8 = "/usr/local/bin/curl";
pub const DEFAULT_GATEWAY_IP = "10.0.3.1";
pub const DEFAULT_DNS_PORT: u16 = 53;
pub const DEFAULT_PKG_PORT: u16 = 8080;
pub const DEFAULT_LLM_PROXY_PORT: u16 = 8081;
pub const DEFAULT_BOARD_PORT: u16 = 8485;
pub const DEFAULT_SWARM_PORT: u16 = 8486;
pub const ALPINE_CDN_BASE_URL = "https://dl-cdn.alpinelinux.org/alpine";
pub const DEFAULT_APK_BRANCH = "v3.24";
pub const DEFAULT_APK_REPO = "main";

pub fn resolveBin(primary: [:0]const u8, local_alt: [:0]const u8) [:0]const u8 {
    if (common.fileExistsPath(primary.ptr)) return primary;
    if (common.fileExistsPath(local_alt.ptr)) return local_alt;
    return primary;
}

pub fn resolveFirstBin(candidates: []const [:0]const u8) [:0]const u8 {
    for (candidates) |cand| {
        if (common.fileExistsPath(cand.ptr)) return cand;
    }
    return candidates[0];
}

pub fn resolveDsxBin() [:0]const u8 {
    const cands = [_][:0]const u8{
        "/usr/sbin/dsx",
        "/usr/bin/dsx",
        "/usr/sbin/diosix-ctl",
    };
    return resolveFirstBin(&cands);
}

pub const Config = SystemConfig;
pub const parseSystemConfigToml = parser.parseSystemConfigToml;

const setBuf = common.setFixedBuf;

/// Capacity for short scalar settings such as "256 MB" or "10.0.3.".
const SHORT_VALUE_MAX: usize = 32;
/// Capacity for an architecture name such as "riscv64".
const ARCH_NAME_MAX: usize = 16;
/// Capacity for a configured directory or file path. `SystemConfig` is passed
/// by value, so this is a deliberate policy limit rather than PATH_MAX.
const CONFIG_PATH_MAX: usize = 128;

/// Stores a parsed config value, or warns and keeps the existing value when it
/// does not fit, so an over-long path is never silently truncated.
pub fn setChecked(dest: []u8, len_out: *usize, val: []const u8) void {
    if (val.len > dest.len) {
        common.printFmt(
            "Warning: ignoring config value '{s}' (longer than {d} bytes).\n",
            .{ val, dest.len },
        );
        return;
    }
    setBuf(dest, len_out, val);
}

pub const SystemConfig = struct {
    // [vm_defaults].
    default_vcpus: usize = 1,
    default_ram_buf: [SHORT_VALUE_MAX]u8 = @splat(0),
    default_ram_len: usize = 0,
    default_disk_mb: usize = 1024,
    install_default_disk_mb: usize = 4096,
    default_arch_buf: [ARCH_NAME_MAX]u8 = @splat(0),
    default_arch_len: usize = 0,
    subnet_prefix_buf: [SHORT_VALUE_MAX]u8 = @splat(0),
    subnet_prefix_len: usize = 0,

    // [paths] / [storage].
    images_dir_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    images_dir_len: usize = 0,
    iso_dir_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    iso_dir_len: usize = 0,
    disks_dir_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    disks_dir_len: usize = 0,
    snapshots_dir_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    snapshots_dir_len: usize = 0,
    keys_dir_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    keys_dir_len: usize = 0,
    system_manifest_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    system_manifest_len: usize = 0,
    catalog_config_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    catalog_config_len: usize = 0,
    charter_config_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    charter_config_len: usize = 0,
    constitution_doc_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    constitution_doc_len: usize = 0,
    install_config_buf: [CONFIG_PATH_MAX]u8 = @splat(0),
    install_config_len: usize = 0,

    pub fn initDefaults() SystemConfig {
        var cfg = SystemConfig{};
        setBuf(&cfg.default_ram_buf, &cfg.default_ram_len, "256 MB");
        setBuf(&cfg.default_arch_buf, &cfg.default_arch_len, "riscv64");
        setBuf(&cfg.subnet_prefix_buf, &cfg.subnet_prefix_len, "10.0.3.");
        setBuf(&cfg.images_dir_buf, &cfg.images_dir_len, DEFAULT_IMAGES_DIR);
        setBuf(&cfg.iso_dir_buf, &cfg.iso_dir_len, DEFAULT_ISO_DIR);
        setBuf(&cfg.disks_dir_buf, &cfg.disks_dir_len, DEFAULT_DISKS_DIR);
        setBuf(
            &cfg.snapshots_dir_buf,
            &cfg.snapshots_dir_len,
            DEFAULT_SNAPSHOTS_DIR,
        );
        setBuf(&cfg.keys_dir_buf, &cfg.keys_dir_len, DEFAULT_KEYS_DIR);
        setBuf(
            &cfg.system_manifest_buf,
            &cfg.system_manifest_len,
            DEFAULT_SYSTEM_MANIFEST_PATH,
        );
        setBuf(
            &cfg.catalog_config_buf,
            &cfg.catalog_config_len,
            DEFAULT_CATALOG_CONFIG_PATH,
        );
        setBuf(
            &cfg.charter_config_buf,
            &cfg.charter_config_len,
            DEFAULT_CHARTER_CONFIG_PATH,
        );
        setBuf(
            &cfg.constitution_doc_buf,
            &cfg.constitution_doc_len,
            DEFAULT_CONSTITUTION_DOC_PATH,
        );
        setBuf(
            &cfg.install_config_buf,
            &cfg.install_config_len,
            DEFAULT_INSTALL_CONFIG_PATH,
        );

        return cfg;
    }

    pub fn defaultRam(self: *const SystemConfig) []const u8 {
        return self.default_ram_buf[0..self.default_ram_len];
    }

    pub fn defaultArch(self: *const SystemConfig) []const u8 {
        return self.default_arch_buf[0..self.default_arch_len];
    }

    pub fn subnetPrefix(self: *const SystemConfig) []const u8 {
        return self.subnet_prefix_buf[0..self.subnet_prefix_len];
    }

    pub fn imagesDir(self: *const SystemConfig) []const u8 {
        return self.images_dir_buf[0..self.images_dir_len];
    }

    pub fn isoDir(self: *const SystemConfig) []const u8 {
        return self.iso_dir_buf[0..self.iso_dir_len];
    }

    pub fn disksDir(self: *const SystemConfig) []const u8 {
        return self.disks_dir_buf[0..self.disks_dir_len];
    }

    pub fn snapshotsDir(self: *const SystemConfig) []const u8 {
        return self.snapshots_dir_buf[0..self.snapshots_dir_len];
    }

    pub fn keysDir(self: *const SystemConfig) []const u8 {
        return self.keys_dir_buf[0..self.keys_dir_len];
    }

    pub fn systemManifestPath(self: *const SystemConfig) []const u8 {
        return self.system_manifest_buf[0..self.system_manifest_len];
    }

    pub fn catalogConfigPath(self: *const SystemConfig) []const u8 {
        return self.catalog_config_buf[0..self.catalog_config_len];
    }

    pub fn charterConfigPath(self: *const SystemConfig) []const u8 {
        return self.charter_config_buf[0..self.charter_config_len];
    }

    pub fn constitutionDocPath(self: *const SystemConfig) []const u8 {
        return self.constitution_doc_buf[0..self.constitution_doc_len];
    }

    pub fn installConfigPath(self: *const SystemConfig) []const u8 {
        return self.install_config_buf[0..self.install_config_len];
    }
};

test "sysconfig: defaults and parser re-exports" {
    std.testing.refAllDecls(@This());
    _ = parser;
    const cfg = SystemConfig.initDefaults();
    try std.testing.expectEqual(@as(usize, 1), cfg.default_vcpus);
    try std.testing.expectEqualStrings("256 MB", cfg.defaultRam());
    try std.testing.expectEqualStrings(
        DEFAULT_SYSTEM_MANIFEST_PATH,
        cfg.systemManifestPath(),
    );
}
