---
name: diosix-swarm-and-failover
description: >-
  Multi-host :8486 fleet peering, monotonic failover_epoch fencing, hot-standby
  placement, Whisper rings, and Steward quorum failover execution.
license: MIT
allowed-tools: dsx-swarm dsx-charter report_board
---
# Multi-Host Swarm Mesh & Standby Failover

Diosix coordinates multi-host clusters strictly at Tier 0 (Root-to-Root on TCP
port `:8486`) while keeping every VM subtree isolated behind `diosix0`. Child
VMs are blocked from `:8486` by `/etc/iptables.conf` (`! -i diosix0`).

## Fleet Collaboration (`dsx swarm` on Tier 0)

- **Peering:** Root VMs authenticate peers with ML-DSA-87 keys (`dsx swarm join
  <ip>`) and exchange `ML-KEM-1024` encapsulation keys, tracking state under
  `flock`-protected `/run/diosix/swarm-peers.json` and `SWARM_EPOCHS_PATH`
  (`/run/diosix/swarm-epochs.txt`).
- **Deterministic Sharding & Proposals:** `dsx swarm propose --file <v2.toml>`
  verifies the Principal ML-DSA-87 signature (`principal_pubkey`) and M-mode
  constitutional guards locally and across peers over `ML-KEM-1024` +
  `AES-256-GCM` envelopes, then distributes the signed amendment down each
  host's `:8485` tree for `VOTE_MISSION`.
- **Failover Epoch Fencing:** Monotonic `failover_epoch` fences prevent split
  brain or stale replayed actions from an isolated ex-leader.

## Anti-Colocated Hot-Standby Placement

- Keep the active workload and its hot-standby replica in **separate failure
  domains**: under different domain Stewards (`parent A` vs `parent B`) or on
  separate hosts (`host-1` vs `host-2`), never both under one leaf parent.
- Preserve sufficient physical RAM and pCPU headroom across hosts so failover
  does not trigger quota exhaustion when promoting replicas.

## M-Mode Whisper Rings & Warm Standby Root Failover

- When a Charter specifies `standby_replicas >= 1` and `min_stewards` (`>= 2`
  to `3` Steward VMs launched with `--steward` at `CID 2..63`), M-mode exposes:
  - **Vertical Whisper IPC rings (`CID 0` <-> Steward):** Bypass L2 switches;
    sibling-to-sibling whispers are denied by M-mode.
  - **`root_heartbeat_ticks` (`dsx charter status`):** Monotonically rises on
    Root VM hypercalls so Stewards detect a wedged hub independently of LAN.
- **Failover flow:** When active Root VM crashes or stalls:
  1. Stewards vote `failover-vote` via Whisper (`dsx charter whisper send`)
     and cast M-mode ratification (`dsx charter ratify --target <standby_cid>`).
  2. Once Steward quorum meets (`ratified_mask`), M-mode promotes standby root
     via `dsx charter failover --standby <cid>`, revokes hardware trust from the
     old Root VM, and reparents surviving children without rebooting the host.
- **Unresponsive Steward:** Stewards with a zero override entry can only be
  reset after Steward quorum (`dsx charter reset-steward <cid>`).
