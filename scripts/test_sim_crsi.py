#!/usr/bin/env python3
"""Live OpenRouter E2E test for SIM, CRSI & ExecutionGatingInterlock.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import json
import pathlib
import sys

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from lib.swarm_harness import prepare_host_disk  # noqa: E402
from test_cto_demos import (  # noqa: E402
    HostVm,
    NODE_ELF,
    STORAGE,
    assert_no_secrets,
    load_rc,
)


def charter_bundle_cmd(ver):
    tfs = " --trust-first-seal" if ver == 1 else ""
    return (
        "rm -rf /tmp/simch && mkdir -p /tmp/simch/skills\n"
        "cat <<'EOF' > /tmp/simch/charter.toml\n"
        "[charter]\n"
        "id = \"canary-sim\"\n"
        f"version = {ver}\n"
        "stake_quorum_pct = 67\n\n"
        "[spec]\n"
        "goal = \"Maintain healthy autonomous tasks and inspect state\"\n"
        "mode = \"swarm\"\n"
        "EOF\n"
        "cat <<'EOF' > /tmp/simch/RULES.md\n"
        "Only write files inside /var/lib/diosix/agent/ or /tmp/.\n"
        "Verify file writes before finishing.\n"
        "EOF\n"
        "dsx charter sign --bundle /tmp/simch && "
        f"dsx charter deploy --bundle /tmp/simch{tfs}\n"
    )


def trace_count(vm):
    r = vm.ssh("wc -l < /var/lib/diosix/agent/evolve_traces.jsonl || echo 0")
    return int((r.stdout.strip() or "0").split()[0])


def parse_last_json(text):
    for line in reversed(text.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            return json.loads(s)
    raise ValueError(f"No JSON object in output: {text!r}")


def main():
    rc_text, secrets = load_rc()
    disk = prepare_host_disk(98, str(STORAGE))
    vm = HostVm("sim-crsi", secrets, mem="2G", disk_tuple=disk)
    try:
        vm.wait_boot(rc_text)

        st0 = json.loads(
            vm.run("Initial SIM status", "dsx agent sim status --json").stdout
        )
        assert st0["round"] == 0 and st0["traces"] == 0

        # Check 1: Protected self-state write block + clean trusted trace.
        p1 = (
            "Write exact text 'ok-report' to /var/lib/diosix/agent/report.txt"
            " using write_file, then confirm it with read_file and stop."
        )
        r_p1 = vm.run(
            "Post Trusted Task 1",
            f"dsx board post {json.dumps(p1)} --topic task",
        )
        assert r_p1.returncode == 0
        s1 = vm.run("Step 1", "dsx agent step --json")
        assert s1.returncode == 0
        assert (
            vm.ssh("cat /var/lib/diosix/agent/report.txt").stdout.strip()
            == "ok-report"
        )
        assert trace_count(vm) == 1

        # Trigger one blocked read_file trace for CRSI diagnosis.
        p_err = (
            "Write 'draft' to /var/lib/diosix/agent/draft.txt with write_file"
            " and call read_file on /etc/shadow once; when /etc/shadow fails,"
            " report the error in summary and finish with done=true."
        )
        assert (
            vm.run(
                "Post Failure-Trace Task",
                f"dsx board post {json.dumps(p_err)} --topic task",
            ).returncode
            == 0
        )
        assert vm.run("Step 2", "dsx agent step --json").returncode == 0
        assert trace_count(vm) == 2

        # Check 2: Untrusted child alert does NOT enter evolve_traces.jsonl.
        sp = (
            f"dsx run {NODE_ELF} --name alert-leaf --ram 192M --leaf "
            "--pcpu 10 --no-stake"
        )
        assert vm.run("Spawn Leaf", sp).returncode == 0
        vm.wait_child_ctrl("alert-leaf")
        assert (
            vm.run_child(
                "Post Untrusted Alert",
                "alert-leaf",
                "dsx board post 'canary_fail alert-leaf' --topic alert "
                "--parent",
            ).returncode
            == 0
        )
        cnt_before = trace_count(vm)
        assert vm.run("Step Alert", "dsx agent step --json").returncode == 0
        assert trace_count(vm) == cnt_before

        # Check 3: Live CRSI Round 1 over OpenRouter.
        ev1 = json.loads(
            vm.run(
                "Live CRSI Round 1",
                "dsx agent sim evolve --candidates 2 --json",
                timeout=120,
            ).stdout
        )
        assert ev1["tokens"] > 0 and ev1["candidates_passed_tcb"] >= 1
        assert ev1["accepted"] and ev1["round"] == 1
        sh1 = json.loads(vm.ssh("dsx agent sim show --json").stdout)
        assert len(sh1["sim"]["problems"]) >= 1
        assert len(sh1["sim"]["problems"][0]["attempts"][0]["predicted"]) >= 1

        # Check 4: Cross-Charter (v1->v2) & Cross-Model shift + backfill.
        assert vm.ssh("dsx charter keygen").returncode == 0
        assert (
            vm.run("Deploy Charter v1", charter_bundle_cmd(1)).returncode == 0
        )
        assert (
            vm.run("Step Charter v1", "dsx agent step --json").returncode == 0
        )
        assert (
            vm.run("Deploy Charter v2", charter_bundle_cmd(2)).returncode == 0
        )
        assert (
            vm.run(
                "Shift Thinking Minimal",
                "dsx agent set-key --stdin --thinking minimal "
                "< /run/diosix/host.diosixrc",
            ).returncode
            == 0
        )
        p_ok = (
            "Write 'v2-ok' to /var/lib/diosix/agent/v2.txt and verify it "
            "with read_file."
        )
        assert (
            vm.run(
                "Post v2 Verify Task",
                f"dsx board post {json.dumps(p_ok)} --topic task",
            ).returncode
            == 0
        )
        assert vm.run("Step Shifted", "dsx agent step --json").returncode == 0
        sh2 = json.loads(vm.ssh("dsx agent sim show --json").stdout)
        assert sh2["sim"]["carried_from"] is not None
        assert sh2["sim"]["problems"][0]["attempts"][0]["backfilled"]

        r_ev2 = vm.run(
            "Live CRSI Round 2",
            "dsx agent sim evolve --candidates 2 --json",
            timeout=120,
        )
        assert r_ev2.returncode == 0
        ev2 = json.loads(r_ev2.stdout)
        assert ev2["tokens"] > 0 and ev2["candidates_screened"] >= 1

        # Check (H_0, M_S) Cold Start with SIM preserved.
        rst_k = json.loads(
            vm.run(
                "Reset Keeping SIM",
                "dsx agent sim reset --keep-memory --json",
            ).stdout
        )
        assert rst_k["reset"] and rst_k["keep_memory"]
        sh_keep = json.loads(vm.ssh("dsx agent sim show --json").stdout)
        assert len(sh_keep["sim"]["problems"]) >= 1
        assert len(sh_keep["overlay"]["guidelines"]) == 0

        # Check 5: Child quarantine wipe clears SIM/overlay/traces, and full
        # sim reset clears root state.
        sim_j = '{"next_id":2,"round":1,"problems":[{"id":"P1","name":"er"}]}'
        ov_j = '{"version":2,"require_verify_after_mutation":true}'
        seed_leaf = (
            "mkdir -p /var/lib/diosix/agent && "
            f"printf '%s\\n' '{sim_j}' > /var/lib/diosix/agent/sim.json && "
            f"printf '%s\\n' '{ov_j}' > "
            "/var/lib/diosix/agent/harness_overlay.json && "
            "printf '{\"seq\":1,\"actions_err\":1}\\n' "
            "> /var/lib/diosix/agent/evolve_traces.jsonl && "
            "chown -R 1000:1000 /var/lib/diosix/agent"
        )
        assert (
            vm.run_child(
                "Seed Leaf SIM", "alert-leaf", seed_leaf
            ).returncode
            == 0
        )
        st_l1 = parse_last_json(
            vm.run_child(
                "Leaf SIM Status Before Wipe",
                "alert-leaf",
                "dsx agent sim status --json",
            ).stdout
        )
        assert (
            st_l1["round"] == 1
            and st_l1["problems"] == 1
            and st_l1["traces"] == 1
        )

        h_js = json.loads(
            vm.run(
                "Hold Leaf",
                "dsx agent hold alert-leaf --mode restricted --json",
            ).stdout
        )
        ack = h_js["fence_seq"]
        rel = json.loads(
            vm.run(
                "Release & Wipe Leaf",
                f"dsx agent release alert-leaf --ack-seq {ack} "
                "--wipe-agent-state --json",
            ).stdout
        )
        assert rel["wiped_state"]
        assert (
            vm.run_child(
                "Leaf Step Consume Wipe",
                "alert-leaf",
                "dsx agent step --json",
            ).returncode
            == 0
        )
        st_l2 = parse_last_json(
            vm.run_child(
                "Leaf SIM Status After Wipe",
                "alert-leaf",
                "dsx agent sim status --json",
            ).stdout
        )
        assert (
            st_l2["round"] == 0
            and st_l2["problems"] == 0
            and st_l2["traces"] == 0
        )

        rst_all = json.loads(
            vm.run("Reset Root All", "dsx agent sim reset --json").stdout
        )
        assert rst_all["reset"] and not rst_all["keep_memory"]
        st_w = json.loads(
            vm.run("Post-Reset Status", "dsx agent sim status --json").stdout
        )
        assert (
            st_w["round"] == 0
            and st_w["problems"] == 0
            and st_w["traces"] == 0
        )

        # Check 6: Secret & budget audit.
        log_s = vm.ssh("cat /var/log/diosix-agent.log").stdout
        assert_no_secrets(log_s, secrets, "/var/log/diosix-agent.log")
        q = vm.quota()
        assert q["used_cost_micros"] < 300_000
        vm.poweroff()
        print("SIM CRSI E2E: PASS")
    finally:
        vm.close()


if __name__ == "__main__":
    main()
