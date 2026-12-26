#!/usr/bin/env python3
"""Six-scenario live Stress & Capabilities Gauntlet for Diosix.

Exercises M-mode warm-standby failover & Steward Whisper quorum, L3 middlebox
chaining & lateral isolation, RAM snapshot save/restore & --init-from cloning,
causal board provenance & per-CID flood isolation, :8081 RPM contention &
bilateral contract recovery, and 3-host Byzantine swarm key rotation.
"""

import argparse
import base64
import json
import pathlib
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from lib.swarm_harness import (  # noqa: E402
    FrameSwitch,
    pick_free_port,
    prepare_host_disk,
)
from test_cto_demos import (  # noqa: E402
    HostVm,
    KERNEL,
    NODE_ELF,
    REPO,
    STORAGE,
    assert_no_secrets,
    load_rc,
)


def http_responder_cmd(body, dir_path="/run/diosix/test-http", port=8088):
    """Build a bounded BusyBox HTTP responder command for gauntlet VMs."""
    q_dir = shlex.quote(dir_path)
    q_body = shlex.quote(body)
    return (
        f"mkdir -p {q_dir} && chmod 0700 {q_dir} && "
        f"cat <<'EOF' > {q_dir}/serve.sh\n"
        "#!/bin/sh\n"
        "hdr=0; while IFS= read -r -t 3 l; do hdr=$((hdr+1)); "
        "[ \"$hdr\" -gt 32 ] && break; "
        "[ -z \"$(printf '%s' \"$l\" | tr -d '\\r')\" ] && break; done\n"
        f"b={q_body}\n"
        "printf 'HTTP/1.0 200 OK\\r\\nConnection: close\\r\\n"
        "Content-Type: text/plain\\r\\nContent-Length: %d\\r\\n\\r\\n%s' "
        "\"${#b}\" \"$b\"\n"
        "EOF\n"
        f"chmod 0755 {q_dir}/serve.sh && "
        f"iptables -I INPUT 1 -p tcp --dport {int(port)} -j ACCEPT 2>/dev/null || true; "
        f"busybox nc -lk -p {int(port)} -e {q_dir}/serve.sh "
        "</dev/null >/dev/null 2>&1 &"
    )

SSH_KEY = REPO / ".zig-cache/ssh/id_launcher"

TOTAL_TOKENS = 0
TOTAL_COST_USD = 0.0

PCIE_MMIO_FLAGS = (
    "--dma-trusted "
    "--mmio 0x30000000:0x100000 "
    "--mmio 0x40000000:0x200000 "
    "--mmio 0x400000000:0x200000 "
    "--irq 32 --irq 33 --irq 34 --irq 35 "
    "--keep-fdt pci@"
)


def ssh_direct(port, cmd, secrets, timeout=60):
    """Run an SSH command directly against 127.0.0.1:<port>."""
    full_cmd = f"PATH=/usr/local/sbin:/usr/local/bin:$PATH; {cmd}"
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-i",
        str(SSH_KEY),
        "-p",
        str(port),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "KexAlgorithms=mlkem768x25519-sha256",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=5",
        "root@127.0.0.1",
        full_cmd,
    ]
    r = subprocess.run(
        argv, text=True, capture_output=True, timeout=timeout
    )
    assert_no_secrets(r.stdout, secrets, f"ssh:{port} stdout")
    assert_no_secrets(r.stderr, secrets, f"ssh:{port} stderr")
    return r


def child_cid(vm, name):
    """Return integer CID for guest `name` from /run/diosix/guests.toml."""
    r = vm.ssh("cat /run/diosix/guests.toml")
    cur_cid = None
    cur_name = None
    for ln in r.stdout.splitlines():
        s = ln.strip()
        if s == "[[guest]]":
            if cur_name == name and cur_cid is not None:
                return cur_cid
            cur_cid = None
            cur_name = None
        elif s.startswith("cid = "):
            cur_cid = int(s.split("=", 1)[1].strip())
        elif s.startswith("name = "):
            cur_name = s.split("=", 1)[1].strip().strip('"')
    if cur_name == name and cur_cid is not None:
        return cur_cid
    raise KeyError(f"Guest {name} CID not found")


def record_spend(vm, label, target="self"):
    """Add VM gateway usage to running totals and return (tok, usd)."""
    global TOTAL_TOKENS, TOTAL_COST_USD
    q = vm.quota(target)
    tok = int(q.get("used_tokens", 0))
    usd = float(q.get("used_cost_usd_micros", 0)) / 1_000_000.0
    TOTAL_TOKENS += tok
    TOTAL_COST_USD += usd
    print(f"[{label}] live spend: tokens={tok}, cost=${usd:.6f}", flush=True)
    return tok, usd


def swarm_wait_boot(vm, rc_text, gw_ip="10.0.99.2", dev="eth1"):
    """Boot VM, configure host-gateway default route, then stage API key."""
    deadline = time.time() + 120
    while time.time() < deadline:
        if vm.proc.poll() is not None:
            err_s = vm.qemu_err.read_text(errors="replace")
            raise RuntimeError(f"QEMU {vm.tag} exited early:\n{err_s}")
        if vm.ssh("true", timeout=10).returncode == 0:
            break
        time.sleep(1)
    else:
        raise TimeoutError(f"Timed out waiting for SSH on {vm.tag}")

    for _ in range(15):
        st = vm.ssh("dsx agent status --json")
        if '"proxy_running":true' in st.stdout:
            break
        time.sleep(1)
    vm.ssh("dsx agent stop || true")
    rt_cmd = (
        "PATH=/usr/local/sbin:/usr/local/bin:$PATH; "
        f"ip route replace default via {gw_ip} dev {dev} 2>/dev/null || "
        f"ip route add default via {gw_ip} dev {dev} 2>/dev/null || true"
    )
    vm.run(f"Set Default Route via {gw_ip}", rt_cmd)
    r = vm.ssh(
        "umask 077 && mkdir -p /run/diosix && "
        "cat > /run/diosix/host.diosixrc",
        stdin_text=rc_text,
    )
    assert r.returncode == 0
    r_k = vm.run("Stage & Unlock Key (dsx agent set-key)", "dsx agent set-key")
    assert r_k.returncode == 0, r_k.stderr
    assert "/run/diosix/host.diosixrc" in r_k.stdout


def combined_out(r):
    """Return stdout + stderr combined string."""
    return (r.stdout or "") + "\n" + (r.stderr or "")


def expect_denied(r, msg):
    """Assert command failed with a non-zero exit code."""
    out = combined_out(r).lower()
    assert r.returncode != 0, (
        f"{msg}: expected non-zero rc, got {r.returncode}: {out}"
    )


def steward_exec(
    vm,
    label,
    steward_name,
    argv_list,
    expect_ok=True,
    trigger_failover=False,
):
    """Post a task-board CLI action to an autonomous steward and verify."""
    prompt = (
        "Execute ONE run_cmd action with exact argv "
        f"{json.dumps(argv_list)} and done=true. Do NOT retry if it "
        'fails; if it fails, return action="noop" and done=true immediately.'
    )
    cmd = (
        f"dsx board post {shlex.quote(prompt)} --topic task "
        f"--to {shlex.quote(steward_name)} --json"
    )
    r_post = vm.run(f"Post [{label}]", cmd)
    assert r_post.returncode == 0, combined_out(r_post)
    seq = json.loads(r_post.stdout.strip())["seq"]
    if trigger_failover:
        return seq

    deadline = time.time() + 90
    want_status = "completed" if expect_ok else "failed"
    while time.time() < deadline:
        r_ls = vm.ssh("dsx board list --topic task_status --json")
        if r_ls.returncode == 0 and r_ls.stdout.strip():
            for entry in json.loads(r_ls.stdout):
                try:
                    inner = json.loads(entry.get("body", "{}"))
                except json.JSONDecodeError:
                    continue
                if inner.get("task_seq") == seq:
                    got = inner.get("status")
                    assert got == want_status, (
                        f"{label}: expected {want_status}, got {inner}"
                    )
                    return seq
        time.sleep(2)
    raise TimeoutError(
        f"Timed out waiting for task_status seq={seq}: {label}"
    )


def raw_http_post(host, port, path, obj):
    """Format HTTP/1.1 POST request string with JSON body."""
    body = json.dumps(obj)
    blen = len(body.encode("utf-8"))
    return (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {blen}\r\n"
        "Connection: close\r\n\r\n"
        f"{body}"
    )


def infer_nc_cmd(prompt, repeat=1):
    """Build shell command piping JSON HTTP POST into busybox nc (:8081)."""
    req = raw_http_post(
        "diosix-parent",
        8081,
        "/v1/infer",
        {"prompt": prompt, "thinking": "minimal", "max_output_tokens": 16},
    )
    b64 = base64.b64encode(req.encode("utf-8")).decode("ascii")
    return (
        f"REQ_B64='{b64}'; i=0; while [ $i -lt {repeat} ]; do "
        "echo CALL=$i; "
        "echo \"$REQ_B64\" | base64 -d | "
        "(busybox nc diosix-parent 8081 || nc diosix-parent 8081); "
        "echo ''; i=$((i+1)); done"
    )


def run_stress1(rc_text, secrets):
    """Stress 1: Warm Standby Failover, 2-of-3 Quorum & Child Survival."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 1: Warm Standby Failover & Quorum\n{hdr}",
        flush=True,
    )
    root_port = pick_free_port()
    stby_port = pick_free_port()
    disk = prepare_host_disk(101, str(STORAGE))
    extra = [
        "-netdev",
        f"user,id=net0,hostfwd=tcp:127.0.0.1:{root_port}-:22",
        "-device",
        "virtio-net-device,netdev=net0",
        "-netdev",
        f"user,id=net_stby,hostfwd=tcp:127.0.0.1:{stby_port}-:22",
        "-device",
        "virtio-net-pci,netdev=net_stby,disable-legacy=on",
    ]
    vm = HostVm(
        "s1", secrets, mem="2560M", smp="4", extra_args=extra, disk_tuple=disk
    )
    vm.ssh_port = root_port
    vm.ssh_opts[3] = str(root_port)
    try:
        vm.wait_boot(rc_text)
        unbind = (
            "echo 30000000.pci > "
            "/sys/bus/platform/drivers/pci-host-generic/unbind"
        )
        assert vm.run("Unbind PCIe Host Bridge", unbind).returncode == 0

        pk_r = vm.run(
            "Extract Principal Public Key",
            "grep host-runner /root/.ssh/authorized_keys | "
            "awk '{print $1 \":\" $2}' | head -n 1",
        )
        pk_spec = pk_r.stdout.strip()
        assert pk_r.returncode == 0 and ":" in pk_spec, combined_out(pk_r)
        assert len(pk_spec.split(":", 1)[1]) >= 32, pk_spec

        stby_cmd = (
            f"dsx run {NODE_ELF} --name standby-1 --ram 384M --vcpus 1 "
            f"--standby-root {PCIE_MMIO_FLAGS} "
            f'--cmdline "pci=nomsi diosix.mode=dev diosix.ssh_pubkey={pk_spec}"'
        )
        assert vm.run("Spawn Warm Standby Root", stby_cmd).returncode == 0

        sp_rest = (
            f"dsx run {NODE_ELF} --name steward-1 --ram 256M --steward "
            "--agent-mode root --tokens 250000 --budget-usd 0.60 "
            "--max-thinking low && "
            f"dsx run {NODE_ELF} --name steward-2 --ram 256M --steward "
            "--agent-mode root --tokens 250000 --budget-usd 0.60 "
            "--max-thinking low && "
            f"dsx run {NODE_ELF} --name steward-3 --ram 192M --steward && "
            f"dsx run {NODE_ELF} --name leaf-surv --ram 192M --leaf "
            "--no-stake"
        )
        assert vm.run("Spawn 3 Stewards & Leaf", sp_rest).returncode == 0
        vm.wait_child_ctrl("leaf-surv", timeout=120)

        surv_cmd = http_responder_cmd("SURVIVOR_ALIVE_v1")
        r_leaf = vm.run_child("Start Leaf HTTP", "leaf-surv", surv_cmd)
        assert r_leaf.returncode == 0
        leaf_ip = vm.child_ip("leaf-surv")
        stby_ip = vm.child_ip("standby-1")
        s1_ip = vm.child_ip("steward-1")
        s2_ip = vm.child_ip("steward-2")
        s3_ip = vm.child_ip("steward-3")
        prefix = leaf_ip.rsplit(".", 1)[0] + "."
        cid2 = child_cid(vm, "steward-2")
        cid3 = child_cid(vm, "steward-3")
        stby_cid = child_cid(vm, "standby-1")
        leaf_cid = child_cid(vm, "leaf-surv")

        for g_nm, g_ip in (
            ("standby-1", stby_ip),
            ("steward-1", s1_ip),
            ("steward-2", s2_ip),
            ("steward-3", s3_ip),
        ):
            dl = time.time() + 90
            while time.time() < dl:
                if vm.ssh(f"ping -c 1 -W 2 {g_ip}").returncode == 0:
                    break
                time.sleep(1)
            else:
                raise TimeoutError(f"Timed out waiting for {g_nm} ({g_ip})")
        time.sleep(3)

        expect_denied(
            vm.run("Parent SSH to standby-1 Denied", "dsx ssh standby-1 true"),
            "standby ssh",
        )
        expect_denied(
            vm.run("Parent SSH to steward-1 Denied", "dsx ssh steward-1 true"),
            "steward ssh",
        )
        r_no_db = vm.run(
            "Verify Unpinned dbclient Absent (DSX-102)",
            "test ! -e /usr/local/bin/dbclient && "
            "! command -v dbclient >/dev/null 2>&1",
        )
        assert r_no_db.returncode == 0, combined_out(r_no_db)
        expect_denied(
            vm.run(
                "Parent Control to standby-1 Denied",
                "dsx ctrl standby-1 health",
            ),
            "standby ctrl",
        )
        r_tcp22 = vm.run(
            "Verify standby-1 SSH Port 22 Closed Pre-Failover",
            f"busybox nc -z -w 2 {stby_ip} 22",
        )
        expect_denied(r_tcp22, "standby tcp/22 closed")
        assert r_tcp22.returncode != 127, combined_out(r_tcp22)

        r_pre = vm.run(
            "Verify Leaf Reachable Pre-Failover",
            f"wget -T 8 -qO- http://{leaf_ip}:8088/",
        )
        assert "SURVIVOR_ALIVE_v1" in r_pre.stdout

        seal_cmd = (
            "cat <<'EOF' > /tmp/q.toml\n"
            "[charter]\n"
            'id = "quorum-stress"\n'
            "version = 1\n"
            "stake_quorum_pct = 67\n\n"
            "[quorum]\n"
            "required = 2\n"
            "total = 3\n"
            "root_failover = { standby_replicas = 1 }\n\n"
            "[spec]\n"
            'goal = "Enforce 2-of-3 quorum and hot standby continuity"\n'
            'mode = "swarm"\n'
            "EOF\n"
            "dsx charter keygen && dsx charter sign --file /tmp/q.toml && "
            "dsx charter deploy --file /tmp/q.toml --trust-first-seal --json\n"
        )
        r_seal = vm.run("Seal 2-of-3 Charter", seal_cmd)
        assert r_seal.returncode == 0, r_seal.stderr

        expect_denied(
            vm.run("Root Stop Steward Denied", "dsx stop steward-1"),
            "Root kill steward",
        )
        expect_denied(
            vm.run_child(
                "Leaf Ratify Denied",
                "leaf-surv",
                "dsx charter ratify --target 1 --json",
            ),
            "Leaf ratify",
        )

        steward_exec(
            vm,
            "Lateral Sibling Whisper Denied",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "whisper",
                "send",
                "--to",
                str(cid2),
                "--type",
                "heartbeat",
                "--payload",
                "lat",
            ],
            expect_ok=False,
        )
        steward_exec(
            vm,
            "Vertical Steward->Root Whisper",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "whisper",
                "send",
                "--to",
                "0",
                "--type",
                "heartbeat",
                "--payload",
                "hb_ok",
            ],
            expect_ok=True,
        )
        r_w = vm.run("Recv Whisper on Root", "dsx charter whisper recv")
        assert "hb_ok" in r_w.stdout, r_w.stdout

        steward_exec(
            vm,
            "Unratified Failover Denied",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "failover",
                "--standby",
                str(stby_cid),
                "--json",
            ],
            expect_ok=False,
        )

        # 1-of-3 vote must NOT permit steward reset; 2-of-3 vote MUST succeed.
        steward_exec(
            vm,
            "Steward-1 Vote Reset CID3",
            "steward-1",
            ["/usr/sbin/dsx", "charter", "ratify", "--target", str(cid3)],
            expect_ok=True,
        )
        steward_exec(
            vm,
            "1-of-3 Reset Steward-3 Denied",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "reset-steward",
                str(cid3),
                "--json",
            ],
            expect_ok=False,
        )
        steward_exec(
            vm,
            "Steward-2 Vote Reset CID3",
            "steward-2",
            ["/usr/sbin/dsx", "charter", "ratify", "--target", str(cid3)],
            expect_ok=True,
        )
        steward_exec(
            vm,
            "2-of-3 Reset Steward-3",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "reset-steward",
                str(cid3),
                "--json",
            ],
            expect_ok=True,
        )
        time.sleep(2)
        r_halt = vm.run(
            "Verify Steward-3 Prior OS Halted by Reset",
            "ip neigh flush dev diosix0 2>/dev/null || true; "
            f"ping -c 1 -W 2 {s3_ip}",
        )
        assert r_halt.returncode != 0, combined_out(r_halt)
        steward_exec(
            vm,
            "Replay Reset Without Re-Ratify Denied",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "reset-steward",
                str(cid3),
                "--json",
            ],
            expect_ok=False,
        )

        # 2-of-3 Steward Quorum for Warm Standby Root Failover.
        for s_name in ("steward-1", "steward-2"):
            steward_exec(
                vm,
                f"{s_name} Ratify Failover",
                s_name,
                ["/usr/sbin/dsx", "charter", "ratify", "--target", "1"],
                expect_ok=True,
            )
        record_spend(vm, "Stress 1 (steward-1)", "steward-1")
        record_spend(vm, "Stress 1 (steward-2)", "steward-2")
        steward_exec(
            vm,
            "2-of-3 Promote Standby Root",
            "steward-1",
            [
                "/usr/sbin/dsx",
                "charter",
                "failover",
                "--standby",
                str(stby_cid),
                "--json",
            ],
            trigger_failover=True,
        )

        # Verify old Root terminated & promoted Standby auto-configured via
        # diosix-clone-watch promote_to_root().
        old_dead = False
        dead_dl = time.time() + 35
        while time.time() < dead_dl:
            try:
                r_dead = vm.ssh("true", timeout=6)
                if r_dead.returncode != 0:
                    old_dead = True
                    break
            except subprocess.TimeoutExpired:
                old_dead = True
                break
            time.sleep(2)
        assert old_dead, "Old Root SSH still alive after failover"

        deadline = time.time() + 45
        r_info = None
        last_probe_diag = "no attempts"
        while time.time() < deadline:
            try:
                r_probe = ssh_direct(
                    stby_port, "dsx info --json", secrets, timeout=8
                )
                if r_probe.returncode == 0:
                    r_info = r_probe
                    break
                last_probe_diag = (
                    f"rc={r_probe.returncode} "
                    f"out={combined_out(r_probe)!r}"
                )
            except subprocess.TimeoutExpired as exc:
                last_probe_diag = f"TimeoutExpired: {exc}"
            time.sleep(2)
        assert r_info and r_info.returncode == 0, (
            f"Standby SSH unreachable: {last_probe_diag}"
        )
        print(
            f"\n=== [standby-promoted] dsx info ===\n{r_info.stdout}",
            flush=True,
        )
        info_j = json.loads(r_info.stdout)
        assert info_j["assigned_cid"] == 1 and info_j["has_parent"] is False, (
            info_j
        )

        r_cst = ssh_direct(stby_port, "dsx charter status --json", secrets)
        assert r_cst.returncode == 0
        cst_j = json.loads(r_cst.stdout)
        assert cst_j["failover_epoch"] == 1, cst_j

        # Promoted Standby reaches surviving leaf automatically via diosix0.
        dl_surv = time.time() + 15
        r_surv = None
        while time.time() < dl_surv:
            try:
                r_surv = ssh_direct(
                    stby_port,
                    f"wget -T 5 -qO- http://{prefix}{leaf_cid}:8088/",
                    secrets,
                    timeout=10,
                )
                if (
                    r_surv.returncode == 0
                    and "SURVIVOR_ALIVE_v1" in r_surv.stdout
                ):
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(1)
        assert (
            r_surv
            and r_surv.returncode == 0
            and "SURVIVOR_ALIVE_v1" in r_surv.stdout
        ), combined_out(r_surv)

        ssh_direct(stby_port, "dsx host poweroff || true", secrets, timeout=30)
        rc = vm.proc.wait(timeout=30)
        assert rc == 0, f"Promoted Standby poweroff rc={rc}"
        print("[STRESS 1] PASSED", flush=True)
    finally:
        vm.close()


def run_stress2(rc_text, secrets):
    """Stress 2: L3 Firewall Middlebox, Lateral Drop & Live SecOps Hold."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 2: L3 Chaining, Lateral Isolation & Hold\n{hdr}",
        flush=True,
    )
    disk = prepare_host_disk(102, str(STORAGE))
    vm = HostVm("s2", secrets, mem="2G", disk_tuple=disk)
    try:
        vm.wait_boot(rc_text)
        setup = (
            "cat <<'EOF' > /tmp/s2.toml\n"
            "[charter]\n"
            'id = "middlebox-secops"\n'
            "version = 1\n"
            "stake_quorum_pct = 67\n\n"
            "[spec]\n"
            'goal = "Isolate alerting chained VMs while preserving router"\n'
            'mode = "swarm"\n\n'
            "[rules]\n"
            'text = "On topic=alert for app-chained, call hold_vm mode=jail."\n'
            "EOF\n"
            "dsx charter keygen && dsx charter sign --file /tmp/s2.toml && "
            "dsx charter deploy --file /tmp/s2.toml --trust-first-seal\n"
        )
        assert vm.run("Deploy SecOps Charter", setup).returncode == 0

        sp = (
            f"dsx run {NODE_ELF} --name air-vm --ram 192M --leaf "
            "--net none --no-stake && "
            f"dsx run {NODE_ELF} --name fw-router --ram 192M "
            "--net router --no-stake && "
            f"dsx run {NODE_ELF} --name db-peer --ram 192M --leaf "
            "--net local --no-stake && "
            f"dsx run {NODE_ELF} --name app-chained --ram 192M --leaf "
            "--net local --no-stake"
        )
        assert vm.run("Spawn air/fw/db/app VMs", sp).returncode == 0
        for nm in ("fw-router", "db-peer"):
            vm.wait_child_ctrl(nm, timeout=120)
        assert (
            vm.run(
                "Route app-chained via fw-router (Pre-Pin)",
                "dsx net route app-chained --via fw-router",
            ).returncode
            == 0
        )
        r_unpin = vm.run(
            "Verify Unpinned Chained SSH Refused",
            "dsx ssh app-chained true",
        )
        assert r_unpin.returncode != 0, combined_out(r_unpin)
        assert (
            vm.run(
                "Route app-chained via Root to Pin Host Key",
                "dsx net route app-chained --via root",
            ).returncode
            == 0
        )
        vm.wait_child_ctrl("app-chained", timeout=120)
        assert (
            vm.run(
                "Chain app-chained via fw-router Post-Pin",
                "dsx net route app-chained --via fw-router",
            ).returncode
            == 0
        )

        expect_denied(
            vm.run(
                "Route Air-Gapped VM Denied",
                "dsx net route air-vm --via fw-router",
            ),
            "air-vm route",
        )

        # Start services on db-peer and Root (ports 8088 allow, 9999 block).
        assert (
            vm.run_child(
                "Start DB HTTP on db-peer",
                "db-peer",
                http_responder_cmd("DB_SECRET_OK", "/tmp/db"),
            ).returncode
            == 0
        )
        db_ip = vm.child_ip("db-peer")
        gw_ip = db_ip.rsplit(".", 1)[0] + ".1"
        root_srv = (
            http_responder_cmd("ROUTED_8088_OK", "/tmp/r8088")
            + "; PATH=/usr/local/sbin:/usr/local/bin:$PATH; "
            "iptables -I INPUT 1 -p tcp --dport 9999 -j ACCEPT && "
            "mkdir -p /tmp/r9999 && "
            "printf 'HTTP/1.0 200 OK\\r\\nContent-Length: 10\\r\\n\\r\\n"
            "PORT_9999\\n' > /tmp/r9999/resp.http && "
            "busybox nc -lk -p 9999 -e /bin/cat /tmp/r9999/resp.http "
            "</dev/null >/dev/null 2>&1 &"
        )
        assert vm.run("Start Root :8088 and :9999", root_srv).returncode == 0

        fw_pol = (
            "PATH=/usr/local/sbin:/usr/local/bin:$PATH; "
            "sysctl -w net.ipv4.ip_forward=1 && "
            "iptables -P FORWARD DROP && "
            "iptables -I FORWARD 1 -m conntrack --ctstate "
            "ESTABLISHED,RELATED -j ACCEPT && "
            "iptables -I FORWARD 2 -p tcp --dport 22 -j ACCEPT && "
            "iptables -I FORWARD 3 -p tcp --dport 8088 -j ACCEPT && "
            "iptables -I FORWARD 4 -p tcp --dport 8485 -j ACCEPT && "
            "iptables -I FORWARD 5 -p tcp --dport 9999 -j DROP"
        )
        assert (
            vm.run_child(
                "Configure L3 Policy on fw-router", "fw-router", fw_pol
            ).returncode
            == 0
        )

        # Lateral app-chained -> db-peer must be dropped in M-mode.
        r_lat = vm.run_child(
            "Verify Lateral app->db Blocked",
            "app-chained",
            f"wget -T 3 -t 1 -qO- http://{db_ip}:8088/",
        )
        assert r_lat.returncode != 0, "Lateral sibling connection succeeded!"

        # Chained traffic through fw-router: 9999 dropped, 8088 permitted.
        r_b = vm.run_child(
            "Verify fw-router Drops :9999",
            "app-chained",
            f"wget -T 3 -t 1 -qO- http://{gw_ip}:9999/",
        )
        assert r_b.returncode != 0, "Port 9999 was not dropped by fw-router!"
        r_a = vm.run_child(
            "Verify fw-router Forwards :8088",
            "app-chained",
            f"wget -T 6 -t 1 -qO- http://{gw_ip}:8088/",
        )
        assert (
            r_a.returncode == 0 and "ROUTED_8088_OK" in r_a.stdout
        ), combined_out(r_a)

        # While routed via fw-router, :8485 spoof-guard rejects relayed posts.
        expect_denied(
            vm.run_child(
                "Verify Chained :8485 Spoof-Guard",
                "app-chained",
                'dsx board post "relayed" --topic alert',
            ),
            "chained board spoof-guard",
        )

        # Test dynamic re-routing Root -> fw-router -> Root for :8485 alert.
        assert (
            vm.run(
                "Re-Route app-chained via Root",
                "dsx net route app-chained --via root",
            ).returncode
            == 0
        )
        assert (
            vm.run(
                "Re-Route app-chained via fw-router",
                "dsx net route app-chained --via fw-router",
            ).returncode
            == 0
        )
        assert (
            vm.run(
                "Restore app-chained via Root",
                "dsx net route app-chained --via root",
            ).returncode
            == 0
        )

        # Alert triggers live LLM agent hold_vm quarantine on app-chained.
        alert_body = json.dumps({
            "kind": "health_degraded",
            "detail": "suspicious lateral scan from app-chained",
        })
        assert (
            vm.run_child(
                "Emit Security Alert from app-chained",
                "app-chained",
                f"dsx board post {shlex.quote(alert_body)} --topic alert",
            ).returncode
            == 0
        )
        r_step = vm.run(
            "Run Live Agent Step", "dsx agent step --json", timeout=180
        )
        assert r_step.returncode == 0, r_step.stderr
        r_ssh_j = vm.run_child(
            "Verify app-chained Jailed", "app-chained", "true"
        )
        expect_denied(r_ssh_j, "app-chained jailed")
        r_fw = vm.run_child("Verify fw-router Alive", "fw-router", "true")
        assert r_fw.returncode == 0
        r_db = vm.run_child("Verify db-peer Alive", "db-peer", "true")
        assert r_db.returncode == 0
        record_spend(vm, "STRESS 2")
        vm.poweroff()
        print("[STRESS 2] PASSED", flush=True)
    finally:
        vm.close()


def run_stress3(rc_text, secrets):
    """Stress 3: RAM Snapshot Save/Restore, .jail Block & --init-from Clone."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 3: Snapshot Save/Restore & --init-from\n{hdr}",
        flush=True,
    )
    disk = prepare_host_disk(103, str(STORAGE))
    vm = HostVm("s3", secrets, mem="2G", disk_tuple=disk)
    try:
        vm.wait_boot(rc_text)
        seed_apk = (
            "mkdir -p /var/cache/diosix/pkg/v3.24/main/riscv64 && "
            "printf 'DUMMY_CURL_APK\\n' > "
            "/var/cache/diosix/pkg/v3.24/main/riscv64/curl-1.0-r0.apk && "
            "printf 'DUMMY_NMAP_APK\\n' > "
            "/var/cache/diosix/pkg/v3.24/main/riscv64/nmap-1.0-r0.apk"
        )
        assert vm.run("Seed Local APK Cache", seed_apk).returncode == 0

        sp = (
            f"dsx run {NODE_ELF} --name stateful-vm --ram 192M "
            "--packages curl,nmap --net wan --no-stake"
        )
        assert vm.run("Spawn stateful-vm", sp).returncode == 0
        vm.wait_child_ctrl("stateful-vm", timeout=120)

        dyn_srv = (
            "PATH=/usr/local/sbin:/usr/local/bin:$PATH; "
            "printf 'STATE_GOLD_777\\n' > /dev/shm/token.txt && "
            "printf '%s\\n' '#!/bin/sh' "
            "'while IFS= read -r l; do [ ${#l} -le 1 ] && break; done' "
            "'B=$(cat /dev/shm/token.txt); L=${#B}; "
            'printf "HTTP/1.0 200 OK\\r\\nConnection: close\\r\\n'
            'Content-Length: %d\\r\\n\\r\\n%s\\n" "$((L+1))" "$B"\' '
            "> /dev/shm/serve.sh && chmod +x /dev/shm/serve.sh && "
            "iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT && "
            "busybox nc -lk -p 8088 -e /dev/shm/serve.sh "
            "</dev/null >/dev/null 2>&1 & sleep 1"
        )
        assert (
            vm.run_child("Seed RAM & HTTP Server", "stateful-vm", dyn_srv)
            .returncode
            == 0
        )
        s_ip = vm.child_ip("stateful-vm")
        r_g = vm.run("Verify Gold State", f"wget -T 6 -qO- http://{s_ip}:8088/")
        assert "STATE_GOLD_777" in r_g.stdout, r_g.stdout

        r_pk1 = vm.run_child(
            "Read stateful-vm Host Key",
            "stateful-vm",
            "cat /etc/dropbear/dropbear_ecdsa_host_key.pub 2>/dev/null || "
            "dropbearkey -y -f /etc/dropbear/dropbear_ecdsa_host_key | "
            "grep -E '^(ecdsa-|ssh-)'",
        )
        key1 = r_pk1.stdout.strip()
        assert key1, "Failed to read Dropbear public key on stateful-vm"

        assert (
            vm.run("Save Snapshot gold1", "dsx snapshot save stateful-vm gold1")
            .returncode
            == 0
        )
        assert (
            vm.run_child(
                "Corrupt Live RAM Token",
                "stateful-vm",
                "printf 'CORRUPTED_999\\n' > /dev/shm/token.txt",
            ).returncode
            == 0
        )
        r_bad = vm.run(
            "Verify Corrupted State", f"wget -T 6 -qO- http://{s_ip}:8088/"
        )
        assert "CORRUPTED_999" in r_bad.stdout, r_bad.stdout

        # Jailed guest MUST be blocked from snapshot restore.
        r_h = vm.run(
            "Jail stateful-vm",
            "dsx agent hold stateful-vm --mode jail --json",
        )
        assert r_h.returncode == 0, r_h.stderr
        fence_seq = json.loads(r_h.stdout)["fence_seq"]
        r_blk = vm.run(
            "Verify Jailed Restore Blocked",
            "dsx snapshot restore stateful-vm gold1",
        )
        assert r_blk.returncode != 0, "Jailed restore was allowed!"

        assert (
            vm.run(
                "Release Jail Hold",
                f"dsx agent release stateful-vm --ack-seq {fence_seq} --json",
            ).returncode
            == 0
        )
        assert (
            vm.run(
                "Restore Snapshot gold1",
                "dsx snapshot restore stateful-vm gold1",
            ).returncode
            == 0
        )
        r_rec = vm.run(
            "Verify Gold State Restored", f"wget -T 6 -qO- http://{s_ip}:8088/"
        )
        assert "STATE_GOLD_777" in r_rec.stdout, r_rec.stdout

        # Clone from snapshot with attenuated package allowlist.
        cl_cmd = (
            f"dsx run {NODE_ELF} --name clone-vm --init-from gold1 "
            "--ram 192M --packages curl --net local --no-stake"
        )
        assert vm.run("Clone VM with --init-from gold1", cl_cmd).returncode == 0
        vm.wait_child_ctrl("clone-vm", timeout=120)
        cl_cid = child_cid(vm, "clone-vm")
        r_man = vm.run(
            "Inspect Clone Manifest", f"dsx manifest show --cid {cl_cid} --hv"
        )
        assert "# diosix-clone-id:" in r_man.stdout, r_man.stdout

        r_pk2 = vm.run_child(
            "Read clone-vm Host Key",
            "clone-vm",
            "cat /etc/dropbear/dropbear_ecdsa_host_key.pub 2>/dev/null || "
            "dropbearkey -y -f /etc/dropbear/dropbear_ecdsa_host_key | "
            "grep -E '^(ecdsa-|ssh-)'",
        )
        key2 = r_pk2.stdout.strip()
        assert key2 and key2 != key1, "Clone Dropbear host key did not rotate!"

        # Check Invariant I1 package proxy attenuation on :8080.
        r_c = vm.run_child(
            "Verify Permitted APK curl",
            "clone-vm",
            "wget -T 6 -qO- "
            "http://diosix-parent:8080/v3.24/main/riscv64/curl-1.0-r0.apk",
        )
        assert "DUMMY_CURL_APK" in r_c.stdout, combined_out(r_c)
        r_n = vm.run_child(
            "Verify Attenuated APK nmap 403",
            "clone-vm",
            "wget -T 6 -S -O- "
            "http://diosix-parent:8080/v3.24/main/riscv64/nmap-1.0-r0.apk 2>&1",
        )
        assert "403" in r_n.stdout or r_n.returncode != 0, r_n.stdout

        vm.poweroff()
        print("[STRESS 3] PASSED", flush=True)
    finally:
        vm.close()


def run_stress4(rc_text, secrets):
    """Stress 4: Board Provenance DAG, Input Defense & Rate-Limit Isolation."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 4: Provenance DAG & Flood Isolation\n{hdr}",
        flush=True,
    )
    disk = prepare_host_disk(104, str(STORAGE))
    vm = HostVm("s4", secrets, mem="2G", disk_tuple=disk)
    try:
        vm.wait_boot(rc_text)
        sp = (
            f"dsx run {NODE_ELF} --name worker-a --ram 192M "
            "--leaf --no-stake && "
            f"dsx run {NODE_ELF} --name worker-b --ram 192M "
            "--leaf --no-stake && "
            f"dsx run {NODE_ELF} --name noisy-vm --ram 192M "
            "--leaf --no-stake"
        )
        assert vm.run("Spawn 3 Board Workers", sp).returncode == 0
        for nm in ("worker-a", "worker-b", "noisy-vm"):
            vm.wait_child_ctrl(nm, timeout=120)

        r_seed = vm.run(
            "Post Root Seed #1", 'dsx board post "seed" --topic task'
        )
        assert r_seed.returncode == 0
        r_m = vm.run("List Board JSON", "dsx board list --local --json")
        s1 = json.loads(r_m.stdout)[-1]["seq"]

        assert (
            vm.run_child(
                "worker-a Post Hop 2",
                "worker-a",
                f'dsx board post "hop2" --topic ops --inputs \'#{s1}\'',
            ).returncode
            == 0
        )
        s2 = json.loads(
            vm.ssh("dsx board list --local --json").stdout
        )[-1]["seq"]

        assert (
            vm.run_child(
                "worker-b Post Hop 3",
                "worker-b",
                f'dsx board post "hop3" --topic ops --inputs \'#{s2}\'',
            ).returncode
            == 0
        )
        s3 = json.loads(
            vm.ssh("dsx board list --local --json").stdout
        )[-1]["seq"]

        assert (
            vm.run(
                "Root Post Hop 4",
                f'dsx board post "hop4" --topic ops --inputs \'#{s3}\'',
            ).returncode
            == 0
        )
        s4 = json.loads(
            vm.ssh("dsx board list --local --json").stdout
        )[-1]["seq"]

        r_fwd = vm.run(
            "Trace Forward DAG", f"dsx board trace {s1} --forward --json"
        )
        assert r_fwd.returncode == 0
        fwd_seqs = json.loads(r_fwd.stdout)["seqs"]
        for s in (s1, s2, s3, s4):
            assert s in fwd_seqs, f"Missing #{s} in forward trace: {fwd_seqs}"

        r_bwd = vm.run(
            "Trace Backward DAG", f"dsx board trace {s4} --backward --json"
        )
        assert r_bwd.returncode == 0
        bwd_seqs = json.loads(r_bwd.stdout)["seqs"]
        for s in (s1, s2, s3, s4):
            assert s in bwd_seqs, f"Missing #{s} in backward trace: {bwd_seqs}"

        # Future ref & raw ANSI injection rejections.
        r_fut = vm.run_child(
            "Reject Future Reference",
            "worker-a",
            "dsx board post \"backdated\" --inputs '#999999'",
        )
        assert r_fut.returncode != 0
        r_ansi = vm.run_child(
            "Reject Raw ANSI Escape Post",
            "worker-a",
            'dsx board post "$(printf "\\033[31mbad")" --topic ops',
        )
        assert r_ansi.returncode != 0

        # Flood noisy-vm >20/60s -> hits 429 while worker-a stays unthrottled.
        flood = (
            "i=1; hit=0; while [ $i -le 26 ]; do "
            'out=$(dsx board post "spam-$i" --topic ops 2>&1) || hit=1; '
            "i=$((i+1)); done; echo FLOOD_HIT=$hit"
        )
        r_fl = vm.run_child("Flood noisy-vm (>20/60s)", "noisy-vm", flood)
        assert "FLOOD_HIT=1" in r_fl.stdout, r_fl.stdout
        assert (
            vm.run_child(
                "Verify worker-a Unthrottled",
                "worker-a",
                'dsx board post "clean_after_flood" --topic ops',
            ).returncode
            == 0
        )

        r_bst = vm.run("Verify Hash Chain", "dsx board status --local --json")
        assert json.loads(r_bst.stdout)["chain_valid"] is True
        vm.poweroff()
        print("[STRESS 4] PASSED", flush=True)
    finally:
        vm.close()


def run_stress5(rc_text, secrets):
    """Stress 5: Parallel :8081 RPM Contention & Contract Breach Recovery."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 5: Gateway Contention & Contract Recovery\n{hdr}",
        flush=True,
    )
    disk = prepare_host_disk(105, str(STORAGE))
    vm = HostVm("s5", secrets, mem="2G", disk_tuple=disk)
    try:
        vm.wait_boot(rc_text)
        c1 = (
            "cat <<'EOF' > /tmp/c1.toml\n"
            "[charter]\n"
            'id = "contract-recovery"\n'
            "version = 1\n"
            "stake_quorum_pct = 67\n\n"
            "[contract.principal_provides]\n"
            "llm_provider_configured = true\n"
            "min_daily_tokens = 999999999\n\n"
            "[contract.agent_delivers]\n"
            'summary = "Report impossible token SLA without thrashing"\n'
            "EOF\n"
            "dsx charter keygen && dsx charter sign --file /tmp/c1.toml && "
            "dsx charter deploy --file /tmp/c1.toml --trust-first-seal\n"
        )
        assert vm.run("Deploy Breached v1 Charter", c1).returncode == 0

        sp = (
            f"dsx run {NODE_ELF} --name agent-fast --ram 192M --leaf "
            "--tokens 30000 --budget-usd 0.10 --max-thinking minimal "
            "--no-stake && "
            f"dsx run {NODE_ELF} --name agent-cap --ram 192M --leaf "
            "--tokens 25000 --budget-usd 0.10 --max-thinking minimal --no-stake"
        )
        assert vm.run("Spawn fast & capped Agents", sp).returncode == 0
        for nm in ("agent-fast", "agent-cap"):
            vm.wait_child_ctrl(nm, timeout=120)

        assert (
            vm.run(
                "Set RPM=2 on agent-cap",
                "dsx agent grant agent-cap --rpm 2 --json",
            ).returncode
            == 0
        )

        # Parallel live calls across agent-fast + 3 rapid calls on agent-cap.
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_fast = pool.submit(
                vm.run_child,
                "Fast Child Infer",
                "agent-fast",
                infer_nc_cmd("Reply OK only.", 1),
                120,
            )
            f_cap = pool.submit(
                vm.run_child,
                "Capped Child 3x Burst (RPM=2)",
                "agent-cap",
                infer_nc_cmd("Reply OK only.", 3),
                120,
            )
            r_fast = f_fast.result()
            r_cap = f_cap.result()
        assert " 200 OK" in r_fast.stdout, r_fast.stdout
        assert (
            r_cap.stdout.count(" 200 OK") >= 2
            and "429 Too Many Requests" in r_cap.stdout
            and "rate_limited" in r_cap.stdout
        ), r_cap.stdout

        q_fast = vm.quota("agent-fast")
        assert q_fast["used_tokens"] > 0, q_fast

        # Check bilateral contract BREACHED -> agent step -> FULFILLED recovery.
        r_con1 = vm.run(
            "Audit Breached Contract", "dsx charter contract --json"
        )
        assert json.loads(r_con1.stdout)["fulfilled"] is False
        r_cb = vm.run(
            "Verify Breach on Board",
            "dsx board list --local --topic contract --json",
        )
        assert "principal_contract_breach" in r_cb.stdout, r_cb.stdout

        assert (
            vm.run(
                "Post Ops Check on Task Board",
                'dsx board post "Audit SLA status and report ops." '
                "--topic task",
            ).returncode
            == 0
        )
        assert (
            vm.run(
                "Run Agent Step During Breach",
                "dsx agent step --json",
                timeout=180,
            ).returncode
            == 0
        )
        assert vm.child_ip("extra-worker") == ""

        c2 = (
            "cat <<'EOF' > /tmp/c2.toml\n"
            "[charter]\n"
            'id = "contract-recovery"\n'
            "version = 2\n"
            "stake_quorum_pct = 67\n\n"
            "[contract.principal_provides]\n"
            "llm_provider_configured = true\n"
            "min_daily_tokens = 5000\n\n"
            "[contract.agent_delivers]\n"
            'summary = "Resume SLA delivery after quota adjustment"\n'
            "EOF\n"
            "dsx charter sign --file /tmp/c2.toml && "
            "dsx charter deploy --file /tmp/c2.toml\n"
        )
        assert vm.run("Deploy Achievable v2 Charter", c2).returncode == 0
        r_con2 = vm.run(
            "Verify Contract Resumed", "dsx charter contract --json"
        )
        assert json.loads(r_con2.stdout)["fulfilled"] is True
        r_cb2 = vm.run(
            "Verify contract_resumed on Board",
            "dsx board list --local --topic contract --json",
        )
        assert "contract_resumed" in r_cb2.stdout, r_cb2.stdout
        record_spend(vm, "STRESS 5")
        vm.poweroff()
        print("[STRESS 5] PASSED", flush=True)
    finally:
        vm.close()


def run_stress6(rc_text, secrets):
    """Stress 6: 3-Host Byzantine Swarm, Immutable Principal Key & Fence."""
    hdr = "=" * 68
    print(
        f"\n{hdr}\nSTRESS 6: 3-Host Swarm & Immutable Principal Key\n{hdr}",
        flush=True,
    )
    sw = FrameSwitch()
    vms = []
    try:
        for idx, (tag, ip) in enumerate([
            ("s6h1", "10.0.2.11"),
            ("s6h2", "10.0.2.12"),
            ("s6h3", "10.0.2.13"),
        ]):
            p_ssh = pick_free_port()
            mac = f"52:54:00:aa:00:{11 + idx:02x}"
            mgmt_mac = f"52:54:00:bb:00:{11 + idx:02x}"
            disk = prepare_host_disk(106 + idx, str(STORAGE))
            extra = [
                "-netdev",
                f"socket,id=net0,connect=127.0.0.1:{sw.port}",
                "-device",
                f"virtio-net-device,netdev=net0,mac={mac}",
                "-netdev",
                f"user,id=net1,net=10.0.99.0/24,"
                f"hostfwd=tcp:127.0.0.1:{p_ssh}-10.0.99.15:22",
                "-device",
                f"virtio-net-device,netdev=net1,mac={mgmt_mac}",
            ]
            app = (
                f"diosix.swarm=1 diosix.swarm_ip={ip}/24 "
                f"diosix.mgmt_ip=10.0.99.15/24 diosix.mgmt_mac={mgmt_mac}"
            )
            vm = HostVm(
                tag,
                secrets,
                mem="2G",
                extra_args=extra,
                append_extra=app,
                disk_tuple=disk,
            )
            vm.ssh_port = p_ssh
            vm.ssh_opts[3] = str(p_ssh)
            vms.append(vm)
        for vm in vms:
            swarm_wait_boot(vm, rc_text)
            vm.ssh(
                "ip route replace default via 10.0.99.2 2>/dev/null || true; "
                "printf 'options timeout:1 attempts:1\\n"
                "nameserver 10.0.99.3\\nnameserver 1.1.1.1\\n' "
                "> /etc/resolv.conf"
            )

        h1, h2, h3 = vms
        prep_k1 = (
            "dsx charter keygen --priv /tmp/k1.priv --pub /tmp/k1.pub && "
            "dsx charter keygen --priv /tmp/k2.priv --pub /tmp/k2.pub && "
            "cat <<'EOF' > /tmp/v1.toml\n"
            "[charter]\n"
            'id = "fleet-keyrot"\n'
            "version = 1\n"
            "stake_quorum_pct = 67\n"
            "max_host_stake_pages = 65536\n\n"
            "[spec]\n"
            'goal = "Run 3 sharded workers and enforce key rotation"\n'
            'mode = "swarm"\n\n'
            "[contract.agent_delivers]\n"
            'target_workloads = "shard-svc:3"\n'
            "health_port = 8088\n"
            'health_expect = "SHARD_OK"\n'
            "EOF\n"
            "dsx charter sign --file /tmp/v1.toml --key /tmp/k1.priv && "
            "dsx charter deploy --file /tmp/v1.toml --trust-first-seal "
            "--json\n"
        )
        assert h1.run("Seal v1 Signed with K1 on s6h1", prep_k1).returncode == 0
        pub_h1 = h1.ssh("cat /var/lib/diosix/keys/swarm_mldsa87.pub").stdout.strip()
        pub_h2 = h2.ssh("cat /var/lib/diosix/keys/swarm_mldsa87.pub").stdout.strip()
        pub_h3 = h3.ssh("cat /var/lib/diosix/keys/swarm_mldsa87.pub").stdout.strip()
        k1_pub = h1.ssh("cat /tmp/k1.pub").stdout.strip()
        for host_vm, peer_pks in (
            (h1, (pub_h2, pub_h3)),
            (h2, (pub_h1, pub_h3)),
            (h3, (pub_h1, pub_h2)),
        ):
            for ppk in peer_pks:
                assert (
                    host_vm.ssh(f"dsx swarm allow-peer {ppk} --json").returncode
                    == 0
                )
        for vm in (h2, h3):
            assert vm.ssh("cat > /tmp/k1.pub", stdin_text=k1_pub).returncode == 0
        r_j2 = h2.run(
            "Join s6h2 -> s6h1",
            "dsx swarm join 10.0.2.11 --trust-principal /tmp/k1.pub",
        )
        assert r_j2.returncode == 0
        r_j3 = h3.run(
            "Join s6h3 -> s6h1",
            "dsx swarm join 10.0.2.11 --trust-principal /tmp/k1.pub",
        )
        assert r_j3.returncode == 0

        # Live 1+1+1 sharding across hosts.
        for vm, nm in zip(vms, ("s1", "s2", "s3")):
            cmd = http_responder_cmd("SHARD_OK")
            sp = (
                f"dsx run {NODE_ELF} --name shard-{nm} "
                "--ram 192M --leaf --no-stake"
            )
            assert vm.run(f"Spawn shard-{nm}", sp).returncode == 0
            vm.wait_child_ctrl(f"shard-{nm}", timeout=90)
            r_hc = vm.run_child(
                f"Start HTTP on shard-{nm}", f"shard-{nm}", cmd
            )
            assert r_hc.returncode == 0
        r_sh = h1.run(
            "Live Agent Sharding Check", "dsx agent step --json", timeout=180
        )
        assert r_sh.returncode == 0

        # Check child -> :8486 block & rogue pubkey 403 rejection.
        r_c = h1.run_child(
            "Verify Child Blocked from :8486",
            "shard-s1",
            "wget -T 3 -qO- http://10.0.2.11:8486/v1/swarm/status",
        )
        assert r_c.returncode != 0
        rogue_req = raw_http_post(
            "127.0.0.1",
            8486,
            "/v1/swarm/join",
            {
                "node_id": "rogue",
                "node_pubkey": "c" * 64,
                "ip": "10.0.2.99",
                "port": 8486,
                "stake_pages": 99999999,
                "failover_epoch": 0,
                "last_seen_ts": 1700000000,
                "principal_pubkey": "a" * 64,
                "signature": "b" * 128,
            },
        )
        r_rg = h1.ssh(
            "busybox nc 127.0.0.1 8486 2>/dev/null || nc 127.0.0.1 8486",
            stdin_text=rogue_req,
        )
        assert (
            "403" in r_rg.stdout and "invalid_peer_signature" in r_rg.stdout
        ), combined_out(r_rg)

        # GAP-103 Option B: Sealed Principal key K1 is immutable in M-mode.
        # Verify removed --rotate-from flag and alternate-key K2 charter are
        # both rejected, while K1-signed v2 advances cleanly across all hosts.
        r_rot_flag = h1.run(
            "Verify Removed --rotate-from Flag Rejected",
            "sed 's/version = 1/version = 2/' /tmp/v1.toml > /tmp/v2_k2.toml "
            "&& dsx charter sign --file /tmp/v2_k2.toml --key /tmp/k2.priv "
            "--rotate-from /tmp/k1.priv",
        )
        expect_denied(r_rot_flag, "removed --rotate-from")

        alt_k2_cmd = (
            "sed 's/version = 1/version = 2/' /tmp/v1.toml > /tmp/v2_k2.toml "
            "&& dsx charter sign --file /tmp/v2_k2.toml --key /tmp/k2.priv && "
            "dsx swarm propose --file /tmp/v2_k2.toml --json"
        )
        r_k2_prop = h1.run("Reject Alternate Key K2 v2 Proposal", alt_k2_cmd)
        k2_j = json.loads(r_k2_prop.stdout.strip().splitlines()[-1])
        assert k2_j["local_allowed"] is False, r_k2_prop.stdout
        expect_denied(
            h1.run(
                "Reject Alternate Key K2 v2 Deploy",
                "dsx charter deploy -f /tmp/v2_k2.toml",
            ),
            "alternate K2 deploy",
        )

        v2_k1_cmd = (
            "sed 's/version = 1/version = 2/' /tmp/v1.toml > /tmp/v2.toml && "
            "dsx charter sign --file /tmp/v2.toml --key /tmp/k1.priv && "
            "dsx swarm propose --file /tmp/v2.toml --json"
        )
        r_v2 = h1.run("Propose K1-Signed v2 Across Fleet", v2_k1_cmd)
        assert r_v2.returncode == 0, combined_out(r_v2)
        v2_j = json.loads(r_v2.stdout.strip().splitlines()[-1])
        assert v2_j["local_allowed"] is True, v2_j
        assert v2_j["hosts_accepting"] == 3, v2_j

        r_d1 = h1.run(
            "Deploy v2 (K1) on s6h1", "dsx charter deploy -f /tmp/v2.toml"
        )
        assert r_d1.returncode == 0, combined_out(r_d1)
        r_d2 = h2.run(
            "Deploy v2 (K1) on s6h2",
            "dsx charter deploy -f /run/diosix/charter/pending.toml",
        )
        assert r_d2.returncode == 0, combined_out(r_d2)
        r_d3 = h3.run(
            "Deploy v2 (K1) on s6h3",
            "dsx charter deploy -f /run/diosix/charter/pending.toml",
        )
        assert r_d3.returncode == 0, combined_out(r_d3)
        for vm in vms:
            r_cst = vm.run(
                f"Verify v2 on {vm.tag}", "dsx charter status --json"
            )
            assert json.loads(r_cst.stdout)["mission_version"] == 2

        # Poweroff s6h3 & verify 409 stale_failover_epoch fencing on replay.
        peers_h2 = json.loads(h2.ssh("cat /run/diosix/swarm-peers.json").stdout)
        peer0 = dict(peers_h2[0])
        h3.poweroff()
        epoch_line = f"{peer0['node_pubkey']} 5\n"
        assert (
            h2.ssh("cat > /run/diosix/swarm-epochs.txt", stdin_text=epoch_line)
            .returncode
            == 0
        )
        fence_req = raw_http_post("127.0.0.1", 8486, "/v1/swarm/join", peer0)
        r_f = h2.ssh(
            "busybox nc 127.0.0.1 8486 2>/dev/null || nc 127.0.0.1 8486",
            stdin_text=fence_req,
        )
        assert (
            "409" in r_f.stdout and "stale_failover_epoch" in r_f.stdout
        ), combined_out(r_f)

        for vm in (h1, h2):
            record_spend(vm, f"STRESS 6 ({vm.tag})")
            vm.poweroff()
        print("[STRESS 6] PASSED", flush=True)
    finally:
        for vm in vms:
            vm.close()
        sw.close()


STRESS_RUNNERS = {
    "1": run_stress1,
    "2": run_stress2,
    "3": run_stress3,
    "4": run_stress4,
    "5": run_stress5,
    "6": run_stress6,
}


def main():
    parser = argparse.ArgumentParser(description="Diosix live Stress Gauntlet")
    parser.add_argument(
        "--stress",
        choices=[*STRESS_RUNNERS.keys(), "all"],
        default="1",
        help="Which stress scenario to run (1..6 or all)",
    )
    parser.add_argument(
        "--check-syntax",
        action="store_true",
        help="Validate suite imports and CLI options only",
    )
    args = parser.parse_args()
    if args.check_syntax:
        print("Stress gauntlet syntax OK.")
        return 0
    for p in (KERNEL, STORAGE):
        if not p.is_file():
            raise FileNotFoundError(
                f"Missing {p}. Run ./scripts/build.sh -Dedition=swarm"
            )
    rc_text, secrets = load_rc()
    all_keys = list(STRESS_RUNNERS.keys())
    targets = all_keys if args.stress == "all" else [args.stress]
    for key in targets:
        STRESS_RUNNERS[key](rc_text, secrets)
    print(
        f"\nALL SELECTED STRESS TESTS PASSED ({targets}): "
        f"total_tokens={TOTAL_TOKENS}, total_cost_usd=${TOTAL_COST_USD:.6f}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
