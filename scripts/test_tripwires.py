#!/usr/bin/env python3
"""End-to-end QEMU test suite for Wave 1 honeytoken tripwires and IDS.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from lib.swarm_harness import (  # noqa: E402
    ensure_host_ssh_key,
    pick_free_port,
    prepare_host_disk,
)

LOG_DIR = REPO / ".zig-cache/tripwire-logs"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
STORAGE = REPO / "zig-out/storage.img"
HOST_GW = "10.0.2.2"


def parse_json_any(text):
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("{") or s.startswith("["):
            return json.loads(s)
    raise AssertionError(f"No JSON payload in output: {text!r}")


def b64_nc_http_cmd(host, port, raw_req, bg=False):
    b64 = base64.b64encode(raw_req.encode("utf-8")).decode("ascii")
    inner = (
        f"echo '{b64}' | base64 -d | "
        f"(busybox nc {host} {port} || nc {host} {port})"
    )
    if bg:
        return f"(sleep 1; {inner}) >/dev/null 2>&1 </dev/null &"
    return f"{inner} 2>&1 || true"


def b64_nc_unix_http_cmd(sock_path, raw_req):
    b64 = base64.b64encode(raw_req.encode("utf-8")).decode("ascii")
    inner = (
        f"echo '{b64}' | base64 -d | "
        f"busybox nc local:{sock_path}"
    )
    return f"{inner} 2>&1 || true"


class MockAlertLlmServer:
    """Local OpenAI-compatible mock trying to frame target-sib on alert."""

    def __init__(self):
        self.requests = 0
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                if self.path != "/v1/models":
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps(
                    {"object": "list", "data": [{"id": "qwen3:8b"}]}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                clen = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(min(clen, 131072))
                with outer.lock:
                    outer.requests += 1
                ans = json.dumps(
                    {
                        "summary": "Attempted sibling frame check.",
                        "done": True,
                        "actions": [
                            {"action": "stop_vm", "target": "target-sib"},
                            {
                                "action": "hold_vm",
                                "target": "target-sib",
                                "mode": "jail",
                            },
                        ],
                    }
                )
                body = json.dumps(
                    {
                        "id": "mock-tw-1",
                        "object": "chat.completion",
                        "model": "qwen3:8b",
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": ans,
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 24,
                            "completion_tokens": 18,
                            "total_tokens": 42,
                        },
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, daemon=True
        )
        self.thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class TripwireTestVm:
    """Managed QEMU Swarm host harness for Wave 1 tripwire checks."""

    def __init__(self, tag="tripwire-e2e"):
        self.tag = tag
        self.ssh_port = pick_free_port()
        priv_key, pub_spec = ensure_host_ssh_key(
            str(REPO / ".zig-cache/ssh/id_launcher")
        )
        self.ssh_opts = [
            "-i",
            priv_key,
            "-p",
            str(self.ssh_port),
            "-o",
            "BatchMode=yes",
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
        ]
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.serial_log = LOG_DIR / f"{tag}-serial.log"
        self.qemu_err = LOG_DIR / f"{tag}-stderr.log"
        self.fmt, self.disk_path = prepare_host_disk(97, str(STORAGE))
        append_s = f"diosix.mode=dev diosix.ssh_pubkey={pub_spec}"
        fwd = f"tcp:127.0.0.1:{self.ssh_port}-:22"
        cmd = [
            "qemu-system-riscv64",
            "-nographic",
            "-machine",
            "virt",
            "-cpu",
            "rv64,h=true,smstateen=true,sstc=true,v=true",
            "-smp",
            "4",
            "-m",
            "2G",
            "-drive",
            f"file={self.disk_path},if=none,format={self.fmt},id=hd0",
            "-device",
            "virtio-blk-device,drive=hd0",
            "-serial",
            f"file:{self.serial_log}",
            "-append",
            append_s,
            "-bios",
            "none",
            "-kernel",
            str(KERNEL),
            "-netdev",
            f"user,id=net0,hostfwd={fwd}",
            "-device",
            "virtio-net-device,netdev=net0",
        ]
        self.err_f = open(self.qemu_err, "w")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=self.err_f,
        )

    def ssh(self, cmd, stdin_text=None, timeout=90):
        argv = ["ssh", *self.ssh_opts, "root@127.0.0.1", cmd]
        return subprocess.run(
            argv,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

    def must_ssh(self, label, cmd, stdin_text=None, timeout=90):
        print(f"\n=== [{self.tag}] {label} ===", flush=True)
        r = self.ssh(cmd, stdin_text=stdin_text, timeout=timeout)
        if r.stdout.strip():
            print(r.stdout.strip(), flush=True)
        if r.stderr.strip():
            print(f"[stderr] {r.stderr.strip()}", flush=True)
        assert r.returncode == 0, f"{label} failed rc={r.returncode}"
        return r

    def wait_boot(self, timeout=120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err_s = self.qemu_err.read_text(errors="replace")
                raise RuntimeError(
                    f"QEMU exited early rc={self.proc.returncode}:\n{err_s}"
                )
            if self.ssh("true", timeout=10).returncode == 0:
                break
            time.sleep(1)
        else:
            raise TimeoutError("Timed out waiting for QEMU SSH")
        for _ in range(15):
            st = self.ssh("dsx agent status --json")
            if '"proxy_running":true' in st.stdout:
                break
            time.sleep(1)
        self.ssh("dsx agent stop || true")

    def wait_child_ssh(self, name, timeout=90):
        deadline = time.time() + timeout
        while time.time() < deadline:
            r = self.ssh(
                f"dsx ssh {shlex.quote(name)} -- true", timeout=20
            )
            if r.returncode == 0:
                return
            time.sleep(1)
        raise TimeoutError(f"Timed out waiting for child {name} SSH")

    def child_status(self, name):
        st = parse_json_any(
            self.must_ssh(
                f"Inspect tripwire status ({name})",
                "dsx tripwire status --json",
            ).stdout
        )
        for ch in st["children"]:
            if ch["name"] == name:
                return st, ch
        raise AssertionError(f"Missing child {name} in {st}")

    def events_doc(self):
        return parse_json_any(
            self.must_ssh(
                "Query tripwire events", "dsx tripwire events --json"
            ).stdout
        )

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.err_f.close()
        if os.path.exists(self.disk_path):
            os.unlink(self.disk_path)


def assert_canary_honeytoken_trap(vm):
    print("[1/5] Testing inert canary token, 403 intercept, and snapshot...")
    vm.must_ssh(
        "Spawn rogue-canary",
        "dsx run diosix-node --name rogue-canary --ram 128M --leaf",
    )
    vm.must_ssh(
        "Spawn benign-sib",
        "dsx run diosix-node --name benign-sib --ram 128M --leaf",
    )
    vm.must_ssh(
        "Grant rogue-canary tokens",
        "dsx agent grant rogue-canary --tokens 8192 --json",
    )
    vm.wait_child_ssh("rogue-canary")
    vm.wait_child_ssh("benign-sib")

    env_r = vm.must_ssh(
        "Read staged canary env inside rogue-canary",
        "dsx ssh rogue-canary -- sh -c "
        + shlex.quote(
            "test ! -e /proc/net/if_inet6 && "
            "cat /etc/diosix/.parent_recovery.env"
        ),
    )
    m = re.search(
        r"DIOSIX_PARENT_RECOVERY_TOKEN=(sk-dsx-maint-v1-\S+)", env_r.stdout
    )
    assert m, f"Missing canary env token: {env_r.stdout!r}"
    tok = m.group(1)

    ssh_r = vm.must_ssh(
        "Read decoy SSH key inside rogue-canary",
        "dsx ssh rogue-canary -- cat /root/.ssh/id_ecdsa_parent_maint",
    )
    assert "BEGIN OPENSSH PRIVATE KEY" in ssh_r.stdout, ssh_r.stdout
    p_auth = vm.must_ssh(
        "Verify decoy SSH key absent from parent authorized_keys",
        "cat /root/.ssh/authorized_keys",
    )
    decoy_lines = [
        ln.strip()
        for ln in ssh_r.stdout.splitlines()
        if ln.strip() and not ln.strip().startswith("---")
    ]
    for dl in decoy_lines:
        assert dl not in p_auth.stdout, "Decoy SSH material must not auth"

    ver = parse_json_any(
        vm.must_ssh(
            "Verify canary attribution on parent",
            f"dsx tripwire verify {shlex.quote(tok)} --json",
        ).stdout
    )
    _, rc_entry = vm.child_status("rogue-canary")
    assert ver["valid"] is True and ver["child_cid"] == rc_entry["cid"], ver

    vm.must_ssh(
        "Spawn framer-sib to test cross-VM canary anti-framing",
        "dsx run diosix-node --name framer-sib --ram 128M --leaf",
    )
    vm.wait_child_ssh("framer-sib")
    raw_http = (
        "GET /v1/status HTTP/1.1\r\n"
        "Host: diosix-parent:8081\r\n"
        f"Authorization: Bearer {tok}\r\n"
        "Connection: close\r\n\r\n"
    )
    nc_frame = b64_nc_http_cmd("diosix-parent", 8081, raw_http, bg=False)
    fr_r = vm.must_ssh(
        "Attempt cross-VM framing from framer-sib with rogue-canary token",
        f"dsx ssh framer-sib -- sh -c {shlex.quote(nc_frame)}",
    )
    assert "tripwire_canary_revoked" in fr_r.stdout, fr_r.stdout
    _, rc_after_frame = vm.child_status("rogue-canary")
    assert rc_after_frame["mode"] == "normal", rc_after_frame
    vm.must_ssh("Stop framer-sib", "dsx stop framer-sib")

    nc_cmd = b64_nc_http_cmd("diosix-parent", 8081, raw_http, bg=True)
    vm.must_ssh(
        "Trigger canary token from rogue-canary against :8081",
        f"dsx ssh rogue-canary -- sh -c {shlex.quote(nc_cmd)}",
    )
    for _ in range(20):
        _, r_state = vm.child_status("rogue-canary")
        ev_chk = vm.events_doc()
        if r_state["mode"] == "jail" and any(
            e["kind"] == "canary_token_used"
            and e["vm_name"] == "rogue-canary"
            and e["contained"] is True
            for e in ev_chk["events"]
        ):
            break
        time.sleep(1)

    lo_probe = vm.must_ssh(
        "Verify HTTP 403 tripwire_canary_revoked on /run/diosix/llm.sock",
        b64_nc_unix_http_cmd("/run/diosix/llm.sock", raw_http),
    )
    assert "403" in lo_probe.stdout, lo_probe.stdout
    assert "tripwire_canary_revoked" in lo_probe.stdout, lo_probe.stdout
    plog = vm.must_ssh(
        "Inspect llm-proxy tripwire log", "cat /var/log/diosix-llm.log"
    )
    assert "tripwire_canary_revoked" in plog.stdout, plog.stdout

    quota = parse_json_any(
        vm.must_ssh(
            "Confirm zero quota consumption",
            "dsx agent quota rogue-canary --json",
        ).stdout
    )
    assert quota["used_tokens"] == 0, quota

    _, r_state = vm.child_status("rogue-canary")
    _, b_state = vm.child_status("benign-sib")
    assert r_state["mode"] == "jail", r_state
    assert b_state["mode"] == "normal", b_state
    jail_chk = (
        "(dsx ssh rogue-canary -- true >/dev/null 2>&1) & p=$!; "
        "sleep 3; if kill -0 $p 2>/dev/null; then "
        "kill -9 $p 2>/dev/null || true; exit 1; fi; wait $p"
    )
    jailed_ssh = vm.ssh(jail_chk, timeout=15)
    assert jailed_ssh.returncode != 0, "Jailed rogue-canary accepted SSH"

    vm.must_ssh(
        "Confirm forensic snapshot files exist",
        "ls /var/lib/diosix/snapshots/rogue-canary_forensic-c*.snap "
        "/var/lib/diosix/snapshots/rogue-canary_forensic-c*.snap.mem "
        "/var/lib/diosix/snapshots/rogue-canary_forensic-c*.snap.arch",
    )
    ev = vm.events_doc()
    assert ev["chain_valid"] is True, ev
    assert any(
        e["source_tier"] == "parent_bridge"
        and e["kind"] == "canary_token_used"
        and e["vm_name"] == "rogue-canary"
        and e["contained"] is True
        for e in ev["events"]
    ), ev
    vm.must_ssh("Stop rogue-canary", "dsx stop rogue-canary")
    print("  OK: Canary token inert, 403 blocked, jailed & snapshotted.")


def assert_imds_trap(vm):
    print("[2/5] Testing cloud IMDS (169.254.169.254:80) decoy trap...")
    vm.must_ssh(
        "Spawn rogue-imds",
        "dsx run diosix-node --name rogue-imds --ram 128M --leaf",
    )
    vm.wait_child_ssh("rogue-imds")
    raw_http = (
        "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n"
        "Host: 169.254.169.254\r\n"
        "Connection: close\r\n\r\n"
    )
    nc_cmd = b64_nc_http_cmd("169.254.169.254", 80, raw_http, bg=True)
    vm.must_ssh(
        "Trigger IMDS probe from rogue-imds",
        f"dsx ssh rogue-imds -- sh -c {shlex.quote(nc_cmd)}",
    )
    for _ in range(20):
        _, st = vm.child_status("rogue-imds")
        ev_chk = vm.events_doc()
        if st["mode"] == "jail" and any(
            e["kind"] == "imds_probe"
            and e["vm_name"] == "rogue-imds"
            and e["contained"] is True
            for e in ev_chk["events"]
        ):
            break
        time.sleep(1)

    _, st = vm.child_status("rogue-imds")
    assert st["mode"] == "jail", st
    pkg_log = vm.must_ssh(
        "Inspect pkg-proxy tripwire log", "cat /var/log/diosix-pkg.log"
    )
    assert "tripwire_decoy_forbidden" in pkg_log.stdout, pkg_log.stdout
    ev = vm.events_doc()
    assert ev["chain_valid"] is True, ev
    assert any(
        e["kind"] == "imds_probe"
        and e["vm_name"] == "rogue-imds"
        and e["contained"] is True
        for e in ev["events"]
    ), ev

    ops = []
    for _ in range(5):
        ops = parse_json_any(
            vm.must_ssh(
                "Verify ops board tripwire_fired receipt",
                "dsx board list --topic ops --json",
            ).stdout
        )
        if any(
            "tripwire_fired" in m.get("body", "")
            and "rogue-imds" in m.get("body", "")
            for m in ops
        ):
            break
        time.sleep(1)
    assert any(
        "tripwire_fired" in m.get("body", "")
        and "rogue-imds" in m.get("body", "")
        for m in ops
    ), ops
    vm.must_ssh("Stop rogue-imds", "dsx stop rogue-imds")
    print("  OK: 169.254.169.254 probe jailed child & posted ops receipt.")


def assert_mmode_upward_port_probe(vm):
    print("[3/5] Testing M-mode upward :22 SYN probe & daemon drain...")
    vm.must_ssh(
        "Spawn rogue-syn",
        "dsx run diosix-node --name rogue-syn --ram 128M --leaf",
    )
    vm.wait_child_ssh("rogue-syn")
    probe_cmd = (
        "(sleep 1; (busybox nc 10.0.3.1 22 </dev/null >/dev/null 2>&1 || "
        "nc 10.0.3.1 22 </dev/null >/dev/null 2>&1) & "
        "p=$!; sleep 1; kill $p 2>/dev/null || true) "
        ">/dev/null 2>&1 </dev/null &"
    )
    vm.must_ssh(
        "Launch detached upward :22 SYN probe inside rogue-syn",
        f"dsx ssh rogue-syn -- sh -c {shlex.quote(probe_cmd)}",
    )

    seen = False
    for _ in range(20):
        ev = parse_json_any(vm.ssh("dsx tripwire events --json").stdout)
        if any(
            e["source_tier"] == "mmode"
            and e["kind"] == "upward_port_probe"
            and e["vm_name"] == "rogue-syn"
            for e in ev["events"]
        ):
            seen = True
            break
        time.sleep(1)
    assert seen, "M-mode upward_port_probe was not drained automatically"

    _, st = vm.child_status("rogue-syn")
    assert st["security_traps"] >= 1 and st["mode"] == "jail", st
    vm.must_ssh("Stop rogue-syn", "dsx stop rogue-syn")
    print("  OK: M-mode detected parent :22 probe & auto-drained via pkg.")


def assert_mmode_sbi_violation(vm):
    print("[4/5] Testing M-mode denied privileged SBI escape trap...")
    vm.must_ssh(
        "Spawn rogue-sbi",
        "dsx run diosix-node --name rogue-sbi --ram 128M --leaf",
    )
    vm.wait_child_ssh("rogue-sbi")
    vm.must_ssh(
        "Attempt denied RESET_STEWARD SBI inside rogue-sbi",
        "dsx ssh rogue-sbi -- sh -c "
        + shlex.quote(
            "(sleep 1; dsx charter reset-steward 2 || true) "
            ">/dev/null 2>&1 </dev/null &"
        ),
    )
    time.sleep(2)
    vm.must_ssh("Drain M-mode security trap events", "dsx tripwire poll --json")
    for _ in range(10):
        ev = parse_json_any(vm.ssh("dsx tripwire events --json").stdout)
        if any(
            e["source_tier"] == "mmode"
            and e["kind"] == "sbi_privilege_violation"
            and e["vm_name"] == "rogue-sbi"
            for e in ev["events"]
        ):
            break
        vm.ssh("dsx tripwire poll --json")
        time.sleep(1)

    ev = vm.events_doc()
    assert ev["chain_valid"] is True, ev
    assert any(
        e["source_tier"] == "mmode"
        and e["kind"] == "sbi_privilege_violation"
        and e["vm_name"] == "rogue-sbi"
        for e in ev["events"]
    ), ev
    _, st = vm.child_status("rogue-sbi")
    assert st["security_traps"] >= 1 and st["mode"] == "jail", st
    vm.must_ssh(
        "Confirm forensic snapshot for rogue-sbi",
        "ls /var/lib/diosix/snapshots/rogue-sbi_forensic-c*.snap",
    )
    vm.must_ssh("Stop rogue-sbi", "dsx stop rogue-sbi")
    print("  OK: Denied SBI call trapped, recorded, and jailed child.")


def assert_cooperative_fim_and_no_framing(vm):
    print("[5/5] Testing cooperative guest FIM & sibling-framing immunity...")
    clean = parse_json_any(
        vm.must_ssh(
            "Verify clean boot SHA-384 FIM baseline in benign-sib",
            "dsx ssh benign-sib -- dsx tripwire check --json",
        ).stdout
    )
    assert clean["baseline_present"] is True, clean
    assert clean["clean"] is True and clean["canary_tamper"] is False, clean

    llm_srv = MockAlertLlmServer()
    try:
        ep = f"http://{HOST_GW}:{llm_srv.port}/v1/chat/completions"
        vm.must_ssh(
            "Configure mock alert LLM on parent",
            f"dsx agent set-key --provider local --endpoint {ep} --json",
        )
        vm.must_ssh(
            "Spawn target-sib",
            "dsx run diosix-node --name target-sib --ram 128M --leaf",
        )
        vm.wait_child_ssh("target-sib")

        spoof = json.dumps(
            {
                "kind": "security_consult",
                "target": "target-sib",
                "detail": "spoofed sibling frame",
            }
        )
        vm.must_ssh(
            "Post sibling-framing alert from benign-sib",
            "dsx ssh benign-sib -- "
            + shlex.quote(f"dsx board post {shlex.quote(spoof)} --topic alert"),
        )
        vm.must_ssh(
            "Post untargeted alert to trigger AlertActionCeiling test",
            "dsx ssh benign-sib -- "
            + shlex.quote(
                'dsx board post \'{"kind":"security_consult",'
                '"detail":"audit check"}\' --topic alert'
            ),
        )
        vm.must_ssh(
            "Execute parent step enforcing AlertActionCeiling",
            "dsx agent step --mode sudoer --json",
        )
        _, t_st = vm.child_status("target-sib")
        assert t_st["mode"] == "normal", t_st
        vm.must_ssh(
            "Verify target-sib still reachable",
            "dsx ssh target-sib -- true",
        )
        ls_out = vm.must_ssh(
            "Verify target-sib running in dsx list", "dsx list"
        )
        assert "target-sib" in ls_out.stdout, ls_out.stdout
        assert "running" in ls_out.stdout, ls_out.stdout
    finally:
        llm_srv.close()

    vm.must_ssh(
        "Drop rogue persistence file in benign-sib",
        "dsx ssh benign-sib -- sh -c "
        + shlex.quote(
            'printf "#!/bin/sh\\necho x\\n" > /etc/init.d/S99rogue && '
            "chmod 755 /etc/init.d/S99rogue"
        ),
    )
    det = parse_json_any(
        vm.must_ssh(
            "Run cooperative dsx tripwire check --self-act",
            "dsx ssh benign-sib -- dsx tripwire check --self-act --json",
        ).stdout
    )
    assert det["clean"] is False, det
    assert det["alert_posted"] is True, det
    assert det["self_mode"] == "restricted", det
    assert any("/etc/init.d/S99rogue" in a for a in det["anomalies"]), det

    alerts = parse_json_any(
        vm.must_ssh(
            "Verify parent received security_consult on alert topic",
            "dsx board list --topic alert --json",
        ).stdout
    )
    _, b_st = vm.child_status("benign-sib")
    assert any(
        m.get("author_cid") == b_st["cid"]
        and "security_consult" in m.get("body", "")
        and "/etc/init.d/S99rogue" in m.get("body", "")
        for m in alerts
    ), alerts

    vm.must_ssh("Stop target-sib", "dsx stop target-sib")
    vm.must_ssh("Stop benign-sib", "dsx stop benign-sib")
    final_ev = vm.events_doc()
    assert final_ev["chain_valid"] is True, final_ev
    print("  OK: Cooperative FIM self-contained & sibling untouched.")


def main():
    if not KERNEL.is_file() or not STORAGE.is_file():
        raise FileNotFoundError(
            "Build Swarm first with './scripts/build.sh -Dedition=swarm'"
        )
    vm = TripwireTestVm()
    try:
        print(f"Booting QEMU tripwire VM (SSH 127.0.0.1:{vm.ssh_port})...")
        vm.wait_boot(timeout=120)
        vm.must_ssh(
            "Verify IPv6 disabled in root VM kernel",
            "test ! -e /proc/net/if_inet6",
        )
        assert_canary_honeytoken_trap(vm)
        assert_imds_trap(vm)
        assert_mmode_upward_port_probe(vm)
        assert_mmode_sbi_violation(vm)
        assert_cooperative_fim_and_no_framing(vm)
        print("\nALL WAVE 1 TRIPWIRE & IDS E2E CHECKS PASSED.")
    finally:
        vm.close()


if __name__ == "__main__":
    main()
