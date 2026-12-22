#!/usr/bin/env python3
"""End-to-end QEMU test suite for Wave 2 SIEM, Flow/Heartbeat IDS, and Decoys.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import socket
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from lib.child_console import (  # noqa: E402
    run_child_console,
    wait_child_ctrl,
)
from lib.swarm_harness import (  # noqa: E402
    ensure_host_ssh_key,
    pick_free_port,
    prepare_host_disk,
)

LOG_DIR = REPO / ".zig-cache/tripwire-w2-logs"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
STORAGE = REPO / "zig-out/storage.img"
HOST_GW = "10.0.2.2"
WEBHOOK_SECRET = "wave2-test-hmac-secret"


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
        f"(busybox nc -w 3 {host} {port} || nc -w 3 {host} {port})"
    )
    if bg:
        return f"(sleep 1; {inner}) >/dev/null 2>&1 </dev/null &"
    return f"{inner} 2>&1 || true"


class UdpSyslogCollector:
    """Thread-safe RFC 5424 UDP collector on host loopback."""

    def __init__(self, port):
        self.port = port
        self.messages = []
        self.lock = threading.Lock()
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.sock.settimeout(0.3)
        self.thr = threading.Thread(target=self._run, daemon=True)
        self.thr.start()

    def _run(self):
        while not self.stop_ev.is_set():
            try:
                data, _ = self.sock.recvfrom(8192)
            except TimeoutError:
                continue
            except OSError:
                break
            with self.lock:
                self.messages.append(data.decode("utf-8", errors="replace"))

    def shutdown(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self.thr.join(timeout=2)


class HmacWebhookCollector:
    """HTTP webhook receiver verifying X-Diosix-Signature-384 HMAC-SHA384."""

    def __init__(self, port, secret):
        self.port = port
        self.secret = secret.encode("utf-8")
        self.requests = []
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(min(clen, 1024 * 1024))
                sig_hdr = self.headers.get("X-Diosix-Signature-384", "")
                exp = "sha384=" + hmac.new(
                    outer.secret, body, hashlib.sha384
                ).hexdigest()
                sig_ok = hmac.compare_digest(sig_hdr, exp)
                parsed = json.loads(body.decode("utf-8"))
                with outer.lock:
                    outer.requests.append(
                        {"sig_ok": sig_ok, "sig": sig_hdr, "payload": parsed}
                    )
                resp = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self.srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()

    def shutdown(self):
        self.srv.shutdown()
        self.srv.server_close()


class VmRunner:
    """Manages a single riscv64 QEMU host running Diosix Swarm."""

    def __init__(self, tag, key_path, pub_b64):
        self.tag = tag
        self.ssh_port = pick_free_port()
        self.ssh_opts = [
            "-p",
            str(self.ssh_port),
            "-i",
            str(key_path),
            "-o",
            "IdentitiesOnly=yes",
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
        self.fmt, self.disk_path = prepare_host_disk(98, str(STORAGE))
        append_s = f"diosix.mode=dev diosix.ssh_pubkey={pub_b64}"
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
                raise RuntimeError(f"QEMU exited early:\n{err_s}")
            if self.ssh("true", timeout=10).returncode == 0:
                break
            time.sleep(1)
        else:
            raise TimeoutError("Timed out waiting for QEMU SSH")

    def wait_child_ctrl(self, vm_name, timeout=120):
        wait_child_ctrl(self.ssh, vm_name, timeout=timeout)

    def run_child(self, vm_name, remote_cmd, timeout=60):
        prefix = ["ssh", *self.ssh_opts, "root@127.0.0.1"]
        return run_child_console(prefix, vm_name, remote_cmd, timeout=timeout)

    def must_child(self, label, vm_name, remote_cmd, timeout=60):
        r = self.run_child(vm_name, remote_cmd, timeout=timeout)
        if r.returncode != 0:
            raise AssertionError(
                f"{label} failed (rc={r.returncode}): {r.stdout} {r.stderr}"
            )
        return r

    def child_map(self):
        st = parse_json_any(
            self.must_ssh("status", "dsx tripwire status --json").stdout
        )
        return {c["name"]: c for c in st["children"]}

    def stop(self):
        try:
            self.ssh("poweroff", timeout=5)
        except Exception:
            pass
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.err_f.close()
        if os.path.exists(self.disk_path):
            os.unlink(self.disk_path)


def write_tripwire_cfg(vm, toml_body):
    b64 = base64.b64encode(toml_body.encode("utf-8")).decode("ascii")
    vm.must_ssh(
        "write /etc/diosix/tripwire.toml",
        f"echo '{b64}' | base64 -d > /etc/diosix/tripwire.toml",
    )


def wait_for_event(vm, kind, child_cid, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        vm.ssh("dsx tripwire poll >/dev/null 2>&1 || true", timeout=15)
        vm.ssh("dsx tripwire ids --scan >/dev/null 2>&1 || true", timeout=15)
        ev = parse_json_any(
            vm.ssh("dsx tripwire events --json", timeout=15).stdout
        )
        assert ev["chain_valid"], "SHA-384 ledger chain invalid!"
        hits = [
            e
            for e in ev["events"]
            if e["kind"] == kind and e["child_cid"] == child_cid
        ]
        if hits:
            return hits[-1], ev
        time.sleep(1)
    raise AssertionError(f"Expected event kind={kind} for cid={child_cid}")


def run_suite():
    if not KERNEL.exists() or not STORAGE.exists():
        raise FileNotFoundError(
            "Build Swarm image first: ./scripts/build.sh -Dedition=swarm"
        )

    uport = pick_free_port()
    hport = pick_free_port()
    syslog_srv = UdpSyslogCollector(uport)
    wh_srv = HmacWebhookCollector(hport, WEBHOOK_SECRET)
    key_path, pub_b64 = ensure_host_ssh_key()
    vm = VmRunner("w2-host", key_path, pub_b64)

    try:
        vm.wait_boot(timeout=120)

        # Scenario 1: SIEM Exporters (OCSF, RFC 5424 UDP, CEF, HMAC Webhook).
        write_tripwire_cfg(
            vm,
            "[ids]\negress_spike_kb = 64\nheartbeat_timeout_sec = 45\n"
            "auto_jail_lateral_scan = true\nauto_jail_egress_spike = false\n"
            "auto_jail_missing_heartbeat = false\nauto_jail_decoy = true\n",
        )
        vm.must_ssh(
            "spawn siem-child",
            "dsx run diosix-node --name siem-child --ram 128M --leaf",
        )
        vm.wait_child_ctrl("siem-child", timeout=120)
        sc_cid = vm.child_map()["siem-child"]["cid"]

        imds_req = (
            "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n"
            "Host: 169.254.169.254\r\nConnection: close\r\n\r\n"
        )
        imds_bg = b64_nc_http_cmd("169.254.169.254", 80, imds_req, bg=True)
        vm.must_child("trigger IMDS tripwire", "siem-child", imds_bg)
        ev1, _ = wait_for_event(vm, "imds_probe", sc_cid, timeout=20)
        assert ev1["contained"] and ev1["source_tier"] == "parent_bridge"

        write_tripwire_cfg(
            vm,
            "[siem]\n"
            'siem_ocsf_path = "/var/log/ocsf.jsonl"\n'
            'siem_cef_path = "/var/log/alerts.cef"\n'
            f'siem_syslog_url = "udp://{HOST_GW}:{uport}"\n'
            f'siem_webhook_url = "http://{HOST_GW}:{hport}/ingest"\n'
            f'siem_webhook_secret = "{WEBHOOK_SECRET}"\n'
            "siem_allow_insecure = true\n\n"
            "[ids]\negress_spike_kb = 64\nheartbeat_timeout_sec = 45\n"
            "auto_jail_lateral_scan = true\nauto_jail_egress_spike = false\n"
            "auto_jail_missing_heartbeat = false\nauto_jail_decoy = true\n",
        )
        f1 = parse_json_any(
            vm.must_ssh("siem flush", "dsx tripwire siem --flush --json").stdout
        )
        assert f1["exported"] >= 1 and f1["sink_errors"] == 0
        assert f1["ocsf_sent"] >= 1 and f1["cef_sent"] >= 1
        assert f1["syslog_sent"] >= 1 and f1["webhook_sent"] >= 1
        assert f1["cursor_after"] >= 1

        f2 = parse_json_any(
            vm.must_ssh(
                "siem re-flush", "dsx tripwire siem --flush --json"
            ).stdout
        )
        assert f2["exported"] == 0, "Cursor did not advance idempotently"

        ocsf_txt = vm.must_ssh("read ocsf", "cat /var/log/ocsf.jsonl").stdout
        ocsf_obj = json.loads(ocsf_txt.strip().splitlines()[0])
        assert ocsf_obj["class_uid"] == 2004
        assert ocsf_obj["type_uid"] == 200401
        assert ocsf_obj["unmapped"]["source_tier"] == "parent_bridge"
        assert len(ocsf_obj["finding_info"]["attacks"]) == 2

        cef_txt = vm.must_ssh("read cef", "cat /var/log/alerts.cef").stdout
        assert "CEF:0|Diosix|Diosix Hypervisor|1.0|imds_probe|" in cef_txt

        with syslog_srv.lock:
            assert any(
                "[diosix@59321 " in m and "imds_probe" in m
                for m in syslog_srv.messages
            ), f"Missing UDP RFC 5424 syslog: {syslog_srv.messages}"
        with wh_srv.lock:
            assert wh_srv.requests and all(
                r["sig_ok"] for r in wh_srv.requests
            ), "Webhook HMAC-SHA384 verification failed"
        vm.must_ssh("stop siem-child", "dsx stop siem-child")

        # Scenario 2: M-Mode Flow & East-West Lateral Scan IDS (1 vs 3 peers).
        for nm in ("sib-a", "sib-b", "sib-c", "scan-rogue"):
            vm.must_ssh(
                f"spawn {nm}",
                f"dsx run diosix-node --name {nm} --ram 128M --leaf",
            )
        for nm in ("sib-a", "sib-b", "sib-c", "scan-rogue"):
            vm.wait_child_ctrl(nm, timeout=120)
        cmap = vm.child_map()
        ca = cmap["sib-a"]["cid"]
        cb = cmap["sib-b"]["cid"]
        cc = cmap["sib-c"]["cid"]
        scan_cid = cmap["scan-rogue"]["cid"]

        vm.must_child(
            "scan-rogue 1-peer probe",
            "scan-rogue",
            f"busybox nc -w 1 10.0.3.{ca} 22 </dev/null >/dev/null 2>&1 || true",
        )
        time.sleep(1)
        vm.must_ssh("poll after 1-peer", "dsx tripwire poll --json")
        ids1 = parse_json_any(
            vm.must_ssh("ids after 1-peer", "dsx tripwire ids --json").stdout
        )
        srow = [r for r in ids1["children"] if r["cid"] == scan_cid][0]
        assert srow["distinct_peers"] == 1 and srow["lateral_probes"] >= 1
        assert vm.child_map()["scan-rogue"]["mode"] == "normal"

        scan_bg = (
            f"(sleep 1; busybox nc -w 1 10.0.3.{cb} 22 </dev/null >/dev/null "
            f"2>&1 || true; busybox nc -w 1 10.0.3.{cc} 22 </dev/null "
            ">/dev/null 2>&1 || true) >/dev/null 2>&1 </dev/null &"
        )
        vm.must_child("scan-rogue 3-peer trigger", "scan-rogue", scan_bg)
        ev2, _ = wait_for_event(
            vm, "east_west_lateral_scan", scan_cid, timeout=20
        )
        assert ev2["source_tier"] == "mmode" and ev2["contained"]
        assert vm.child_map()["scan-rogue"]["mode"] == "jail"

        # Scenario 3: Rolling 60s Egress Volume Spike IDS.
        vm.must_ssh("init flow baseline", "dsx tripwire ids --scan --json")
        burst_cmd = (
            "for k in $(seq 1 25); do "
            "(printf 'POST /v1/nope HTTP/1.1\\r\\nHost: p\\r\\n"
            "Content-Length: 4000\\r\\n\\r\\n'; "
            "dd if=/dev/zero bs=4000 count=1 2>/dev/null | tr '\\0' 'A') | "
            "busybox nc -w 1 diosix-parent 8080 >/dev/null 2>&1 || true; done"
        )
        vm.must_child("sib-a 100KB egress burst", "sib-a", burst_cmd)
        ev3, _ = wait_for_event(vm, "egress_volume_spike", ca, timeout=15)
        assert ev3["source_tier"] == "parent_bridge" and not ev3["contained"]

        # Scenario 4: Missing Agent Heartbeat IDS & Stopped-VM Negative Check.
        write_tripwire_cfg(
            vm,
            "[siem]\n"
            'siem_ocsf_path = "/var/log/ocsf.jsonl"\n'
            "[ids]\negress_spike_kb = 102400\nheartbeat_timeout_sec = 8\n"
            "auto_jail_lateral_scan = true\nauto_jail_egress_spike = false\n"
            "auto_jail_missing_heartbeat = false\nauto_jail_decoy = true\n",
        )
        hb_req = (
            "POST /v1/heartbeat HTTP/1.1\r\nHost: diosix-parent:8080\r\n"
            "Content-Type: application/json\r\nContent-Length: 18\r\n"
            'Connection: close\r\n\r\n{"status":"alive"}'
        )
        for nm in ("sib-a", "sib-b"):
            hb_cmd = b64_nc_http_cmd("diosix-parent", 8080, hb_req)
            vm.must_child(f"heartbeat from {nm}", nm, hb_cmd)
        vm.must_ssh("stop sib-b before timeout", "dsx stop sib-b")
        time.sleep(10)
        ev4, full4 = wait_for_event(
            vm, "missing_agent_heartbeat", ca, timeout=15
        )
        assert ev4["source_tier"] == "parent_bridge" and not ev4["contained"]
        assert not [
            e
            for e in full4["events"]
            if e["kind"] == "missing_agent_heartbeat"
            and e["child_cid"] in (cb, cc)
        ], "Stopped/unpulsed VM triggered false missing_agent_heartbeat!"
        re_ids = parse_json_any(
            vm.must_ssh(
                "re-scan hb dedup", "dsx tripwire ids --scan --json"
            ).stdout
        )
        assert re_ids["alerts_triggered"] == 0
        for old_vm in ("sib-a", "sib-c", "scan-rogue"):
            vm.must_ssh(f"stop {old_vm}", f"dsx stop {old_vm}")

        # Scenario 5: Router-Chained Decoy Service VM + Zero-Trust Ceiling.
        write_tripwire_cfg(
            vm,
            "[ids]\negress_spike_kb = 102400\nheartbeat_timeout_sec = 600\n"
            "auto_jail_decoy = true\n",
        )
        dep = parse_json_any(
            vm.must_ssh(
                "deploy decoy-gw",
                "dsx tripwire decoy deploy --name decoy-gw --ram 128M --json",
            ).stdout
        )
        assert dep["ok"] and dep["net"] == "router"
        dec_cid = dep["cid"]
        vm.wait_child_ctrl("decoy-gw", timeout=120)
        deadline = time.time() + 30
        while time.time() < deadline:
            r = vm.run_child("decoy-gw", "grep -q 18EB /proc/net/tcp", timeout=10)
            if r.returncode == 0:
                break
            time.sleep(1)
        else:
            raise AssertionError("decoy-gw :6379 trap did not open in time")
        fim_decoy = parse_json_any(
            vm.must_child(
                "verify decoy-gw FIM clean with decoy ports listening",
                "decoy-gw",
                "dsx tripwire fim --check --json",
            ).stdout
        )
        assert fim_decoy["clean"] is True, fim_decoy

        vm.must_ssh(
            "spawn chained-rogue",
            "dsx run diosix-node --name chained-rogue --ram 128M "
            "--net local --leaf",
        )
        vm.must_ssh(
            "spawn benign-sib",
            "dsx run diosix-node --name benign-sib --ram 128M --leaf",
        )
        vm.wait_child_ctrl("chained-rogue", timeout=120)
        vm.wait_child_ctrl("benign-sib", timeout=120)
        vm.must_ssh(
            "chain rogue via decoy-gw",
            "dsx net route chained-rogue --via decoy-gw",
        )
        cmap5 = vm.child_map()
        ch_cid = cmap5["chained-rogue"]["cid"]
        bn_cid = cmap5["benign-sib"]["cid"]

        forged = json.dumps(
            {
                "offender_cid": bn_cid,
                "service": "redis-decoy",
                "port": 6379,
                "peer_ip": f"10.0.3.{bn_cid}",
            }
        )
        forge_req = (
            f"POST /v1/tripwire/decoy-report HTTP/1.1\r\n"
            f"Host: diosix-parent:8080\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(forged)}\r\nConnection: close\r\n\r\n"
            f"{forged}"
        )
        forge_cmd = b64_nc_http_cmd("diosix-parent", 8080, forge_req)
        fr = vm.must_child("forged decoy framing attempt", "decoy-gw", forge_cmd)
        assert "403" in fr.stdout and "decoy_ceiling_denied" in fr.stdout
        assert vm.child_map()["benign-sib"]["mode"] == "normal"

        trap_bg = (
            "(sleep 1; tok=$(sed -n 's/^DIOSIX_PARENT_RECOVERY_TOKEN=//p' "
            "/etc/diosix/.parent_recovery.env 2>/dev/null | head -n 1); "
            f"printf 'AUTH %s\\r\\nPING\\r\\n' \"$tok\" | "
            f"busybox nc -w 2 10.0.3.{dec_cid} 6379) >/dev/null "
            "2>&1 </dev/null &"
        )
        vm.must_child("chained-rogue hits decoy :6379", "chained-rogue", trap_bg)
        ev5, final_ev = wait_for_event(
            vm, "decoy_vm_interaction", ch_cid, timeout=20
        )
        assert ev5["source_tier"] == "service_vm" and ev5["contained"]
        cmap_end = vm.child_map()
        assert cmap_end["chained-rogue"]["mode"] == "jail"
        assert cmap_end["benign-sib"]["mode"] == "normal"
        assert final_ev["chain_valid"]
        print("\nALL 5 WAVE 2 TRIPWIRE / SIEM / IDS / DECOY SCENARIOS PASSED!")
    finally:
        vm.stop()
        syslog_srv.shutdown()
        wh_srv.shutdown()


if __name__ == "__main__":
    run_suite()
