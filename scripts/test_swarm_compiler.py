#!/usr/bin/env python3
"""E2E test for Swarm Appliance compilation, signing, host quotas & QEMU boot.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from lib.swarm_harness import pick_free_port  # noqa: E402

CTL_BIN = REPO / "zig-out/bin/diosix-ctl"
COMPILER = REPO / "scripts/compile_swarm.py"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
OUT_DIR = REPO / ".zig-cache/test-swarm-appliance"
HOST_GW = "10.0.2.2"


def parse_json_doc(text):
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") or s.startswith("["):
            return json.loads(s)
    raise AssertionError(f"No JSON found in: {text!r}")


class ApplianceMockLlm:
    """OpenAI-compatible mock server tracking Root & Steward adaptation."""

    def __init__(self):
        self.lock = threading.Lock()
        self.saw_root_prompt = False
        self.root_has_host_res = False
        self.root_has_steward_prompts = False
        self.stewards_seen = set()
        self.requests = []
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
                    {"object": "list", "data": [{"id": "mock-appliance-v1"}]}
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
                raw = self.rfile.read(min(clen, 262144))
                req = json.loads(raw.decode("utf-8", errors="replace"))
                model = str(req.get("model", "mock-appliance-v1"))
                msgs = req.get("messages", [])
                sys_m = "\n".join(
                    str(m.get("content", ""))
                    for m in msgs
                    if m.get("role") == "system"
                )
                usr_m = "\n".join(
                    str(m.get("content", ""))
                    for m in msgs
                    if m.get("role") != "system"
                )
                ans = outer._route_reply(sys_m, usr_m)
                in_tok = max(16, (len(sys_m) + len(usr_m)) // 4)
                out_tok = max(8, len(ans) // 4)
                body = json.dumps(
                    {
                        "id": "chatcmpl-swarm-1",
                        "object": "chat.completion",
                        "model": model,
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
                            "prompt_tokens": in_tok,
                            "completion_tokens": out_tok,
                            "total_tokens": in_tok + out_tok,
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

    def _route_reply(self, sys_m, usr_m):
        with self.lock:
            self.requests.append({"sys_len": len(sys_m), "usr": usr_m[:120]})
            if "[HOST_RESOURCES]" in sys_m:
                self.saw_root_prompt = True
                if "host_pcpus=4" in sys_m and "child_pool_avail_mb=" in sys_m:
                    self.root_has_host_res = True
                if "<steward_prompts>" in sys_m and "ops-steward" in sys_m:
                    self.root_has_steward_prompts = True
                return json.dumps(
                    {
                        "summary": "Adapted Steward prompts to 4 pCPU host.",
                        "done": True,
                        "actions": [
                            {
                                "action": "delegate_task",
                                "target": "ops-steward",
                                "body": (
                                    "ADAPTED_PROMPT [4 pCPUs]: Monitor "
                                    "edge-http health and report ops status."
                                ),
                            },
                            {
                                "action": "delegate_task",
                                "target": "sec-steward",
                                "body": (
                                    "ADAPTED_PROMPT [4 pCPUs]: Audit guest FIM"
                                    " baselines and report ops status."
                                ),
                            },
                            {
                                "action": "delegate_task",
                                "target": "cap-steward",
                                "body": (
                                    "ADAPTED_PROMPT [4 pCPUs]: Verify RAM/pCPU"
                                    " quotas and report ops status."
                                ),
                            },
                            {
                                "action": "report_board",
                                "topic": "ops",
                                "body": "ROOT_ADAPTATION_DONE",
                            },
                        ],
                    }
                )
            for st_id in ("ops-steward", "sec-steward", "cap-steward"):
                if st_id in sys_m or st_id in usr_m:
                    self.stewards_seen.add(st_id)
            return json.dumps(
                {
                    "summary": "Steward acknowledged adapted prompt.",
                    "done": True,
                    "actions": [
                        {
                            "action": "report_board",
                            "topic": "ops",
                            "body": "STEWARD_ADAPTED_ACK",
                        }
                    ],
                }
            )

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ApplianceQemu:
    """Boots compiled hybrid GPT swarm image with baked operator SSH key."""

    def __init__(self, img_path, key_path):
        self.ssh_port = pick_free_port()
        self.serial_log = OUT_DIR / "qemu-serial.log"
        self.stderr_log = OUT_DIR / "qemu-stderr.log"
        self.ssh_opts = [
            "-i",
            str(key_path),
            "-p",
            str(self.ssh_port),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "KexAlgorithms=mlkem768x25519-sha256",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=3",
        ]
        cmd = [
            "qemu-system-riscv64",
            "-nographic",
            "-M",
            "virt",
            "-cpu",
            "rv64,h=true,smstateen=true,sstc=true,v=true",
            "-smp",
            "4",
            "-m",
            "2G",
            "-bios",
            "none",
            "-kernel",
            str(KERNEL),
            "-append",
            "diosix.mode=live diosix.swarm=1 diosix.agent=1 "
            "console=ttyS0,115200 earlycon",
            "-drive",
            f"file={img_path},if=none,format=raw,id=hd0",
            "-device",
            "virtio-blk-device,drive=hd0",
            "-netdev",
            f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22",
            "-device",
            "virtio-net-device,netdev=net0",
            "-serial",
            f"file:{self.serial_log}",
        ]
        self.err_f = open(self.stderr_log, "w", encoding="utf-8")
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=self.err_f,
        )

    def ssh(self, cmd, stdin_text=None, timeout=60):
        argv = [
            "ssh",
            "-o",
            "BatchMode=yes",
            *self.ssh_opts,
            "root@127.0.0.1",
            cmd,
        ]
        return subprocess.run(
            argv,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

    def must_ssh(self, label, cmd, stdin_text=None, timeout=60):
        print(f"\n=== [appliance] {label} ===", flush=True)
        res = self.ssh(cmd, stdin_text=stdin_text, timeout=timeout)
        if res.stdout.strip():
            print(res.stdout.strip(), flush=True)
        if res.stderr.strip():
            print(f"[stderr] {res.stderr.strip()}", flush=True)
        assert res.returncode == 0, f"{label} failed rc={res.returncode}"
        return res

    def wait_ssh(self, timeout=120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err_s = self.stderr_log.read_text(errors="replace")
                raise RuntimeError(f"QEMU exited early: {err_s}")
            if self.ssh("true", timeout=8).returncode == 0:
                return
            time.sleep(1)
        raise TimeoutError("Timed out waiting for SSH with baked key")

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.err_f.close()


def test_compile_and_tamper():
    shutil.rmtree(OUT_DIR, ignore_errors=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    mesh_img = OUT_DIR / "ha-service-mesh-riscv64.img"
    t0 = time.monotonic()
    res = subprocess.run(
        [
            sys.executable,
            "-B",
            str(COMPILER),
            str(REPO / "swarms/ha-service-mesh"),
            "--out",
            str(mesh_img),
            "--generate-ssh-key",
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    elapsed = time.monotonic() - t0
    assert res.returncode == 0, res.stderr
    assert elapsed < 30.0, f"Compile took {elapsed:.1f}s (>= 30s)"
    print(f"✓ Compiled ha-service-mesh in {elapsed:.2f}s", flush=True)

    run_sh = OUT_DIR / "run-ha-service-mesh.sh"
    op_key = OUT_DIR / "ha-service-mesh-operator-key"
    prin_key = OUT_DIR / "ha-service-mesh-principal.key"
    assert mesh_img.is_file() and run_sh.is_file()
    assert op_key.is_file() and prin_key.is_file()
    assert stat.S_IMODE(op_key.stat().st_mode) == 0o600
    assert stat.S_IMODE(prin_key.stat().st_mode) == 0o600
    assert subprocess.run(["sh", "-n", str(run_sh)]).returncode == 0

    sec_img = OUT_DIR / "secops-sentinel-riscv64.img"
    res2 = subprocess.run(
        [
            sys.executable,
            "-B",
            str(COMPILER),
            str(REPO / "swarms/secops-sentinel"),
            "--out",
            str(sec_img),
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    assert res2.returncode == 0, res2.stderr
    print("✓ Compiled secops-sentinel cleanly", flush=True)

    with tempfile.TemporaryDirectory(dir=str(OUT_DIR)) as td:
        tmp_b = pathlib.Path(td) / "tamper-bundle"
        shutil.copytree(REPO / "swarms/ha-service-mesh", tmp_b)
        priv, pub = pathlib.Path(td) / "t.key", pathlib.Path(td) / "t.pub"
        for argv in (
            ["charter", "keygen", "--priv", str(priv), "--pub", str(pub)],
            ["charter", "sign", "--bundle", str(tmp_b), "--key", str(priv)],
            [
                "swarm", "validate-appliance", "-b", str(tmp_b),
                "--require-signed",
            ],
        ):
            subprocess.run(
                [str(CTL_BIN), *argv], check=True, capture_output=True
            )
        sh_p = tmp_b / "startup/stewards/ops-steward.sh"
        sh_p.write_text(sh_p.read_text() + "\necho tamper\n", encoding="utf-8")
        bad = subprocess.run(
            [str(CTL_BIN), "swarm", "validate-appliance", "-b", str(tmp_b),
             "--require-signed"],
            capture_output=True, text=True,
        )
        assert bad.returncode != 0, "Tampered script must fail validation!"

        priv_leak = pathlib.Path(td) / "bad_ssh"
        priv_leak.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nxxx\n")
        rej = subprocess.run(
            [
                sys.executable,
                "-B",
                str(COMPILER),
                str(REPO / "swarms/ha-service-mesh"),
                "--out",
                str(pathlib.Path(td) / "x.img"),
                "--ssh-pubkey",
                str(priv_leak),
            ],
            capture_output=True,
            text=True,
        )
        assert rej.returncode != 0, "Private SSH key embedding must fail!"
    print("✓ Tamper & private-key injection guards verified", flush=True)
    return mesh_img, op_key


def run_suite():
    mesh_img, op_key = test_compile_and_tamper()
    llm = ApplianceMockLlm()
    vm = ApplianceQemu(mesh_img, op_key)
    try:
        vm.wait_ssh(timeout=120)
        res_r = vm.must_ssh("Host resources", "dsx swarm resources --json")
        res_j = parse_json_doc(res_r.stdout)
        assert res_j["host_pcpus"] == 4, res_j
        assert res_j["host_total_ram_mb"] >= 1900, res_j
        assert res_j["steward_count"] == 3, res_j
        assert res_j["from_hypervisor"] is True, res_j

        ch_r = vm.must_ssh("M-mode Charter status", "dsx charter status --json")
        ch_j = parse_json_doc(ch_r.stdout)
        assert ch_j["mmode_sealed"] is True, ch_j
        assert ch_j["mission_sealed"] is True, ch_j
        assert ch_j["quorum_required"] == 2 and ch_j["quorum_total"] == 3

        role_r = vm.must_ssh(
            "Root startup + FIM",
            "cat /etc/diosix/appliance-role && dsx tripwire fim --check --json",
        )
        assert "root:ha-service-mesh" in role_r.stdout
        fim_j = parse_json_doc(role_r.stdout.splitlines()[-1])
        assert fim_j.get("clean") is True, fim_j

        creds = (
            'provider = "local"\n'
            f'endpoint = "http://{HOST_GW}:{llm.port}/v1/chat/completions"\n'
            'model = "mock-appliance-v1"\n'
        )
        vm.must_ssh(
            "Inject mock LLM config", "dsx agent set-key --stdin", creds
        )

        deadline = time.time() + 90
        expected = {"ops-steward", "sec-steward", "cap-steward", "edge-http-1"}
        while time.time() < deadline:
            ls = vm.ssh("dsx list", timeout=20).stdout
            if all(n in ls and "running" in ls for n in expected):
                break
            time.sleep(2)
        else:
            raise TimeoutError(f"VMs not running: {ls}")
        vm.must_ssh("All Stewards & edge-http running", "dsx list")

        unit_ok = False
        for _ in range(30):
            ur = vm.ssh(
                "dsx ssh edge-http-1 -- "
                "'cat /etc/diosix/appliance-role && "
                "dsx tripwire fim --check --json'",
                timeout=20,
            )
            if ur.returncode == 0 and "unit:edge-http" in ur.stdout:
                uj = parse_json_doc(ur.stdout.splitlines()[-1])
                assert uj.get("clean") is True, uj
                unit_ok = True
                break
            time.sleep(2)
        assert unit_ok, "edge-http-1 failed startup/FIM check"
        print("✓ edge-http-1 verified startup script + clean FIM", flush=True)

        board_ok = False
        for _ in range(30):
            br = vm.ssh("dsx board list --json", timeout=20)
            if br.returncode == 0:
                entries = parse_json_doc(br.stdout)
                bodies = [str(e.get("body", "")) for e in entries]
                has_del = any("ADAPTED_PROMPT [4 pCPUs]" in b for b in bodies)
                has_ack = any("STEWARD_ADAPTED_ACK" in b for b in bodies)
                if has_del and has_ack and llm.saw_root_prompt:
                    board_ok = True
                    break
            time.sleep(2)
        assert board_ok, "Root/Steward adaptation receipts missing on board"
        assert llm.root_has_host_res, "Root prompt missing [HOST_RESOURCES]"
        assert llm.root_has_steward_prompts, "Root missing <steward_prompts>"
        print("✓ Root adapted Steward prompts & Stewards ACKed!", flush=True)
    finally:
        vm.close()
        llm.close()


if __name__ == "__main__":
    run_suite()
