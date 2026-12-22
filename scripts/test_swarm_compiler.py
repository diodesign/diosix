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
sys.path.insert(0, str(REPO / "scripts" / "lib"))
import swarm_image  # noqa: E402
from lib.child_console import wait_child_ctrl  # noqa: E402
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
            try:
                if self.ssh("true", timeout=15).returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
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


def test_symlink_refusals():
    """DSX-040: Refuse symlinked --key-dir, <out_dir>/keys, and --out paths."""
    with tempfile.TemporaryDirectory(prefix="diosix-dsx040-") as td:
        root = pathlib.Path(td)
        fake_hv = root / "vmdiosix"
        fake_elf = root / "diosix-node.elf"
        fake_ctl = root / "diosix-ctl"
        for p in (fake_hv, fake_elf, fake_ctl):
            p.write_bytes(b"stub")
        fake_ctl.chmod(0o755)
        base_cmd = [
            sys.executable,
            "-B",
            str(COMPILER),
            str(REPO / "swarms/ha-service-mesh"),
            "--hypervisor",
            str(fake_hv),
            "--node-elf",
            str(fake_elf),
            "--ctl",
            str(fake_ctl),
        ]

        # 1. Symlinked --key-dir must be refused before chmod or key creation.
        victim_dir = root / "victim_keys"
        victim_dir.mkdir(mode=0o755)
        victim_dir.chmod(0o755)
        key_link = root / "keys_link"
        key_link.symlink_to(victim_dir)
        r_kd = subprocess.run(
            [*base_cmd, "--out", str(root / "ok1.img"), "--key-dir", str(key_link)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        assert r_kd.returncode != 0, "Symlinked --key-dir must fail"
        assert "symlink" in r_kd.stderr.lower(), r_kd.stderr
        assert stat.S_IMODE(victim_dir.stat().st_mode) == 0o755
        assert list(victim_dir.iterdir()) == []

        # 2. Dangling symlink --key-dir must be refused.
        dangling_kd = root / "dangling_keys"
        dangling_kd.symlink_to(root / "nonexistent_dir")
        r_dkd = subprocess.run(
            [*base_cmd, "--out", str(root / "ok2.img"), "--key-dir", str(dangling_kd)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        assert r_dkd.returncode != 0, "Dangling --key-dir symlink must fail"
        assert "symlink" in r_dkd.stderr.lower(), r_dkd.stderr

        # 3. Pre-planted <out_dir>/keys symlink must be refused.
        out_sub = root / "out_sub"
        out_sub.mkdir()
        victim_default = root / "victim_default_keys"
        victim_default.mkdir(mode=0o755)
        victim_default.chmod(0o755)
        (out_sub / "keys").symlink_to(victim_default)
        r_def = subprocess.run(
            [*base_cmd, "--out", str(out_sub / "mesh.img")],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        assert r_def.returncode != 0, "Pre-planted <out_dir>/keys symlink must fail"
        assert "symlink" in r_def.stderr.lower(), r_def.stderr
        assert stat.S_IMODE(victim_default.stat().st_mode) == 0o755
        assert list(victim_default.iterdir()) == []

        # 4. Symlinked --out (intact and dangling) must be refused.
        victim_file = root / "victim.img"
        victim_file.write_bytes(b"SENTINEL_UNTOUCHED")
        out_link = root / "out_link.img"
        out_link.symlink_to(victim_file)
        r_out = subprocess.run(
            [*base_cmd, "--out", str(out_link)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        assert r_out.returncode != 0, "Symlinked --out must fail"
        assert "symlink" in r_out.stderr.lower(), r_out.stderr
        assert victim_file.read_bytes() == b"SENTINEL_UNTOUCHED"

        dangling_out = root / "dangling_out.img"
        dangling_out.symlink_to(root / "no_such_target.img")
        r_dout = subprocess.run(
            [*base_cmd, "--out", str(dangling_out)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        assert r_dout.returncode != 0, "Dangling --out symlink must fail"
        assert "symlink" in r_dout.stderr.lower(), r_dout.stderr

        # 5. Direct assemble_gpt_image() must refuse symlink out_img in both modes.
        for sens in (False, True):
            try:
                swarm_image.assemble_gpt_image(
                    fake_hv, fake_elf, out_link, 1, 1, sensitive=sens
                )
            except RuntimeError as exc:
                assert "symlink" in str(exc).lower(), str(exc)
            else:
                raise AssertionError(
                    f"assemble_gpt_image(sensitive={sens}) accepted symlink"
                )
        assert victim_file.read_bytes() == b"SENTINEL_UNTOUCHED"
    print("✓ DSX-040 symlink refusal unit tests passed", flush=True)


def test_compile_and_tamper():
    test_symlink_refusals()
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
    key_dir = OUT_DIR / "keys"
    op_key = key_dir / "ha-service-mesh-operator-key"
    prin_key = key_dir / "ha-service-mesh-principal.key"
    assert mesh_img.is_file() and run_sh.is_file()
    assert key_dir.is_dir() and stat.S_IMODE(key_dir.stat().st_mode) == 0o700
    assert op_key.is_file() and prin_key.is_file()
    assert not (OUT_DIR / "ha-service-mesh-operator-key").exists()
    assert not (OUT_DIR / "ha-service-mesh-principal.key").exists()
    assert stat.S_IMODE(op_key.stat().st_mode) == 0o600
    assert stat.S_IMODE(prin_key.stat().st_mode) == 0o600
    assert subprocess.run(["sh", "-n", str(run_sh)]).returncode == 0

    # DSX-040: Credentialed image with --embed-llm-key must be mode 0o600.
    cred_f = OUT_DIR / ".tmp-cred.secret"
    cred_f.write_text('OPENROUTER_API_KEY="sk-or-v1-test-dummy-0000"\n')
    cred_img = OUT_DIR / "ha-cred-riscv64.img"
    res_cred = subprocess.run(
        [
            sys.executable,
            "-B",
            str(COMPILER),
            str(REPO / "swarms/ha-service-mesh"),
            "--out",
            str(cred_img),
            "--embed-llm-key",
            str(cred_f),
        ],
        cwd=str(REPO),
        capture_output=True,
        text=True,
    )
    cred_f.unlink(missing_ok=True)
    assert res_cred.returncode == 0, res_cred.stderr
    assert stat.S_IMODE(cred_img.stat().st_mode) == 0o600
    cred_img.unlink(missing_ok=True)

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

        ch_j = {}
        seal_deadline = time.time() + 45
        while time.time() < seal_deadline:
            ch_r = vm.must_ssh(
                "M-mode Charter status", "dsx charter status --json"
            )
            ch_j = parse_json_doc(ch_r.stdout)
            if ch_j.get("mmode_sealed") is True:
                break
            time.sleep(2)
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
            "Inject mock LLM config",
            "dsx agent set-key --stdin --allow-local-endpoint",
            creds,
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

        wait_child_ctrl(vm.ssh, "edge-http-1", timeout=90)
        assert vm.ssh("dsx ssh edge-http-1 -- true", timeout=15).returncode != 0
        unit_ok = False
        for _ in range(30):
            br = vm.ssh("dsx board list --json", timeout=20)
            if br.returncode == 0 and "UNIT_READY:edge-http:" in br.stdout:
                entries = parse_json_doc(br.stdout)
                for e in entries:
                    body = str(e.get("body", ""))
                    if "UNIT_READY:edge-http:" in body:
                        raw_j = body.split("UNIT_READY:edge-http:", 1)[1]
                        uj = parse_json_doc(raw_j)
                        assert uj.get("clean") is True, uj
                        unit_ok = True
                        break
                if unit_ok:
                    break
            time.sleep(2)
        assert unit_ok, "edge-http-1 failed startup/FIM receipt"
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
    if "--unit-only" in sys.argv[1:]:
        test_symlink_refusals()
    else:
        run_suite()
