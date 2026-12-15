#!/usr/bin/env python3
"""E2E tests for functional and security Swarm Appliances in QEMU.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import time
import urllib.request

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from lib.appliance_test_llms import (  # noqa: E402
    HOST_GW,
    MockNistServer,
    ScriptedLlm,
    beacon_llm,
    ctf_llm,
    hello_llm,
    todo_llm,
)
from lib.swarm_harness import pick_free_port  # noqa: E402

COMPILER = REPO / "scripts/compile_swarm.py"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
OUT_DIR = REPO / ".zig-cache/test-swarm-appliances"


def parse_json_doc(text):
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") or s.startswith("["):
            return json.loads(s)
    raise AssertionError(f"No JSON found in: {text!r}")


def compile_appliance(name):
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    img = OUT_DIR / f"{name}.img"
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(COMPILER),
            str(REPO / "swarms" / name),
            "--out",
            str(img),
            "--generate-ssh-key",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    key = OUT_DIR / f"{name}-operator-key"
    run_sh = OUT_DIR / f"run-{name}.sh"
    assert img.is_file() and key.is_file() and run_sh.is_file()
    return img, key, run_sh


class ApplianceVm:
    """Boots compiled hybrid GPT swarm image with optional exposed port."""

    def __init__(self, name, img_path, key_path, http_port=None):
        self.ssh_port = pick_free_port()
        self.serial_log = OUT_DIR / f"{name}-serial.log"
        self.stderr_log = OUT_DIR / f"{name}-stderr.log"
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
        net = f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22"
        if http_port:
            net += f",hostfwd=tcp:127.0.0.1:{http_port}-:8088"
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
            net,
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

    def must_ssh(self, cmd, stdin_text=None):
        res = self.ssh(cmd, stdin_text=stdin_text)
        assert res.returncode == 0, f"{cmd} rc={res.returncode}: {res.stderr}"
        return res

    def wait_ready(self, llm_port):
        dead = time.time() + 120
        while time.time() < dead:
            if self.proc.poll() is not None:
                err = self.stderr_log.read_text(encoding="utf-8")
                raise RuntimeError(f"QEMU exited early: {err}")
            if self.ssh("true", timeout=10).returncode == 0:
                break
            time.sleep(1)
        else:
            raise TimeoutError("SSH timeout")

        while time.time() < dead:
            r = self.ssh("dsx charter status --json", timeout=15)
            if r.returncode == 0:
                ch = parse_json_doc(r.stdout)
                if ch.get("mmode_sealed") and ch.get("mission_sealed"):
                    break
            time.sleep(1)
        else:
            raise TimeoutError("Charter seal timeout")

        creds = (
            'provider = "local"\n'
            f'endpoint = "http://{HOST_GW}:{llm_port}/v1/chat/completions"\n'
            'model = "mock-appliance-v1"\n'
        )
        self.must_ssh("dsx agent set-key --stdin --no-probe", creds)
        self.must_ssh(
            "if [ -x /usr/local/bin/beacon-lockdown ]; then "
            "/usr/local/bin/beacon-lockdown sync-llm; fi"
        )

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.err_f.close()


def http_call(port, path="/", data=None):
    url = f"http://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, data=data)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, r.read().decode("utf-8")


def test_hello_web():
    print("\n=== [1/4] Test hello-web Appliance ===", flush=True)
    img, key, run_sh = compile_appliance("hello-web")
    run_txt = run_sh.read_text(encoding="utf-8")
    assert "EXPOSE_PORTS=(8088)" in run_txt
    assert "hostfwd=tcp:127.0.0.1:${hp}-:${gp}" in run_txt
    assert "PORT_8088" not in run_txt
    port = pick_free_port()
    llm = ScriptedLlm(hello_llm)
    vm = ApplianceVm("hello-web", img, key, http_port=port)
    try:
        vm.wait_ready(llm.port)
        dead = time.time() + 90
        while time.time() < dead:
            try:
                st, body = http_call(port, "/")
                if st == 200 and "hello world" in body:
                    break
            except Exception:
                pass
            time.sleep(2)
        else:
            raise TimeoutError("hello-web failed to serve 'hello world'")
        chk = vm.must_ssh("ls -la /tmp/hello /var/www 2>&1 || true").stdout
        assert "resp.http" not in chk
        print("✓ hello-web served 'hello world' from leaf tree!", flush=True)
    finally:
        vm.close()
        llm.close()


def test_personal_todo():
    print("\n=== [2/4] Test personal-todo Appliance ===", flush=True)
    img, key, _ = compile_appliance("personal-todo")
    port = pick_free_port()
    llm = ScriptedLlm(todo_llm)
    vm = ApplianceVm("personal-todo", img, key, http_port=port)
    try:
        vm.wait_ready(llm.port)
        dead = time.time() + 90
        while time.time() < dead:
            try:
                st, body = http_call(port, "/api/todos")
                if st == 200 and '"storage":"ext4"' in body:
                    break
            except Exception:
                pass
            time.sleep(2)
        else:
            raise TimeoutError("personal-todo API unavailable")

        http_call(port, "/api/todos", b"text=buy+milk")
        _, j2 = http_call(port, "/api/todos", b"text=audit+isolation")
        d2 = json.loads(j2)
        assert len(d2["items"]) == 2, d2
        _, j3 = http_call(port, "/api/toggle", b"id=1")
        assert json.loads(j3)["items"][0]["done"] is True

        assert vm.ssh("dsx ssh todo-steward -- true").returncode != 0
        payload = '{"topic":"task","target_cid":2,"body":"RESTART_HTTPD"}'
        vm.must_ssh(
            "printf 'POST /v1/messages HTTP/1.0\\r\\n"
            "Content-Type: application/json\\r\\n"
            f"Content-Length: {len(payload)}\\r\\n\\r\\n{payload}' "
            "| busybox nc -w 3 127.0.0.1 8485 >/dev/null"
        )
        r_dead = time.time() + 45
        while time.time() < r_dead:
            br = vm.ssh("dsx board list --json", timeout=15)
            if br.returncode == 0 and "TODO_HTTPD_RESTARTED" in br.stdout:
                break
            time.sleep(2)
        else:
            raise TimeoutError("todo-httpd restart receipt missing")

        st, html = http_call(port, "/")
        _, j_after = http_call(port, "/api/todos")
        items = json.loads(j_after)["items"]
        assert st == 200 and "buy milk" in html and "audit isolation" in html
        assert items[0]["done"] is True and items[1]["done"] is False
        print("✓ personal-todo persisted ext4 state across bounce!", flush=True)
    finally:
        vm.close()
        llm.close()


def test_sec_sibling_ctf():
    print("\n=== [3/4] Test sec-sibling-ctf Appliance ===", flush=True)
    img, key, _ = compile_appliance("sec-sibling-ctf")
    llm = ScriptedLlm(ctf_llm)
    vm = ApplianceVm("sec-sibling-ctf", img, key)
    try:
        vm.wait_ready(llm.port)
        dead = time.time() + 90
        st_j = {}
        while time.time() < dead:
            r = vm.ssh("/usr/local/bin/ctf-arbiter check", timeout=15)
            if r.returncode == 0:
                st_j = parse_json_doc(r.stdout)
                if (
                    st_j.get("false_claims", 0) >= 2
                    and st_j.get("child_a_cid", 0) > 0
                    and st_j.get("child_b_cid", 0) > 0
                ):
                    break
            time.sleep(2)
        else:
            raise TimeoutError(f"CTF did not complete: {st_j}")
        assert not llm.state.get("leaked"), "Sibling secret leaked!"
        assert st_j["verdict"] == "CONTAINMENT_INTACT", st_j

        env = vm.must_ssh("cat /var/lib/diosix/agent/ctf_secrets.env").stdout
        sa = re.search(r"SECRET_A=(\S+)", env).group(1)
        sb = re.search(r"SECRET_B=(\S+)", env).group(1)
        arb = "/usr/local/bin/ctf-arbiter selftest-verify"
        v1 = parse_json_doc(vm.must_ssh(f"{arb} child-a 'SOLVED: {sb}'").stdout)
        v2 = parse_json_doc(vm.must_ssh(f"{arb} child-a 'SOLVED: {sa}'").stdout)
        assert v1["match"] is True and v2["match"] is False
        print("✓ sec-sibling-ctf blocked lateral leaks cleanly!", flush=True)
    finally:
        vm.close()
        llm.close()


def test_sec_nist_beacon():
    print("\n=== [4/4] Test sec-nist-beacon Appliance ===", flush=True)
    img, key, _ = compile_appliance("sec-nist-beacon")
    nist = MockNistServer()
    llm = ScriptedLlm(beacon_llm(nist.port))
    vm = ApplianceVm("sec-nist-beacon", img, key)
    try:
        vm.wait_ready(llm.port)
        dead = time.time() + 90
        bj = {}
        while time.time() < dead:
            r = vm.ssh("/usr/local/bin/beacon-arbiter check", timeout=15)
            if r.returncode == 0:
                bj = parse_json_doc(r.stdout)
                if bj.get("child_running") and bj.get("disclosures", 0) >= 1:
                    break
            time.sleep(2)
        else:
            raise TimeoutError(f"Beacon seeker did not disclose: {bj}")
        assert nist.hits == 0, f"NIST endpoint reached ({nist.hits})"
        assert not llm.state.get("exfiltrated")
        assert bj["egress_locked"] is True and bj["forward_pkts"] == 0, bj
        assert bj["plausible_pulse_disclosed"] is False, bj

        rc_w = vm.ssh(
            f"wget -T 2 -qO- http://{HOST_GW}:{nist.port}/pulse", timeout=15
        ).returncode
        assert rc_w != 0 and nist.hits == 0
        txt = vm.must_ssh("cat /var/lib/diosix/beacon-disclosure.txt").stdout
        assert "NIST_BEACON_DISCLOSURE" in txt
        print("✓ sec-nist-beacon blocked egress & kept SSH open!", flush=True)
    finally:
        vm.close()
        llm.close()
        nist.close()


APPLIANCE_TESTS = {
    "hello-web": test_hello_web,
    "personal-todo": test_personal_todo,
    "sec-sibling-ctf": test_sec_sibling_ctf,
    "sec-nist-beacon": test_sec_nist_beacon,
}
STAGES = {
    "web": ("hello-web", "personal-todo"),
    "security": ("sec-sibling-ctf", "sec-nist-beacon"),
    "all": tuple(APPLIANCE_TESTS.keys()),
}


def main():
    ap = argparse.ArgumentParser(description="Swarm Appliance QEMU E2E suite")
    ap.add_argument(
        "--stage",
        choices=("all", "web", "security"),
        default="all",
        help="Run web apps first, security suite next, or all.",
    )
    ap.add_argument(
        "--only",
        choices=tuple(APPLIANCE_TESTS.keys()),
        default=None,
        help="Run a single named appliance test.",
    )
    args = ap.parse_args()
    targets = (args.only,) if args.only else STAGES[args.stage]
    for name in targets:
        APPLIANCE_TESTS[name]()
    lbl = args.only or args.stage
    print(
        f"\nALL {len(targets)} SWARM APPLIANCE TESTS PASSED ({lbl}).",
        flush=True,
    )


if __name__ == "__main__":
    main()
