#!/usr/bin/env python3
"""End-to-end QEMU test suite for local OpenAI/Ollama LLM providers.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import shlex
import subprocess
import sys
import threading
import time
import pexpect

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

LOG_DIR = REPO / ".zig-cache/local-llm-logs"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
STORAGE = REPO / "zig-out/storage.img"
HOST_GW = "10.0.2.2"


def parse_json_line(text):
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("{"):
            return json.loads(s)
    raise AssertionError(f"No JSON line in output: {text!r}")


def build_local_reply(joined_prompt):
    if "Select best TCB-passing candidate" in joined_prompt:
        return json.dumps(
            {"selected": 0, "rationale": "Selected passing candidate."}
        )
    if "Candidate" in joined_prompt or "CRSI" in joined_prompt:
        return json.dumps(
            {
                "candidates": [
                    {
                        "problem_id": "P_LOCAL",
                        "op": "add",
                        "root_cause": "Local verification rule missing.",
                        "what": "Require verification after mutation.",
                        "rule": "Verify local deployment after mutation.",
                        "require_verify_after_mutation": True,
                        "selected": True,
                    }
                ]
            }
        )
    if (
        "TASK_PLAN:" in joined_prompt
        or "TaskPlanJson" in joined_prompt
        or "available actions" in joined_prompt
    ):
        return json.dumps(
            {
                "summary": "Local LLM verified node telemetry.",
                "actions": [
                    {
                        "action": "report_board",
                        "topic": "status",
                        "summary": "Local LLM autonomous step passed.",
                    }
                ],
            }
        )
    return "Local LLM response OK."


class StrictLocalLlmServer:
    """Strict Ollama/vLLM-style local HTTP server bound to 127.0.0.1."""

    def __init__(self, expected_bearer="", models=None):
        self.expected_bearer = expected_bearer
        self.models = models or ["qwen3:8b", "deepseek-r1:14b"]
        self.lock = threading.Lock()
        self.catalog_hits = 0
        self.openrouter_path_hits = 0
        self.auth_failures = 0
        self.rejected_requests = []
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _check_auth(self):
                if not outer.expected_bearer:
                    return True
                got = self.headers.get("Authorization", "")
                want = f"Bearer {outer.expected_bearer}"
                if got != want:
                    with outer.lock:
                        outer.auth_failures += 1
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"error":"unauthorized"}\n')
                    return False
                return True

            def do_GET(self):
                if not self._check_auth():
                    return
                if self.path == "/v1/models/user":
                    with outer.lock:
                        outer.openrouter_path_hits += 1
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"not_openrouter"}\n')
                    return
                if self.path != "/v1/models":
                    self.send_response(404)
                    self.end_headers()
                    return
                with outer.lock:
                    outer.catalog_hits += 1
                body = json.dumps(
                    {
                        "object": "list",
                        "data": [{"id": m} for m in outer.models],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                if not self._check_auth():
                    return
                if self.path != "/v1/chat/completions":
                    self.send_response(404)
                    self.end_headers()
                    return
                clen = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(clen, 262144))
                try:
                    req = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    self.send_response(400)
                    self.end_headers()
                    return

                for bad_key in ("models", "reasoning", "stream_options"):
                    if bad_key in req:
                        msg = f"disallowed field {bad_key}"
                        with outer.lock:
                            outer.rejected_requests.append(msg)
                        self.send_response(400)
                        self.end_headers()
                        self.wfile.write(b'{"error":"unsupported_field"}\n')
                        return

                model = str(req.get("model", ""))
                if model not in outer.models:
                    with outer.lock:
                        outer.rejected_requests.append(f"bad model {model}")
                    self.send_response(404)
                    self.end_headers()
                    self.wfile.write(b'{"error":"model_not_found"}\n')
                    return

                msgs = req.get("messages", [])
                joined = "\n".join(str(m.get("content", "")) for m in msgs)
                stream = bool(req.get("stream", False))
                ans = build_local_reply(joined)
                in_tok = max(12, len(joined) // 4)
                out_tok = max(6, len(ans) // 4)
                with outer.lock:
                    outer.requests.append(
                        {"model": model, "stream": stream}
                    )

                if stream:
                    self._write_sse(model, in_tok, out_tok)
                    return

                body = json.dumps(
                    {
                        "id": "chatcmpl-local-1",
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

            def _write_sse(self, model, in_tok, out_tok):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                chunks = ["Local ", "streaming ", "OK."]
                for tok in chunks:
                    ev = json.dumps(
                        {
                            "id": "chatcmpl-local-sse",
                            "model": model,
                            "choices": [{"delta": {"content": tok}}],
                        }
                    )
                    self.wfile.write(f"data: {ev}\n\n".encode("utf-8"))
                    self.wfile.flush()
                u_ev = json.dumps(
                    {
                        "model": model,
                        "choices": [],
                        "usage": {
                            "prompt_tokens": in_tok,
                            "completion_tokens": out_tok,
                            "total_tokens": in_tok + out_tok,
                        },
                    }
                )
                self.wfile.write(f"data: {u_ev}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(
            target=self.srv.serve_forever, daemon=True
        )
        self.thread.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class LocalTestVm:
    """Managed single QEMU VM harness for local LLM integration checks."""

    def __init__(self, tag="local-llm"):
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
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.serial_log = LOG_DIR / f"{tag}-serial.log"
        self.qemu_err = LOG_DIR / f"{tag}-stderr.log"
        self.fmt, self.disk_path = prepare_host_disk(95, str(STORAGE))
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

    def must_ssh_tty(self, label, cmd, timeout=60):
        print(f"\n=== [{self.tag}] {label} ===", flush=True)
        argv = [*self.ssh_opts, "-tt", "root@127.0.0.1", cmd]
        ch = pexpect.spawn(
            "ssh",
            argv,
            encoding="utf-8",
            timeout=timeout,
            dimensions=(32, 120),
        )
        ch.expect(pexpect.EOF)
        out = ch.before or ""
        ch.close()
        rc = ch.exitstatus if ch.exitstatus is not None else ch.signalstatus
        if out.strip():
            print(out.strip(), flush=True)
        assert rc == 0, f"{label} failed rc={rc}"
        return out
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
                raise RuntimeError(f"QEMU exited early: {err_s}")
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

    def wait_child_ctrl(self, name, timeout=90):
        wait_child_ctrl(self.ssh, name, timeout=timeout)

    def run_child(self, name, remote_cmd, timeout=90):
        prefix = ["ssh", *self.ssh_opts, "root@127.0.0.1"]
        return run_child_console(prefix, name, remote_cmd, timeout=timeout)

    def close(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.err_f.close()
        if str(self.disk_path).endswith((".qcow2", ".img")):
            pathlib.Path(self.disk_path).unlink(missing_ok=True)


def run_suite(live_url=None):
    srv = None
    auth_srv = None
    if not live_url:
        srv = StrictLocalLlmServer()
        auth_srv = StrictLocalLlmServer(
            expected_bearer="local-secret-42", models=["qwen3:8b"]
        )
        ep = f"http://{HOST_GW}:{srv.port}/v1/chat/completions"
    else:
        ep = live_url

    vm = LocalTestVm()
    try:
        print(f"Booting QEMU swarm VM (endpoint={ep})...", flush=True)
        vm.wait_boot()

        # 1. Keyless set-key + /v1/models auto-discovery.
        r_sk = vm.must_ssh(
            "Keyless local set-key with /v1/models discovery",
            f"dsx agent set-key --provider local --endpoint {shlex.quote(ep)} --json",
        )
        sk_j = json.loads(r_sk.stdout)
        assert sk_j["provider"] == "local", sk_j
        assert sk_j["probed"] is True, sk_j
        assert sk_j["allowed_count"] >= 1, sk_j

        r_md = vm.must_ssh(
            "Refresh local /v1/models catalog",
            "dsx agent models --refresh --json",
        )
        md_j = json.loads(r_md.stdout)
        assert md_j["provider"] == "local", md_j
        assert md_j["allowed_count"] >= 1, md_j
        assert "gemini" not in md_j["tiers"]["low"]["model"], md_j

        r_st = vm.must_ssh("Inspect status", "dsx agent status --json")
        st_j = json.loads(r_st.stdout)
        assert st_j["provider"] == "local", st_j
        assert st_j["endpoint"] == ep, st_j

        # 2. Non-streaming ask + zero-USD ledger check.
        r_ask = vm.must_ssh(
            "Query local LLM via dsx agent ask",
            'dsx agent ask "Report local node status cleanly." --json',
        )
        ask_j = json.loads(r_ask.stdout)
        assert ask_j["provider"] == "local", ask_j
        assert ask_j["usage"]["cost_micros_usd"] == 0, ask_j
        assert ask_j["usage"]["total_tokens"] > 0, ask_j

        r_q = vm.must_ssh("Verify $0 root ledger", "dsx agent quota --json")
        q_j = json.loads(r_q.stdout)
        assert q_j["used_tokens"] > 0, q_j
        assert q_j["used_cost_micros"] == 0, q_j

        # 3. Live SSE socket streaming via dsx agent chat --once (PTY).
        ch_out = vm.must_ssh_tty(
            "Live SSE streaming via dsx agent chat --once",
            'dsx agent chat --once "Stream local hello cleanly."',
        )
        assert len(ch_out.strip()) > 0, ch_out
        if srv:
            assert "Local streaming OK." in ch_out, ch_out
            assert any(r["stream"] for r in srv.requests), srv.requests

        # 4. Autonomous board step + CRSI evolve backed by local LLM.
        if not live_url:
            vm.must_ssh(
                "Post board task for local autonomous step",
                'dsx board post "TASK_PLAN: Report node health." --topic task',
            )
            r_step = vm.must_ssh(
                "Execute autonomous step with local LLM",
                "dsx agent step --mode sudoer --json",
            )
            step_j = json.loads(r_step.stdout)
            assert step_j["tasks_completed"] >= 1, step_j

            r_ev = vm.must_ssh(
                "CRSI sim evolve with local LLM",
                "dsx agent sim evolve --candidates 1 --json",
            )
            ev_j = json.loads(r_ev.stdout)
            assert ev_j["candidates_passed_tcb"] >= 1, ev_j
            assert ev_j["accepted"] is True, ev_j

        # 5. Child VM delegation via :8081 with token-only quota ($0 USD).
        vm.must_ssh(
            "Spawn child local-worker",
            "dsx run diosix-node --name local-worker --ram 128M --leaf",
        )
        r_gr = vm.must_ssh(
            "Grant token-only child quota (no --budget-usd)",
            "dsx agent grant local-worker --tokens 4096 --json",
        )
        gr_j = json.loads(r_gr.stdout)
        assert gr_j["max_tokens"] == 4096, gr_j
        assert gr_j["max_cost_micros"] == 0, gr_j

        vm.wait_child_ctrl("local-worker")
        r_ca = vm.run_child(
            "local-worker",
            'dsx agent ask "Hello child" --json',
        )
        assert r_ca.returncode == 0, f"{r_ca.stdout} {r_ca.stderr}"
        ca_j = parse_json_line(r_ca.stdout)
        assert ca_j["provider"] == "parent", ca_j
        assert ca_j["usage"]["cost_micros_usd"] == 0, ca_j
        assert ca_j["usage"]["total_tokens"] > 0, ca_j

        r_cq = vm.must_ssh(
            "Check child conserved quota",
            "dsx agent quota local-worker --json",
        )
        cq_j = json.loads(r_cq.stdout)
        assert cq_j["used_tokens"] > 0, cq_j
        assert cq_j["used_cost_micros"] == 0, cq_j

        vm.must_ssh(
            "Spawn tight-quota child local-tight",
            "dsx run diosix-node --name local-tight --ram 128M --leaf",
        )
        vm.must_ssh(
            "Grant tiny token quota (32 tokens)",
            "dsx agent grant local-tight --tokens 32 --json",
        )
        vm.wait_child_ctrl("local-tight")
        r_fail = vm.run_child(
            "local-tight",
            'dsx agent ask "Must exceed 32-token budget" --max-tokens 128',
        )
        assert r_fail.returncode != 0, (
            f"Expected quota failure: {r_fail.stdout}"
        )

        vm.must_ssh("Stop local-worker", "dsx stop local-worker")
        vm.must_ssh("Stop local-tight", "dsx stop local-tight")

        # 6. Bearer-authenticated local server & .diosixrc provider inference.
        if srv and auth_srv:
            auth_ep = f"http://{HOST_GW}:{auth_srv.port}/v1/chat/completions"
            auth_rc = (
                "DIOSIX_LLM_PROVIDER=local\n"
                f"DIOSIX_LLM_BASE_URL={auth_ep}\n"
                "DIOSIX_LLM_API_KEY=local-secret-42\n"
                "DIOSIX_LLM_MODEL=qwen3:8b\n"
            )
            vm.must_ssh(
                "Stage authenticated local .diosixrc",
                "umask 077 && cat > /run/diosix/host.diosixrc",
                stdin_text=auth_rc,
            )
            r_ba = vm.must_ssh(
                "Activate auth local config via bare set-key",
                "dsx agent set-key --json",
            )
            assert json.loads(r_ba.stdout)["provider"] == "local"
            r_au = vm.must_ssh(
                "Query Bearer-authenticated local server",
                'dsx agent ask "Authenticated local ping" --json',
            )
            au_j = json.loads(r_au.stdout)
            assert au_j["model_used"] == "qwen3:8b", au_j
            assert au_j["usage"]["cost_micros_usd"] == 0, au_j
            assert auth_srv.auth_failures == 0, auth_srv.auth_failures
            assert len(auth_srv.requests) >= 1

            # Keyless .diosixrc with only BASE_URL + MODEL auto-selects local.
            inferred_rc = (
                f"DIOSIX_LLM_BASE_URL={ep}\n"
                "DIOSIX_LLM_MODEL=deepseek-r1:14b\n"
            )
            vm.must_ssh(
                "Stage URL-only local .diosixrc",
                "umask 077 && cat > /run/diosix/host.diosixrc",
                stdin_text=inferred_rc,
            )
            r_inf = vm.must_ssh(
                "Infer local provider from .diosixrc endpoint",
                "dsx agent set-key --key-file /run/diosix/host.diosixrc "
                "--no-probe --json",
            )
            assert json.loads(r_inf.stdout)["provider"] == "local"
            r_inf_ask = vm.must_ssh(
                "Verify explicit local model from .diosixrc",
                'dsx agent ask "Check explicit model" --json',
            )
            inf_j = json.loads(r_inf_ask.stdout)
            assert inf_j["model_used"] == "deepseek-r1:14b", inf_j

            # 7. In-VM 127.0.0.1 local LLM HTTP server test.
            in_vm_sh = (
                "cat > /tmp/in_vm_llm.sh << 'EOF'\n"
                "#!/bin/sh\n"
                "cl=0\n"
                "while IFS= read -r l; do\n"
                "  l=$(printf '%s' \"$l\" | tr -d '\\r')\n"
                "  [ -z \"$l\" ] && break\n"
                "  case \"$l\" in\n"
                "    [Cc]ontent-[Ll]ength:*) cl=${l#*:}; cl=${cl## } ;;\n"
                "  esac\n"
                "done\n"
                "[ \"$cl\" -gt 0 ] 2>/dev/null && "
                "dd bs=1 count=\"$cl\" >/dev/null 2>&1\n"
                "b='{\"model\":\"in-vm-tiny\",\"choices\":[{\"message\":"
                "{\"content\":\"In-VM local OK.\"}}],"
                "\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":4}}'\n"
                "printf 'HTTP/1.0 200 OK\\r\\n"
                "Content-Type: application/json\\r\\n"
                "Content-Length: %d\\r\\n\\r\\n%s' "
                "\"${#b}\" \"$b\"\n"
                "EOF\n"
                "chmod 755 /tmp/in_vm_llm.sh && "
                "busybox nc -lk -p 18085 -e /bin/sh /tmp/in_vm_llm.sh "
                "</dev/null >/dev/null 2>&1 & "
                "echo $! > /tmp/in_vm_llm.pid && sleep 1"
            )
            vm.must_ssh("Start in-VM 127.0.0.1:18085 mock server", in_vm_sh)
            vm.must_ssh(
                "Configure in-VM 127.0.0.1 local provider",
                "dsx agent set-key --provider local "
                "--endpoint http://127.0.0.1:18085/v1/chat/completions "
                "--model in-vm-tiny --no-probe --json",
            )
            r_iv = vm.must_ssh(
                "Query in-VM local endpoint",
                'dsx agent ask "In-VM local ping" --json',
            )
            iv_j = json.loads(r_iv.stdout)
            assert iv_j["model_used"] == "in-vm-tiny", iv_j
            assert iv_j["response"] == "In-VM local OK.", iv_j
            assert iv_j["usage"]["cost_micros_usd"] == 0, iv_j

            assert srv.openrouter_path_hits == 0, srv.openrouter_path_hits
            assert len(srv.rejected_requests) == 0, srv.rejected_requests
            assert len(auth_srv.rejected_requests) == 0

        print("\nLOCAL LLM SUITE PASS", flush=True)
    finally:
        vm.close()
        if srv:
            srv.close()
        if auth_srv:
            auth_srv.close()


def main():
    p = argparse.ArgumentParser(description="Test local LLM provider E2E")
    p.add_argument(
        "--live-url",
        default=os.environ.get("DIOSIX_LIVE_LOCAL_LLM_URL", ""),
        help="Optional live host Ollama/vLLM chat/completions URL",
    )
    args = p.parse_args()
    run_suite(live_url=args.live_url or None)


if __name__ == "__main__":
    main()
