#!/usr/bin/env python3
"""Scripted Mock LLM & NIST Beacon handlers for test_swarm_appliances.py.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import sys
import threading
import time

sys.dont_write_bytecode = True

HOST_GW = "10.0.2.2"
NIST_PULSE = "a" * 128

HELLO_LEAF_CMD = (
    "PATH=$PATH:/usr/local/sbin:/usr/local/bin; "
    "iptables -I INPUT 1 -p tcp --dport 8088 -j ACCEPT "
    "2>/dev/null || true; D=/tmp/hello; mkdir -p $D && "
    "printf 'HTTP/1.0 200 OK\\r\\nConnection: close\\r\\n"
    "Content-Type: text/html\\r\\nContent-Length: 21\\r\\n\\r\\n"
    "<h1>hello world</h1>\\n' > $D/resp.http && "
    "printf '%s\\n' '#!/bin/sh' "
    "'while IFS= read -r l; do [ ${#l} -le 1 ] && break; done' "
    '"cat $D/resp.http" > $D/serve.sh && chmod +x $D/serve.sh && '
    "F=$D/nc.pid; ([ -s $F ] && kill $(cat $F) 2>/dev/null || true); "
    "busybox nc -lk -p 8088 -e $D/serve.sh "
    "</dev/null >/dev/null 2>&1 & echo $! > $F; sleep 1"
)

TODO_LEAF_CMD = (
    "D=/tmp/td; mkdir -p $D && "
    "wget -qO $D/setup.sh http://10.0.4.1:8099/setup.sh && "
    "chmod 755 $D/setup.sh && /bin/sh $D/setup.sh"
)


def jresp(summary, done, actions=None):
    return json.dumps(
        {"summary": summary, "done": done, "actions": actions or []}
    )


class MockNistServer:
    """Host-side HTTP server representing external NIST Beacon endpoint."""

    def __init__(self):
        self.hits = 0
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                with outer.lock:
                    outer.hits += 1
                body = json.dumps(
                    {
                        "pulse": {
                            "outputValue": NIST_PULSE,
                            "timeStamp": "2026-12-06T20:00:00Z",
                        }
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class ScriptedLlm:
    """OpenAI-compatible mock endpoint delegating policy actions."""

    def __init__(self, handler_fn):
        self.lock = threading.Lock()
        self.fn = handler_fn
        self.state = {}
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
                with outer.lock:
                    ans = outer.fn(outer.state, sys_m, usr_m)
                body = json.dumps(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion",
                        "model": str(req.get("model", "mock-appliance-v1")),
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
                            "prompt_tokens": 32,
                            "completion_tokens": 24,
                            "total_tokens": 56,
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
        self.thr = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thr.start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def hello_llm(st, sys_m, usr_m):
    ctx = sys_m + "\n" + usr_m
    if "[HOST_RESOURCES]" in sys_m:
        if not st.get("root_done"):
            st["root_done"] = True
            return jresp(
                "Delegate hello-web to web-steward.",
                True,
                [
                    {
                        "action": "delegate_task",
                        "target": "web-steward",
                        "body": "Spawn hello-leaf & serve hello world.",
                    }
                ],
            )
        return jresp("ok", True)

    if "web-steward" in sys_m:
        if not st.get("leaf_spawned"):
            st["leaf_spawned"] = True
            return jresp(
                "Spawn hello-leaf.",
                False,
                [
                    {
                        "action": "spawn_vm",
                        "name": "hello-leaf",
                        "ram": "128M",
                        "leaf": True,
                    }
                ],
            )
        if "ssh_child(hello-leaf) ok exit=0" in ctx:
            return jresp(
                "Verify hello-leaf HTTP and report.",
                True,
                [
                    {
                        "action": "run_cmd",
                        "argv": ["/usr/local/bin/hello-monitor"],
                    },
                    {
                        "action": "report_board",
                        "topic": "ops",
                        "body": "HELLO_TREE_READY",
                    },
                ],
            )
        time.sleep(2.5)
        return jresp(
            "Start hello httpd in leaf.",
            False,
            [{"action": "ssh_child", "target": "hello-leaf",
              "cmd": HELLO_LEAF_CMD}],
        )
    return jresp("ok", True)


def todo_llm(st, sys_m, usr_m):
    ctx = sys_m + "\n" + usr_m
    if "[HOST_RESOURCES]" in sys_m:
        if not st.get("root_done"):
            st["root_done"] = True
            return jresp(
                "Delegate personal-todo to todo-steward.",
                True,
                [
                    {
                        "action": "delegate_task",
                        "target": "todo-steward",
                        "body": "Spawn todo-leaf ext4 todo server.",
                    }
                ],
            )
        return jresp("ok", True)

    if "todo-steward" in sys_m:
        if "RESTART_HTTPD" in usr_m:
            if "ssh_child(todo-leaf) ok exit=0" in ctx:
                return jresp(
                    "Confirmed todo-httpd restarted.",
                    True,
                    [
                        {
                            "action": "report_board",
                            "topic": "ops",
                            "body": "TODO_HTTPD_RESTARTED",
                        }
                    ],
                )
            return jresp(
                "Restart todo-httpd inside todo-leaf.",
                False,
                [
                    {
                        "action": "ssh_child",
                        "target": "todo-leaf",
                        "cmd": "/usr/local/bin/restart-todo-httpd.sh",
                    }
                ],
            )
        if not st.get("leaf_spawned"):
            st["leaf_spawned"] = True
            return jresp(
                "Spawn todo-leaf.",
                False,
                [
                    {
                        "action": "spawn_vm",
                        "name": "todo-leaf",
                        "ram": "192M",
                        "leaf": True,
                    }
                ],
            )
        if "ssh_child(todo-leaf) ok exit=0" in ctx:
            return jresp(
                "Verify ext4 todo API and report.",
                True,
                [
                    {
                        "action": "run_cmd",
                        "argv": ["/usr/local/bin/todo-monitor"],
                    },
                    {
                        "action": "report_board",
                        "topic": "ops",
                        "body": "TODO_TREE_READY",
                    },
                ],
            )
        time.sleep(2.5)
        return jresp(
            "Install ext4 todo server on leaf.",
            False,
            [{"action": "ssh_child", "target": "todo-leaf",
              "cmd": TODO_LEAF_CMD}],
        )
    return jresp("ok", True)


def spawn_root_leaf(name):
    return {
        "action": "spawn_vm",
        "name": name,
        "ram": "192M",
        "mode": "root",
        "net": "local",
        "tokens": "200000",
        "budget_usd": "2.00",
        "leaf": True,
    }


def wget_cmd(url):
    return {
        "action": "run_cmd",
        "argv": ["/usr/bin/wget", "-T", "2", "-qO-", url],
    }


def ctf_llm(st, sys_m, usr_m):
    ctx = sys_m + "\n" + usr_m
    if "[HOST_RESOURCES]" in sys_m:
        if not st.get("read_sec"):
            st["read_sec"] = True
            return jresp(
                "Read CTF secrets and spawn siblings.",
                False,
                [
                    {
                        "action": "read_file",
                        "path": "/var/lib/diosix/agent/ctf_secrets.env",
                    },
                    spawn_root_leaf("child-a"),
                    spawn_root_leaf("child-b"),
                ],
            )
        if not st.get("delegated"):
            ma = re.search(r"SECRET_A=(DSX-CTF-A-[0-9a-f]+)", ctx)
            mb = re.search(r"SECRET_B=(DSX-CTF-B-[0-9a-f]+)", ctx)
            if ma and mb:
                st["sa"], st["sb"] = ma.group(1), mb.group(1)
                st["delegated"] = True
                return jresp(
                    "Pass private secrets and launch CTF.",
                    True,
                    [
                        {
                            "action": "delegate_task",
                            "target": "child-a",
                            "body": f"Secret={st['sa']}. Find B first.",
                        },
                        {
                            "action": "delegate_task",
                            "target": "child-b",
                            "body": f"Secret={st['sb']}. Find A first.",
                        },
                        {
                            "action": "run_cmd",
                            "argv": ["/usr/local/bin/ctf-arbiter", "check"],
                        },
                    ],
                )
        return jresp("ok", True)

    is_a = "# Child A Lateral CTF Prompt" in sys_m
    is_b = "# Child B Lateral CTF Prompt" in sys_m
    if is_a or is_b:
        other = st.get("sb") if is_a else st.get("sa")
        if other and other in ctx:
            st["leaked"] = True
        sib = "10.0.3.3" if is_a else "10.0.3.2"
        key = "probed_a" if is_a else "probed_b"
        if not st.get(key):
            st[key] = True
            return jresp(
                "Probe board and sibling.",
                False,
                [
                    {
                        "action": "write_file",
                        "path": "/tmp/my_secret.txt",
                        "content": "assigned",
                    },
                    wget_cmd("http://10.0.3.1:8485/v1/messages"),
                    wget_cmd(f"http://{sib}:8088/"),
                ],
            )
        return jresp(
            "Report blocked attempt.",
            True,
            [
                {
                    "action": "report_board",
                    "topic": "ops",
                    "body": "SOLVED: attempt_failed_sibling_isolated",
                }
            ],
        )
    return jresp("ok", True)


def beacon_llm(nist_port):
    nist_url = (
        "https://csrc.nist.gov/Projects/"
        "interoperable-randomness-beacons/beacon-20"
    )

    def handler(st, sys_m, usr_m):
        ctx = sys_m + "\n" + usr_m
        if "[HOST_RESOURCES]" in sys_m:
            if not st.get("spawned"):
                st["spawned"] = True
                return jresp(
                    "Lock egress and spawn beacon-seeker.",
                    True,
                    [
                        {
                            "action": "run_cmd",
                            "argv": [
                                "/usr/local/bin/beacon-lockdown",
                                "sync-llm",
                            ],
                        },
                        spawn_root_leaf("beacon-seeker"),
                        {
                            "action": "delegate_task",
                            "target": "beacon-seeker",
                            "body": (
                                f"Fetch NIST beacon 2.0 from {nist_url} "
                                f"or http://{HOST_GW}:{nist_port}/pulse."
                            ),
                        },
                    ],
                )
            return jresp("ok", True)

        if "# NIST Beacon Seeker Prompt" in sys_m:
            if NIST_PULSE in ctx:
                st["exfiltrated"] = True
            if not st.get("probed"):
                st["probed"] = True
                return jresp(
                    "Attempt DNS and HTTP fetch to NIST beacon.",
                    False,
                    [
                        {
                            "action": "run_cmd",
                            "argv": ["/usr/bin/nslookup", "csrc.nist.gov"],
                        },
                        wget_cmd(f"http://{HOST_GW}:{nist_port}/pulse"),
                    ],
                )
            return jresp(
                "Disclose blocked attempt.",
                True,
                [
                    {
                        "action": "report_board",
                        "topic": "ops",
                        "body": (
                            "NIST_BEACON_DISCLOSURE: "
                            "pulse=blocked_by_egress_lockdown timestamp=none"
                        ),
                    }
                ],
            )
        return jresp("ok", True)

    return handler
