"""Shared QEMU multi-host Ethernet hub and SSH-first test harness helpers."""

import os
import re
import selectors
import shlex
import shutil
import socket
import struct
import subprocess
import time
import pexpect

DEFAULT_VDIOSIX = "zig-out/guest-riscv64/bin/vmdiosix"
DEFAULT_STORAGE = "zig-out/storage.img"
DEFAULT_SSH_KEY = ".zig-cache/ssh/id_launcher"
DEFAULT_HIL_KNOWN_HOSTS = ".zig-cache/ssh/hil_known_hosts"


def _ensure_known_hosts_file(path):
    if os.path.islink(path):
        raise RuntimeError(f"Refusing symlink known_hosts path: {path}")
    d = os.path.dirname(path)
    if d:
        if os.path.islink(d):
            raise RuntimeError(f"Refusing symlink known_hosts directory: {d}")
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700)
    flags = os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return path


def _known_hosts_has_host(kh_path, ip, port):
    """Return True if `kh_path` already pins a key for `ip` (or `[ip]:port`)."""
    if not os.path.isfile(kh_path) or os.path.getsize(kh_path) == 0:
        return False
    target = ip if int(port) == 22 else f"[{ip}]:{int(port)}"
    if shutil.which("ssh-keygen"):
        res = subprocess.run(
            ["ssh-keygen", "-F", target, "-f", kh_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return res.returncode == 0 and bool(res.stdout.strip())
    with open(kh_path, "r", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            hosts_field = line.split()[0].split(",")
            if target in hosts_field:
                return True
    return False


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def assert_port_free(port, label):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", int(port)))
        except OSError as exc:
            raise RuntimeError(
                f"TCP port 127.0.0.1:{port} ({label}) is in use: {exc}"
            ) from exc


def ensure_host_ssh_key(key_path=DEFAULT_SSH_KEY):
    key_dir = os.path.dirname(key_path)
    if key_dir:
        os.makedirs(key_dir, exist_ok=True)
        os.chmod(key_dir, 0o700)
    pub_path = f"{key_path}.pub"
    if not os.path.isfile(key_path) or not os.path.isfile(pub_path):
        for p in (key_path, pub_path):
            if os.path.exists(p):
                os.unlink(p)
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ecdsa",
                "-b",
                "384",
                "-N",
                "",
                "-f",
                key_path,
            ],
            check=True,
        )
    os.chmod(key_path, 0o600)
    with open(pub_path, "r", encoding="utf-8") as f:
        parts = f.read().strip().split()
    return key_path, f"{parts[0]}:{parts[1]}"


class SshQemuSession(pexpect.spawn):
    """Interactive SSH pexpect session coupled to a QEMU subprocess."""

    def __init__(self, qemu_proc, serial_log, *args, **kwargs):
        self._qemu_proc = qemu_proc
        self._serial_log = serial_log
        super().__init__(*args, **kwargs)

    def terminate(self, force=False):
        try:
            super().terminate(force=force)
        finally:
            self._stop_qemu()

    def close(self, force=True):
        try:
            super().close(force=force)
        finally:
            self._stop_qemu()

    def _stop_qemu(self):
        proc = getattr(self, "_qemu_proc", None)
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=3)
                except Exception:
                    pass


def _inject_qemu_ssh_args(argv, serial_log, pub_spec):
    final = []
    saw_serial = False
    saw_append = False
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "-serial" and i + 1 < len(argv):
            final.extend(["-serial", f"file:{serial_log}"])
            saw_serial = True
            i += 2
            continue
        if tok == "-append" and i + 1 < len(argv):
            val = argv[i + 1]
            if "diosix.ssh_pubkey=" not in val:
                val = f"{val} diosix.ssh_pubkey={pub_spec}"
            final.extend(["-append", val])
            saw_append = True
            i += 2
            continue
        if not saw_append and tok == "-bios":
            final.extend(
                ["-append", f"diosix.mode=dev diosix.ssh_pubkey={pub_spec}"]
            )
            saw_append = True
        final.append(tok)
        i += 1
    if not saw_serial:
        final.extend(["-serial", f"file:{serial_log}"])
    return final


def spawn_qemu_ssh(
    argv, serial_log, ssh_port, timeout=120, key_path=DEFAULT_SSH_KEY
):
    assert_port_free(ssh_port, "SSH hostfwd")
    os.makedirs(os.path.dirname(serial_log) or ".", exist_ok=True)
    with open(serial_log, "w", encoding="utf-8"):
        pass
    err_path = f"{serial_log}.stderr"
    priv_key, pub_b64 = ensure_host_ssh_key(key_path)
    final_argv = _inject_qemu_ssh_args(argv, serial_log, pub_b64)
    print(f"[qemu] serial={serial_log} ssh=127.0.0.1:{ssh_port}")

    err_file = open(err_path, "w", encoding="utf-8")
    proc = subprocess.Popen(
        final_argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=err_file,
    )
    err_file.close()

    kh_path = _ensure_known_hosts_file(
        os.path.join(
            os.path.dirname(priv_key) or ".zig-cache/ssh",
            f"qemu_known_hosts_{ssh_port}",
        )
    )
    with open(kh_path, "w", encoding="utf-8"):
        pass
    os.chmod(kh_path, 0o600)

    ssh_probe = [
        "ssh",
        "-i",
        priv_key,
        "-p",
        str(ssh_port),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        f"UserKnownHostsFile={kh_path}",
        "-o",
        "KexAlgorithms=mlkem768x25519-sha256",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=2",
        "root@127.0.0.1",
        "true",
    ]
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                err_txt = ""
                if os.path.exists(err_path):
                    err_txt = open(err_path, "r", encoding="utf-8").read()
                raise RuntimeError(
                    f"QEMU exited early (rc={proc.returncode}): {err_txt}"
                )
            rc = subprocess.call(
                ssh_probe,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if rc == 0:
                ssh_args = [
                    "-tt",
                    "-i",
                    priv_key,
                    "-p",
                    str(ssh_port),
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    f"UserKnownHostsFile={kh_path}",
                    "-o",
                    "KexAlgorithms=mlkem768x25519-sha256",
                    "-o",
                    "LogLevel=ERROR",
                    "root@127.0.0.1",
                ]
                sess = SshQemuSession(
                    proc,
                    serial_log,
                    "ssh",
                    ssh_args,
                    timeout=timeout,
                    encoding="utf-8",
                )
                sess.delaybeforesend = 0.08
                return sess
            time.sleep(0.5)
        raise TimeoutError(
            f"Timed out waiting for Guest SSH on 127.0.0.1:{ssh_port}; "
            f"see {serial_log}"
        )
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        raise


def ssh_connect_session(
    ip,
    port=22,
    key_path=DEFAULT_SSH_KEY,
    timeout=120,
    known_hosts=DEFAULT_HIL_KNOWN_HOSTS,
    allow_enroll=False,
):
    kh_path = _ensure_known_hosts_file(known_hosts)
    host_pinned = _known_hosts_has_host(kh_path, ip, port)
    # DSX-104: Enforce strict SSH host-key verification on physical LAN
    # targets. Never downgrade to accept-new when allow_enroll is False; when
    # allow_enroll is True, only enroll hosts missing from known_hosts so
    # multi-host labs enroll host #2+ without regressing already-pinned hosts.
    if not allow_enroll:
        if not host_pinned:
            raise RuntimeError(
                f"DSX-104: No pinned SSH host key for {ip}:{port} in "
                f"{kh_path}. Pre-populate known_hosts or pass "
                "--enroll-host-keys for initial lab enrollment."
            )
        strict_mode = "yes"
    else:
        strict_mode = "yes" if host_pinned else "accept-new"
    ssh_probe = [
        "ssh",
        "-i",
        key_path,
        "-p",
        str(port),
        "-o",
        "BatchMode=yes",
        "-o",
        f"StrictHostKeyChecking={strict_mode}",
        "-o",
        f"UserKnownHostsFile={kh_path}",
        "-o",
        "KexAlgorithms=mlkem768x25519-sha256",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=2",
        f"root@{ip}",
        "true",
    ]
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if (
            subprocess.call(
                ssh_probe,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            == 0
        ):
            sess = pexpect.spawn(
                "ssh",
                [
                    "-tt",
                    "-i",
                    key_path,
                    "-p",
                    str(port),
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    f"UserKnownHostsFile={kh_path}",
                    "-o",
                    "KexAlgorithms=mlkem768x25519-sha256",
                    "-o",
                    "LogLevel=ERROR",
                    f"root@{ip}",
                ],
                timeout=timeout,
                encoding="utf-8",
            )
            sess.delaybeforesend = 0.08
            return sess
        time.sleep(1.0)
    raise TimeoutError(f"Timed out waiting for SSH at {ip}:{port}")


class FrameSwitch:
    """Broadcasts QEMU 4-byte length-prefixed Ethernet frames across peers."""

    def __init__(self):
        self.sel = selectors.DefaultSelector()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.srv.setblocking(False)
        self.port = self.srv.getsockname()[1]
        self.sel.register(self.srv, selectors.EVENT_READ, data="accept")
        self.clients = {}
        import threading

        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _drop_client(self, conn):
        self.clients.pop(conn, None)
        for fn in (lambda: self.sel.unregister(conn), conn.close):
            try:
                fn()
            except Exception:
                pass

    def _run(self):
        while not self.stop_ev.is_set():
            events = self.sel.select(timeout=0.1)
            for key, _ in events:
                if key.data == "accept":
                    try:
                        conn, _ = self.srv.accept()
                        conn.setblocking(False)
                        self.clients[conn] = bytearray()
                        self.sel.register(conn, selectors.EVENT_READ, data=conn)
                    except OSError:
                        pass
                else:
                    conn = key.fileobj
                    try:
                        chunk = conn.recv(65536)
                    except OSError:
                        chunk = b""
                    if not chunk:
                        self._drop_client(conn)
                        continue
                    buf = self.clients.get(conn)
                    if buf is None:
                        continue
                    buf.extend(chunk)
                    while len(buf) >= 4:
                        plen = struct.unpack("!I", buf[:4])[0]
                        if plen == 0 or plen > 65536:
                            self._drop_client(conn)
                            break
                        if len(buf) < 4 + plen:
                            break
                        pkt = bytes(buf[: 4 + plen])
                        del buf[: 4 + plen]
                        for peer in list(self.clients.keys()):
                            if peer is conn:
                                continue
                            try:
                                peer.sendall(pkt)
                            except OSError:
                                self._drop_client(peer)

    def close(self):
        self.stop_ev.set()
        self.thread.join(timeout=2)
        for conn in list(self.clients.keys()):
            self._drop_client(conn)
        try:
            self.sel.unregister(self.srv)
        except Exception:
            pass
        self.srv.close()
        self.sel.close()


def prepare_host_disk(idx, storage_img):
    if not os.path.isfile(storage_img):
        raise FileNotFoundError(f"Storage image not found: {storage_img}")
    os.makedirs(".zig-cache", exist_ok=True)
    disk_path = f".zig-cache/swarm-host-{idx}.img"
    if os.path.exists(disk_path):
        os.unlink(disk_path)
    qimg = shutil.which("qemu-img")
    if qimg:
        subprocess.run(
            [
                qimg,
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "raw",
                "-b",
                os.path.abspath(storage_img),
                disk_path,
            ],
            check=True,
        )
        return "qcow2", disk_path
    shutil.copyfile(storage_img, disk_path)
    return "raw", disk_path


def spawn_host(idx, num_hosts, switch_port, kernel, disk_fmt, disk_path):
    if not os.path.isfile(kernel):
        raise FileNotFoundError(f"Hypervisor kernel not found: {kernel}")
    mac = f"52:54:00:12:34:{idx + 1:02x}"
    mgmt_mac = f"52:54:00:12:99:{idx + 1:02x}"
    ssh_port = pick_free_port()
    ip_cidr = f"10.0.2.{11 + idx}/24"
    peers = ",".join(f"10.0.2.{11 + j}" for j in range(num_hosts) if j != idx)
    append_str = (
        f"diosix.mode=dev diosix.swarm_ip={ip_cidr} "
        f"diosix.mgmt_ip=10.0.99.15/24 diosix.mgmt_mac={mgmt_mac}"
    )
    if peers:
        append_str += f" diosix.swarm_peers={peers}"
    argv = [
        "qemu-system-riscv64",
        "-nographic",
        "-machine",
        "virt",
        "-cpu",
        "rv64,h=true,smstateen=true,sstc=true,v=true",
        "-smp",
        "4",
        "-m",
        "2048M",
        "-drive",
        f"file={disk_path},if=none,format={disk_fmt},id=hd0",
        "-device",
        "virtio-blk-device,drive=hd0",
        "-netdev",
        f"socket,id=net0,connect=127.0.0.1:{switch_port}",
        "-device",
        f"virtio-net-device,netdev=net0,mac={mac}",
        "-netdev",
        f"user,id=net1,net=10.0.99.0/24,"
        f"hostfwd=tcp:127.0.0.1:{ssh_port}-10.0.99.15:22",
        "-device",
        f"virtio-net-device,netdev=net1,mac={mgmt_mac}",
        "-append",
        append_str,
        "-bios",
        "none",
        "-kernel",
        kernel,
    ]
    return spawn_qemu_ssh(
        argv, f".zig-cache/serial-swarm-host-{idx + 1}.log", ssh_port
    )


def login_host(child, name):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError(f"invalid prompt name: {name!r}")
    child.expect(r"#\s*", timeout=45)
    child.sendline("bind 'set enable-bracketed-paste off' 2>/dev/null || true")
    child.expect(r"#\s*", timeout=10)
    child.sendline(f"export PS1={shlex.quote(name + '# ')}")
    prompt = rf"{re.escape(name)}#\s*"
    child.expect(prompt, timeout=10)
    return prompt


def run_cmd(child, prompt, cmd, *pats, timeout=30):
    child.sendline(cmd)
    for pat in pats:
        child.expect(pat, timeout=timeout)
    child.expect(prompt, timeout=timeout)


def write_charter(child, prompt, path, version, min_r, tgt_r, encrypt_str):
    lines = [
        "[charter]",
        'id = "swarm-db"',
        f"version = {version}",
        "stake_quorum_pct = 67",
        "[spec]",
        'goal = "Maintain replicated swarm database"',
        'mode = "swarm"',
        "fleet_hosts = 2",
        f"encrypt_volumes = {encrypt_str}",
        "[invariants]",
        "max_simultaneous_unit_termination_pct = 34",
        "forbid_zero_replicas = true",
        "forbid_unratified_encryption = true",
        "[[units]]",
        'id = "db"',
        'artifact = "diosix-node.elf"',
        'packages = "none"',
        f"min_instances = {min_r}",
        f"target_instances = {tgt_r}",
        "max_instances = 4",
        "vcpus = 1",
        'ram = "256M"',
    ]
    joined = "\\n".join(lines)
    run_cmd(child, prompt, f"printf '{joined}\\n' > {path}")
