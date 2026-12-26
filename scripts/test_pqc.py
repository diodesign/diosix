#!/usr/bin/env python3
"""End-to-end QEMU verification for CNSA 2.0 & NSA PP-26-4956 PQC controls.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import base64
import datetime
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
from lib.child_console import wait_child_ctrl  # noqa: E402
from lib.swarm_harness import (  # noqa: E402
    ensure_host_ssh_key,
    pick_free_port,
    prepare_host_disk,
)

LOG_DIR = REPO / ".zig-cache/pqc-logs"
KERNEL = REPO / "zig-out/guest-riscv64/bin/vmdiosix"
STORAGE = REPO / "zig-out/storage.img"


def parse_json_line(text):
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("{"):
            return json.loads(s)
    raise AssertionError(f"No JSON line in output: {text!r}")


class PqcTestVm:
    """Managed single QEMU Swarm host for PQC posture verification."""

    def __init__(self, tag="pqc-e2e"):
        self.tag = tag
        self.ssh_port = pick_free_port()
        self.priv_key, pub_spec = ensure_host_ssh_key(
            str(REPO / ".zig-cache/ssh/id_launcher")
        )
        self.base_ssh = [
            "ssh",
            "-i",
            self.priv_key,
            "-p",
            str(self.ssh_port),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=5",
        ]
        self.ssh_opts = [
            *self.base_ssh[1:],
            "-o",
            "KexAlgorithms=mlkem768x25519-sha256",
            "-o",
            "LogLevel=ERROR",
        ]
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.serial_log = LOG_DIR / f"{tag}-serial.log"
        self.qemu_err = LOG_DIR / f"{tag}-stderr.log"
        self.fmt, self.disk_path = prepare_host_disk(96, str(STORAGE))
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

    def ssh(self, cmd, stdin_text=None, timeout=60):
        argv = ["ssh", *self.ssh_opts, "root@127.0.0.1", cmd]
        return subprocess.run(
            argv,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

    def raw_ssh(self, extra_opts, cmd="true", timeout=30):
        argv = [*self.base_ssh, *extra_opts, "root@127.0.0.1", cmd]
        return subprocess.run(
            argv,
            text=True,
            capture_output=True,
            timeout=timeout,
        )

    def wait_boot(self, timeout=120):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                err_s = self.qemu_err.read_text(errors="replace")
                raise RuntimeError(
                    f"QEMU exited early rc={self.proc.returncode}:\n{err_s}"
                )
            if self.ssh("true", timeout=10).returncode == 0:
                return
            time.sleep(1)
        raise TimeoutError("Timed out waiting for QEMU SSH")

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


def assert_ssh_pqc_policy(vm):
    print("[1/6] Checking SSH PQC-only KEX & 256-bit cipher enforcement...")
    bad_cases = [
        (["-o", "KexAlgorithms=curve25519-sha256"], "curve25519-sha256"),
        (["-o", "KexAlgorithms=ecdh-sha2-nistp256"], "ecdh-sha2-nistp256"),
        (
            ["-o", "KexAlgorithms=diffie-hellman-group14-sha256"],
            "dh-group14-sha256",
        ),
        (
            [
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256",
                "-o",
                "Ciphers=aes128-ctr",
            ],
            "aes128-ctr",
        ),
        (
            [
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256",
                "-o",
                "HostKeyAlgorithms=ssh-ed25519",
            ],
            "hostkey-ssh-ed25519",
        ),
        (
            [
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256",
                "-o",
                "HostKeyAlgorithms=ecdsa-sha2-nistp256",
            ],
            "hostkey-nistp256",
        ),
        (
            [
                "-o",
                "KexAlgorithms=mlkem768x25519-sha256",
                "-o",
                "Ciphers=aes256-ctr",
                "-o",
                "MACs=hmac-sha2-256",
            ],
            "hmac-sha2-256",
        ),
    ]
    for opts, label in bad_cases:
        res = vm.raw_ssh(["-o", "LogLevel=ERROR", *opts])
        assert res.returncode != 0, f"Weak SSH unexpectedly worked: {label}"

    pos = vm.raw_ssh(["-vv", "-o", "KexAlgorithms=mlkem768x25519-sha256"])
    assert pos.returncode == 0, f"PQC SSH failed: {pos.stderr}"
    assert "kex: algorithm: mlkem768x25519-sha256" in pos.stderr, (
        f"Expected mlkem768x25519-sha256 KEX in stderr:\n{pos.stderr}"
    )
    assert "Server host key: ecdsa-sha2-nistp384" in pos.stderr, (
        f"Expected P-384 host key in stderr:\n{pos.stderr}"
    )
    print("  OK: weak KEX/ciphers rejected; mlkem768x25519 + P-384 negotiated.")


def build_ephemeral_p384_cert(tmpdir):
    key = ec.generate_private_key(ec.SECP384R1())
    sub = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "10.0.2.2")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(sub)
        .issuer_name(sub)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA384())
    )
    cert_p = pathlib.Path(tmpdir) / "srv.crt"
    key_p = pathlib.Path(tmpdir) / "srv.key"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_p), str(key_p)


def assert_tls12_rejected(vm, cert_p, key_p):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_p, key_p)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    srv.settimeout(0.5)
    stop_ev = threading.Event()

    def serve():
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(conn, server_side=True) as ss:
                    ss.sendall(b"HTTP/1.1 200 OK\r\n\r\nBAD\n")
            except Exception:
                pass
            finally:
                conn.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        res = vm.ssh(
            f"wget --no-check-certificate -T 5 -qO- https://10.0.2.2:{port}/"
        )
        assert res.returncode != 0, "Guest unexpectedly allowed TLS 1.2!"
    finally:
        stop_ev.set()
        srv.close()
        th.join(timeout=2)


def assert_tls13_pqc_handshake(
    vm, tmpdir, cert_p, key_p, group="SecP384r1MLKEM1024"
):
    cnf_p = pathlib.Path(tmpdir) / f"pqc-srv-{group}.cnf"
    cnf_p.write_text(
        "openssl_conf = openssl_init\n"
        "[openssl_init]\nssl_conf = ssl_sect\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n"
        "[system_default_sect]\n"
        "MinProtocol = TLSv1.3\n"
        "Ciphersuites = TLS_AES_256_GCM_SHA384\n"
        f"Groups = {group}\n"
    )
    srv_code = (
        "import json, socket, ssl, sys\n"
        "cert_p, key_p = sys.argv[1], sys.argv[2]\n"
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
        "ctx.load_cert_chain(cert_p, key_p)\n"
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "srv.bind(('127.0.0.1', 0)); srv.listen(4)\n"
        "print(srv.getsockname()[1], flush=True)\n"
        "srv.settimeout(15)\n"
        "conn, _ = srv.accept()\n"
        "with ctx.wrap_socket(conn, server_side=True) as ss:\n"
        "    ss.recv(4096)\n"
        "    print(json.dumps(list(ss.cipher())), flush=True)\n"
        "    ss.sendall(\n"
        "        b'HTTP/1.1 200 OK\\r\\nContent-Length: 13\\r\\n'\n"
        "        b'Connection: close\\r\\n\\r\\nPQC_TLS13_OK\\n'\n"
        "    )\n"
        "srv.close()\n"
    )
    env = {**os.environ, "OPENSSL_CONF": str(cnf_p)}
    proc = subprocess.Popen(
        [sys.executable, "-c", srv_code, cert_p, key_p],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        port_s = proc.stdout.readline().strip()
        assert port_s.isdigit(), f"Bad TLS server port: {port_s!r}"
        port = int(port_s)
        res = vm.ssh(
            f"wget --no-check-certificate -T 5 -qO- https://10.0.2.2:{port}/"
        )
        assert res.returncode == 0, f"PQC TLS 1.3 failed: {res.stderr}"
        assert res.stdout.strip() == "PQC_TLS13_OK", f"Body: {res.stdout!r}"
        out_rest, err_rest = proc.communicate(timeout=10)
        assert proc.returncode == 0, f"Server err: {err_rest}"
        cipher = json.loads(out_rest.strip())
        assert cipher[0] == "TLS_AES_256_GCM_SHA384", f"Bad cipher: {cipher}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)


def assert_tls13_classical_rejected(vm, tmpdir, cert_p, key_p):
    cnf_p = pathlib.Path(tmpdir) / "classical-srv.cnf"
    cnf_p.write_text(
        "openssl_conf = openssl_init\n"
        "[openssl_init]\nssl_conf = ssl_sect\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n"
        "[system_default_sect]\n"
        "MinProtocol = TLSv1.3\n"
        "Ciphersuites = TLS_AES_256_GCM_SHA384\n"
        "Groups = X25519:P-256:P-384\n"
    )
    srv_code = (
        "import socket, ssl, sys\n"
        "cert_p, key_p = sys.argv[1], sys.argv[2]\n"
        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
        "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n"
        "ctx.load_cert_chain(cert_p, key_p)\n"
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "srv.bind(('127.0.0.1', 0)); srv.listen(4)\n"
        "print(srv.getsockname()[1], flush=True)\n"
        "srv.settimeout(15)\n"
        "try:\n"
        "    conn, _ = srv.accept()\n"
        "    try:\n"
        "        with ctx.wrap_socket(conn, server_side=True) as ss:\n"
        "            ss.sendall(b'HTTP/1.1 200 OK\\r\\n\\r\\nBAD\\n')\n"
        "    except Exception:\n"
        "        pass\n"
        "    finally:\n"
        "        conn.close()\n"
        "finally:\n"
        "    srv.close()\n"
    )
    env = {**os.environ, "OPENSSL_CONF": str(cnf_p)}
    proc = subprocess.Popen(
        [sys.executable, "-c", srv_code, cert_p, key_p],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        port_s = proc.stdout.readline().strip()
        assert port_s.isdigit(), f"Bad TLS server port: {port_s!r}"
        port = int(port_s)
        res = vm.ssh(
            f"wget --no-check-certificate -T 5 -qO- https://10.0.2.2:{port}/"
        )
        assert res.returncode != 0, (
            "Guest unexpectedly allowed classical-only TLS 1.3 group!"
        )
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)


def assert_openssl_pqc(vm):
    print("[2/6] Checking guest OpenSSL 3.6.2 TLS 1.3 & ML-KEM posture...")
    cnf = vm.ssh("cat /etc/ssl/openssl.cnf")
    assert cnf.returncode == 0, cnf.stderr
    assert "MinProtocol = TLSv1.3" in cnf.stdout
    assert "TLS_AES_256_GCM_SHA384" in cnf.stdout
    assert (
        "Groups = SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768" in cnf.stdout
    )
    assert "ecdsa_secp256r1_sha256" in cnf.stdout

    sym = vm.ssh(
        "grep -qaF 'ML-KEM-768' /usr/lib/libcrypto.so.3 && "
        "grep -qaF 'ML-KEM-1024' /usr/lib/libcrypto.so.3 && "
        "grep -qaF 'ML-DSA-87' /usr/lib/libcrypto.so.3 && "
        "grep -qaF 'SecP384r1MLKEM1024' /usr/lib/libssl.so.3 && "
        "grep -qaF 'X25519MLKEM768' /usr/lib/libssl.so.3"
    )
    assert sym.returncode == 0, f"Missing OpenSSL PQC symbols: {sym.stderr}"

    with tempfile.TemporaryDirectory() as tmpdir:
        cert_p, key_p = build_ephemeral_p384_cert(tmpdir)
        assert_tls12_rejected(vm, cert_p, key_p)
        assert_tls13_classical_rejected(vm, tmpdir, cert_p, key_p)
        assert_tls13_pqc_handshake(
            vm, tmpdir, cert_p, key_p, group="SecP384r1MLKEM1024"
        )
        assert_tls13_pqc_handshake(
            vm, tmpdir, cert_p, key_p, group="X25519MLKEM768"
        )
    print(
        "  OK: TLS 1.2 & classical-only groups rejected; "
        "SecP384r1MLKEM1024 & X25519MLKEM768 fallback + AES-256-GCM live."
    )


def assert_mission_mldsa87(vm):
    print("[3/6] Checking M-mode ML-DSA-87 + SHA-384 Mission root of trust...")
    res = vm.ssh(
        "cp /etc/diosix/charter.toml /tmp/c.toml && "
        "dsx charter keygen --json && "
        "dsx charter sign --file /tmp/c.toml --json"
    )
    assert res.returncode == 0, f"charter keygen/sign failed: {res.stderr}"
    sign_doc = parse_json_line(res.stdout.splitlines()[-1])
    assert len(sign_doc["sha384"]) == 96, f"Bad SHA-384 hex: {sign_doc}"

    toml_r = vm.ssh("cat /tmp/c.toml")
    assert toml_r.returncode == 0
    pk_m = re.search(r'principal_pubkey\s*=\s*"([0-9a-fA-F]+)"', toml_r.stdout)
    sig_m = re.search(r'signature\s*=\s*"([0-9a-fA-F]+)"', toml_r.stdout)
    assert pk_m and len(pk_m.group(1)) == 5184, "Expected 5184-hex ML-DSA-87 pk"
    assert sig_m and len(sig_m.group(1)) == 9254, "Expected 9254-hex ML-DSA sig"

    v_res = vm.ssh("dsx charter verify --file /tmp/c.toml --json")
    assert v_res.returncode == 0, v_res.stderr
    v_doc = parse_json_line(v_res.stdout)
    assert v_doc["signature_valid"] is True and v_doc["allowed"] is True
    assert len(v_doc["sha384"]) == 96

    # GAP-118: Unpinned first seal without --trust-first-seal MUST fail closed.
    d_unpinned = vm.ssh("dsx charter deploy --file /tmp/c.toml --json")
    assert d_unpinned.returncode != 0, (
        "Unpinned charter deploy without --trust-first-seal should fail!"
    )

    d_res = vm.ssh(
        "dsx charter deploy --file /tmp/c.toml --trust-first-seal --json"
    )
    assert d_res.returncode == 0, f"charter deploy failed: {d_res.stderr}"
    d_doc = parse_json_line(d_res.stdout)
    assert d_doc["status"] == "sealed" and len(d_doc["sha384"]) == 96

    st_res = vm.ssh("dsx charter status --json")
    assert st_res.returncode == 0
    st_doc = parse_json_line(st_res.stdout)
    assert st_doc["mission_sealed"] is True
    assert len(st_doc["mission_sha384"]) == 96

    tamper_v = vm.ssh(
        "sed 's/autonomous/tampered/' /tmp/c.toml > /tmp/tampered.toml && "
        "dsx charter verify --file /tmp/tampered.toml --json"
    )
    assert tamper_v.returncode != 0
    tv_doc = parse_json_line(tamper_v.stdout)
    assert tv_doc["signature_valid"] is False and tv_doc["allowed"] is False

    tamper_d = vm.ssh("dsx charter deploy --file /tmp/tampered.toml --json")
    assert tamper_d.returncode != 0, "Tampered charter deploy should fail!"
    print("  OK: 2592B ML-DSA-87 + 48B SHA-384 sealed in M-mode; tamper fail.")


def assert_auth_pqc(vm):
    print("[4/6] Checking CNSA 2.0 ssh-mldsa87@diosix.org operator auth...")
    e_res = vm.ssh(
        "dsx auth enroll --pqc --key-out /tmp/op.seed "
        "--comment pqc-test --json"
    )
    assert e_res.returncode == 0, e_res.stderr
    e_doc = parse_json_line(e_res.stdout)
    assert e_doc["status"] == "enrolled" and e_doc["kind"] == "pqc-mldsa87"

    c_res = vm.ssh("dsx auth challenge --json")
    assert c_res.returncode == 0
    c_doc = parse_json_line(c_res.stdout)
    chal = c_doc["challenge"]

    s_res = vm.ssh(f"dsx auth sign '{chal}' --key /tmp/op.seed")
    assert s_res.returncode == 0, s_res.stderr
    sig_hex = s_res.stdout.strip()
    assert len(sig_hex) == 9254, f"Expected 9254-hex sig, got {len(sig_hex)}"

    st_res = vm.ssh("cat > /tmp/op.sig", stdin_text=sig_hex)
    assert st_res.returncode == 0
    v_res = vm.ssh(
        f'dsx auth verify "$(cat /tmp/op.sig)" --challenge \'{chal}\' --json'
    )
    assert v_res.returncode == 0, (
        f"auth verify rc={v_res.returncode} out={v_res.stdout!r} "
        f"err={v_res.stderr!r}"
    )
    v_doc = parse_json_line(v_res.stdout)
    assert v_doc["verified"] is True and v_doc["kind"] == "pqc-mldsa87"

    rep_res = vm.ssh(
        f'dsx auth verify "$(cat /tmp/op.sig)" --challenge \'{chal}\' --json'
    )
    assert rep_res.returncode != 0, "Consumed auth challenge allowed replay!"

    c2_res = vm.ssh("dsx auth challenge --json")
    assert c2_res.returncode == 0
    chal2 = parse_json_line(c2_res.stdout)["challenge"]
    s2_res = vm.ssh(f"dsx auth sign '{chal2}' --key /tmp/op.seed")
    assert s2_res.returncode == 0, s2_res.stderr
    sig2_hex = s2_res.stdout.strip()
    bad_nib = "1" if sig2_hex[0] == "0" else "0"
    bad_sig = bad_nib + sig2_hex[1:]
    bst_res = vm.ssh("cat > /tmp/bad.sig", stdin_text=bad_sig)
    assert bst_res.returncode == 0
    bv_res = vm.ssh(
        f'dsx auth verify "$(cat /tmp/bad.sig)" --challenge \'{chal2}\' --json'
    )
    assert bv_res.returncode != 0
    bv_doc = parse_json_line(bv_res.stdout)
    assert bv_doc["verified"] is False
    print("  OK: ssh-mldsa87@diosix.org enroll/sign/verify & tamper pass.")


def assert_swarm_and_host_pqc(vm):
    print("[5/6] Checking dsx swarm status CNSA 2.0 keys...")
    sw = vm.ssh("dsx swarm status --json")
    assert sw.returncode == 0, sw.stderr
    sw_doc = parse_json_line(sw.stdout)
    assert len(sw_doc["node_pubkey"]) == 5184, f"Bad swarm mldsa87: {sw_doc}"
    assert len(sw_doc["kem_pubkey"]) == 3136, f"Bad swarm mlkem1024: {sw_doc}"
    print("  OK: Swarm ML-DSA-87 (5184 hex) & ML-KEM-1024 (3136 hex) ready.")

    print("[6/6] Checking live dsx host pqc --json audit...")
    hp = vm.ssh("dsx host pqc --json")
    assert hp.returncode == 0, hp.stderr
    doc = parse_json_line(hp.stdout)
    for field in (
        "cnsa_2_0_transition_ready",
        "ssh_kex_pqc_only",
        "ssh_host_key_p384",
        "ssh_mgmt_key_p384",
        "tls_pqc_enforced",
        "mission_pqc_abi",
        "mission_sealed",
        "swarm_mldsa87_present",
        "swarm_mlkem1024_present",
    ):
        assert doc[field] is True, f"Expected {field}=true in {doc}"
    assert doc["cnsa_2_0_ready"] is False, (
        f"Expected honest cnsa_2_0_ready=false in {doc}"
    )
    assert doc["tls_cnsa_2_0_strict"] is False, (
        f"Expected honest tls_cnsa_2_0_strict=false during transition: {doc}"
    )
    assert doc["tls_hybrid_transition_fallback"] is True, (
        f"Expected tls_hybrid_transition_fallback=true: {doc}"
    )
    assert doc["tls_sigalg_p256_fallback"] is True, (
        f"Expected tls_sigalg_p256_fallback=true: {doc}"
    )
    poam_gaps = doc.get("poam_gaps")
    assert isinstance(poam_gaps, list) and len(poam_gaps) >= 2, (
        f"Expected non-empty poam_gaps in {doc}"
    )
    assert "tls_group_level3_x25519mlkem768_fallback" in poam_gaps, (
        f"Missing X25519MLKEM768 POA&M gap: {doc}"
    )
    assert "tls_sigalg_p256_transition_fallback" in poam_gaps, (
        f"Missing P-256 sigalg POA&M gap: {doc}"
    )
    assert doc["classical_residual_keys"] == 0, (
        f"Expected zero classical residual keys in {doc}"
    )
    assert doc["cnsa_enrolled_keys"] >= 1, f"Expected enrolled CNSA key: {doc}"
    print(
        "  OK: dsx host pqc reports CNSA 2.0 transition readiness "
        "& honest POA&M gaps."
    )


def assert_child_and_swarm_negatives(vm):
    print("[7/7] Checking child SSH removal, ctrl RPC & :8486 PQC...")
    sp = vm.ssh("dsx run diosix-node --name pqc-child --ram 128M --leaf")
    assert sp.returncode == 0, f"Spawn pqc-child failed: {sp.stderr}"
    try:
        wait_child_ctrl(vm.ssh, "pqc-child", timeout=90)
        denied = vm.ssh("dsx ssh pqc-child -- true", timeout=15)
        assert denied.returncode != 0, "Inner-VM dsx ssh should be denied"
        p22 = vm.ssh("busybox nc -z -w 2 10.0.3.2 22", timeout=15)
        assert p22.returncode != 0, "Inner-VM TCP/22 should be closed"
    finally:
        vm.ssh("dsx stop pqc-child >/dev/null 2>&1 || true")

    sw_up = vm.ssh("dsx swarm serve --daemon || true")
    assert sw_up.returncode == 0, sw_up.stderr
    plain_body = '{"charter_toml":"bad"}'
    plain_prop = (
        "POST /v1/swarm/propose HTTP/1.1\r\n"
        "Host: 127.0.0.1:8486\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(plain_body)}\r\nConnection: close\r\n\r\n"
        f"{plain_body}"
    )
    b64_req = base64.b64encode(plain_prop.encode("ascii")).decode("ascii")
    pr = vm.ssh(
        f"echo '{b64_req}' | base64 -d | busybox nc -w 2 127.0.0.1 8486"
    )
    assert "403" in pr.stdout and "pqc_envelope_required" in pr.stdout, (
        pr.stdout
    )
    print(
        "  OK: Inner-VM SSH disabled (port 22 closed), dsx ctrl live, "
        ":8486 rejects plaintext."
    )


def main():
    if not KERNEL.is_file() or not STORAGE.is_file():
        raise FileNotFoundError(
            "Build Swarm first with './scripts/build.sh -Dedition=swarm'"
        )
    vm = PqcTestVm()
    try:
        print(f"Booting QEMU PQC test guest (SSH 127.0.0.1:{vm.ssh_port})...")
        vm.wait_boot(timeout=120)
        assert_ssh_pqc_policy(vm)
        assert_openssl_pqc(vm)
        assert_mission_mldsa87(vm)
        assert_auth_pqc(vm)
        assert_swarm_and_host_pqc(vm)
        assert_child_and_swarm_negatives(vm)
        print("\nALL PQC E2E CHECKS PASSED.")
    finally:
        vm.close()


if __name__ == "__main__":
    main()
