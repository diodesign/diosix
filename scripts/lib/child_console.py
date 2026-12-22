"""Shared inner-VM typed-control and dev-console helpers (no inner SSH).

Inner-VM SSH has been removed (DSX-016 / DSX-047). Scripts check liveness
via typed M-mode RPC (`dsx ctrl <vm> health`) and run dev-mode inner commands
via parent-exclusive SBI DBCN (`dsx console <vm>`) with base64 framing and
split sentinels so echoed input can never trigger premature completion.
"""

import base64
import re
import secrets
import selectors
import shlex
import subprocess
import time
import pexpect


def wait_child_ctrl(ssh_fn, vm_name, timeout=120):
    """Poll `dsx ctrl <vm_name> health` until `{"ok":true}`."""
    deadline = time.time() + timeout
    cmd = f"dsx ctrl {shlex.quote(vm_name)} health"
    while time.time() < deadline:
        try:
            r = ssh_fn(cmd, timeout=20)
            if r.returncode == 0 and '"ok":true' in (r.stdout or ""):
                return
        except subprocess.TimeoutExpired:
            pass
        time.sleep(1.5)
    raise TimeoutError(f"Child {vm_name} ctrl health not ready in {timeout}s")


def wait_child_ctrl_pexpect(child, prompt, vm_name, timeout=120):
    """pexpect variant polling `dsx ctrl <vm_name> health`."""
    deadline = time.time() + timeout
    cmd = f"dsx ctrl {shlex.quote(vm_name)} health"
    while time.time() < deadline:
        child.sendline(cmd)
        child.expect(prompt, timeout=25)
        out = child.before or ""
        if '"ok":true' in out:
            return
        time.sleep(1.5)
    raise TimeoutError(f"Child {vm_name} ctrl health not ready in {timeout}s")


def _build_framed_cmd(remote_cmd):
    tag = secrets.token_hex(6)
    b64 = base64.b64encode(remote_cmd.encode("utf-8")).decode("ascii")
    # Split sentinel literals so PTY echo never matches the completion regex.
    b_tok = f"__DSX_B_{tag}__"
    e_tok = f"__DSX_E_{tag}__"
    framed = (
        f"printf '\\n__DSX_B_''{tag}__\\n'; "
        f"printf '%s' '{b64}' | base64 -d | sh; "
        f"__rc=$?; "
        f"printf '\\n__DSX_E_''{tag}__%d__\\n' \"$__rc\"\n"
    )
    return tag, b_tok, e_tok, framed


def _extract_framed_output(raw, b_tok, e_tok):
    clean = raw.replace("\r", "")
    pat = re.compile(rf"{re.escape(e_tok)}(\d+)__")
    em = pat.search(clean)
    if not em:
        return None, clean
    rc = int(em.group(1))
    before_end = clean[: em.start()]
    b_idx = before_end.rfind(b_tok)
    if b_idx >= 0:
        body = before_end[b_idx + len(b_tok) :]
        if body.startswith("\n"):
            body = body[1:]
    else:
        body = before_end
    return rc, body


def _drain_stream(fd, buf, timeout_s):
    sel = selectors.DefaultSelector()
    sel.register(fd, selectors.EVENT_READ)
    try:
        events = sel.select(timeout=timeout_s)
        if not events:
            return False
        chunk = fd.read1(8192)
        if not chunk:
            return None
        buf.extend(chunk)
        return True
    finally:
        sel.close()


def run_child_console(ssh_argv_prefix, vm_name, remote_cmd, timeout=90):
    """Run `remote_cmd` inside a dev-mode child VM via `dsx console`."""
    tag, b_tok, e_tok, framed = _build_framed_cmd(remote_cmd)
    end_re = re.compile(rf"{re.escape(e_tok)}(\d+)__")
    cmd = [*ssh_argv_prefix, f"dsx console {shlex.quote(vm_name)}"]
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    raw = bytearray()
    try:
        b_dead = time.monotonic() + min(10.0, timeout)
        while time.monotonic() < b_dead:
            if proc.poll() is not None:
                err_txt = (proc.stderr.read() or b"").decode("utf-8", "replace")
                out_txt = raw.decode("utf-8", "replace")
                return subprocess.CompletedProcess(
                    cmd, proc.returncode or 1, out_txt, err_txt
                )
            st = _drain_stream(proc.stdout, raw, 0.25)
            txt = raw.decode("utf-8", "replace")
            if "Connected to guest" in txt:
                break
            if "Error:" in txt or "denied" in txt.lower():
                return subprocess.CompletedProcess(cmd, 1, txt, "")
            if st is None:
                return subprocess.CompletedProcess(cmd, 1, txt, "")
        else:
            txt = raw.decode("utf-8", "replace")
            return subprocess.CompletedProcess(
                cmd, 1, txt, f"dsx console banner timeout for {vm_name}"
            )

        # Wait for dev shell prompt ('# ') before sending framed command,
        # because `dsx ctrl` can come online slightly before getty spawns.
        raw.clear()
        p_dead = time.monotonic() + min(15.0, timeout)
        next_nl = 0.0
        while time.monotonic() < p_dead:
            now = time.monotonic()
            if now >= next_nl:
                proc.stdin.write(b"\n")
                proc.stdin.flush()
                next_nl = now + 0.8
            _drain_stream(proc.stdout, raw, 0.25)
            txt = raw.decode("utf-8", "replace").replace("\r", "")
            # Strip ANSI cursor position queries like \x1b[6n before matching.
            txt_clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", txt)
            if re.search(r"(^|\n)[^\n]*# $", txt_clean):
                break

        # Let busybox ash's ask_terminal (\x1b[6n) timeout settle so it never
        # consumes the leading bytes of the framed command under TCG load.
        time.sleep(0.35)
        while _drain_stream(proc.stdout, raw, 0.05):
            pass

        raw.clear()
        framed_bytes = framed.encode("utf-8")
        for off in range(0, len(framed_bytes), 32):
            proc.stdin.write(framed_bytes[off : off + 32])
            proc.stdin.flush()
            time.sleep(0.03)

        dead = time.monotonic() + timeout
        while time.monotonic() < dead:
            txt = raw.decode("utf-8", "replace")
            if end_re.search(txt):
                break
            st = _drain_stream(proc.stdout, raw, 0.25)
            if st is None:
                break
        try:
            proc.stdin.write(b"\x1d")
            proc.stdin.flush()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=3)

        full = raw.decode("utf-8", "replace")
        rc, body = _extract_framed_output(full, b_tok, e_tok)
        if rc is None:
            return subprocess.CompletedProcess(
                cmd, 124, body, f"console timeout waiting for tag {tag}"
            )
        return subprocess.CompletedProcess(cmd, rc, body, "")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass


def run_child_console_pexpect(child, prompt, vm_name, remote_cmd, timeout=90):
    """Run `remote_cmd` inside a dev-mode child over an active pexpect SSH."""
    _, b_tok, e_tok, framed = _build_framed_cmd(remote_cmd)
    end_re = rf"{re.escape(e_tok)}(\d+)__"
    child.sendline(f"dsx console {shlex.quote(vm_name)}")
    idx = child.expect(
        [r"Connected to guest", r"Error:", prompt], timeout=min(15, timeout)
    )
    if idx != 0:
        if idx == 1:
            child.expect(prompt, timeout=10)
        return 1, child.before or ""
    time.sleep(0.25)
    p_dead = time.monotonic() + min(15.0, timeout)
    while time.monotonic() < p_dead:
        child.send("\n")
        if child.expect(
            [r"(?:^|\r|\n)[^#\r\n]{0,32}# ", pexpect.TIMEOUT],
            timeout=1.2,
        ) == 0:
            break
    for off in range(0, len(framed), 64):
        child.send(framed[off : off + 64])
        time.sleep(0.02)
    eidx = child.expect([end_re, pexpect.TIMEOUT], timeout=timeout)
    if eidx != 0:
        child.send("\x1d")
        child.expect(prompt, timeout=10)
        return 124, child.before or ""
    raw_before = child.before or ""
    rc_match = child.match.group(1) if child.match else "1"
    child.send("\x1d")
    child.expect(prompt, timeout=10)
    b_idx = raw_before.replace("\r", "").rfind(b_tok)
    clean = raw_before.replace("\r", "")
    if b_idx >= 0:
        body = clean[b_idx + len(b_tok) :]
        if body.startswith("\n"):
            body = body[1:]
    else:
        body = clean
    return int(rc_match), body


def nested_console_shell_cmd(child_name, remote_cmd, timeout_sec=15):
    """Build a POSIX sh snippet invoking `dsx console` on a grandchild VM."""
    tag, b_tok, e_tok, framed = _build_framed_cmd(remote_cmd)
    q_name = shlex.quote(child_name)
    framed_b64 = base64.b64encode(framed.encode("utf-8")).decode("ascii")
    return (
        f"_d=/tmp/dxc.{tag}; rm -rf \"$_d\"; mkdir -p \"$_d\"; "
        f"mkfifo \"$_d/in\" \"$_d/out\"; "
        f"dsx console {q_name} <\"$_d/in\" >\"$_d/out\" 2>/dev/null & "
        f"_cp=$!; exec 3>\"$_d/in\"; "
        f"awk -v bt='{b_tok}' -v et='{e_tok}' '"
        f"index($0,bt){{f=1;next}} "
        f"index($0,et){{p=index($0,et)+length(et); "
        f"s=substr($0,p); sub(/[^0-9].*/,\"\",s); "
        f"print \"RC=\"s > \"$_d/rc\"; exit 0}} "
        f"f{{print}}' <\"$_d/out\" >\"$_d/body\" & _ap=$!; "
        f"sleep 1; printf '\\n' >&3; sleep 0.5; "
        f"printf '%s' '{framed_b64}' | base64 -d >&3; "
        f"_t=0; while kill -0 $_ap 2>/dev/null && [ $_t -lt {timeout_sec * 5} ]; "
        f"do sleep 0.2; _t=$((_t+1)); done; "
        f"printf '\\035' >&3; exec 3>&-; "
        f"wait $_ap 2>/dev/null; kill $_cp 2>/dev/null; wait $_cp 2>/dev/null; "
        f"cat \"$_d/body\" 2>/dev/null; "
        f"_rc=$(sed -n 's/^RC=//p' \"$_d/rc\" 2>/dev/null); "
        f"rm -rf \"$_d\"; exit \"${{_rc:-124}}\""
    )
