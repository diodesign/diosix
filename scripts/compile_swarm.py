#!/usr/bin/env python3
# Declarative Swarm Appliance Compiler: compiles `swarms/<name>/` into a
# cryptographically signed hybrid GPT image (`<name>-riscv64.img`) + runner.
#
# Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
# SPDX-License-Identifier: MIT

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib

sys.dont_write_bytecode = True

LIB_DIR = Path(__file__).resolve().parent / "lib"
sys.path.insert(0, str(LIB_DIR))
import swarm_image  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_TOP_FILES = (
    "charter.toml",
    "swarm.toml",
    "RULES.md",
    "INSTRUCTIONS.md",
)
ALLOWED_SUBDIRS = ("prompts", "skills", "startup")
# Dropbear (boot/dropbear-localoptions.h) only authenticates CNSA P-384/P-521.
CNSA_SSH_KEY_TYPES = (
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)


def ensure_host_ctl(ctl_path):
    if ctl_path.is_file() and os.access(ctl_path, os.X_OK):
        return
    build_sh = REPO_ROOT / "scripts" / "build.sh"
    res = subprocess.run([str(build_sh), "host-ctl"], cwd=str(REPO_ROOT))
    if res.returncode != 0 or not ctl_path.is_file():
        raise RuntimeError(f"Failed to build host diosix-ctl at {ctl_path}")


def validate_sh_scripts(swarm_dir):
    startup_dir = swarm_dir / "startup"
    if not startup_dir.exists():
        return
    for root, _, files in os.walk(startup_dir, followlinks=False):
        for fn in files:
            p = Path(root) / fn
            if p.is_symlink():
                raise RuntimeError(f"Symlink forbidden in startup tree: {p}")
            if fn.endswith(".sh"):
                res = subprocess.run(
                    ["sh", "-n", str(p)],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    msg = res.stderr.strip() or f"syntax error in {p}"
                    raise RuntimeError(msg)


def copy_clean_bundle_tree(swarm_dir, dst_bundle_dir):
    dst_bundle_dir.mkdir(parents=True, exist_ok=True)
    for fn in ALLOWED_TOP_FILES:
        src = swarm_dir / fn
        if src.is_symlink():
            raise RuntimeError(f"Symlink forbidden in bundle: {src}")
        if src.is_file():
            shutil.copy2(src, dst_bundle_dir / fn)

    for sub in ALLOWED_SUBDIRS:
        sroot = swarm_dir / sub
        if not sroot.exists():
            continue
        if sroot.is_symlink():
            raise RuntimeError(f"Symlink forbidden in bundle: {sroot}")
        for cur_root, dirs, files in os.walk(sroot, followlinks=False):
            cur_p = Path(cur_root)
            rel_dir = cur_p.relative_to(swarm_dir)
            for d in list(dirs):
                dp = cur_p / d
                if d.startswith(".") or dp.is_symlink():
                    raise RuntimeError(
                        f"Hidden or symlink dir forbidden: {dp}"
                    )
            (dst_bundle_dir / rel_dir).mkdir(parents=True, exist_ok=True)
            for fn in files:
                fp = cur_p / fn
                if fn.startswith(".") or fp.is_symlink():
                    raise RuntimeError(
                        f"Hidden or symlink file forbidden: {fp}"
                    )
                shutil.copy2(fp, dst_bundle_dir / rel_dir / fn)


def _ensure_private_dir(path):
    """Create and validate a non-symlink 0o700 directory for private keys."""
    raw_path = Path(os.path.abspath(str(path)))
    if raw_path.is_symlink():
        raise RuntimeError(f"Refusing symlink key directory: {raw_path}")
    if not raw_path.exists():
        old_umask = os.umask(0o077)
        try:
            raw_path.mkdir(mode=0o700, parents=True, exist_ok=True)
        finally:
            os.umask(old_umask)
    st = os.lstat(str(raw_path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(
            f"Key directory is not a regular directory: {raw_path}"
        )
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(raw_path), flags)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise RuntimeError(
                f"Key directory is not a regular directory: {raw_path}"
            )
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    return raw_path


def _fchmod_nofollow(path, mode):
    """Apply permissions via O_NOFOLLOW + fchmod so symlinks are never followed."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing non-regular key file: {path}")
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def collect_ssh_pubkeys(swarm_dir, extra_files, gen_key_path, passphrase=""):
    lines = []
    sources = []
    default_pub = swarm_dir / "keys" / "root_authorized_keys"
    if default_pub.is_file():
        sources.append(default_pub)
    for ef in extra_files:
        p = Path(ef)
        if not p.is_file():
            raise RuntimeError(f"SSH public key file not found: {p}")
        sources.append(p)

    if gen_key_path is not None:
        _ensure_private_dir(gen_key_path.parent)
        pub_out = Path(f"{gen_key_path}.pub")
        if gen_key_path.is_symlink() or pub_out.is_symlink():
            raise RuntimeError(f"Refusing symlink SSH key path: {gen_key_path}")
        if gen_key_path.exists() and not pub_out.exists():
            raise RuntimeError(
                f"Refusing to overwrite existing private SSH key without "
                f".pub companion: {gen_key_path}"
            )
        if not gen_key_path.is_file():
            if pub_out.exists():
                pub_out.unlink()
            if not passphrase:
                print(
                    "! Warning (DSX-122): generating passphrase-less operator "
                    "SSH key (set DIOSIX_SSH_KEY_PASSPHRASE to encrypt).",
                    file=sys.stderr,
                )
            old_umask = os.umask(0o077)
            try:
                swarm_image.run_cmd(
                    [
                        "ssh-keygen",
                        "-q",
                        "-t",
                        "ecdsa",
                        "-b",
                        "384",
                        "-N",
                        passphrase,
                        "-f",
                        str(gen_key_path),
                    ]
                )
            finally:
                os.umask(old_umask)
        _fchmod_nofollow(gen_key_path, 0o600)
        sources.append(pub_out)

    for src in sources:
        raw = src.read_text(encoding="utf-8")
        if "PRIVATE KEY" in raw:
            raise RuntimeError(
                f"Refusing to embed private key from {src} into image."
            )
        for raw_l in raw.splitlines():
            line = raw_l.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                raise RuntimeError(
                    f"Invalid SSH public key line in {src}: {line[:32]}"
                )
            if parts[0] not in CNSA_SSH_KEY_TYPES:
                raise RuntimeError(
                    f"Unsupported SSH key type '{parts[0]}' in {src}: "
                    "Dropbear only accepts CNSA ECDSA P-384/P-521 keys "
                    "(ecdsa-sha2-nistp384 / ecdsa-sha2-nistp521). Generate "
                    "one with: ssh-keygen -t ecdsa -b 384"
                )
            lines.append(line)
    return lines


def ensure_signing_key(ctl_bin, swarm_name, key_dir, signing_key_arg):
    if signing_key_arg:
        priv = Path(signing_key_arg)
        if priv.is_symlink() or not priv.is_file():
            raise RuntimeError(f"Signing private key not found: {priv}")
        return priv, False
    _ensure_private_dir(key_dir)
    priv = key_dir / f"{swarm_name}-principal.key"
    pub = key_dir / f"{swarm_name}-principal.pub"
    if priv.is_symlink() or pub.is_symlink():
        raise RuntimeError(f"Refusing symlink Principal key path: {priv}")
    if priv.exists() and not pub.exists():
        raise RuntimeError(
            f"Refusing to overwrite existing Principal private key without "
            f".pub companion: {priv}"
        )
    if not priv.is_file():
        old_umask = os.umask(0o077)
        try:
            swarm_image.run_cmd(
                [
                    str(ctl_bin),
                    "charter",
                    "keygen",
                    "--priv",
                    str(priv),
                    "--pub",
                    str(pub),
                    "--json",
                ]
            )
        finally:
            os.umask(old_umask)
    _fchmod_nofollow(priv, 0o600)
    return priv, True


def parse_expose_ports(raw_val):
    raw = str(raw_val or "").strip()
    if not raw:
        return []
    # DSX-107: match swarm/appliance/parser.zig:isBlockedExposePort().
    reserved = {1234, 2222, 6379, 8080, 8081, 8099, 8484, 8485, 8486}
    ports = []
    for part in raw.split(","):
        tok = part.strip()
        if not tok or not tok.isdigit():
            raise RuntimeError(f"Invalid [swarm].expose_ports token: '{tok}'")
        port = int(tok)
        if port < 1024 or port > 65535 or port in reserved:
            raise RuntimeError(
                f"Disallowed [swarm].expose_ports value: {port}"
            )
        if port not in ports:
            ports.append(port)
    return ports


def unquote_cred_val(val):
    v = val.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        return v[1:-1]
    return v


def normalize_llm_secret_text(raw_text):
    """Normalize .diosixrc / .env / TOML secrets to canonical llm.secret."""
    prov = ""
    api_key = ""
    endpoint = ""
    model = ""
    thinking = ""
    saw_kv = False
    single_raw = ""
    for raw_ln in raw_text.splitlines():
        ln = raw_ln.strip()
        if not ln or ln[0] in ("#", "["):
            continue
        if ln.startswith("export "):
            ln = ln[len("export "):].strip()
        if "=" not in ln:
            if not saw_kv and not single_raw:
                single_raw = ln
            continue
        saw_kv = True
        k, v = ln.split("=", 1)
        k, v = k.strip(), unquote_cred_val(v)
        if not v:
            continue
        if k in ("provider", "PROVIDER", "DIOSIX_LLM_PROVIDER"):
            prov = v
        elif k in ("OPENROUTER_API_KEY", "openrouter_api_key"):
            api_key = v
            prov = prov or "openrouter"
        elif k in ("OPENCODE_API_KEY", "opencode_api_key"):
            api_key = v
            prov = prov or "opencode"
        elif k in (
            "api_key", "API_KEY", "DIOSIX_API_KEY", "DIOSIX_LLM_API_KEY",
            "diosix_llm_api_key", "LOCAL_LLM_API_KEY", "local_llm_api_key",
        ):
            api_key = v
        elif k in (
            "endpoint", "ENDPOINT", "base_url", "BASE_URL",
            "DIOSIX_LLM_BASE_URL", "OPENCODE_BASE_URL",
        ):
            endpoint = v
        elif k in ("model", "MODEL", "DIOSIX_LLM_MODEL"):
            model = v
        elif k in ("default_thinking", "thinking", "THINKING",
                   "DIOSIX_LLM_THINKING"):
            thinking = v
    if not saw_kv and single_raw:
        api_key = single_raw
    if not prov:
        if api_key:
            prov = "openrouter"
        elif endpoint:
            prov = "local"
    if not (prov or api_key or endpoint):
        raise RuntimeError("No recognizable LLM credentials found")
    rows = []
    for k, v in (
        ("provider", prov),
        ("api_key", api_key),
        ("endpoint", endpoint),
        ("model", model),
        ("default_thinking", thinking),
    ):
        if v:
            esc = v.replace("\\", "\\\\").replace('"', '\\"')
            rows.append(f'{k} = "{esc}"')
    return "\n".join(rows) + "\n"


def run_compiler(args):
    swarm_dir = Path(args.swarm_dir).resolve()
    if not swarm_dir.is_dir():
        raise RuntimeError(f"Swarm directory not found: {swarm_dir}")
    swarm_toml_p = swarm_dir / "swarm.toml"
    charter_toml_p = swarm_dir / "charter.toml"
    if not swarm_toml_p.is_file() or not charter_toml_p.is_file():
        raise RuntimeError(
            f"Both swarm.toml and charter.toml required in {swarm_dir}"
        )

    sw_data = tomllib.loads(swarm_toml_p.read_text(encoding="utf-8"))
    tomllib.loads(charter_toml_p.read_text(encoding="utf-8"))
    sw_sec = sw_data.get("swarm", {})
    swarm_name = str(sw_sec.get("name", "")).strip()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", swarm_name):
        raise RuntimeError(
            f"Invalid [swarm].name '{swarm_name}' (lowercase a-z, 0-9, -)."
        )
    hostname = str(sw_sec.get("hostname") or swarm_name).strip()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}", hostname):
        raise RuntimeError(
            f"Invalid [swarm].hostname '{hostname}' (DSX-103)."
        )
    expose_ports = parse_expose_ports(sw_sec.get("expose_ports", ""))

    hv_bin = (REPO_ROOT / args.hypervisor).resolve()
    node_elf = (REPO_ROOT / args.node_elf).resolve()
    ctl_bin = (REPO_ROOT / args.ctl).resolve()
    if not hv_bin.is_file():
        raise RuntimeError(f"Missing hypervisor binary: {hv_bin}")
    if not node_elf.is_file():
        raise RuntimeError(f"Missing diosix-node.elf: {node_elf}")

    # DSX-040: Never call .resolve() before symlink refusal on --out, its
    # parent dir, --key-dir, or <out_dir>/keys; inspect the literal path first.
    out_img = (
        Path(os.path.abspath(args.out))
        if args.out
        else Path(
            os.path.abspath(
                str(REPO_ROOT / "zig-out" / f"{swarm_name}-riscv64.img")
            )
        )
    )
    if out_img.is_symlink():
        raise RuntimeError(f"Refusing symlink output image path: {out_img}")
    out_dir = out_img.parent
    if out_dir.is_symlink():
        raise RuntimeError(f"Refusing symlink output directory: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    # DSX-040: Store private Principal & operator SSH keys in a dedicated
    # 0o700 key directory separate from the distributable image directory.
    key_dir = (
        Path(os.path.abspath(args.key_dir))
        if args.key_dir
        else Path(os.path.abspath(str(out_dir / "keys")))
    )
    _ensure_private_dir(key_dir)

    objcopy_bin = swarm_image.check_host_tools()
    validate_sh_scripts(swarm_dir)
    ensure_host_ctl(ctl_bin)

    priv_key, generated_sig = ensure_signing_key(
        ctl_bin, swarm_name, key_dir, args.signing_key
    )
    op_key = key_dir / f"{swarm_name}-operator-key"
    gen_ssh = op_key if args.generate_ssh_key else None
    ssh_passphrase = os.environ.get("DIOSIX_SSH_KEY_PASSPHRASE", "")
    pubkeys = collect_ssh_pubkeys(
        swarm_dir, args.ssh_pubkey, gen_ssh, passphrase=ssh_passphrase
    )

    with tempfile.TemporaryDirectory(
        prefix="diosix-swarm-", dir=str(out_dir)
    ) as td:
        tmp_dir = Path(td)
        staging = tmp_dir / "staging"
        bundle_dst = staging / "charter" / "bundle"
        for sub in ("images", "manifests", "keys", "disks", "state"):
            (staging / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(staging / "keys", 0o700)

        copy_clean_bundle_tree(swarm_dir, bundle_dst)
        swarm_image.run_cmd(
            [
                str(ctl_bin),
                "charter",
                "sign",
                "--bundle",
                str(bundle_dst),
                "--key",
                str(priv_key),
                "--json",
            ]
        )
        swarm_image.run_cmd(
            [
                str(ctl_bin),
                "swarm",
                "validate-appliance",
                "--bundle",
                str(bundle_dst),
                "--require-signed",
                "--json",
            ]
        )

        (staging / "state" / "edition").write_text("swarm\n", encoding="utf-8")
        (staging / "state" / "hostname").write_text(
            f"{hostname}\n", encoding="utf-8"
        )
        # DSX-038: pin the Principal ML-DSA-87 public key for first-boot
        # bootstrap verification before M-mode sealing.
        signed_toml = (bundle_dst / "charter.toml").read_text(encoding="utf-8")
        pk_match = re.search(
            r'^\s*principal_pubkey\s*=\s*"([0-9a-f]{5184})"\s*$',
            signed_toml,
            re.MULTILINE,
        )
        if not pk_match:
            raise RuntimeError(
                "Signed charter.toml missing canonical 5184-hex "
                "principal_pubkey"
            )
        ppub_dst = staging / "state" / "principal.pub"
        ppub_dst.write_text(pk_match.group(1) + "\n", encoding="utf-8")
        os.chmod(ppub_dst, 0o644)

        if pubkeys:
            pk_path = staging / "keys" / "authorized_passkeys"
            pk_path.write_text("\n".join(pubkeys) + "\n", encoding="utf-8")
            os.chmod(pk_path, 0o600)

        if args.embed_llm_key:
            llm_src = Path(args.embed_llm_key)
            if not llm_src.is_file():
                raise RuntimeError(f"LLM credential file not found: {llm_src}")
            norm_sec = normalize_llm_secret_text(
                llm_src.read_text(encoding="utf-8")
            )
            llm_dst = staging / "keys" / "llm.secret"
            llm_dst.write_text(norm_sec, encoding="utf-8")
            os.chmod(llm_dst, 0o600)
            print(
                "! Warning (DSX-040): Embedded plaintext LLM credentials at "
                "keys/llm.secret. Image will be mode 0600 — DO NOT distribute "
                "or share credentialed images!",
                file=sys.stderr,
            )

        swarm_image.stage_images_and_apks(REPO_ROOT, staging, node_elf)
        esp_mb = 240
        req_data_mb = max(384, args.size_mb - esp_mb - 16)
        esp_img = swarm_image.build_esp_image(
            tmp_dir, objcopy_bin, hv_bin, swarm_name, esp_mb=esp_mb
        )
        data_img, data_mb = swarm_image.build_data_image(
            tmp_dir, staging, req_data_mb
        )
        total_mb = swarm_image.assemble_gpt_image(
            esp_img,
            data_img,
            out_img,
            esp_mb,
            data_mb,
            sensitive=bool(args.embed_llm_key),
        )

    run_sh = out_dir / f"run-{swarm_name}.sh"
    if run_sh.is_symlink():
        raise RuntimeError(f"Refusing symlink runner script path: {run_sh}")
    runner_key = op_key if op_key.is_file() else (key_dir / ".diosix-ssh")
    swarm_image.write_run_script(
        run_sh,
        swarm_name,
        out_img,
        hv_bin,
        runner_key,
        len(pubkeys) > 0,
        expose_ports=expose_ports,
    )

    print(f"✓ Swarm Appliance '{swarm_name}' compiled ({total_mb} MB GPT)!")
    print(f"    -> Image       : {out_img}")
    print(f"    -> QEMU runner : {run_sh}")
    if generated_sig:
        print(f"    -> Principal   : {priv_key} (keep off image)")
    if gen_ssh:
        print(f"    -> SSH key     : {gen_ssh}")


def main():
    ap = argparse.ArgumentParser(
        description="Compile a declarative swarm directory into a GPT image."
    )
    ap.add_argument("swarm_dir", help="Path to swarms/<name>/")
    ap.add_argument("--out", default="", help="Output .img file path")
    ap.add_argument("--size-mb", type=int, default=640, help="Min image MiB")
    ap.add_argument(
        "--ssh-pubkey",
        action="append",
        default=[],
        help="Authorized SSH/passkey public key file (repeatable)",
    )
    ap.add_argument(
        "--generate-ssh-key",
        action="store_true",
        help="Generate operator SSH keypair inside private --key-dir (0700)",
    )
    ap.add_argument(
        "--key-dir",
        default="",
        help="Private 0700 directory for generated Principal & SSH keys "
        "(default: <out_dir>/keys)",
    )
    ap.add_argument("--signing-key", default="", help="ML-DSA-87 seed file")
    ap.add_argument("--embed-llm-key", default="", help="Opt-in .diosixrc")
    ap.add_argument(
        "--hypervisor",
        default="zig-out/guest-riscv64/bin/vmdiosix",
        help="Path to vmdiosix binary",
    )
    ap.add_argument(
        "--node-elf",
        default="zig-out/guest-riscv64/bin/diosix-node.elf",
        help="Path to diosix-node.elf",
    )
    ap.add_argument(
        "--ctl",
        default="zig-out/bin/diosix-ctl",
        help="Path to host diosix-ctl binary",
    )
    args = ap.parse_args()
    try:
        run_compiler(args)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
