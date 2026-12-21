#!/usr/bin/env python3
"""Offline hypervisor microbenchmark harness (no LLM calls required).

Measures Root VM boot traps, 35+ MB ELF spawn & MAP_CHILD_MEM latency,
Stage-2 page-table RAM overhead, L2 virtual switch throughput, multi-VM
scheduler contention/quota telemetry, and physical page reclamation.

Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
SPDX-License-Identifier: MIT
"""

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from lib.swarm_harness import prepare_host_disk  # noqa: E402
from test_cto_demos import HostVm, NODE_ELF, STORAGE  # noqa: E402


def parse_last_json(text):
    for line in reversed(text.splitlines()):
        s = line.strip()
        if s.startswith("{"):
            return json.loads(s)
    raise ValueError(f"No JSON object found in output: {text!r}")


def ssh_json(vm, cmd, timeout=30):
    r = vm.ssh(cmd, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError(f"{cmd} failed rc={r.returncode}: {r.stderr}")
    return parse_last_json(r.stdout)


def timed_spawn(vm, name, ram="256M", vcpus=2, pcpu=40):
    cmd = (
        f"dsx run {NODE_ELF} --name {name} --ram {ram} "
        f"--vcpus {vcpus} --pcpu {pcpu} --no-stake"
    )
    t0 = time.monotonic()
    r = vm.ssh(cmd, timeout=180)
    run_ms = (time.monotonic() - t0) * 1000.0
    if r.returncode != 0:
        raise RuntimeError(
            f"dsx run {name} failed rc={r.returncode}: {r.stdout} {r.stderr}"
        )
    vm.wait_child_ctrl(name, timeout=120)
    boot_ms = (time.monotonic() - t0) * 1000.0
    return {"run_ms": round(run_ms, 1), "boot_to_ctrl_ms": round(boot_ms, 1)}


def ensure_pkg_proxy(vm, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = vm.ssh("wget -q -O /dev/null http://127.0.0.1:8080/healthz")
        if r.returncode == 0:
            return
        vm.ssh("dsx pkg serve --daemon >/dev/null 2>&1 || true")
        time.sleep(0.5)
    raise RuntimeError("Root VM :8080 pkg proxy did not respond on /healthz")


def measure_l2_throughput(vm, child_name, trials=3):
    ensure_pkg_proxy(vm)
    r_sz = vm.ssh(f"wc -c < {NODE_ELF}")
    if r_sz.returncode != 0:
        raise RuntimeError(f"wc -c failed: {r_sz.stderr}")
    elf_bytes = int(r_sz.stdout.strip())
    speeds = []
    dl_cmd = (
        "read -r t0 _ < /proc/uptime && "
        "n=$(wget -q -O - http://10.0.3.1:8080/v1/images/diosix-node.elf"
        " | wc -c) && "
        "read -r t1 _ < /proc/uptime && "
        'printf "%s %s %s\\n" "$n" "$t0" "$t1"'
    )
    for _ in range(trials):
        t_host0 = time.monotonic()
        r = vm.run_child("L2 throughput probe", child_name, dl_cmd, timeout=90)
        host_elapsed = time.monotonic() - t_host0
        if r.returncode != 0:
            raise RuntimeError(f"L2 HTTP fetch failed: {r.stderr}")
        line = r.stdout.strip().splitlines()[-1]
        parts = line.split()
        got_bytes = int(parts[0])
        assert got_bytes == elf_bytes, (
            f"byte mismatch: got {got_bytes}, want {elf_bytes}"
        )
        dt = float(parts[2]) - float(parts[1])
        eff_dt = dt if dt >= 0.05 else host_elapsed
        mb_s = (elf_bytes / (1024.0 * 1024.0)) / max(eff_dt, 0.001)
        speeds.append(round(mb_s, 2))
    return {
        "payload_bytes": elf_bytes,
        "trials_mb_s": speeds,
        "median_mb_s": round(statistics.median(speeds), 2),
    }


def run_contention_probe(vm, child_a, child_b):
    spin = "awk 'BEGIN{s=0; for(i=0;i<500000;i++) s+=i; print s}'"
    pair = f"({spin} >/dev/null 2>&1) & ({spin} >/dev/null 2>&1); wait"
    errs = []

    def _run_in(name):
        res = vm.run_child(f"contention {name}", name, pair, timeout=90)
        if res.returncode != 0:
            errs.append((name, res.returncode, res.stderr))

    t0 = time.monotonic()
    ta = threading.Thread(target=_run_in, args=(child_a,))
    tb = threading.Thread(target=_run_in, args=(child_b,))
    ta.start()
    tb.start()
    r = vm.ssh(pair, timeout=90)
    ta.join()
    tb.join()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if r.returncode != 0 or errs:
        raise RuntimeError(
            f"contention probe failed: root_rc={r.returncode} errs={errs}"
        )
    return {
        "elapsed_ms": round(elapsed_ms, 1),
        "root": ssh_json(vm, "dsx info --json"),
        "child_a": ssh_json(vm, f"dsx info {child_a} --json"),
        "child_b": ssh_json(vm, f"dsx info {child_b} --json"),
    }


def run_benchmark(mem="2G", smp="4"):
    disk = prepare_host_disk(97, str(STORAGE))
    vm = HostVm("bench", [], mem=mem, smp=smp, disk_tuple=disk)
    try:
        t_boot0 = time.monotonic()
        deadline = t_boot0 + 120.0
        while time.monotonic() < deadline:
            if vm.proc.poll() is not None:
                err_s = vm.qemu_err.read_text(errors="replace")
                raise RuntimeError(
                    f"QEMU exited early rc={vm.proc.returncode}:\n{err_s}"
                )
            if vm.ssh("true", timeout=10).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise TimeoutError("Timed out waiting for Root VM SSH")
        root_boot_ms = round((time.monotonic() - t_boot0) * 1000.0, 1)

        host_init = ssh_json(vm, "dsx info --host --json")
        root_init = ssh_json(vm, "dsx info --json")

        spawn_a = timed_spawn(vm, "bench-a", ram="256M", vcpus=2, pcpu=40)
        spawn_b = timed_spawn(vm, "bench-b", ram="256M", vcpus=2, pcpu=40)

        host_loaded = ssh_json(vm, "dsx info --host --json")
        root_loaded = ssh_json(vm, "dsx info --json")
        child_a_info = ssh_json(vm, "dsx info bench-a --json")
        child_b_info = ssh_json(vm, "dsx info bench-b --json")

        free_drop_kb = (
            host_init["free_ram_kb"] - host_loaded["free_ram_kb"]
        )
        l2 = measure_l2_throughput(vm, "bench-a", trials=3)
        contention = run_contention_probe(vm, "bench-a", "bench-b")

        assert vm.ssh("dsx kill bench-a && dsx kill bench-b").returncode == 0
        time.sleep(1.0)
        host_after = ssh_json(vm, "dsx info --host --json")
        reclaim_diff_kb = (
            host_init["free_ram_kb"] - host_after["free_ram_kb"]
        )
        vm.poweroff()

        return {
            "root_boot_ms": root_boot_ms,
            "host_initial": host_init,
            "root_initial": root_init,
            "spawn_bench_a": spawn_a,
            "spawn_bench_b": spawn_b,
            "host_loaded": host_loaded,
            "root_loaded": root_loaded,
            "child_a_loaded": child_a_info,
            "child_b_loaded": child_b_info,
            "host_free_ram_drop_kb": free_drop_kb,
            "l2_throughput": l2,
            "contention": contention,
            "host_after_kill": host_after,
            "net_unreclaimed_kb": reclaim_diff_kb,
        }
    finally:
        vm.close()


def print_summary(res):
    ri = res["root_initial"]
    rl = res["root_loaded"]
    sa = res["spawn_bench_a"]
    sb = res["spawn_bench_b"]
    ca = res["child_a_loaded"]
    cb = res["child_b_loaded"]
    l2 = res["l2_throughput"]
    cr = res["contention"]["root"]
    cca = res["contention"]["child_a"]
    print("\n=== DIOSIX HYPERVISOR BENCHMARK SCORECARD ===")
    print(f"Root boot-to-SSH       : {res['root_boot_ms']} ms")
    print(
        f"Root Stage-2 faults    : boot={ri['stage2_faults']} "
        f"post-spawn={rl['stage2_faults']} (mmio={ri['mmio_traps']})"
    )
    print(
        f"Spawn bench-a (35M ELF): run={sa['run_ms']} ms, "
        f"ctrl={sa['boot_to_ctrl_ms']} ms"
    )
    print(
        f"Spawn bench-b (35M ELF): run={sb['run_ms']} ms, "
        f"ctrl={sb['boot_to_ctrl_ms']} ms"
    )
    print(
        f"Child Stage-2 faults   : bench-a={ca['stage2_faults']} "
        f"bench-b={cb['stage2_faults']}"
    )
    print(
        f"Host free RAM drop     : {res['host_free_ram_drop_kb']} KB "
        f"(unreclaimed after kill: {res['net_unreclaimed_kb']} KB)"
    )
    print(
        f"L2 switch throughput   : median={l2['median_mb_s']} MB/s "
        f"(trials={l2['trials_mb_s']})"
    )
    print(
        f"Contention telemetry   : root wait={cr['runqueue_wait_khz_ticks']} "
        f"child-a wait={cca['runqueue_wait_khz_ticks']} "
        f"throttled={cca['throttled_windows']}"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", help="Write JSON results to file")
    parser.add_argument("--mem", default="2G", help="QEMU RAM size")
    parser.add_argument("--smp", default="4", help="QEMU vCPU count")
    args = parser.parse_args()

    res = run_benchmark(mem=args.mem, smp=args.smp)
    print_summary(res)
    if args.json_out:
        out_p = pathlib.Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
        print(f"Saved JSON results to {out_p}")


if __name__ == "__main__":
    main()
