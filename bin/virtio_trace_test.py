#!/usr/bin/env python3
"""
Virtio subsystem verification.

Tests:
  1. Prerequisites (root, bpftrace, virtio bus)
  2. virtio devices enumerated under sysfs
  3. virtio drivers registered under sysfs
  4. Core virtio symbols available
  5. Virtqueue API symbols available
  6. Transport symbols available
  7. kprobe on register_virtio_device compiles
  8. kprobe on virtqueue_kick compiles
  9. kprobe on virtqueue_get_buf compiles
 10. Virtio-related modules or drivers visible

Each step is marked PASS or FAIL.
"""

import glob
import os
import subprocess
import sys
import tempfile

PASS = "\033[32mPASS\033[0m"
FAIL = "\033[31mFAIL\033[0m"
results = []


def record(name, ok, detail=""):
    results.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))


def check_root():
    return os.geteuid() == 0


def bpftrace_available():
    try:
        return subprocess.run(["bpftrace", "--version"], capture_output=True, timeout=5).returncode == 0
    except FileNotFoundError:
        return False


def run_bpftrace(script, timeout=10):
    with tempfile.NamedTemporaryFile("w", suffix=".bt", delete=False) as handle:
        handle.write(script)
        filename = handle.name
    try:
        result = subprocess.run(["bpftrace", filename], capture_output=True, text=True, timeout=timeout)
        return result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        return ""
    finally:
        os.unlink(filename)


def symbol_exists(symbol):
    try:
        result = subprocess.run(["grep", "-wc", symbol, "/proc/kallsyms"], capture_output=True, text=True, timeout=5)
        return result.returncode == 0 and int(result.stdout.strip()) > 0
    except Exception:
        return False


def sysfs_read(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError:
        return None


def kprobe_compiles(symbol, timeout=6):
    script = f"""kprobe:{symbol} {{ @hits++; }}
interval:s:{timeout - 1} {{ printf(\"DONE\\n\"); exit(); }}"""
    output = run_bpftrace(script, timeout=timeout + 2)
    return "DONE" in output and "ERROR" not in output.upper(), output[:120]


def step1():
    print("\n-- Step 1: Prerequisites --------------------------------------")
    record("running as root", check_root())
    record("bpftrace available", bpftrace_available())
    record("virtio bus present", os.path.isdir("/sys/bus/virtio"), "/sys/bus/virtio")


def step2():
    print("\n-- Step 2: virtio device enumeration ---------------------------")
    devices = sorted(glob.glob("/sys/bus/virtio/devices/*"))
    record(
        "virtio devices present",
        len(devices) > 0,
        ", ".join(os.path.basename(path) for path in devices[:4]) if devices else "no virtio devices found",
    )
    for device in devices[:2]:
        name = os.path.basename(device)
        for attr in ["device", "vendor", "modalias", "status"]:
            value = sysfs_read(f"{device}/{attr}")
            if value:
                record(f"  {name}/{attr}", True, value)


def step3():
    print("\n-- Step 3: virtio driver registration --------------------------")
    drivers = sorted(glob.glob("/sys/bus/virtio/drivers/*"))
    driver_names = [os.path.basename(path) for path in drivers if os.path.basename(path) != "bind" and os.path.basename(path) != "unbind"]
    record("virtio drivers present", len(driver_names) > 0, ", ".join(driver_names[:8]) if driver_names else "no virtio drivers found")


def step4():
    print("\n-- Step 4: core virtio symbols --------------------------------")
    for symbol in ["register_virtio_device", "unregister_virtio_device", "virtio_reset_device"]:
        record(f"symbol {symbol}", symbol_exists(symbol))


def step5():
    print("\n-- Step 5: virtqueue API symbols -------------------------------")
    for symbol in ["virtqueue_add_inbuf", "virtqueue_add_outbuf", "virtqueue_kick", "virtqueue_get_buf"]:
        record(f"symbol {symbol}", symbol_exists(symbol))


def step6():
    print("\n-- Step 6: transport symbols ----------------------------------")
    for symbol in ["virtio_pci_probe", "virtio_mmio_probe"]:
        ok = symbol_exists(symbol)
        record(f"symbol {symbol}", ok, "transport may be built differently on this host" if not ok else "")


def step7():
    print("\n-- Step 7: kprobe register_virtio_device -----------------------")
    if not bpftrace_available():
        record("register_virtio_device kprobe", False, "bpftrace missing")
        return
    ok, detail = kprobe_compiles("register_virtio_device")
    record("register_virtio_device kprobe compiles+runs", ok, "" if ok else detail)


def step8():
    print("\n-- Step 8: kprobe virtqueue_kick -------------------------------")
    if not bpftrace_available():
        record("virtqueue_kick kprobe", False, "bpftrace missing")
        return
    ok, detail = kprobe_compiles("virtqueue_kick")
    record("virtqueue_kick kprobe compiles+runs", ok, "" if ok else detail)


def step9():
    print("\n-- Step 9: kprobe virtqueue_get_buf ----------------------------")
    if not bpftrace_available():
        record("virtqueue_get_buf kprobe", False, "bpftrace missing")
        return
    ok, detail = kprobe_compiles("virtqueue_get_buf")
    record("virtqueue_get_buf kprobe compiles+runs", ok, "" if ok else detail)


def step10():
    print("\n-- Step 10: module or driver visibility ------------------------")
    module_hits = []
    for module in ["virtio_pci", "virtio_mmio", "virtio_ring", "virtio_net", "virtio_blk", "virtio_console"]:
        try:
            result = subprocess.run(["grep", "-q", f"^{module} ", "/proc/modules"], timeout=5)
            if result.returncode == 0:
                module_hits.append(module)
        except Exception:
            pass
    if module_hits:
        record("virtio modules loaded", True, ", ".join(module_hits))
        return

    drivers = sorted(glob.glob("/sys/bus/virtio/drivers/*"))
    driver_names = [os.path.basename(path) for path in drivers if os.path.basename(path) not in {"bind", "unbind", "uevent"}]
    record("virtio modules or drivers visible", len(driver_names) > 0, ", ".join(driver_names[:8]) if driver_names else "no modules or drivers detected")


def main():
    print("=" * 64)
    print("  Virtio Subsystem Verification")
    print("  Linux kernel: drivers/virtio/")
    print("=" * 64)
    step1()
    step2()
    step3()
    step4()
    step5()
    step6()
    step7()
    step8()
    step9()
    step10()
    print("\n" + "=" * 64)
    print("  SUMMARY")
    print("=" * 64)
    passed = sum(1 for _, ok, _ in results if ok)
    failed = sum(1 for _, ok, _ in results if not ok)
    print(f"  PASS: {passed}/{len(results)}   FAIL: {failed}/{len(results)}")
    if failed:
        for name, ok, detail in results:
            if not ok:
                print(f"    - {name}" + (f": {detail}" if detail else ""))
    print("\n  NOTE: Enumeration and symbol checks work best on a virtio guest")
    print("  with virtio-pci or virtio-mmio devices exposed by the hypervisor.")
    print("=" * 64)
    sys.exit(0 if not failed else 1)


if __name__ == "__main__":
    main()
