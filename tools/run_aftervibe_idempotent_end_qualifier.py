#!/usr/bin/env python3
"""Fail-closed rooted-reference orchestrator for the idempotent stale-END proof.

This deliberately runs one uinput request per helper/device lifetime. It will
not execute until a PASS_PSTORE_RECOVERED receipt is supplied, and it never
reboots or restarts a service. Any disconnect, BPF timeout, pending waiter,
counter mismatch, or unparsable terminal preserves every remote artifact.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import queue
import re
import shlex
import subprocess
import threading
import time


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BPF = ROOT / "artifacts/build371/aftervibe_bpf_sync/aftervibe_bpf_sync"
DEFAULT_UINPUT = (
    ROOT / "artifacts/build371/uinput_ff_normal_qualifier/uinput_ff_normal_qualifier"
)
DEFAULT_APK = (
    ROOT
    / "artifacts/build371/aftervibe_input_vibrator_qualifier"
    / "aftervibe_input_vibrator_qualifier.apk"
)
PACKAGE = "dev.mikeybox.aftervibe.qualifier"
RECEIVER = PACKAGE + "/.QualifierReceiver"
ROOT_CLIENT = "/data/local/tmp/zml_finish/root_access_client"

SYNC = re.compile(
    r"SYNC_STATE flag=(?P<flag>\d+) lock=0x(?P<lock>[0-9a-f]+) "
    r"starts=(?P<starts>\d+) waits=(?P<waits>\d+) "
    r"timeouts=(?P<timeouts>\d+) end_done=(?P<end_done>\d+) "
    r"complete_hits=(?P<complete_hits>\d+) acks=(?P<acks>\d+) "
    r"requests=(?P<requests>\d+) pending=(?P<pending>\d+) "
    r"target_tid=(?P<target_tid>\d+)"
)
HELPER_RESULT = re.compile(
    r"RESULT_UINPUT_FF_END_SYNC uploads=(?P<uploads>\d+) "
    r"successes=(?P<successes>\d+) invalids=(?P<invalids>\d+) "
    r"other_errors=(?P<other_errors>\d+) retval=0x(?P<retval>[0-9a-f]+)"
)


class Refusal(RuntimeError):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def run(*args: str, timeout: float = 30, check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        args, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False,
    )
    if check and completed.returncode:
        raise Refusal(f"command failed rc={completed.returncode}: {' '.join(args)}\n{completed.stdout}")
    return completed


def adb(serial: str, *args: str, timeout: float = 30, check: bool = True) -> str:
    return run("adb", "-s", serial, *args, timeout=timeout, check=check).stdout.strip()


def root(serial: str, command: str, transport: str, timeout: float = 30) -> str:
    if transport == "client":
        return adb(serial, "shell", f"{ROOT_CLIENT} {shlex.quote(command)}",
                   timeout=timeout)
    if transport == "su":
        return adb(serial, "shell", "su", "-c", command, timeout=timeout)
    raise Refusal(f"unknown root transport: {transport}")


def parse_sync(text: str) -> dict[str, int]:
    matches = list(SYNC.finditer(text))
    if not matches:
        raise Refusal("BPF log has no complete SYNC_STATE line")
    values = {key: int(value, 16 if key == "lock" else 10)
              for key, value in matches[-1].groupdict().items()}
    return values


def delta(after: dict[str, int], before: dict[str, int], key: str) -> int:
    value = after[key] - before[key]
    if value < 0:
        raise Refusal(f"BPF counter regressed: {key} {before[key]} -> {after[key]}")
    return value


def readline_with_timeout(
    process: subprocess.Popen[str], timeout: float
) -> tuple[str, list[str], queue.Queue[str | None]]:
    output: queue.Queue[str | None] = queue.Queue()
    lines: list[str] = []

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            output.put(line)
        output.put(None)

    threading.Thread(target=reader, daemon=True).start()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            line = output.get(timeout=min(0.2, deadline - time.monotonic()))
        except queue.Empty:
            continue
        if line is None:
            break
        lines.append(line)
        if line.startswith("READY_UINPUT_FF_END_SYNC"):
            return line.rstrip(), lines, output
    raise Refusal("uinput helper did not emit READY before timeout: " + "".join(lines))


def preflight(args: argparse.Namespace) -> dict[str, str | int]:
    if adb(args.serial, "get-state") != "device":
        raise Refusal("device is not online")
    build = adb(args.serial, "shell", "getprop", "ro.build.version.incremental")
    boot = adb(args.serial, "shell", "cat", "/proc/sys/kernel/random/boot_id")
    mode = adb(args.serial, "shell", "getenforce")
    system_server = int(adb(args.serial, "shell", "pidof", "system_server"))
    if build != args.expected_build:
        raise Refusal(f"build mismatch: {build} != {args.expected_build}")
    if mode != args.expected_mode:
        raise Refusal(f"expected {args.expected_mode}, got {mode}")
    client_identity = adb(args.serial, "shell", f"{ROOT_CLIENT} id", check=False)
    if "uid=0(root)" in client_identity:
        root_transport = "client"
    else:
        su_identity = adb(args.serial, "shell", "su", "-c", "id", check=False)
        if "uid=0(root)" not in su_identity:
            raise Refusal(f"root unavailable: client={client_identity!r} su={su_identity!r}")
        root_transport = "su"
    receipt = json.loads(args.pstore_receipt.read_text(encoding="utf-8"))
    if receipt.get("status") != "PASS_PSTORE_RECOVERED":
        raise Refusal("pstore receipt is not PASS_PSTORE_RECOVERED")
    if receipt.get("device", {}).get("boot_id") != boot:
        raise Refusal("pstore receipt does not bind the current boot")
    return {
        "build": build,
        "boot_id": boot,
        "selinux": mode,
        "system_server_pid": system_server,
        "root_transport": root_transport,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--serial", required=True)
    parser.add_argument("--expected-build", default="53145330037100520")
    parser.add_argument("--expected-mode", choices=("Enforcing", "Permissive"),
                        default="Enforcing")
    parser.add_argument("--pstore-receipt", type=Path, required=True)
    parser.add_argument("--bpf", type=Path, default=DEFAULT_BPF)
    parser.add_argument("--uinput", type=Path, default=DEFAULT_UINPUT)
    parser.add_argument("--apk", type=Path, default=DEFAULT_APK)
    parser.add_argument("--attempts", type=int, default=100)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--retval", type=lambda value: int(value, 0), required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    raise Refusal(
        "direct stale UI_END is retired after the one-racer exact-TID reboot; "
        "use read-only stale-BEGIN or completion snapshot tooling instead"
    )
    if not args.execute:
        raise Refusal("refused: add --execute after reviewing the current pstore receipt")
    if not 1 <= args.attempts <= 1000 or args.threads != 1:
        raise Refusal("attempts must be 1..1000 and threads must be exactly 1")
    for path in (args.pstore_receipt, args.bpf, args.uinput, args.apk):
        if not path.is_file():
            raise Refusal(f"missing file: {path}")

    state = preflight(args)
    suffix = hashlib.sha256(f"{state['boot_id']}:{time.time_ns()}".encode()).hexdigest()[:12]
    remote_bpf = f"/data/local/tmp/aftervibe_sync_{suffix}"
    remote_uinput = f"/data/local/tmp/aftervibe_end_{suffix}"
    remote_log = f"/data/local/tmp/aftervibe_sync_{suffix}.log"
    bpf_pid: int | None = None
    safe_cleanup = False
    attempts: list[dict[str, object]] = []
    baseline: dict[str, int] | None = None
    status = "AMBIGUOUS"
    refusal: str | None = None

    try:
        adb(args.serial, "push", str(args.bpf), remote_bpf)
        adb(args.serial, "push", str(args.uinput), remote_uinput)
        adb(args.serial, "shell", "chmod", "755", remote_bpf, remote_uinput)
        adb(args.serial, "install", "-r", str(args.apk), timeout=60)
        adb(args.serial, "shell", "rm", "-f", remote_log)
        adb(args.serial, "shell", "touch", remote_log)
        adb(args.serial, "shell", "chmod", "666", remote_log)
        command = (
            f"{remote_bpf} {state['system_server_pid']} "
            f"> {remote_log} 2>&1 & echo $!"
        )
        pid_text = root(args.serial, command, str(state["root_transport"]))
        bpf_pid = int(pid_text.splitlines()[-1])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            log = root(args.serial, f"cat {remote_log}", str(state["root_transport"]))
            if "READY_AFTERVIBE_BPF_SYNC" in log:
                candidate = parse_sync(log)
                if candidate["lock"] and candidate["starts"]:
                    baseline = candidate
                    break
            time.sleep(0.2)
        if baseline is None:
            raise Refusal("BPF synchronizer did not become READY")
        expected_low = baseline["lock"] & 0xFFFFFFFF
        if args.retval != expected_low:
            raise Refusal(
                f"retval is not idempotent: 0x{args.retval:08x} != 0x{expected_low:08x}"
            )

        for ordinal in range(1, args.attempts + 1):
            adb(args.serial, "shell", "am", "force-stop", PACKAGE, check=False)
            helper = subprocess.Popen(
                ["adb", "-s", args.serial, "shell", remote_uinput,
                 "--service-end-sync", str(args.threads), hex(args.retval)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
            ready, initial, output_queue = readline_with_timeout(helper, 10)
            broadcast = adb(
                args.serial, "shell", "am", "broadcast", "-W", "--user", "0",
                "-f", "0x20", "-n", RECEIVER, "--ei", "count", "1", timeout=15,
            )
            try:
                helper.wait(timeout=30)
            except subprocess.TimeoutExpired as error:
                raise Refusal(f"helper timeout on attempt {ordinal}") from error
            tail: list[str] = []
            while True:
                try:
                    item = output_queue.get(timeout=1)
                except queue.Empty as error:
                    raise Refusal(f"helper output did not close on attempt {ordinal}") from error
                if item is None:
                    break
                tail.append(item)
            helper_text = "".join(initial + tail)
            match = HELPER_RESULT.search(helper_text)
            if not match:
                raise Refusal(f"missing helper terminal on attempt {ordinal}: {helper_text}")
            helper_result = {key: int(value, 16 if key == "retval" else 10)
                             for key, value in match.groupdict().items()}
            attempt: dict[str, object] = {
                "ordinal": ordinal,
                "ready": ready,
                "broadcast": broadcast,
                "helper": helper_result,
            }
            attempts.append(attempt)
            if "Broadcast completed: result=-1" not in broadcast:
                raise Refusal(f"qualifier receiver failed on attempt {ordinal}: {broadcast}")
            if helper_result["other_errors"] or helper_result["uploads"] != 1:
                raise Refusal(f"helper mismatch on attempt {ordinal}: {helper_result}")
            time.sleep(0.2)
            log = root(args.serial, f"cat {remote_log}", str(state["root_transport"]))
            current = parse_sync(log)
            changes = {key: delta(current, baseline, key) for key in (
                "starts", "waits", "timeouts", "complete_hits", "acks", "requests"
            )}
            attempt["delta"] = changes
            attempt["terminal"] = current
            if current["flag"] or current["pending"]:
                raise Refusal(f"pending BPF state after attempt {ordinal}: {current}")
            if current["target_tid"] <= 0:
                raise Refusal(f"request did not bind an uploader TID on attempt {ordinal}")
            if changes["timeouts"]:
                raise Refusal(f"BPF timeout on attempt {ordinal}: {changes}")
            if changes["requests"] != 1:
                raise Refusal(f"request counter mismatch on attempt {ordinal}: {changes}")
            if changes["acks"]:
                if changes["acks"] != changes["waits"]:
                    raise Refusal(f"wait/ack mismatch on attempt {ordinal}: {changes}")
                if changes["complete_hits"] < 1 + changes["acks"]:
                    raise Refusal(f"completion/ack mismatch on attempt {ordinal}: {changes}")
                status = "PASS_IDEMPOTENT_STALE_END_SAFE_WINDOW"
                baseline = current
                break
            if changes["complete_hits"] != 1 or helper_result["successes"] > 1:
                raise Refusal(f"unaccounted duplicate END on attempt {ordinal}: {attempt}")
            baseline = current
        else:
            status = "SAFE_EXHAUSTED_NO_STALE_END_ADMISSION"
        safe_cleanup = True
    except Refusal as error:
        refusal = str(error)
    finally:
        if safe_cleanup:
            adb(args.serial, "shell", "am", "force-stop", PACKAGE, check=False)
            adb(args.serial, "uninstall", PACKAGE, check=False)
            if bpf_pid is not None:
                root(args.serial, f"kill -TERM {bpf_pid}", str(state["root_transport"]),
                     timeout=10)
                time.sleep(0.5)
            adb(args.serial, "shell", "rm", "-f", remote_bpf, remote_uinput, remote_log,
                check=False)

    receipt = {
        "schema": "aftervibe.idempotent_end_qualifier.v1",
        "status": status,
        "device": state,
        "inputs": {
            "bpf_sha256": sha256(args.bpf),
            "uinput_sha256": sha256(args.uinput),
            "apk_sha256": sha256(args.apk),
            "pstore_receipt_sha256": sha256(args.pstore_receipt),
            "threads": args.threads,
            "retval": f"0x{args.retval:08x}",
        },
        "attempts": attempts,
        "cleanup_performed": safe_cleanup,
        "refusal": refusal,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(receipt, indent=2))
    if refusal is not None:
        raise Refusal(refusal)
    return 0 if status.startswith("PASS_") or status.startswith("SAFE_") else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refusal as error:
        print(f"REFUSED: {error}")
        raise SystemExit(2)
