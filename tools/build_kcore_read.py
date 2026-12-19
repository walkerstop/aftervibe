#!/usr/bin/env python3
from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
NDK = Path.home() / "AppData/Local/Android/Sdk/ndk/29.0.14206865"
CLANG = NDK / "toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android29-clang.cmd"
SOURCE = ROOT / "tools/kcore_read.c"
OUTPUT = ROOT / "artifacts/build371/kcore_read/aftervibe_kcore_read"


def main() -> int:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(CLANG), "-O2", "-g0", "-Wall", "-Wextra", "-Werror",
         "-static", "-Wl,-s", str(SOURCE), "-o", str(OUTPUT)],
        check=True,
    )
    print(f"OUTPUT={OUTPUT}")
    print(f"SHA256={hashlib.sha256(OUTPUT.read_bytes()).hexdigest().upper()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
