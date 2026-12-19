#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import pathlib
import subprocess


ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_NDK = pathlib.Path.home() / "AppData/Local/Android/Sdk/ndk/29.0.14206865"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ndk", type=pathlib.Path, default=DEFAULT_NDK)
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=ROOT
        / "artifacts/build371/uinput_ff_normal_qualifier/uinput_ff_normal_qualifier",
    )
    args = parser.parse_args()

    clang = (
        args.ndk
        / "toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android29-clang.cmd"
    )
    source = ROOT / "tools/uinput_ff_normal_qualifier.c"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            str(clang),
            "-O2",
            "-g0",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-static",
            "-Wl,-s",
            str(source),
            "-o",
            str(args.output),
        ],
        check=True,
    )
    digest = hashlib.sha256(args.output.read_bytes()).hexdigest().upper()
    print(f"OUTPUT={args.output}")
    print(f"SHA256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
