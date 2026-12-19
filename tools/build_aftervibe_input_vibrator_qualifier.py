#!/usr/bin/env python3
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "research" / "aftervibe_input_vibrator_qualifier"
WORK = ROOT / "work" / "aftervibe_input_vibrator_qualifier_build"
OUTPUT = ROOT / "artifacts" / "build371" / "aftervibe_input_vibrator_qualifier"
SDK = Path.home() / "AppData" / "Local" / "Android" / "Sdk"
BUILD_TOOLS = SDK / "build-tools" / "36.0.0"
ANDROID_JAR = SDK / "platforms" / "android-34" / "android.jar"
JAVAC = Path(r"C:\Program Files\Java\jdk-21.0.12\bin\javac.exe")
KEYSTORE = Path.home() / ".android" / "debug.keystore"


def run(*args: str) -> None:
    subprocess.run(args, check=True)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def main() -> int:
    if WORK.exists():
        shutil.rmtree(WORK)
    classes = WORK / "classes"
    dex = WORK / "dex"
    classes.mkdir(parents=True)
    dex.mkdir()
    OUTPUT.mkdir(parents=True, exist_ok=True)
    sources = [str(path) for path in SOURCE.joinpath("src").rglob("*.java")]
    run(str(JAVAC), "--release", "17", "-cp", str(ANDROID_JAR),
        "-d", str(classes), *sources)
    run(str(BUILD_TOOLS / "d8.bat"), "--min-api", "28", "--output", str(dex),
        *[str(path) for path in classes.rglob("*.class")])
    unsigned = WORK / "unsigned.apk"
    with_dex = WORK / "with-dex.apk"
    aligned = WORK / "aligned.apk"
    final = OUTPUT / "aftervibe_input_vibrator_qualifier.apk"
    run(str(BUILD_TOOLS / "aapt2.exe"), "link", "-o", str(unsigned),
        "-I", str(ANDROID_JAR), "--manifest", str(SOURCE / "AndroidManifest.xml"),
        "--min-sdk-version", "28", "--target-sdk-version", "28")
    shutil.copy2(unsigned, with_dex)
    with zipfile.ZipFile(with_dex, "a", compression=zipfile.ZIP_DEFLATED) as apk:
        entry = zipfile.ZipInfo("classes.dex", date_time=(1980, 1, 1, 0, 0, 0))
        entry.compress_type = zipfile.ZIP_DEFLATED
        entry.external_attr = 0o100644 << 16
        apk.writestr(entry, (dex / "classes.dex").read_bytes())
    run(str(BUILD_TOOLS / "zipalign.exe"), "-f", "4", str(with_dex), str(aligned))
    run(str(BUILD_TOOLS / "apksigner.bat"), "sign", "--ks", str(KEYSTORE),
        "--ks-key-alias", "androiddebugkey", "--ks-pass", "pass:android",
        "--key-pass", "pass:android", "--out", str(final), str(aligned))
    run(str(BUILD_TOOLS / "apksigner.bat"), "verify", "--verbose", str(final))
    final.with_suffix(final.suffix + ".idsig").unlink(missing_ok=True)
    print(f"APK={final}")
    print(f"SHA256={sha256(final)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
