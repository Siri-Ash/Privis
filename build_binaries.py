"""Build Privis single-file CLI and GUI executables for the current OS.

Run on each target operating system; PyInstaller is not a cross-compiler.
The .env file is deliberately NOT bundled into either executable.
"""
from __future__ import annotations
import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
WORK = ROOT / "build" / "pyinstaller"


def build(entry: str, name: str, *, windowed: bool) -> None:
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile",
        "--name", name,
        "--distpath", str(DIST),
        "--workpath", str(WORK / name),
        "--specpath", str(WORK),
        "--paths", str(ROOT),
        "--collect-submodules", "privis_collector",
    ]
    cmd.append("--windowed" if windowed else "--console")
    cmd.append(str(ROOT / entry))
    print("Building:", name, flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def main() -> int:
    if importlib.util.find_spec("PyInstaller") is None:
        print("PyInstaller is missing. Install with: python -m pip install '.[dev]'", file=sys.stderr)
        return 2
    DIST.mkdir(exist_ok=True)
    build("privis_cli.py", "Privis-Collector", windowed=False)
    build("gui.py", "Privis-Collector-GUI", windowed=True)
    print(f"\nBuild complete: {DIST}")
    print("Keep a protected .env/config file outside the binaries; credentials are never embedded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
