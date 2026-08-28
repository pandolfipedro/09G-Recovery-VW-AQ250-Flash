"""Acha um Python 32-bit. A DLL J2534 da vxdiag nao carrega em processo 64-bit."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Optional


def python_bits() -> int:
    return struct.calcsize("P") * 8


def find_python32() -> Optional[str]:
    candidates: list[str] = []

    py = shutil.which("py")
    if py:
        for tag in ("-3.12-32", "-3-32"):
            try:
                r = subprocess.run(
                    [py, tag, "-c", "import sys; print(sys.executable)"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if r.returncode == 0 and r.stdout.strip():
                    candidates.append(r.stdout.strip())
            except (OSError, subprocess.TimeoutExpired):
                pass

    local = Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Python"
    for pattern in ("Python312-32", "Python312", "Python311-32", "Python310-32"):
        exe = local / pattern / "python.exe"
        if exe.is_file():
            candidates.append(str(exe))
    for base in (Path(r"C:\Python312-32"), Path(r"C:\Python311-32"), Path(r"C:\Python310-32")):
        exe = base / "python.exe"
        if exe.is_file():
            candidates.append(str(exe))

    pfx86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    for p in pfx86.glob("Python*/python.exe"):
        candidates.append(str(p))

    seen: set[str] = set()
    for cand in candidates:
        key = cand.lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            r = subprocess.run(
                [cand, "-c", "import struct; print(struct.calcsize('P')*8)"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if r.returncode == 0 and r.stdout.strip() == "32":
                return cand
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None
