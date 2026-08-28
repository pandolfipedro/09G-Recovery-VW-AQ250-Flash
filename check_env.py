#!/usr/bin/env python3
"""Check Python arch, J2534 DLL, and SGO files."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

from config_09g import (
    DEFAULT_SGO_DIR,
    DEFAULT_SGO_JE,
    J2534_DEVICE_NAME,
    J2534_DLL_PATH,
)
from j2534_wrapper import list_common_dll_hints, resolve_vxdiag_from_registry
from sgo_loader import list_sgo_dir, parse_sgo_metadata


def main() -> int:
    bits = struct.calcsize("P") * 8
    print(f"Python: {sys.version.split()[0]}  ({bits}-bit)  {sys.executable}")
    print(f"Config DLL: {J2534_DLL_PATH}")
    print(f"Config device: {J2534_DEVICE_NAME!r}")
    print(f"DLL exists: {Path(J2534_DLL_PATH).is_file()}")

    try:
        reg_dll, reg_name = resolve_vxdiag_from_registry()
        print(f"VXDIAG registry: Name={reg_name!r} DLL={reg_dll}")
        print(f"Registry DLL exists: {Path(reg_dll).is_file()}")
    except OSError as exc:
        print(f"VXDIAG registry: not found ({exc})")

    if bits == 64 and "32" in Path(J2534_DLL_PATH).name.lower():
        print()
        print("BLOCKED: 64-bit Python cannot load VCXPT32.dll (WinError 193).")
        print("Install Python 3.12 x86 and use that interpreter:")
        print("  winget install Python.Python.3.12 --architecture x86")
        print("  py -3.12-32 main.py --identify")
        print("DLL hints:")
        for h in list_common_dll_hints():
            print(f"  - {h}")
        ok_dll = False
    else:
        ok_dll = Path(J2534_DLL_PATH).is_file()
        if ok_dll and bits == 32:
            try:
                import ctypes

                ctypes.WinDLL(J2534_DLL_PATH)
                print("ctypes.WinDLL: OK")
            except OSError as exc:
                print(f"ctypes.WinDLL: FAILED - {exc}")
                ok_dll = False

    print()
    if DEFAULT_SGO_JE.is_file():
        meta = parse_sgo_metadata(DEFAULT_SGO_JE)
        print("JE SGO:")
        for k in (
            "part_number",
            "software_version",
            "internal_name",
            "file_size_hex",
            "estimated_payload_hex",
        ):
            print(f"  {k}: {meta.get(k)}")
    else:
        print(f"JE SGO not found: {DEFAULT_SGO_JE}")

    if DEFAULT_SGO_DIR.is_dir():
        print(f"\nSGOs in {DEFAULT_SGO_DIR}:")
        for info in list_sgo_dir(DEFAULT_SGO_DIR):
            print(
                f"  {Path(info['path']).name}: PN={info.get('part_number')} "
                f"SW={info.get('software_version')} "
                f"payload~{info.get('estimated_payload_hex')}"
            )

    print()
    print("Flash: pass the .sgo (KM_1703 or FD_1124).")
    return 0 if ok_dll else 1


if __name__ == "__main__":
    raise SystemExit(main())
