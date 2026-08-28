"""
Leitura de metadados de arquivos SGO (SGML Object File) VAG.

Para extrair o BIN de flash (XOR 0xFF), use sgo_extract.extract_sgo_to_bin().
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional

from sgo_extract import parse_sgo_flash, parse_sgo_header

logger = logging.getLogger("09g_recovery.sgo")


def is_sgo(path: str | Path) -> bool:
    path = Path(path)
    if not path.is_file():
        return False
    with path.open("rb") as f:
        magic = f.read(16)
    return magic == b"SGML Object File"


def parse_sgo_metadata(sgo_path: str | Path) -> dict:
    path = Path(sgo_path)
    header = parse_sgo_header(path)
    internal_name = header.internal_name
    file_stem = path.stem

    m = re.match(r"(09G927750[A-Z0-9]+)_?(\d{4})?", file_stem, re.I)
    part_from_file = m.group(1).upper() if m else None
    ver_from_file = m.group(2) if m and m.group(2) else None

    m2 = re.match(r"(09G927750[A-Z0-9]+)_?(\d{4})?", internal_name, re.I)
    part_from_internal = m2.group(1).upper() if m2 else None
    ver_from_internal = m2.group(2) if m2 and m2.group(2) else None

    data_start = None
    checksum = None
    try:
        flash = parse_sgo_flash(path)
        estimated_payload = flash.block.data_size
        data_start = flash.block.data_start
        checksum = flash.block.checksum
    except ValueError:
        estimated_payload = None

    info = {
        "path": str(path),
        "file_size": header.file_size,
        "file_size_hex": f"0x{header.file_size:X}",
        "file_length": header.file_length,
        "file_length_hex": f"0x{header.file_length:X}",
        "internal_name": internal_name,
        "part_number": part_from_internal or part_from_file,
        "software_version": ver_from_internal or ver_from_file,
        "estimated_payload_size": estimated_payload,
        "estimated_payload_hex": f"0x{estimated_payload:X}" if estimated_payload else None,
        "data_start": data_start,
        "checksum": checksum,
        "notes": (
            "SGO Softing/VW. Datenblock ODIS (XOR 0xFF) — flash via KWP 0x34 no data_start."
        ),
    }
    logger.info("SGO meta: %s", info)
    return info


def list_sgo_dir(directory: str | Path) -> list[dict]:
    directory = Path(directory)
    results = []
    seen: set[str] = set()
    for path in sorted(directory.iterdir()):
        if path.suffix.lower() != ".sgo" or not path.is_file():
            continue
        key = str(path.resolve()).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            results.append(parse_sgo_metadata(path))
        except (OSError, ValueError) as exc:
            logger.warning("Falha em %s: %s", path, exc)
    return results


def suggest_flash_size_from_sgo(sgo_path: str | Path) -> Optional[int]:
    info = parse_sgo_metadata(sgo_path)
    payload = info.get("estimated_payload_size")
    if payload in (0xDE000, 0xEE000, 0xC0000, 0xD0000, 0x80000, 0x100000):
        return int(payload)
    return None
