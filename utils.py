"""Utilitários compartilhados: logging, hex, confirmação, paths."""

from __future__ import annotations

import logging
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

from config_09g import BACKUPS_DIR, LOGS_DIR


def ensure_dirs() -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    BACKUPS_DIR.mkdir(parents=True, exist_ok=True)


def timestamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def setup_logging(
    name: str = "09g_recovery",
    console_level: int = logging.INFO,
    file_prefix: str = "recovery_09G",
) -> logging.Logger:
    """Configura logger com console + arquivo em logs/."""
    ensure_dirs()
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(console_level)
    ch.setFormatter(fmt)
    logger.addHandler(ch)

    log_path = LOGS_DIR / f"{file_prefix}_{timestamp()}.log"
    fh = logging.FileHandler(log_path, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    logger.info("Log file: %s", log_path)
    return logger


def hexdump(data: bytes, width: int = 16) -> str:
    """Dump hex legível (offset | hex | ascii)."""
    lines: list[str] = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08X}  {hex_part:<{width * 3}}  {ascii_part}")
    return "\n".join(lines)


def to_hex(data: bytes, sep: str = " ") -> str:
    return sep.join(f"{b:02X}" for b in data)


def u16_be(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u32_be(value: int) -> bytes:
    return value.to_bytes(4, "big")


def from_u16_be(data: bytes, offset: int = 0) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


def from_u32_be(data: bytes, offset: int = 0) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def confirm_dangerous_action(prompt: str, expected: str = "FLASH") -> bool:
    """Type `expected` (default FLASH) to write to the ECU."""
    print()
    print("=" * 60)
    print("WARNING: this can permanently change the TCM.")
    print(prompt)
    print(f'Type "{expected}" (no quotes) to continue, or Enter to abort.')
    print("=" * 60)
    try:
        answer = input("> ").strip()
    except EOFError:
        return False
    return answer == expected


def backup_filename(prefix: str = "09G_backup") -> Path:
    ensure_dirs()
    return BACKUPS_DIR / f"{prefix}_{timestamp()}.bin"


def safe_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def parse_can_id(value: str) -> int:
    """Aceita '0x7E1' ou decimal."""
    value = value.strip().lower()
    if value.startswith("0x"):
        return int(value, 16)
    return int(value, 10)


def nrc_name(nrc: int) -> str:
    """Nomes comuns de Negative Response Codes (ISO 14229)."""
    names = {
        0x10: "generalReject",
        0x11: "serviceNotSupported",
        0x12: "subFunctionNotSupported",
        0x13: "incorrectMessageLengthOrInvalidFormat",
        0x22: "conditionsNotCorrect",
        0x24: "requestSequenceError",
        0x31: "requestOutOfRange",
        0x33: "securityAccessDenied",
        0x35: "invalidKey",
        0x36: "exceededNumberOfAttempts",
        0x37: "requiredTimeDelayNotExpired",
        0x70: "uploadDownloadNotAccepted",
        0x71: "transferDataSuspended",
        0x72: "generalProgrammingFailure",
        0x73: "wrongBlockSequenceCounter",
        0x78: "requestCorrectlyReceivedResponsePending",
        0x7E: "subFunctionNotSupportedInActiveSession",
        0x7F: "serviceNotSupportedInActiveSession",
    }
    return names.get(nrc, f"unknownNRC_0x{nrc:02X}")


def explain_vcp_error_22() -> str:
    """VCP 'error 22' is usually KWP/UDS NRC 0x22 conditionsNotCorrect."""
    return (
        "Error 22 (VCP): usually NRC 0x22 conditionsNotCorrect. "
        "The ECU rejected the request (wrong session, voltage, security, "
        "or a half-bricked module)."
    )


class RecoveryError(Exception):
    """Erro de alto nível no fluxo de recuperação."""


class CompatibilityWarning(UserWarning):
    """Aviso de incompatibilidade de versão/part number."""


def truncate_ascii(data: bytes, max_len: int = 64) -> str:
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:max_len])
    if len(data) > max_len:
        text += "..."
    return text


def optional_int(value: Optional[str], default: int) -> int:
    if value is None or value == "":
        return default
    return parse_can_id(value)
