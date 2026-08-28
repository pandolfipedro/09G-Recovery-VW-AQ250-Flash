"""
Cliente KWP2000 (ISO 14230-3) sobre VW TP 2.0.

Serviços usados no TCM 09G (flash/diagnóstico legado):
  0x10 StartDiagnosticSession
  0x11 ECUReset
  0x1A ReadECUIdentification
  0x21 ReadDataByLocalIdentifier
  0x27 SecurityAccess
  0x31 StartRoutineByLocalIdentifier
  0x34 RequestDownload
  0x36 TransferData
  0x37 RequestTransferExit
  0x3E TesterPresent
"""

from __future__ import annotations

import logging
import time
from typing import Optional

from tp20 import Tp20Channel, Tp20Error, Tp20Timeout
from utils import to_hex

logger = logging.getLogger("09g_recovery.kwp")


class KwpNegativeResponse(RuntimeError):
    def __init__(self, sid: int, code: int, raw: bytes):
        self.sid = sid
        self.code = code
        self.raw = raw
        super().__init__(f"KWP NRC SID=0x{sid:02X} code=0x{code:02X} raw={to_hex(raw)}")


class KwpClient:
    def __init__(self, channel: Tp20Channel, dry_run: bool = False) -> None:
        self.ch = channel
        self.dry_run = dry_run

    def request(self, payload: bytes, timeout_s: Optional[float] = None) -> bytes:
        if self.dry_run:
            logger.info("DRY-RUN KWP TX %s", to_hex(payload))
            return bytes([payload[0] | 0x40]) + payload[1:]

        if payload and payload[0] == 0x36:
            logger.debug("KWP TX  36 (%d bytes)", len(payload) - 1)
        else:
            logger.info("KWP TX  %s", to_hex(payload))
        timeout = timeout_s if timeout_s is not None else self.ch.timeout_s
        if payload and payload[0] in (0x31, 0x34, 0x36, 0x37):
            timeout = max(timeout, 32.0)
        try:
            resp = self.ch.request(payload, timeout_s=timeout)
        except Tp20Timeout as exc:
            raise Tp20Timeout(f"KWP timeout SID=0x{payload[0]:02X}: {exc}") from exc

        if resp and resp[0] == 0x76:
            logger.debug("KWP RX  76")
        else:
            logger.info("KWP RX  %s", to_hex(resp[:64]) + ("..." if len(resp) > 64 else ""))
        if not resp:
            raise Tp20Error("Resposta KWP vazia")

        deadline = time.monotonic() + timeout + 8.0
        while (
            len(resp) >= 3
            and resp[0] == 0x7F
            and resp[1] == payload[0]
            and resp[2] == 0x78
            and time.monotonic() < deadline
        ):
            logger.info("KWP ResponsePending (0x78) — aguardando")
            resp = self.ch.recv_only(timeout_s=timeout)
            logger.info("KWP RX  %s", to_hex(resp[:64]) + ("..." if len(resp) > 64 else ""))

        if resp[0] == 0x7F:
            code = resp[2] if len(resp) > 2 else 0xFF
            raise KwpNegativeResponse(payload[0], code, resp)

        expected = payload[0] | 0x40
        if resp[0] != expected:
            raise Tp20Error(
                f"SID resposta inesperado: got 0x{resp[0]:02X} expected 0x{expected:02X}"
            )
        return resp

    def start_diagnostic_session(self, mode: int = 0x89) -> bytes:
        """0x89 = development (comum VAG); 0x85/0x86 = programming em vários módulos."""
        return self.request(bytes([0x10, mode & 0xFF]))

    def tester_present(self) -> bytes:
        return self.request(bytes([0x3E]))

    def ecu_reset(self, reset_mode: int = 0x01) -> bytes:
        return self.request(bytes([0x11, reset_mode & 0xFF]))

    def read_ecu_identification(self, option: int = 0x9B) -> bytes:
        """0x1A — opções comuns: 0x9B, 0x91, 0x90, 0x86."""
        return self.request(bytes([0x1A, option & 0xFF]))

    def security_request_seed(self, level: int = 0x01) -> bytes:
        resp = self.request(bytes([0x27, level & 0xFF]))
        return resp[2:]  # seed

    def security_send_key(self, level: int, key: bytes) -> bytes:
        return self.request(bytes([0x27, level & 0xFF]) + key)

    def start_routine(self, local_id: int, data: bytes = b"", timeout_s: Optional[float] = None) -> bytes:
        return self.request(bytes([0x31, local_id & 0xFF]) + data, timeout_s=timeout_s)

    def request_routine_results(self, local_id: int) -> bytes:
        return self.request(bytes([0x33, local_id & 0xFF]), timeout_s=15.0)

    def request_download(self, addr: int, size: int, fmt: int = 0x00) -> bytes:
        """
        ISO 14230-3 / ODIS / VAS:
          34 | address(3) | compression/encryption | uncompressedSize(3)
        H76: 34 00 20 00 00 0D E0 00  → addr=0x002000 size=0x0DE000
        """
        if addr > 0xFFFFFF or size > 0xFFFFFF:
            raise ValueError("addr/size KWP 0x34 cabem em 24 bits")
        addr3 = addr.to_bytes(4, "big")[1:]
        size3 = size.to_bytes(4, "big")[1:]
        body = bytes([0x34]) + addr3 + bytes([fmt & 0xFF]) + size3
        return self.request(body, timeout_s=32.0)

    def download_block_size(self, resp: bytes) -> int:
        """
        74 FE → ODIS transferBlockSize = 253.
        ISO 14230: maxNumberOfBlockLength inclui o SID; 0xFE ⇒ 253 bytes de dados.
        """
        rest = resp[1:] if resp else b""
        if not rest:
            return 253
        n = rest[0] if len(rest) == 1 else int.from_bytes(rest[:2], "big")
        if n in (0x00FE, 0xFE, 254):
            return 253
        if len(rest) == 1 and n > 1:
            n -= 1
        return max(8, min(n or 253, 253))

    def erase_flash(
        self,
        start: int,
        end: int,
        fingerprint: bytes = b"\x00\x00\x00\x00\x00\x2e",
    ) -> bytes:
        """
        ODIS: 31 C4 | start3 | end3 | fingerprint 6 bytes
        Ex.: 31 C4 00 20 00 0D FF FF 00 00 00 00 00 2E
        """
        start3 = start.to_bytes(4, "big")[1:]
        end3 = end.to_bytes(4, "big")[1:]
        fp = fingerprint if len(fingerprint) == 6 else b"\x00\x00\x00\x00\x00\x2e"
        return self.start_routine(0xC4, start3 + end3 + fp, timeout_s=40.0)

    def checksum_flash(self, start: int, end: int, checksum: int) -> bytes:
        """31 C5 | checkStart3 | checkEnd3 | checksum u16 BE (valor do SGO)."""
        start3 = start.to_bytes(4, "big")[1:]
        end3 = end.to_bytes(4, "big")[1:]
        chk = (checksum & 0xFFFF).to_bytes(2, "big")
        return self.start_routine(0xC5, start3 + end3 + chk, timeout_s=20.0)

    def transfer_data(self, chunk: bytes, block_seq: Optional[int] = None) -> bytes:
        """ODIS/VAS: 36 + dados (sem contador). block_seq só como fallback."""
        if block_seq is None:
            return self.request(bytes([0x36]) + chunk, timeout_s=15.0)
        return self.request(bytes([0x36, block_seq & 0xFF]) + chunk, timeout_s=15.0)

    def transfer_exit(self) -> bytes:
        return self.request(bytes([0x37]), timeout_s=8.0)

    def stop_communication(self) -> bytes:
        return self.request(bytes([0x82]), timeout_s=2.0)


def parse_identification_ascii(data: bytes) -> dict:
    """Extrai strings legíveis da resposta 0x1A."""
    text = data.decode("latin-1", errors="ignore")
    printable = "".join(c if 32 <= ord(c) < 127 else " " for c in text)
    parts = [p.strip() for p in printable.split() if len(p.strip()) >= 3]
    info = {"raw_hex": to_hex(data), "ascii": printable.strip(), "tokens": parts}
    for p in parts:
        up = p.upper().replace(" ", "")
        if up.startswith("09G") or "927750" in up:
            info["part_number"] = up
        if len(p) == 4 and p.isdigit():
            info.setdefault("sw_candidates", []).append(p)
    return info
