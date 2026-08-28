"""
VW SA2 Seed/Key — bytecode do SGO/ODX para SecurityAccess (flash).

Script SA2 fica no SGO Softing (~offset 0x1BB) ou em ODX (SECURITY-METHOD=SA2).
Runtime baseado em bri3d/sa2_seed_key (MIT).

Validado contra pares reais do VAS (COP) para 09G927750KM/FD:
  seed 0000A5FA → key 1E8F7D99 (e demais pares do COP_21/62).
"""

from __future__ import annotations

import logging
import struct
from collections import deque
from pathlib import Path
from typing import Optional, Sequence, Union

logger = logging.getLogger("09g_recovery.sa2")

# Extraído de 09G927750KM_1703.sgo / FD_1124.sgo @ 0x1BB
SA2_TAPE_09G: bytes = bytes.fromhex("6803819354414a494a058753414a49494c")
SA2_SGO_HINT_OFFSET = 0x1BB


class Sa2SeedKey:
    """Máquina SA2: aplica o tape ao seed e devolve a key (uint32)."""

    def __init__(self, instruction_tape: Sequence[int], seed: int) -> None:
        self.instruction_tape = list(instruction_tape)
        self.register = seed & 0xFFFFFFFF
        self.carry_flag = 0
        self.instruction_pointer = 0
        self.for_pointers: deque[int] = deque()
        self.for_iterations: deque[int] = deque()

    def _rsl(self) -> None:
        self.carry_flag = self.register & 0x80000000
        self.register = (self.register << 1) & 0xFFFFFFFF
        if self.carry_flag:
            self.register |= 0x1
        self.instruction_pointer += 1

    def _rsr(self) -> None:
        self.carry_flag = self.register & 0x1
        self.register >>= 1
        if self.carry_flag:
            self.register |= 0x80000000
        self.instruction_pointer += 1

    def _add(self) -> None:
        self.carry_flag = 0
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 5
        ]
        add_int = (ops[0] << 24) | (ops[1] << 16) | (ops[2] << 8) | ops[3]
        out = self.register + add_int
        if out > 0xFFFFFFFF:
            self.carry_flag = 1
            out &= 0xFFFFFFFF
        self.register = out
        self.instruction_pointer += 5

    def _sub(self) -> None:
        self.carry_flag = 0
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 5
        ]
        sub_int = (ops[0] << 24) | (ops[1] << 16) | (ops[2] << 8) | ops[3]
        out = self.register - sub_int
        if out < 0:
            self.carry_flag = 1
            out &= 0xFFFFFFFF
        self.register = out
        self.instruction_pointer += 5

    def _eor(self) -> None:
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 5
        ]
        xor_int = (ops[0] << 24) | (ops[1] << 16) | (ops[2] << 8) | ops[3]
        self.register ^= xor_int
        self.instruction_pointer += 5

    def _for_loop(self) -> None:
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 2
        ]
        self.for_iterations.appendleft(ops[0] - 1)
        self.instruction_pointer += 2
        self.for_pointers.appendleft(self.instruction_pointer)

    def _next_loop(self) -> None:
        if self.for_iterations[0] > 0:
            self.for_iterations[0] -= 1
            self.instruction_pointer = self.for_pointers[0]
        else:
            self.for_iterations.popleft()
            self.for_pointers.popleft()
            self.instruction_pointer += 1

    def _bcc(self) -> None:
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 2
        ]
        skip = ops[0] + 2
        if self.carry_flag == 0:
            self.instruction_pointer += skip
        else:
            self.instruction_pointer += 2

    def _bra(self) -> None:
        ops = self.instruction_tape[
            self.instruction_pointer + 1 : self.instruction_pointer + 2
        ]
        self.instruction_pointer += ops[0] + 2

    def _finish(self) -> None:
        self.instruction_pointer += 1

    def execute(self) -> int:
        instruction_set = {
            0x81: self._rsl,
            0x82: self._rsr,
            0x93: self._add,
            0x84: self._sub,
            0x87: self._eor,
            0x68: self._for_loop,
            0x49: self._next_loop,
            0x4A: self._bcc,
            0x6B: self._bra,
            0x4C: self._finish,
        }
        while self.instruction_pointer < len(self.instruction_tape):
            op = self.instruction_tape[self.instruction_pointer]
            fn = instruction_set.get(op)
            if fn is None:
                raise ValueError(f"Opcode SA2 desconhecido: 0x{op:02X} @ IP={self.instruction_pointer}")
            fn()
        return self.register & 0xFFFFFFFF


def extract_sa2_tape_from_sgo(sgo_path: Union[str, Path]) -> bytes:
    """
    Lê o tape SA2 do SGO Softing.

    Preferir o campo length-prefixed do parser ODIS (indexSA2); fallback @ 0x1BB.
    """
    try:
        from sgo_extract import parse_sgo_flash

        tape = parse_sgo_flash(sgo_path).sa2
        logger.info("SA2 tape (SgoParser) (%d bytes): %s", len(tape), tape.hex())
        return bytes(tape)
    except Exception as exc:
        logger.debug("SA2 via parser: %s — fallback scan", exc)

    data = Path(sgo_path).read_bytes()
    if not data.startswith(b"SGML Object File"):
        raise ValueError(f"Não parece SGO Softing: {sgo_path}")

    # Preferir offset conhecido
    for start in (SA2_SGO_HINT_OFFSET, 0x1BC, 0x1B0):
        if start < len(data) and data[start] == 0x68:
            end = data.find(b"\x4C", start, start + 80)
            if end > start:
                tape = data[start : end + 1]
                if _looks_like_sa2(tape):
                    logger.info("SA2 tape @0x%X (%d bytes): %s", start, len(tape), tape.hex())
                    return bytes(tape)

    # Busca no header (antes do payload tipicamente 0xC0000)
    search_end = min(len(data), 0x30000)
    i = 0
    while i < search_end:
        if data[i] == 0x68:
            end = data.find(b"\x4C", i, i + 80)
            if end > i:
                tape = data[i : end + 1]
                if _looks_like_sa2(tape) and 0x93 in tape and 0x87 in tape:
                    logger.info("SA2 tape @0x%X (%d bytes): %s", i, len(tape), tape.hex())
                    return bytes(tape)
        i += 1
    raise ValueError(f"Tape SA2 não encontrado em {sgo_path}")


def _looks_like_sa2(tape: bytes) -> bool:
    if len(tape) < 8 or tape[0] != 0x68 or tape[-1] != 0x4C:
        return False
    # opcodes conhecidos + operandos
    return all(b in (
        0x68, 0x81, 0x82, 0x93, 0x84, 0x87, 0x49, 0x4A, 0x6B, 0x4C,
        *range(0x00, 0x100),  # operandos livres
    ) for b in tape)


def compute_sa2_key(seed: bytes | int, tape: Optional[Sequence[int]] = None) -> bytes:
    """Calcula key SA2 (4 bytes big-endian) a partir do seed."""
    if isinstance(seed, (bytes, bytearray)):
        raw = bytes(seed)
        if len(raw) >= 4:
            seed_int = int.from_bytes(raw[:4], "big")
        elif len(raw) == 2:
            seed_int = int.from_bytes(raw, "big")
        else:
            seed_int = int.from_bytes(raw.ljust(4, b"\x00"), "big")
    else:
        seed_int = int(seed) & 0xFFFFFFFF

    use_tape = list(tape) if tape is not None else list(SA2_TAPE_09G)
    key_int = Sa2SeedKey(use_tape, seed_int).execute()
    return key_int.to_bytes(4, "big")


def selftest_vas_pairs() -> bool:
    """Pares capturados no COP VAS (09G)."""
    pairs = [
        (0x0000A5FA, 0x1E8F7D99),
        (0x0000C7C8, 0x1E8E0C09),
        (0x000054DA, 0x1E8AE499),
        (0x0000FF35, 0x1E904BE1),
        (0x00003F1A, 0x1E8A4A99),
        (0x0000E00A, 0x1E914219),
    ]
    ok = True
    for seed, expect in pairs:
        got = int.from_bytes(compute_sa2_key(seed), "big")
        if got != expect:
            logger.error("SA2 fail seed=%08X got=%08X expect=%08X", seed, got, expect)
            ok = False
    return ok
