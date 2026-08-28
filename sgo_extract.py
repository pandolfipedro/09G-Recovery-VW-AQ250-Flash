"""
Extração SGO (SGML Object File) → imagem de flash do TCM 09G.

Alinhado ao SgoParser do ODIS Engineering (engine.log):

  indexIdent / Baudrate / Rei / Acp / SA2 / DataBlock  — U32 LE @ 0x19…
  SA2  = U32 LE comprimento + tape
  tabela de datablocks no fim do arquivo (nrOfDataBlocks + offsets)
  cada datablock:
      start3 | size4 | checkStart3 | checkEnd3 | eraseStart3 | eraseEnd3
      | checksum2 | dataFormat1 | decomp3     (25 bytes)
      | payload XOR 0xFF  (DataSize bytes)

ODIS 09G H76 (LM/KM/FD):
  DataStartAdr = 8192 (0x2000)
  DataSize     = 909312 (0xDE000)
  EraseEndAdr  = 917503 (0xDFFFF)
  34 00 20 00 00 0D E0 00

O recorte antigo (últimos 0xC0000 do arquivo) NÃO é o que o ODIS grava.
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger("09g_recovery.sgo_extract")

SGO_MAGIC = b"SGML Object File"
KNOWN_FLASH_SIZES = (0xDE000, 0xEE000, 0xC0000, 0xD0000, 0x80000, 0x100000)
TRAILER_LEN = 8
DATABLOCK_HEADER_LEN = 25
# H76 (1377/KM/FD/LM): janela 0x2000..0xDFFFF. H97/JE_2169 usa 0xEE000 — NRC 0x31 neste brick.
H76_DATA_SIZE = 0xDE000
H97_DATA_SIZE = 0xEE000


def _u24be(buf: bytes, offset: int = 0) -> int:
    return int.from_bytes(buf[offset : offset + 3], "big")


def _decode_xor_ff(data: bytes) -> bytes:
    return bytes(b ^ 0xFF for b in data)


def _decode_name_at(data: bytes, offset: int, maxlen: int = 64) -> str:
    chunk = data[offset : offset + maxlen]
    decoded = _decode_xor_ff(chunk)
    out: list[str] = []
    for b in decoded:
        if b in (0x00, 0xFF):
            break
        if 32 <= b < 127:
            out.append(chr(b))
        else:
            break
    return "".join(out)


@dataclass
class SgoHeader:
    path: Path
    file_size: int
    version: int
    name_ptr: int
    file_length: int
    internal_name: str
    trailer: bytes
    index_ident: int = 0
    index_baudrate: int = 0
    index_rei: int = 0
    index_acp: int = 0
    index_sa2: int = 0
    index_datablock: int = 0


@dataclass
class SgoDataBlock:
    """Um Datenblock no sentido ODIS FlashEcu.loadFlashFile."""

    file_offset: int
    data_start: int
    data_size: int
    decomp_size: int
    check_start: int
    check_end: int
    erase_start: int
    erase_end: int
    checksum: int
    data_format: int
    encoded_offset: int
    payload: bytes

    @property
    def erase_end_inclusive(self) -> int:
        return self.erase_end

    def kwp_ok_for_h76(self) -> bool:
        return self.data_start == 0x2000 and self.data_size == H76_DATA_SIZE


@dataclass
class SgoFlashImage:
    header: SgoHeader
    sa2: bytes
    blocks: list[SgoDataBlock] = field(default_factory=list)

    @property
    def block(self) -> SgoDataBlock:
        if not self.blocks:
            raise ValueError("SGO sem datablock")
        return self.blocks[0]


@dataclass
class ExtractResult:
    sgo_path: Path
    bin_path: Path
    header: SgoHeader
    payload_offset: int
    payload_size: int
    decoded: bytes
    part_numbers: list[str]
    software_hints: list[str]
    warnings: list[str]
    sa2: bytes = b""
    datablock: Optional[SgoDataBlock] = None
    method: str = "odis_datablock"


def parse_sgo_header(sgo_path: str | Path) -> SgoHeader:
    path = Path(sgo_path)
    data = path.read_bytes()
    if data[:16] != SGO_MAGIC or data[0x10] != 0x00:
        raise ValueError(f"Não é SGML Object File válido: {path}")
    if len(data) < 0x40:
        raise ValueError(f"SGO demasiado curto: {path}")

    version = struct.unpack_from("<I", data, 0x11)[0]
    name_ptr = struct.unpack_from("<I", data, 0x19)[0]
    file_length = struct.unpack_from("<I", data, 0x2D)[0]

    index_ident = name_ptr
    index_baudrate = struct.unpack_from("<I", data, 0x1D)[0]
    index_rei = struct.unpack_from("<I", data, 0x21)[0]
    index_acp = struct.unpack_from("<I", data, 0x25)[0]
    index_sa2 = struct.unpack_from("<I", data, 0x29)[0]
    index_datablock = file_length

    if name_ptr >= len(data):
        raise ValueError(f"Ponteiro de nome inválido: 0x{name_ptr:X}")
    if file_length > len(data):
        raise ValueError(
            f"fileLength 0x{file_length:X} maior que o arquivo ({len(data)})"
        )

    trailer = data[file_length : file_length + TRAILER_LEN]
    internal = _decode_name_at(data, name_ptr)
    return SgoHeader(
        path=path,
        file_size=len(data),
        version=version,
        name_ptr=name_ptr,
        file_length=file_length,
        internal_name=internal,
        trailer=trailer,
        index_ident=index_ident,
        index_baudrate=index_baudrate,
        index_rei=index_rei,
        index_acp=index_acp,
        index_sa2=index_sa2,
        index_datablock=index_datablock,
    )


def parse_sa2_tape(data: bytes, index_sa2: int) -> bytes:
    """SA2 no SGO: U32 LE comprimento + tape (ODIS indexSA2, ex. 439)."""
    if index_sa2 + 4 > len(data):
        raise ValueError(f"indexSA2 inválido: {index_sa2}")
    n = struct.unpack_from("<I", data, index_sa2)[0]
    if n < 8 or n > 64 or index_sa2 + 4 + n > len(data):
        raise ValueError(f"Comprimento SA2 inválido: {n} @ {index_sa2}")
    tape = data[index_sa2 + 4 : index_sa2 + 4 + n]
    if tape[0] != 0x68 or tape[-1] != 0x4C:
        raise ValueError(f"Tape SA2 inesperado: {tape.hex()}")
    return bytes(tape)


def _parse_datablock_header(hdr: bytes, file_offset: int) -> dict:
    if len(hdr) < DATABLOCK_HEADER_LEN:
        raise ValueError("Header de datablock curto")
    data_start = _u24be(hdr, 0)
    data_size = int.from_bytes(hdr[3:7], "big")
    check_start = _u24be(hdr, 7)
    check_end = _u24be(hdr, 10)
    erase_start = _u24be(hdr, 13)
    erase_end = _u24be(hdr, 16)
    checksum = int.from_bytes(hdr[19:21], "big")
    # decomp U24 LE (00 E0 0D = 0xDE000) + DataFormat no último byte
    decomp_size = int.from_bytes(hdr[21:24], "little")
    data_format = hdr[24]
    decomp_le32 = struct.unpack_from("<I", hdr, 21)[0] & 0x00FFFFFF
    if decomp_size != data_size and decomp_le32 == data_size:
        decomp_size = decomp_le32
    if data_size == 0 or data_size > 2_000_000:
        raise ValueError(f"DataSize inválido: {data_size} @ {file_offset}")
    return {
        "data_start": data_start,
        "data_size": data_size,
        "decomp_size": decomp_size,
        "check_start": check_start,
        "check_end": check_end,
        "erase_start": erase_start,
        "erase_end": erase_end,
        "checksum": checksum,
        "data_format": data_format,
    }


def parse_sgo_flash(sgo_path: str | Path) -> SgoFlashImage:
    """Parser no estilo ODIS SgoParser + FlashEcu.loadFlashFile."""
    path = Path(sgo_path)
    data = path.read_bytes()
    header = parse_sgo_header(path)
    sa2 = parse_sa2_tape(data, header.index_sa2)

    table_off = header.index_datablock
    if table_off + 8 > len(data):
        raise ValueError(f"Tabela de datablock fora do arquivo: {table_off}")
    nblocks = struct.unpack_from("<I", data, table_off)[0]
    if nblocks < 1 or nblocks > 16:
        raise ValueError(f"nrOfDataBlocks inválido: {nblocks}")

    blocks: list[SgoDataBlock] = []
    for i in range(nblocks):
        db_off = struct.unpack_from("<I", data, table_off + 4 + 4 * i)[0]
        logger.info("dbIndex %d = %d", i, db_off)
        meta = _parse_datablock_header(data[db_off : db_off + DATABLOCK_HEADER_LEN], db_off)
        enc_off = db_off + DATABLOCK_HEADER_LEN
        encoded = data[enc_off : enc_off + meta["data_size"]]
        if len(encoded) != meta["data_size"]:
            raise ValueError(
                f"Payload incompleto: {len(encoded)} != {meta['data_size']} @ {enc_off}"
            )
        if meta["data_format"] not in (0,):
            raise ValueError(f"DataFormat={meta['data_format']} não suportado (só 0=plain)")
        payload = _decode_xor_ff(encoded)
        block = SgoDataBlock(
            file_offset=db_off,
            encoded_offset=enc_off,
            payload=payload,
            **meta,
        )
        logger.info(
            "Datenblock start=0x%X size=0x%X erase=0x%X..0x%X checksum=%d format=%d",
            block.data_start,
            block.data_size,
            block.erase_start,
            block.erase_end,
            block.checksum,
            block.data_format,
        )
        blocks.append(block)

    return SgoFlashImage(header=header, sa2=sa2, blocks=blocks)


def _guess_flash_size(file_length: int, data: bytes | None = None) -> int:
    """Fallback legado (últimos N bytes). Preferir parse_sgo_flash()."""
    candidates: list[tuple[int, int, int]] = []
    for size in KNOWN_FLASH_SIZES:
        if file_length <= size:
            continue
        residual = file_length - size
        if residual < 0x100:
            continue
        score = 0
        if size == H76_DATA_SIZE:
            score += 80
        if abs(residual - 0x1E1E5) < 0x20:
            score += 20
        if size == 0xC0000:
            score -= 30
        if data is not None:
            start = file_length - size
            encoded = data[start:file_length]
            if len(encoded) == size:
                decoded = _decode_xor_ff(encoded)
                parts = _find_part_numbers(decoded)
                if parts:
                    score += 50
        candidates.append((score, -residual, size))
    if not candidates:
        raise ValueError(
            f"Não foi possível estimar tamanho de flash a partir de fileLength=0x{file_length:X}"
        )
    candidates.sort(reverse=True)
    return candidates[0][2]


def _find_part_numbers(data: bytes) -> list[str]:
    text = data.decode("latin-1", errors="ignore")
    found = re.findall(r"09G\s?927\s?750[A-Z0-9]{0,4}", text, flags=re.IGNORECASE)
    out: list[str] = []
    for f in found:
        cleaned = re.sub(r"\s+", "", f.upper())
        if cleaned not in out:
            out.append(cleaned)
    return out


def _find_sw_hints(data: bytes, limit: int = 4096) -> list[str]:
    window = data[:limit]
    hints: list[str] = []
    for m in re.finditer(rb"(?<![0-9])([0-9]{4})(?![0-9])", window):
        s = m.group(1).decode("ascii")
        if s not in hints and s not in ("0000", "FFFF"):
            hints.append(s)
        if len(hints) >= 12:
            break
    for m in re.finditer(rb"[A-Z0-9_]{4,}\.MOT", window):
        s = m.group(0).decode("ascii", errors="ignore")
        if s not in hints:
            hints.append(s)
    return hints


def extract_sgo_to_bin(
    sgo_path: str | Path,
    output_path: str | Path | None = None,
    flash_size: int | None = None,
    overwrite: bool = True,
) -> ExtractResult:
    """
    Extrai o payload do Datenblock ODIS (XOR 0xFF).

    `flash_size` só entra no fallback legado se o parser ODIS falhar.
    """
    path = Path(sgo_path)
    warnings: list[str] = []
    method = "odis_datablock"
    datablock: Optional[SgoDataBlock] = None
    sa2 = b""
    decoded: bytes
    payload_offset: int
    payload_size: int
    header: SgoHeader

    use_odis = flash_size is None
    if use_odis:
        try:
            image = parse_sgo_flash(path)
            header = image.header
            sa2 = image.sa2
            datablock = image.block
            decoded = datablock.payload
            payload_offset = datablock.encoded_offset
            payload_size = datablock.data_size
            if datablock.data_size == H97_DATA_SIZE:
                warnings.append(
                    "Datablock 0xEE000 (H97 / JE_2169). No TCM H76 isto toma NRC 0x31 "
                    "no RequestDownload — não use neste brick."
                )
            elif not datablock.kwp_ok_for_h76():
                warnings.append(
                    f"Mapa inesperado start=0x{datablock.data_start:X} "
                    f"size=0x{datablock.data_size:X} (H76 esperado 0x2000/0xDE000)."
                )
        except Exception as exc:
            logger.warning("Parser ODIS falhou (%s) — fallback legado", exc)
            use_odis = False
            warnings.append(
                f"Parser ODIS falhou ({exc}); extração legado (cauda XOR 0xFF). "
                "Não grave este BIN no 09G se o SGO for KM/FD/LM."
            )

    if not use_odis:
        method = "legacy_tail"
        data = path.read_bytes()
        header = parse_sgo_header(path)
        payload_size = flash_size or _guess_flash_size(header.file_length, data)
        payload_offset = header.file_length - payload_size
        encoded = data[payload_offset : payload_offset + payload_size]
        if len(encoded) != payload_size:
            raise ValueError(
                f"Payload incompleto: esperado 0x{payload_size:X}, lido {len(encoded)}"
            )
        decoded = _decode_xor_ff(encoded)

    parts = _find_part_numbers(decoded)
    sw_hints = _find_sw_hints(decoded)
    if not parts:
        warnings.append(
            "Nenhum part number 09G927750* encontrado após XOR 0xFF — "
            "verifique se o arquivo é o SGO certo."
        )

    out = Path(output_path) if output_path else path.with_suffix(".bin")
    if out.exists() and not overwrite:
        raise FileExistsError(f"Já existe: {out}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(decoded)

    logger.info(
        "SGO→BIN [%s]: %s → %s (offset=0x%X size=0x%X start=0x%X parts=%s)",
        method,
        path.name,
        out,
        payload_offset,
        payload_size,
        datablock.data_start if datablock else 0,
        parts,
    )

    return ExtractResult(
        sgo_path=path,
        bin_path=out,
        header=header,
        payload_offset=payload_offset,
        payload_size=payload_size,
        decoded=decoded,
        part_numbers=parts,
        software_hints=sw_hints,
        warnings=warnings,
        sa2=sa2,
        datablock=datablock,
        method=method,
    )


def extract_result_summary(result: ExtractResult) -> str:
    h = result.header
    lines = [
        f"SGO: {result.sgo_path.name}",
        f"Nome interno: {h.internal_name}",
        f"Método: {result.method}",
        f"fileLength: 0x{h.file_length:X}  trailer: {h.trailer.hex()}",
        f"Payload @ 0x{result.payload_offset:X}  size 0x{result.payload_size:X}",
        f"BIN: {result.bin_path}",
        f"Part numbers: {', '.join(result.part_numbers) or '(nenhum)'}",
        f"Hints SW/MOT: {', '.join(result.software_hints[:8]) or '(nenhum)'}",
    ]
    if result.sa2:
        lines.append(f"SA2: {result.sa2.hex()}")
    if result.datablock:
        b = result.datablock
        lines.append(
            f"Datenblock ODIS: start=0x{b.data_start:X} size=0x{b.data_size:X} "
            f"erase=0x{b.erase_start:X}..0x{b.erase_end:X} checksum={b.checksum} "
            f"format={b.data_format}"
        )
        addr3 = " ".join(f"{x:02X}" for x in b.data_start.to_bytes(3, "big"))
        size3 = " ".join(f"{x:02X}" for x in b.data_size.to_bytes(3, "big"))
        lines.append(f"KWP 0x34: 34 {addr3} 00 {size3}")
    for w in result.warnings:
        lines.append(f"AVISO: {w}")
    return "\n".join(lines)


def find_companion_sgo(bin_path: str | Path) -> Optional[Path]:
    p = Path(bin_path)
    search = [
        p.with_suffix(".sgo"),
        p.parent / f"{p.stem}.sgo",
        Path.home() / "Desktop" / "Arquivos" / "SGO" / f"{p.stem}.sgo",
    ]
    try:
        from config_09g import DEFAULT_SGO_DIR

        search.append(DEFAULT_SGO_DIR / f"{p.stem}.sgo")
    except Exception:
        pass
    seen: set[str] = set()
    for cand in search:
        key = str(cand).lower()
        if key in seen:
            continue
        seen.add(key)
        if cand.is_file():
            return cand
    return None


if __name__ == "__main__":
    import argparse
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    ap = argparse.ArgumentParser(description="Extrai BIN (Datenblock ODIS, XOR 0xFF) de SGO 09G")
    ap.add_argument("sgo", type=str, help="Arquivo .sgo")
    ap.add_argument("-o", "--output", type=str, default="", help="Saída .bin")
    ap.add_argument(
        "--size",
        type=lambda s: int(s, 0),
        default=0,
        help="Força fallback legado com este tamanho (ex. 0xC0000)",
    )
    args = ap.parse_args()
    try:
        res = extract_sgo_to_bin(
            args.sgo,
            output_path=args.output or None,
            flash_size=args.size or None,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"ERRO: {exc}", file=sys.stderr)
        sys.exit(1)
    print(extract_result_summary(res))
