"""
Carregamento e validação de imagens BIN do TCM 09G.

Funções:
  - load_bin(path) -> bytes
  - validate_bin_for_09g(data) -> (ok, mensagem)
  - extract_bin_info(data) -> dict  (best-effort / placeholders)
  - check_compatibility(ecu_info, bin_info) -> (ok, mensagem)
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Optional, Tuple

from config_09g import (
    EXPECTED_BIN_SIZES,
    EXPECTED_PART_PREFIXES,
    FLASH_SIZE_BYTES,
    TARGET_SOFTWARE_VERSION,
)

logger = logging.getLogger("09g_recovery.bin")


def load_bin(bin_path: str | Path) -> bytes:
    path = Path(bin_path)
    if not path.is_file():
        raise FileNotFoundError(f"BIN não encontrado: {path}")
    data = path.read_bytes()
    logger.info("BIN carregado: %s (%d bytes / 0x%X)", path, len(data), len(data))
    return data


def validate_bin_for_09g(bin_data: bytes) -> Tuple[bool, str]:
    """
    Validações conservadoras — aborta se o tamanho for claramente errado.
    Não garante que o BIN seja do part number correto.
    """
    size = len(bin_data)
    if size == 0:
        return False, "BIN vazio"

    if size == 0xC0000:
        msg = (
            f"BIN 0xC0000 ({size} bytes) é a extração antiga (cauda do SGO). "
            "O ODIS grava 0xDE000 @ 0x2000. Passe o .sgo."
        )
        logger.warning(msg)
        return False, msg

    if size not in EXPECTED_BIN_SIZES and size != FLASH_SIZE_BYTES:
        msg = (
            f"Tamanho do BIN ({size} / 0x{size:X}) não está na lista esperada "
            f"{[hex(s) for s in EXPECTED_BIN_SIZES]} nem em FLASH_SIZE_BYTES="
            f"0x{FLASH_SIZE_BYTES:X}."
        )
        logger.warning(msg)
        return False, msg

    # Heurística: BIN totalmente 0xFF ou 0x00 é suspeito
    if all(b == 0xFF for b in bin_data):
        return False, "BIN inteiro 0xFF — imagem inválida/apagada"
    if all(b == 0x00 for b in bin_data):
        return False, "BIN inteiro 0x00 — imagem inválida"

    # Pouca entropia no início pode indicar padding errado
    head = bin_data[:256]
    if head.count(0xFF) > 250:
        logger.warning("Cabeçalho quase todo 0xFF — verifique offset do BIN no SGO")

    return True, f"BIN OK — tamanho {size} (0x{size:X})"


def _find_ascii_part_numbers(data: bytes) -> list[str]:
    """Procura strings tipo 09G927750xx no BIN."""
    text = data.decode("latin-1", errors="ignore")
    found = re.findall(r"09G\s?927\s?750[A-Z0-9]{0,4}", text, flags=re.IGNORECASE)
    # Normaliza espaços
    norm = []
    for f in found:
        cleaned = re.sub(r"\s+", "", f.upper())
        if cleaned not in norm:
            norm.append(cleaned)
    return norm


def _find_version_like(data: bytes) -> list[str]:
    """Heurística fraca para versões de SW (ex.: 0001, V1.0 — PLACEHOLDER)."""
    # Procura padrões comuns perto de part numbers — ajuste após RE
    text = data[:4096].decode("latin-1", errors="ignore")
    return re.findall(r"\b[0-9]{4,6}\b", text)[:10]


def extract_bin_info(bin_data: bytes) -> dict:
    """
    Extrai metadados best-effort do BIN.

    PLACEHOLDER: offsets exatos de part number / versão no 09G variam.
    Ajuste conforme header conhecido do SGO ou mapa de memória.
    """
    info: dict = {
        "size": len(bin_data),
        "size_hex": f"0x{len(bin_data):X}",
        "part_numbers_found": _find_ascii_part_numbers(bin_data),
        "version_candidates": _find_version_like(bin_data),
    }
    if info["part_numbers_found"]:
        info["part_number"] = info["part_numbers_found"][0]
    else:
        info["part_number"] = None
        logger.warning(
            "Nenhum part number 09G927750* encontrado no BIN — "
            "validação de compatibilidade ficará limitada"
        )
    logger.info("BIN info: %s", info)
    return info


def load_and_validate(bin_path: str | Path) -> Tuple[bytes, dict]:
    data = load_bin(bin_path)
    ok, msg = validate_bin_for_09g(data)
    if not ok:
        raise ValueError(msg)
    logger.info(msg)
    info = extract_bin_info(data)
    return data, info


def compare_with_sgo_meta(
    bin_data: bytes,
    sgo_path: Optional[str | Path] = None,
) -> Tuple[bool, str]:
    """
    Comparação opcional com metadados de um SGO.

    PLACEHOLDER: parsing completo de SGO VAG não está implementado.
    Se sgo_path for fornecido, apenas verifica existência e tamanho relativo.
    """
    if sgo_path is None:
        return True, "Sem SGO para comparar"

    path = Path(sgo_path)
    if not path.is_file():
        return False, f"SGO não encontrado: {path}"

    sgo_size = path.stat().st_size
    # SGO costuma ser maior que o BIN (headers/containers)
    if sgo_size < len(bin_data):
        return (
            False,
            f"SGO ({sgo_size}) menor que BIN ({len(bin_data)}) — arquivo suspeito",
        )
    logger.info(
        "SGO presente (%d bytes). Parsing estruturado NÃO implementado — "
        "confirme manualmente que o BIN veio deste SGO.",
        sgo_size,
    )
    return True, f"SGO OK (tamanho {sgo_size}); parsing detalhado não implementado"


def check_compatibility(ecu_info: dict, bin_info: dict) -> Tuple[bool, str]:
    """
    Compara identificação da ECU com metadados do BIN.
    Retorna (ok_para_prosseguir, mensagem).
    Política: aviso em downgrade/mismatch; bloqueia só se part number
    claramente de outra família.
    """
    messages: list[str] = []
    ok = True

    ecu_pn = (
        ecu_info.get("part_number")
        or ecu_info.get("legacy_8A")
        or ""
    )
    bin_pn = bin_info.get("part_number") or ""
    ecu_pn_norm = re.sub(r"\s+", "", str(ecu_pn).upper())
    bin_pn_norm = re.sub(r"\s+", "", str(bin_pn).upper())

    def _family_ok(pn: str) -> bool:
        if not pn:
            return True  # desconhecido — não bloqueia
        return any(
            pn.startswith(re.sub(r"\s+", "", p.upper()))
            for p in EXPECTED_PART_PREFIXES
        )

    if ecu_pn_norm and not _family_ok(ecu_pn_norm):
        ok = False
        messages.append(
            f"Part number da ECU '{ecu_pn}' fora da família 09G927750* — ABORTAR"
        )

    if bin_pn_norm and not _family_ok(bin_pn_norm):
        ok = False
        messages.append(
            f"Part number do BIN '{bin_pn}' fora da família 09G927750* — ABORTAR"
        )

    if ecu_pn_norm and bin_pn_norm and ecu_pn_norm != bin_pn_norm:
        messages.append(
            f"AVISO: part number ECU ({ecu_pn_norm}) != BIN ({bin_pn_norm}). "
            "Pode ser variação de índice (JE/JF/...) — confirme antes de gravar."
        )

    ecu_sw = str(ecu_info.get("software_version") or "")
    bin_sw = str(bin_info.get("software_version") or "")
    bin_versions = bin_info.get("version_candidates") or []

    # Alvo conhecido do usuário: SW 1377 — alertar se BIN for outra (ex.: 2169)
    if bin_sw and bin_sw != TARGET_SOFTWARE_VERSION:
        messages.append(
            f"AVISO CRÍTICO: BIN SW={bin_sw} != alvo brickado SW={TARGET_SOFTWARE_VERSION} "
            f"(H76S1377). JE_2169 NÃO é o SGO original — upgrade/mismatch."
        )
    if "2169" in bin_versions or (bin_info.get("part_number") and bin_sw == "2169"):
        messages.append(
            "AVISO: imagem 2169 é maior/diferente da família ~888 KiB (1377). "
            "Só grave se tiver certeza do mapa de flash e da key."
        )

    if ecu_sw and bin_versions:
        messages.append(
            f"SW ECU='{ecu_sw}' / candidatos no BIN={bin_versions[:5]} — "
            "verifique se é downgrade."
        )

    if not messages:
        messages.append("Compatibilidade: sem inconsistências detectáveis (dados limitados)")

    result = " | ".join(messages)
    logger.info("check_compatibility ok=%s — %s", ok, result)
    return ok, result
