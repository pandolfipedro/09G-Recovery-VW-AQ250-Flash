"""
Flash / identify TCM 09G via KWP2000 + VW TP 2.0 (J2534).

Sequência alinhada ao ODIS Engineering (engine.log, 09G927750LM_1919 / KM):
  1. TP20 addr 0x02
  2. 1A 9B / 1A 9C
  3. 10 85 (NRC 33) → 27 01/02 SA2 → 10 85 → 50 85
  4. ECU derruba TP20 → reopen
  5. 27 01/02 de novo
  6. 34 RequestDownload  — addr 0x002000 size 0x0DE000
  7. 31 C4 erase start/end 3 bytes + fingerprint 6 bytes
  8. 33 C4 até 73 C4 00 (não fechar o canal se ainda responder)
  9. 36 TransferData chunks de 253 (74 FE), sem contador
 10. 37 exit, 31 C5 checksum do SGO, 82 stop

O VAS “erro 22” é NRC 0x22. O ODIS falhou ~40 s em TransferDataDownload
com o link preso em REOPENING *depois* do erase OK — o Datenblock em si
estava certo (0xDE000 @ 0x2000). JE_2169 (0xEE000) toma 7F 34 31.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from bin_loader import extract_bin_info, validate_bin_for_09g
from config_09g import (
    FLASH_BASE_ADDRESS,
    FLASH_BLOCK_SIZE,
    H76_MAX_DATA_SIZE,
    H97_DATA_SIZE,
    J2534_BAUD,
    KWP_ERASE_FINGERPRINT,
    RuntimeConfig,
    SECURITY_LEVEL_REQUEST,
    SECURITY_LEVEL_SEND_KEY,
)
from j2534_wrapper import J2534Device, J2534Error
from kwp_client import KwpClient, KwpNegativeResponse, parse_identification_ascii
from sgo_extract import find_companion_sgo, parse_sgo_flash
from tp20 import (
    Tp20Channel,
    Tp20Disconnected,
    Tp20Error,
    Tp20Timeout,
    open_tp20_channel,
    reopen_tp20_channel,
)
from uds_client import compute_key_09g
from utils import confirm_dangerous_action, to_hex

logger = logging.getLogger("09g_recovery.flash_kwp")

KWP_TCM_ADDR: int = 0x02
KWP_SESSION_DEVELOPMENT: int = 0x89
KWP_SESSION_FLASH: int = 0x85


@dataclass
class FlashImage:
    payload: bytes
    data_start: int
    erase_start: int
    erase_end: int
    check_start: int
    check_end: int
    checksum: int
    source: str
    part_numbers: list[str]


def load_flash_image(path: str | Path) -> FlashImage:
    """Carrega SGO (parser ODIS) ou BIN extraído do Datenblock."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(p)

    if p.suffix.lower() == ".sgo":
        image = parse_sgo_flash(p)
        block = image.block
        _reject_h97(block.data_size, p.name)
        info = extract_bin_info(block.payload)
        return FlashImage(
            payload=block.payload,
            data_start=block.data_start,
            erase_start=block.erase_start,
            erase_end=block.erase_end,
            check_start=block.check_start,
            check_end=block.check_end,
            checksum=block.checksum,
            source=f"sgo:{p.name}",
            part_numbers=info.get("part_numbers_found") or [],
        )

    sgo = find_companion_sgo(p)
    if sgo is not None:
        logger.info("BIN com SGO ao lado (%s) — usando Datenblock ODIS", sgo.name)
        return load_flash_image(sgo)

    data = p.read_bytes()
    if len(data) == 0xC0000:
        raise ValueError(
            f"{p.name} tem 0xC0000 bytes — extração antiga (cauda do SGO), "
            "não é o Datenblock do ODIS (0xDE000 @ 0x2000). "
            "Passe o .sgo (KM_1703 / FD_1124) para reextrair."
        )
    _reject_h97(len(data), p.name)
    ok, msg = validate_bin_for_09g(data)
    if not ok:
        raise ValueError(msg)
    info = extract_bin_info(data)
    if len(data) != H76_MAX_DATA_SIZE:
        raise ValueError(
            f"BIN {p.name} size=0x{len(data):X} não é o Datenblock H76 "
            f"(0x{H76_MAX_DATA_SIZE:X}). Use o .sgo."
        )
    logger.warning(
        "BIN 0xDE000 sem SGO — assumindo start=0x2000; checksum C5 = soma 16 "
        "(o ODIS usa o checksum do header do SGO)."
    )
    start = FLASH_BASE_ADDRESS
    end = start + len(data) - 1
    return FlashImage(
        payload=data,
        data_start=start,
        erase_start=start,
        erase_end=end,
        check_start=start,
        check_end=end,
        checksum=sum(data) & 0xFFFF,
        source=f"bin:{p.name}",
        part_numbers=info.get("part_numbers_found") or [],
    )


def _reject_h97(size: int, name: str) -> None:
    if size == H97_DATA_SIZE or size == 0xD0000:
        raise ValueError(
            f"{name} é mapa H97 (size=0x{size:X} / 0xEE000). "
            "No H76 o ECU responde 7F 34 31 (requestOutOfRange). "
            "Use 09G927750KM_1703.sgo ou FD_1124.sgo."
        )


def _open_device(cfg: RuntimeConfig) -> J2534Device:
    return J2534Device(cfg.dll_path, device_name=cfg.device_name or "")


def _kwp_on_channel(ch: Tp20Channel, cfg: RuntimeConfig) -> KwpClient:
    return KwpClient(ch, dry_run=cfg.dry_run)


def _drain(ch: Tp20Channel, timeout_s: float = 0.2) -> None:
    try:
        if ch.drain_control(timeout_s=timeout_s):
            return
        extra = ch.recv_only(timeout_s=0.05)
        logger.info("KWP leftover: %s", to_hex(extra))
    except Tp20Disconnected:
        logger.info("TP20 A8 no drain (normal após 10 85)")
    except Tp20Timeout:
        pass


def _ident(kwp: KwpClient) -> None:
    for opt in (0x9B, 0x9C):
        try:
            raw = kwp.read_ecu_identification(opt)
            parsed = parse_identification_ascii(raw)
            logger.info("1A %02X: %s", opt, parsed)
        except (KwpNegativeResponse, Tp20Error) as exc:
            logger.warning("1A %02X: %s", opt, exc)


def _security_sa2(kwp: KwpClient) -> None:
    seed = kwp.security_request_seed(SECURITY_LEVEL_REQUEST)
    logger.info("Seed (%d bytes): %s", len(seed), to_hex(seed))
    if not seed or seed == b"\x00" * len(seed):
        logger.info("Seed zerado — security não exigido")
        return
    key = compute_key_09g(seed, level=SECURITY_LEVEL_REQUEST)
    logger.info("Key (%d bytes): %s", len(key), to_hex(key))
    kwp.security_send_key(SECURITY_LEVEL_SEND_KEY, key)
    logger.info("SecurityAccess 27 02 OK")


def _enter_programming(kwp: KwpClient) -> None:
    """VAS: 10 85 → 7F 10 33 → 27 → 10 85 → 50 85."""
    try:
        kwp.start_diagnostic_session(KWP_SESSION_FLASH)
        logger.info("Sessão 0x85 OK de primeira")
        return
    except KwpNegativeResponse as exc:
        if exc.code != 0x33:
            raise
        logger.info("10 85 → NRC 0x33 (como VAS) — SecurityAccess")
    _security_sa2(kwp)
    kwp.start_diagnostic_session(KWP_SESSION_FLASH)
    logger.info("Sessão KWP 0x85 OK após security")


def _open_flash_session(
    device: J2534Device,
    cfg: RuntimeConfig,
    ecu_addr: int,
    baud: int,
    timeout: float,
) -> tuple[Tp20Channel, KwpClient]:
    """TP20 + 10 85 + SA2 (mesmo handshake do flash, sem 34/36)."""
    logger.info("Handshake VAS/ODIS — sessão programming 0x85")
    ch = open_tp20_channel(device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout)
    kwp = _kwp_on_channel(ch, cfg)
    _drain(ch)
    try:
        kwp.tester_present()
    except (KwpNegativeResponse, Tp20Error) as exc:
        logger.debug("3E: %s", exc)
    _ident(kwp)
    _enter_programming(kwp)
    dropped = False
    try:
        dropped = ch.drain_control(timeout_s=0.4)
    except Tp20Disconnected:
        dropped = True
    if dropped:
        logger.info("TP20 caiu após 0x85 (A8) — como o VAS, reabrindo")
    else:
        logger.info("Aguardando reboot TP20 pós-0x85 (VAS: TP_CONN_LOST)")
    ch = reopen_tp20_channel(
        device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout, old=ch, attempts=15, delay_s=1.0
    )
    kwp = _kwp_on_channel(ch, cfg)
    _ident(kwp)
    try:
        _security_sa2(kwp)
    except (KwpNegativeResponse, Tp20Error) as exc:
        logger.warning("SA2 pós-reopen: %s — tentando 10 85", exc)
        _enter_programming(kwp)
    return ch, kwp


def _finish_session(kwp: KwpClient, ch: Tp20Channel) -> None:
    """82 stopCommunication. Não mandar 11 01 — o 09G responde 7F 11 11 e pode mandar A8."""
    time.sleep(1.5)
    try:
        kwp.stop_communication()
    except (KwpNegativeResponse, Tp20Error) as exc:
        logger.debug("82: %s", exc)
    ch.close_channel()


def _commit_checksum(kwp: KwpClient, img: FlashImage) -> None:
    """31 C5 + poll 33 C5 até 73 C5 00. Sem 82 no meio."""
    logger.info(
        "Checksum 31 C5 start=0x%06X end=0x%06X crc=0x%04X — NÃO enviar 82 até 73 C5 00",
        img.check_start,
        img.check_end,
        img.checksum,
    )
    try:
        kwp.checksum_flash(img.check_start, img.check_end, img.checksum)
    except KwpNegativeResponse as exc:
        raise Tp20Error(
            f"31 C5 recusado NRC 0x{exc.code:02X}. "
            "O TCM exige C5 na mesma sessão do download; se 34/37 já rodou nesta "
            "sessão e ainda assim 0x22, só resta flash completo (com erase+36)."
        ) from exc
    logger.info("Checksum 31 C5 → 71 C5 — aguardando 33 C5 (NRC 0x23 = ainda calculando)")
    _wait_routine_result(kwp, 0xC5, timeout_s=90.0, required=True, initial_delay_s=1.0)
    logger.info("Checksum OK (73 C5 00) — imagem validada; agora sim 82")


def identify_kwp(cfg: Optional[RuntimeConfig] = None, ecu_addr: int = KWP_TCM_ADDR) -> dict:
    """Abre TP2.0 + lê identificação KWP 0x1A (VAS usa 1A 9B no 09G)."""
    cfg = cfg or RuntimeConfig()
    timeout = 2.5
    if cfg.mode in ("rescue", "bench"):
        timeout = 4.0 if cfg.mode == "rescue" else 6.0
    info: dict = {}
    device = _open_device(cfg)
    try:
        device.open()
        ch = open_tp20_channel(
            device,
            ecu_addr=ecu_addr,
            baud=cfg.baud or J2534_BAUD,
            timeout_s=timeout,
        )
        kwp = _kwp_on_channel(ch, cfg)
        try:
            kwp.tester_present()
        except (KwpNegativeResponse, Tp20Error) as exc:
            logger.debug("3E pós-open: %s", exc)
        for opt in (0x9B, 0x9C, 0x91, 0x90, 0x86, 0x80):
            try:
                raw = kwp.read_ecu_identification(opt)
                parsed = parse_identification_ascii(raw)
                parsed["option"] = f"0x{opt:02X}"
                info.update(parsed)
                logger.info("ID KWP: %s", info)
                break
            except (KwpNegativeResponse, Tp20Error) as exc:
                logger.warning("1A %02X falhou: %s", opt, exc)
        ch.close_channel()
        return info
    finally:
        device.close()


def _request_download_exact(kwp: KwpClient, addr: int, size: int) -> tuple[int, bytes]:
    logger.info("RequestDownload ISO14230 addr=0x%06X size=0x%X (Datenblock ODIS)", addr, size)
    resp = kwp.request_download(addr, size, fmt=0x00)
    block = kwp.download_block_size(resp)
    logger.info("0x34 OK block=%d resp=%s", block, to_hex(resp))
    return block, resp


def _request_download_or_recover(
    kwp: KwpClient,
    ch: Tp20Channel,
    device: J2534Device,
    img: FlashImage,
    cfg: RuntimeConfig,
    ecu_addr: int,
    baud: int,
    timeout: float,
) -> tuple[int, Tp20Channel, KwpClient]:
    """0x34; se 0x22 (janela presa do checksum-only), 82 + reopen e tenta de novo."""
    try:
        block, _resp = _request_download_exact(kwp, img.data_start, len(img.payload))
        return block, ch, kwp
    except KwpNegativeResponse as exc:
        if exc.code != 0x22:
            raise
        logger.warning(
            "0x34 NRC 0x22 — possível janela presa. 82 + reopen e retry. "
            "Se falhar de novo: ignição OFF 10s, ON, e rode o flash outra vez."
        )
        try:
            kwp.stop_communication()
        except (KwpNegativeResponse, Tp20Error):
            pass
        ch = reopen_tp20_channel(
            device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout, old=ch, attempts=10, delay_s=1.5
        )
        kwp = _kwp_on_channel(ch, cfg)
        try:
            _security_sa2(kwp)
        except (KwpNegativeResponse, Tp20Error) as exc2:
            logger.warning("SA2 no retry 34: %s", exc2)
        block, _resp = _request_download_exact(kwp, img.data_start, len(img.payload))
        return block, ch, kwp


def _ident_after_flash(
    device: J2534Device,
    cfg: RuntimeConfig,
    ecu_addr: int,
    baud: int,
    timeout: float,
) -> None:
    logger.info("Pós-C5: aguardando 4s e relendo 1A 9B (esperado KM 1703 após ignição)")
    time.sleep(4.0)
    try:
        ch = open_tp20_channel(device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout)
        kwp = _kwp_on_channel(ch, cfg)
        _ident(kwp)
        ch.close_channel()
    except (Tp20Error, KwpNegativeResponse) as exc:
        logger.warning(
            "Identify pós-flash falhou (%s). Ignicao OFF ~10s, ON, depois: "
            "py -3.12-32 main.py --identify --mode rescue",
            exc,
        )


def _erase_odis(kwp: KwpClient, img: FlashImage) -> None:
    fp = KWP_ERASE_FINGERPRINT
    logger.info(
        "Erase 31 C4 start=0x%06X end=0x%06X fp=%s",
        img.erase_start,
        img.erase_end,
        to_hex(fp),
    )
    kwp.erase_flash(img.erase_start, img.erase_end, fingerprint=fp)
    logger.info("Erase 31 C4 → 71 C4 — aguardando resultado 33 C4")
    _wait_routine_result(kwp, 0xC4, timeout_s=15.0, required=True, initial_delay_s=0.4)


def _wait_routine_result(
    kwp: KwpClient,
    rid: int,
    timeout_s: float,
    required: bool,
    initial_delay_s: float = 0.5,
) -> bytes:
    """Poll 33 xx até 73 xx 00. NRC 0x21/0x23/0x78 = ainda processando (não abortar)."""
    busy = {0x21, 0x23, 0x78}
    deadline = time.monotonic() + timeout_s
    last: Optional[BaseException] = None
    last_res = b""
    time.sleep(initial_delay_s)
    while time.monotonic() < deadline:
        try:
            res = kwp.request_routine_results(rid)
            last_res = res
            logger.info("33 %02X: %s", rid, to_hex(res))
            if len(res) >= 3 and res[0] == 0x73 and res[1] == rid and res[2] == 0x00:
                return res
            if len(res) >= 3 and res[0] == 0x73 and res[1] == rid:
                raise Tp20Error(
                    f"rotina 0x{rid:02X} falhou: {to_hex(res)} "
                    "(checksum/resultado != 00 — imagem não foi ativada)"
                )
            last = Tp20Error(f"33 {rid:02X} ainda não OK: {to_hex(res)}")
        except KwpNegativeResponse as exc:
            last = exc
            if exc.code in busy:
                logger.info("33 %02X NRC 0x%02X (ainda processando) — retry", rid, exc.code)
            else:
                logger.info("33 %02X NRC 0x%02X — retry", rid, exc.code)
        except Tp20Timeout as exc:
            last = exc
            logger.info("33 %02X timeout — retry", rid)
        time.sleep(0.4)
    msg = f"33 {rid:02X} não confirmou em {timeout_s:.0f}s: {last or to_hex(last_res)}"
    if required:
        raise Tp20Error(
            msg + " — NÃO enviar 82 agora. Identificação continua da imagem antiga."
        )
    logger.warning("%s — seguindo", msg)
    return last_res


def _channel_alive(ch: Tp20Channel) -> bool:
    try:
        ch.keepalive()
        return True
    except Tp20Error:
        return False


def _transfer(kwp: KwpClient, ch: Tp20Channel, payload: bytes, block: int) -> None:
    use_seq = False
    sent = 0
    seq = 1
    t0 = time.monotonic()
    n = 0
    while sent < len(payload):
        chunk = payload[sent : sent + block]
        try:
            if use_seq:
                kwp.transfer_data(chunk, block_seq=seq)
            else:
                kwp.transfer_data(chunk)
        except KwpNegativeResponse as exc:
            if not use_seq and exc.code in (0x12, 0x13, 0x31, 0x75, 0x79):
                logger.warning("36 sem seq NRC 0x%02X — passando a 36+seq", exc.code)
                use_seq = True
                kwp.transfer_data(chunk, block_seq=seq)
            else:
                raise
        sent += len(chunk)
        seq = (seq + 1) & 0xFF or 1
        n += 1
        if n % 16 == 0 or sent == len(payload):
            logger.info(
                "Transfer %d/%d (%.1f%%) %.1fs",
                sent,
                len(payload),
                100.0 * sent / len(payload),
                time.monotonic() - t0,
            )
        if n % 8 == 0:
            try:
                ch.keepalive()
            except Tp20Error as exc:
                logger.debug("keepalive: %s", exc)
    logger.info("Transfer OK em %.1fs", time.monotonic() - t0)


def _open_download_then_exit(kwp: KwpClient, img: FlashImage) -> None:
    """
    34 RequestDownload + 37 TransferExit, sem 31 C4 e sem 36.
    Alguns TCM só aceitam 31 C5 com a janela de download aberta/fechada
    nesta sessão — os bytes já gravados no flash anterior ficam intactos.
    """
    logger.info(
        "Atalho C5: 0x34 @ 0x%06X size=0x%X SEM erase e SEM 36",
        img.data_start,
        len(img.payload),
    )
    _request_download_exact(kwp, img.data_start, len(img.payload))
    try:
        res = kwp.transfer_exit()
        logger.info("37 TransferExit: %s", to_hex(res))
    except KwpNegativeResponse as exc:
        logger.warning(
            "37 NRC 0x%02X (comum se não houve 36) — tentando 31 C5 assim mesmo",
            exc.code,
        )


def commit_checksum_kwp(
    bin_path: str | Path,
    cfg: Optional[RuntimeConfig] = None,
    ecu_addr: int = KWP_TCM_ADDR,
) -> bool:
    """
    Só o final: sessão 0x85 + 34 (sem erase/36) + 31 C5 até 73 C5 00.
    Não apaga e não reenvia o Dadosblock.
    """
    cfg = cfg or RuntimeConfig()
    img = load_flash_image(bin_path)
    logger.info(
        "COMMIT C5 %s check=0x%X..0x%X crc=0x%04X (34+37, sem C4/36)",
        img.source,
        img.check_start,
        img.check_end,
        img.checksum,
    )
    timeout = 5.0 if cfg.mode == "rescue" else 8.0 if cfg.mode == "bench" else 3.5
    baud = cfg.baud or J2534_BAUD

    if not cfg.dry_run and not cfg.skip_confirm:
        ok = confirm_dangerous_action(
            f"Checksum C5 only (no rewrite) addr=0x{ecu_addr:02X} {img.source} "
            f"range 0x{img.check_start:06X}..0x{img.check_end:06X} crc=0x{img.checksum:04X}.",
            expected="FLASH",
        )
        if not ok:
            logger.error("Aborted by user")
            return False

    device = _open_device(cfg)
    ch: Optional[Tp20Channel] = None
    try:
        device.open()
        ch, kwp = _open_flash_session(device, cfg, ecu_addr, baud, timeout)

        try:
            res = kwp.request_routine_results(0xC5)
            logger.info("33 C5 pré-start: %s", to_hex(res))
            if len(res) >= 3 and res[:3] == b"\x73\xc5\x00":
                logger.info("C5 já estava OK — não precisa 31 C5 de novo")
                _finish_session(kwp, ch)
                return True
        except KwpNegativeResponse as exc:
            if exc.code == 0x23:
                logger.info("C5 ainda processando (0x23) — só poll, sem 31 C5")
                _wait_routine_result(kwp, 0xC5, timeout_s=45.0, required=True)
                _finish_session(kwp, ch)
                return True
            logger.info("33 C5 pré-start NRC 0x%02X — precisa 34 nesta sessão", exc.code)
        except Tp20Timeout:
            logger.info("33 C5 pré-start timeout — precisa 34 nesta sessão")

        try:
            _open_download_then_exit(kwp, img)
        except KwpNegativeResponse as exc:
            raise Tp20Error(
                f"0x34 recusado NRC 0x{exc.code:02X}. Atalho inviável — "
                "precisa flash completo (34 + erase + 36 + C5 no mesmo link)."
            ) from exc

        _commit_checksum(kwp, img)
        _finish_session(kwp, ch)
        logger.info("Commit C5 finalizado (dry_run=%s)", cfg.dry_run)
        return True
    except (Tp20Error, J2534Error, KwpNegativeResponse, OSError, ValueError) as exc:
        logger.error("Commit C5 abortado: %s", exc)
        if ch is not None:
            try:
                ch.close_channel()
            except Exception:  # noqa: BLE001
                pass
        return False
    finally:
        device.close()


def flash_kwp(
    bin_path: str | Path,
    cfg: Optional[RuntimeConfig] = None,
    ecu_addr: int = KWP_TCM_ADDR,
) -> bool:
    """Flash KWP a partir do SGO (Datenblock ODIS) ou BIN 0xDE000."""
    cfg = cfg or RuntimeConfig()
    img = load_flash_image(bin_path)
    logger.info(
        "Flash image %s start=0x%X size=0x%X erase=0x%X..0x%X checksum=%d parts=%s",
        img.source,
        img.data_start,
        len(img.payload),
        img.erase_start,
        img.erase_end,
        img.checksum,
        img.part_numbers,
    )
    timeout = 5.0 if cfg.mode == "rescue" else 8.0 if cfg.mode == "bench" else 3.5
    baud = cfg.baud or J2534_BAUD

    if not cfg.dry_run and not cfg.skip_confirm:
        ok = confirm_dangerous_action(
            f"KWP/TP2.0 flash addr=0x{ecu_addr:02X} {img.source} "
            f"34 @ 0x{img.data_start:06X} size=0x{len(img.payload):X} "
            f"({len(img.payload)} bytes)."
        )
        if not ok:
            logger.error("Aborted by user")
            return False

    device = _open_device(cfg)
    ch: Optional[Tp20Channel] = None
    try:
        device.open()
        ch, kwp = _open_flash_session(device, cfg, ecu_addr, baud, timeout)

        block, ch, kwp = _request_download_or_recover(
            kwp, ch, device, img, cfg, ecu_addr, baud, timeout
        )
        # ECU manda 74 FE → 253; não capar em 0xF0
        cap = cfg.block_size or FLASH_BLOCK_SIZE
        if cap < 253:
            block = min(block, cap)
        else:
            block = min(block, 253)
        logger.info(
            "Download window 0x%06X..0x%06X (%d bytes) block=%d",
            img.data_start,
            img.erase_end,
            len(img.payload),
            block,
        )

        _erase_odis(kwp, img)
        if not _channel_alive(ch):
            logger.info("Canal caiu após erase — reopen")
            ch = reopen_tp20_channel(
                device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout, old=ch, attempts=10, delay_s=1.0
            )
            kwp = _kwp_on_channel(ch, cfg)
            try:
                res = kwp.request_routine_results(0xC4)
                logger.info("Erase result pós-reopen: %s", to_hex(res))
            except (KwpNegativeResponse, Tp20Error):
                pass
        else:
            logger.info("TP20 ainda vivo após erase — sem reopen (ODIS também ficou no mesmo link)")

        _transfer(kwp, ch, img.payload, block)
        kwp.transfer_exit()

        _commit_checksum(kwp, img)
        _finish_session(kwp, ch)
        _ident_after_flash(device, cfg, ecu_addr, baud, timeout)
        logger.info(
            "Flash KWP finalizado (dry_run=%s). Se 1A 9B ainda for JE: "
            "ignição OFF ~10 s, ON, depois --identify.",
            cfg.dry_run,
        )
        return True
    except (Tp20Error, J2534Error, KwpNegativeResponse, OSError, ValueError) as exc:
        logger.error("Flash KWP abortado: %s", exc)
        if ch is not None:
            try:
                ch.close_channel()
            except Exception:  # noqa: BLE001
                pass
        return False
    finally:
        device.close()
