"""
VW Transport Protocol 2.0 (TP 2.0) sobre CAN raw (J2534).

Usado por módulos VAG legados (ex. TCM 09G) para carregar KWP2000.
Referências: jazdw.net/tp20, pd0wm/pq-flasher, icanhack.nl.
"""

from __future__ import annotations

import logging
import struct
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

from j2534_wrapper import CanFrame, J2534Device
from utils import to_hex

logger = logging.getLogger("09g_recovery.tp20")

TP20_SETUP_ID = 0x200
OP_SETUP_REQ = 0xC0
OP_SETUP_POS = 0xD0
OP_PARAM_REQ = 0xA0
OP_PARAM_RESP = 0xA1
OP_CHANNEL_TEST = 0xA3
OP_DISCONNECT = 0xA8

OP_DATA_WAIT_MORE = 0x0
OP_DATA_WAIT_LAST = 0x1
OP_DATA_CONT_MORE = 0x2
OP_DATA_CONT_LAST = 0x3
OP_ACK_READY = 0xB
OP_ACK_BUSY = 0x9


class Tp20Error(RuntimeError):
    pass


class Tp20Timeout(Tp20Error):
    pass


class Tp20Disconnected(Tp20Error):
    """ECU mandou A8 — normal após 10 85; fatal no meio do 36."""


def _encode_can_id_pair(can_id: int, valid: bool) -> tuple[int, int]:
    lo = can_id & 0xFF
    msb = (can_id >> 8) & 0x0F
    pref = ((0x0 if valid else 0x1) << 4) | msb
    return lo, pref


def _decode_can_id_pair(lo: int, pref: int) -> int:
    return ((pref & 0x0F) << 8) | (lo & 0xFF)


def _decode_t3(raw: int) -> float:
    units = (raw >> 6) & 0x3
    scale = raw & 0x3F
    unit_s = {0: 0.0001, 1: 0.001, 2: 0.01, 3: 0.1}.get(units, 0.001)
    return unit_s * scale


@dataclass
class Tp20Channel:
    device: J2534Device
    ecu_addr: int
    tx_id: int
    rx_id: int
    block_size: int = 0x0F
    t3_s: float = 0.01
    timeout_s: float = 2.0
    _seq_tx: int = 0
    _seq_rx: int = 0
    _open: bool = False
    _rxq: deque[CanFrame] = field(default_factory=deque)

    def close_channel(self) -> None:
        if not self._open:
            return
        try:
            self.device.write_can(self.tx_id, bytes([OP_DISCONNECT]))
            self._read_one(timeout_s=0.4)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Disconnect TP20: %s", exc)
        self._open = False
        self._rxq.clear()

    def keepalive(self) -> None:
        self.device.write_can(self.tx_id, bytes([OP_CHANNEL_TEST]))
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            fr = self._read_one(timeout_s=min(0.2, deadline - time.monotonic()))
            if fr is None or not fr.data:
                continue
            if fr.data[0] == OP_CHANNEL_TEST:
                return
            if self._try_control(fr):
                continue
            self._rxq.appendleft(fr)
            return
        raise Tp20Timeout("Timeout keepalive TP20")

    def request(self, payload: bytes, timeout_s: Optional[float] = None) -> bytes:
        if not self._open:
            raise Tp20Error("Canal TP2.0 fechado")
        if not payload:
            raise Tp20Error("Payload vazio")
        timeout = timeout_s if timeout_s is not None else self.timeout_s
        self._send_payload(payload)
        return self._recv_payload(timeout_s=timeout)

    def drain_control(self, timeout_s: float = 0.3) -> bool:
        """
        Consome A3/A1/resto após um serviço. A8 (pós-0x85) fecha o canal e
        devolve True sem exceção — o caller reabre o TP20.
        """
        disconnected = False
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            fr = self._read_one(timeout_s=min(0.05, max(0.0, deadline - time.monotonic())))
            if fr is None or not fr.data:
                continue
            b0 = fr.data[0]
            if b0 == OP_DISCONNECT:
                self._open = False
                disconnected = True
                logger.info("TP20 A8 no drain — ECU fechou o canal (esperado após 10 85)")
                continue
            if b0 == OP_CHANNEL_TEST:
                if self._open:
                    self.device.write_can(self.tx_id, bytes([OP_CHANNEL_TEST]))
                continue
            if b0 == OP_PARAM_RESP:
                logger.debug("TP20 A1 no drain %s", to_hex(fr.data))
                continue
            logger.info("TP20 leftover no drain: %s", to_hex(fr.data))
        return disconnected

    def recv_only(self, timeout_s: Optional[float] = None) -> bytes:
        timeout = timeout_s if timeout_s is not None else self.timeout_s
        return self._recv_payload(timeout_s=timeout)

    def _pump(self, timeout_ms: int) -> None:
        for fr in self.device.read_can(max_msgs=32, timeout_ms=max(1, timeout_ms)):
            if fr.can_id != self.rx_id or not fr.data:
                if fr.data:
                    logger.debug("CAN ignore 0x%X %s", fr.can_id, to_hex(fr.data))
                continue
            logger.debug("TP20 RX 0x%X %s", fr.can_id, to_hex(fr.data))
            self._rxq.append(fr)

    def _read_one(self, timeout_s: float) -> Optional[CanFrame]:
        if timeout_s <= 0:
            return None
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if self._rxq:
                return self._rxq.popleft()
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            self._pump(min(50, remaining_ms))
        return None

    def _try_control(self, fr: CanFrame) -> bool:
        """Consome A3 (responde) / A1. A8 derruba o canal. True = não é dado."""
        b0 = fr.data[0]
        if b0 == OP_CHANNEL_TEST:
            self.device.write_can(self.tx_id, bytes([OP_CHANNEL_TEST]))
            logger.debug("TP20 A3 ↔ A3")
            return True
        if b0 == OP_DISCONNECT:
            self._open = False
            logger.info("TP20 RX A8 — ECU encerrou o canal")
            raise Tp20Disconnected("ECU encerrou TP20 (A8)")
        if b0 == OP_PARAM_RESP:
            logger.debug("TP20 A1 inesperado %s", to_hex(fr.data))
            return True
        return False

    def _poll_control(self) -> None:
        """Lê A3/A8 no meio do burst sem perder frames de dados."""
        self._pump(1)
        kept: deque[CanFrame] = deque()
        while self._rxq:
            fr = self._rxq.popleft()
            if fr.data and self._try_control(fr):
                continue
            kept.append(fr)
        self._rxq = kept

    def _send_payload(self, payload: bytes) -> None:
        """
        TP2.0: pedaços de 7 bytes. Após `block_size` frames (MNT) o último do
        bloco leva opcode WAIT (0x0/0x1) e espera ACK 0xB*. Sem isso o 09G
        manda A8 no 36 grande (253 bytes ≈ 37 frames, MNT=15).
        """
        if len(payload) > 0xFFFF:
            raise Tp20Error("Payload TP20 > 65535")
        remaining = struct.pack(">H", len(payload)) + payload
        bs = max(1, int(self.block_size) or 0x0F)
        in_block = 0
        while remaining:
            last = len(remaining) <= 7
            in_block += 1
            need_ack = last or in_block >= bs
            if last:
                op = OP_DATA_WAIT_LAST
            elif need_ack:
                op = OP_DATA_WAIT_MORE
            else:
                op = OP_DATA_CONT_MORE
            frame = bytes([(op << 4) | (self._seq_tx & 0x0F)]) + remaining[:7]
            if self.t3_s > 0:
                time.sleep(self.t3_s)
            self._poll_control()
            self.device.write_can(self.tx_id, frame)
            logger.debug("TP20 TX #%X %s", self._seq_tx & 0x0F, to_hex(frame))
            if need_ack:
                self._wait_ack(expected_seq=(self._seq_tx + 1) & 0x0F)
                in_block = 0
            self._seq_tx = (self._seq_tx + 1) & 0x0F
            remaining = remaining[7:]

    def _wait_ack(self, expected_seq: int) -> None:
        deadline = time.monotonic() + self.timeout_s
        while time.monotonic() < deadline:
            fr = self._read_one(timeout_s=min(0.1, deadline - time.monotonic()))
            if fr is None or not fr.data:
                continue
            if self._try_control(fr):
                continue
            op = (fr.data[0] >> 4) & 0x0F
            seq = fr.data[0] & 0x0F
            if op == OP_ACK_READY:
                if seq != expected_seq:
                    logger.debug("ACK seq=%X esperado=%X", seq, expected_seq)
                return
            if op == OP_ACK_BUSY:
                time.sleep(0.02)
                continue
            if op in (
                OP_DATA_WAIT_MORE,
                OP_DATA_WAIT_LAST,
                OP_DATA_CONT_MORE,
                OP_DATA_CONT_LAST,
            ):
                logger.info("TP20 dados no lugar do ACK — reenfileira %s", to_hex(fr.data))
                self._rxq.appendleft(fr)
                return
            logger.warning("TP20 wait_ack ignora %s", to_hex(fr.data))
        raise Tp20Timeout(f"Timeout ACK TP20 (seq={expected_seq:X})")

    def _recv_payload(self, timeout_s: float) -> bytes:
        """Junta pedaços até opcode WAIT_LAST (0x1), depois lê length nos 2 primeiros bytes."""
        deadline = time.monotonic() + timeout_s
        assembled = bytearray()
        last_seq = -1

        while time.monotonic() < deadline:
            fr = self._read_one(timeout_s=deadline - time.monotonic())
            if fr is None or not fr.data:
                continue
            if self._try_control(fr):
                continue
            b0 = fr.data[0]
            op = (b0 >> 4) & 0x0F
            seq = b0 & 0x0F

            if op in (OP_ACK_READY, OP_ACK_BUSY):
                continue
            if op not in (
                OP_DATA_WAIT_MORE,
                OP_DATA_WAIT_LAST,
                OP_DATA_CONT_MORE,
                OP_DATA_CONT_LAST,
            ):
                logger.warning("TP20 opcode ignora %s", to_hex(fr.data))
                continue

            if len(fr.data) < 2:
                logger.warning("TP20 frame curto ignora %s", to_hex(fr.data))
                if op in (OP_DATA_WAIT_MORE, OP_DATA_WAIT_LAST):
                    self._send_ack(seq)
                continue

            assembled.extend(fr.data[1:])
            last_seq = seq
            self._seq_rx = seq

            waiting = op in (OP_DATA_WAIT_MORE, OP_DATA_WAIT_LAST)
            is_last = op in (OP_DATA_WAIT_LAST, OP_DATA_CONT_LAST)
            if waiting:
                self._send_ack(seq)

            if is_last:
                if len(assembled) < 2:
                    logger.warning(
                        "TP20 last curto seq=%X %s — segue lendo",
                        seq,
                        to_hex(fr.data),
                    )
                    assembled.clear()
                    continue
                total = (assembled[0] << 8) | assembled[1]
                data = bytes(assembled[2 : 2 + total])
                if len(data) < total:
                    logger.warning(
                        "TP20 incompleto %d/%d — segue lendo", len(data), total
                    )
                    continue
                return data[:total]

        raise Tp20Timeout(
            f"Timeout RX TP20 (got {len(assembled)} bytes, last_seq={last_seq})"
        )

    def _send_ack(self, data_seq: int) -> None:
        ack = bytes([((OP_ACK_READY << 4) | ((data_seq + 1) & 0x0F))])
        self.device.write_can(self.tx_id, ack)
        logger.debug("TP20 ACK %s", to_hex(ack))


def _build_setup(ecu_addr: int) -> bytes:
    tx_lo, tx_pref = _encode_can_id_pair(0x000, valid=False)
    rx_lo, rx_pref = _encode_can_id_pair(0x300, valid=True)
    return bytes(
        [
            ecu_addr & 0xFF,
            OP_SETUP_REQ,
            tx_lo,
            tx_pref,
            rx_lo,
            rx_pref,
            0x01,
        ]
    )


def open_tp20_channel(
    device: J2534Device,
    ecu_addr: int = 0x02,
    baud: int = 500_000,
    timeout_s: float = 2.0,
    setup_retries: int = 5,
) -> Tp20Channel:
    if not device._connected:
        device.connect_can(baud=baud)
        device.start_pass_all_filter()
        device.clear_buffers()

    setup = _build_setup(ecu_addr)
    resp_id = TP20_SETUP_ID + (ecu_addr & 0xFF)
    resp: Optional[CanFrame] = None
    sniffed: list[CanFrame] = []

    for attempt in range(1, max(1, setup_retries) + 1):
        device.clear_buffers()
        device.write_can(TP20_SETUP_ID, setup)
        logger.info(
            "TP20 setup try %d/%d → addr=0x%02X data=%s (espera 0x%X)",
            attempt,
            setup_retries,
            ecu_addr,
            to_hex(setup),
            resp_id,
        )
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for fr in device.read_can(max_msgs=32, timeout_ms=50):
                sniffed.append(fr)
                if fr.can_id == resp_id and fr.data:
                    resp = fr
                    break
                if (
                    fr.can_id == TP20_SETUP_ID
                    and len(fr.data) >= 2
                    and fr.data[0] == (ecu_addr & 0xFF)
                    and fr.data[1] == OP_SETUP_POS
                ):
                    resp = fr
                    break
            if resp:
                break
        if resp:
            break
        time.sleep(0.05)

    if resp is None:
        uniq: dict[int, str] = {}
        for fr in sniffed[-40:]:
            uniq[fr.can_id] = to_hex(fr.data)
        sniff_txt = ", ".join(f"0x{i:X}:{d}" for i, d in sorted(uniq.items())) or "(nenhum frame)"
        raise Tp20Timeout(
            f"Sem resposta de setup TP20 em 0x{resp_id:X}. "
            f"Sniff: {sniff_txt}. "
            "Confira ignição/alimentação, feche ODIS/VCP e use o mesmo CAN do VAS."
        )

    data = resp.data
    logger.info("TP20 setup RX 0x%X %s", resp.can_id, to_hex(data))
    if len(data) < 7 or data[1] != OP_SETUP_POS:
        raise Tp20Error(f"Setup TP20 rejeitado: {to_hex(data)}")

    tester_rx = _decode_can_id_pair(data[2], data[3])
    tester_tx = _decode_can_id_pair(data[4], data[5])
    logger.info("TP20 canal TX=0x%X RX=0x%X", tester_tx, tester_rx)

    ch = Tp20Channel(
        device=device,
        ecu_addr=ecu_addr,
        tx_id=tester_tx,
        rx_id=tester_rx,
        timeout_s=timeout_s,
        t3_s=0.01,
    )

    leftover: list[CanFrame] = []
    for t3 in (0x0A, 0x40, 0x32):
        leftover.clear()
        param = bytes([OP_PARAM_REQ, 0x0F, 0x8A, 0xFF, t3, 0xFF])
        device.write_can(tester_tx, param)
        logger.info("TP20 param TX %s", to_hex(param))

        a1: Optional[CanFrame] = None
        pdeadline = time.monotonic() + timeout_s
        while time.monotonic() < pdeadline:
            for fr in device.read_can(max_msgs=32, timeout_ms=50):
                if fr.can_id != tester_rx or not fr.data:
                    continue
                if a1 is None:
                    if fr.data[0] == OP_PARAM_RESP and len(fr.data) >= 6:
                        a1 = fr
                    elif fr.data[0] in (0xD6, 0xD7, 0xD8):
                        raise Tp20Error(f"Param/setup neg: {to_hex(fr.data)}")
                else:
                    leftover.append(fr)
            if a1:
                ch.block_size = a1.data[1] or 0x0F
                decoded = _decode_t3(a1.data[4])
                ch.t3_s = max(0.001, decoded)
                logger.info(
                    "TP20 param OK BS=%d T3=%.4fs raw=%s",
                    ch.block_size,
                    ch.t3_s,
                    to_hex(a1.data),
                )
                ch._open = True
                ch._seq_tx = 0
                ch._seq_rx = 0
                for extra in leftover:
                    logger.info("TP20 leftover %s", to_hex(extra.data))
                    ch._rxq.append(extra)
                return ch
        logger.warning("TP20 A0 sem A1 (T3=0x%02X) — tentando outro timing", t3)

    raise Tp20Timeout("Timeout parâmetros TP20 (A0/A1)")


def reopen_tp20_channel(
    device: J2534Device,
    ecu_addr: int = 0x02,
    baud: int = 500_000,
    timeout_s: float = 2.0,
    old: Optional[Tp20Channel] = None,
    attempts: int = 12,
    delay_s: float = 1.0,
) -> Tp20Channel:
    """
    Após 10 85 / erase o 09G derruba o TP20 (VAS: c2 + TP_CONN_LOST).
    Fecha o canal velho e abre de novo.
    """
    if old is not None:
        try:
            old.close_channel()
        except Exception as exc:  # noqa: BLE001
            logger.debug("close antigo: %s", exc)
    last: Optional[BaseException] = None
    for i in range(1, attempts + 1):
        time.sleep(delay_s)
        try:
            logger.info("TP20 reopen %d/%d", i, attempts)
            device.clear_buffers()
            return open_tp20_channel(
                device, ecu_addr=ecu_addr, baud=baud, timeout_s=timeout_s
            )
        except Exception as exc:  # noqa: BLE001
            last = exc
            logger.warning("TP20 reopen %d falhou: %s", i, exc)
    raise Tp20Timeout(f"Não reabriu TP20 após {attempts} tentativas: {last}")
