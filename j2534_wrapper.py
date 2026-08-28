"""
Wrapper J2534 PassThru via ctypes (vxdiag / OpenPort / etc.).

Implementa o mínimo necessário para CAN raw:
  PassThruOpen, Close, Connect, Disconnect, WriteMsgs, ReadMsgs,
  StartMsgFilter, Ioctl (CLEAR_RX_BUFFER, CLEAR_TX_BUFFER).

Referência: SAE J2534-1 API.

PLACEHOLDER: caminho da DLL e DeviceName em config_09g.py.
"""

from __future__ import annotations

import ctypes
import logging
import time
from ctypes import (
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_long,
    c_ubyte,
    c_ulong,
    create_string_buffer,
    memmove,
    pointer,
)
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

logger = logging.getLogger("09g_recovery.j2534")

# ---------------------------------------------------------------------------
# Constantes J2534
# ---------------------------------------------------------------------------
STATUS_NOERROR = 0x00

# Códigos SAE J2534-1 (subset)
J2534_STATUS_NAMES: dict[int, str] = {
    0x00: "STATUS_NOERROR",
    0x01: "ERR_NOT_SUPPORTED",
    0x02: "ERR_INVALID_CHANNEL_ID",
    0x03: "ERR_INVALID_PROTOCOL_ID",
    0x04: "ERR_NULL_PARAMETER",
    0x05: "ERR_INVALID_IOCTL_VALUE",
    0x06: "ERR_INVALID_FLAGS",
    0x07: "ERR_FAILED",
    0x08: "ERR_DEVICE_NOT_CONNECTED",
    0x09: "ERR_TIMEOUT",
    0x0A: "ERR_INVALID_MSG",
    0x0E: "ERR_DEVICE_IN_USE",
    0x10: "ERR_BUFFER_EMPTY",
    0x11: "ERR_BUFFER_FULL",
    0x14: "ERR_CHANNEL_IN_USE",
    0x19: "ERR_INVALID_BAUDRATE",
}

J2534_STATUS_HINTS: dict[int, str] = {
    0x08: (
        "J2534 interface not found. Plug in USB, power the device, "
        "wait for drivers, and try again. Check that the vendor PassThru driver is installed."
    ),
    0x0E: "Device in use by another program (ODIS/VCP/other). Close them and try again.",
    0x07: "Generic PassThru failure. Check the vendor driver log.",
}

PROTOCOL_CAN = 0x05
PROTOCOL_ISO15765 = 0x06

# PassThruConnect flags
CAN_29BIT_ID = 0x00000100
CAN_ID_BOTH = 0x00000800

# Ioctl
GET_CONFIG = 0x01
SET_CONFIG = 0x02
CLEAR_TX_BUFFER = 0x07
CLEAR_RX_BUFFER = 0x08

# Filter types
PASS_FILTER = 0x00000001
BLOCK_FILTER = 0x00000002
FLOW_CONTROL_FILTER = 0x00000003

# RxStatus / TxFlags
TX_MSG_TYPE = 0x00000001
TX_SD_MSGTYPE = 0x00000000
ISO15765_FRAME_PAD = 0x00000040

# SET_CONFIG parameters
LOOPBACK = 0x03


class PassThruMsg(Structure):
    """Estrutura PASSTHRU_MSG (J2534-1).

    Data usa c_ubyte (não c_char): IDs CAN 11-bit começam com 0x00 e
    c_char truncaria no primeiro NUL — TX/RX/filtro ficavam mudos.
    """

    _fields_ = [
        ("ProtocolID", c_ulong),
        ("RxStatus", c_ulong),
        ("TxFlags", c_ulong),
        ("Timestamp", c_ulong),
        ("DataSize", c_ulong),
        ("ExtraDataIndex", c_ulong),
        ("Data", c_ubyte * 4128),
    ]


def _msg_set_data(msg: PassThruMsg, data: bytes) -> None:
    """Copia bytes para msg.Data sem truncar em NUL."""
    n = min(len(data), 4128)
    memmove(msg.Data, data, n)
    msg.DataSize = n


def _msg_get_data(msg: PassThruMsg) -> bytes:
    n = int(msg.DataSize)
    if n <= 0:
        return b""
    return bytes(msg.Data[: min(n, 4128)])


class SConfig(Structure):
    _fields_ = [("Parameter", c_ulong), ("Value", c_ulong)]


class SConfigList(Structure):
    _fields_ = [("NumOfParams", c_ulong), ("ConfigPtr", POINTER(SConfig))]


@dataclass
class CanFrame:
    can_id: int
    data: bytes
    is_extended: bool = False
    timestamp_us: int = 0


class J2534Error(RuntimeError):
    def __init__(self, code: int, message: str = ""):
        self.code = code
        super().__init__(message or f"J2534 error 0x{code:02X}")


class J2534Device:
    """
    Interface PassThru mínima para CAN.

    Uso típico:
        with J2534Device(dll_path) as dev:
            dev.connect_can(500000)
            dev.start_pass_filter(rx_id)
            dev.write_can(tx_id, b\"\\x02\\x10\\x02\")
            frames = dev.read_can(timeout_ms=1000)
    """

    def __init__(self, dll_path: str, device_name: str = "") -> None:
        self.dll_path = dll_path
        self.device_name = device_name
        self._dll: Optional[ctypes.CDLL] = None
        self._device_id = c_ulong(0)
        self._channel_id = c_ulong(0)
        self._connected = False
        self._filter_id = c_ulong(0)
        self._protocol_id = PROTOCOL_CAN

    # -- lifecycle ---------------------------------------------------------

    def open(self) -> None:
        import struct
        from pathlib import Path

        bits = struct.calcsize("P") * 8
        logger.info(
            "Carregando J2534 DLL: %s (Python %d-bit, device=%r)",
            self.dll_path,
            bits,
            self.device_name or "(default)",
        )
        if not Path(self.dll_path).is_file():
            hints = "\n  - ".join(list_common_dll_hints())
            raise J2534Error(
                0xFF,
                f"DLL not found: {self.dll_path}\n  Hints:\n  - {hints}",
            )

        # VCXPT32.dll / PassThru WOW6432Node = 32-bit
        dll_name = Path(self.dll_path).name.lower()
        if bits == 64 and "32" in dll_name:
            raise J2534Error(
                0xFF,
                f"Architecture mismatch: Python is 64-bit, but '{dll_name}' "
                "is 32-bit (WinError 193). Install Python 3.12 Windows x86 (32-bit) "
                "and run this project with that interpreter. "
                "Example: winget install Python.Python.3.12 --architecture x86",
            )

        try:
            self._dll = ctypes.WinDLL(self.dll_path)
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            extra = ""
            if winerr == 193 or "193" in str(exc):
                extra = (
                    " (WinError 193 = arquitetura errada: use Python 32-bit com VCXPT32.dll)"
                )
            raise J2534Error(
                0xFF,
                f"Falha ao carregar DLL '{self.dll_path}': {exc}.{extra} "
                "Verifique driver vxdiag e config_09g.J2534_DLL_PATH / J2534_DEVICE_NAME.",
            ) from exc

        self._bind_api()

        # PassThruOpen: tenta Name configurado, depois NULL, depois "VXDIAG"
        tried: list[Optional[bytes]] = []
        if self.device_name:
            tried.append(self.device_name.encode("ascii"))
        tried.append(None)
        if self.device_name != "VXDIAG":
            tried.append(b"VXDIAG")

        opened = False
        last_rc = -1
        for name_arg in tried:
            rc = self._PassThruOpen(name_arg, byref(self._device_id))
            last_rc = rc
            if rc == STATUS_NOERROR:
                logger.info(
                    "PassThruOpen OK — DeviceID=%s name=%r",
                    self._device_id.value,
                    name_arg,
                )
                opened = True
                break
            logger.debug("PassThruOpen name=%r rc=0x%02X", name_arg, rc)
        if not opened:
            name = J2534_STATUS_NAMES.get(last_rc, f"UNKNOWN_0x{last_rc:02X}")
            hint = J2534_STATUS_HINTS.get(last_rc, "")
            msg = f"PassThruOpen falhou: rc=0x{last_rc:02X} ({name})"
            if hint:
                msg += f" — {hint}"
            raise J2534Error(last_rc, msg)

    def close(self) -> None:
        if self._connected:
            try:
                self.disconnect()
            except J2534Error as exc:
                logger.warning("Disconnect no close: %s", exc)
        if self._dll is not None and self._device_id.value:
            rc = self._PassThruClose(self._device_id)
            if rc != STATUS_NOERROR:
                logger.warning("PassThruClose rc=0x%02X", rc)
            else:
                logger.info("PassThruClose OK")
            self._device_id = c_ulong(0)
        self._dll = None

    def __enter__(self) -> "J2534Device":
        self.open()
        return self

    def __exit__(self, *args) -> None:
        self.close()

    # -- connect -----------------------------------------------------------

    def connect_can(
        self,
        baud: int = 500_000,
        flags: int = 0,
        protocol_id: int = PROTOCOL_CAN,
    ) -> None:
        if self._dll is None:
            raise J2534Error(0xFF, "Device not open")
        self._protocol_id = protocol_id
        rc = self._PassThruConnect(
            self._device_id,
            c_ulong(protocol_id),
            c_ulong(flags),
            c_ulong(baud),
            byref(self._channel_id),
        )
        self._check(rc, "PassThruConnect")
        self._connected = True
        logger.info(
            "Connect CAN OK — Channel=%s baud=%s protocol=0x%02X",
            self._channel_id.value,
            baud,
            protocol_id,
        )
        self._try_disable_loopback()
        self.clear_buffers()

    def disconnect(self) -> None:
        if not self._connected or self._dll is None:
            return
        rc = self._PassThruDisconnect(self._channel_id)
        self._check(rc, "PassThruDisconnect")
        self._connected = False
        logger.info("PassThruDisconnect OK")

    def clear_buffers(self) -> None:
        if not self._connected:
            return
        for ioctl in (CLEAR_RX_BUFFER, CLEAR_TX_BUFFER):
            rc = self._PassThruIoctl(self._channel_id, c_ulong(ioctl), None, None)
            if rc != STATUS_NOERROR:
                logger.debug("Ioctl 0x%02X rc=0x%02X", ioctl, rc)

    def _try_disable_loopback(self) -> None:
        """Evita eco TX no RX (alguns PassThru ligam loopback por padrão)."""
        try:
            cfg = SConfig(LOOPBACK, 0)
            lst = SConfigList(1, pointer(cfg))
            rc = self._PassThruIoctl(
                self._channel_id, c_ulong(SET_CONFIG), byref(lst), None
            )
            if rc == STATUS_NOERROR:
                logger.debug("J2534 LOOPBACK=0")
            else:
                logger.debug("SET_CONFIG LOOPBACK rc=0x%02X (ignorado)", rc)
        except Exception as exc:  # noqa: BLE001
            logger.debug("LOOPBACK ioctl: %s", exc)

    def start_pass_filter(
        self,
        rx_can_id: int,
        mask: int = 0x7FF,
        is_extended: bool = False,
    ) -> None:
        """Filtro PASS para receber IDs (mask=0 → passa tudo)."""
        if not self._connected:
            raise J2534Error(0xFF, "Channel not connected")

        mask_msg = PassThruMsg()
        pattern_msg = PassThruMsg()
        for msg in (mask_msg, pattern_msg):
            msg.ProtocolID = self._protocol_id
            msg.TxFlags = 0
            msg.DataSize = 4

        def _put_id(msg: PassThruMsg, can_id: int) -> None:
            _msg_set_data(msg, can_id.to_bytes(4, "big"))

        _put_id(mask_msg, mask if not is_extended else (mask & 0x1FFFFFFF))
        _put_id(pattern_msg, rx_can_id)

        if is_extended:
            mask_msg.TxFlags |= CAN_29BIT_ID
            pattern_msg.TxFlags |= CAN_29BIT_ID

        rc = self._PassThruStartMsgFilter(
            self._channel_id,
            c_ulong(PASS_FILTER),
            byref(mask_msg),
            byref(pattern_msg),
            None,
            byref(self._filter_id),
        )
        self._check(rc, "PassThruStartMsgFilter")
        logger.info(
            "Filter PASS OK — rx=0x%X mask=0x%X filterId=%s",
            rx_can_id,
            mask,
            self._filter_id.value,
        )

    def start_pass_all_filter(self) -> None:
        """Recebe todos os IDs 11-bit (necessário p/ TP2.0: 0x200+addr e canal)."""
        self.start_pass_filter(0x000, mask=0x000, is_extended=False)

    # -- TX / RX -----------------------------------------------------------

    def write_can(
        self,
        can_id: int,
        data: bytes,
        is_extended: bool = False,
        timeout_ms: int = 100,
    ) -> None:
        if not self._connected:
            raise J2534Error(0xFF, "Channel not connected")
        if len(data) > 8:
            raise ValueError("Frame CAN clássico: máximo 8 bytes de payload")

        msg = PassThruMsg()
        msg.ProtocolID = self._protocol_id
        msg.TxFlags = CAN_29BIT_ID if is_extended else 0
        _msg_set_data(msg, can_id.to_bytes(4, "big") + data)

        num_msgs = c_ulong(1)
        rc = self._PassThruWriteMsgs(
            self._channel_id,
            byref(msg),
            byref(num_msgs),
            c_ulong(timeout_ms),
        )
        self._check(rc, "PassThruWriteMsgs")
        logger.debug(
            "TX CAN id=0x%X data=%s",
            can_id,
            data.hex(" ").upper(),
        )

    def read_can(
        self,
        max_msgs: int = 16,
        timeout_ms: int = 100,
    ) -> List[CanFrame]:
        if not self._connected:
            raise J2534Error(0xFF, "Channel not connected")

        MsgArray = PassThruMsg * max_msgs
        msgs = MsgArray()
        num = c_ulong(max_msgs)
        rc = self._PassThruReadMsgs(
            self._channel_id,
            byref(msgs[0]),
            byref(num),
            c_ulong(timeout_ms),
        )
        # 0x09 / 0x10 = buffer empty / timeout — tratar como sem mensagens
        if rc in (0x09, 0x10, 0x00):
            pass
        elif rc != STATUS_NOERROR:
            # Alguns drivers retornam ERR_BUFFER_EMPTY
            err_empty = 0x07  # ERR_BUFFER_EMPTY em várias implementações
            if rc not in (err_empty, 0x09, 0x10):
                self._check(rc, "PassThruReadMsgs")

        frames: List[CanFrame] = []
        for i in range(num.value):
            m = msgs[i]
            # Eco TX do PassThru — não é frame do ECU
            if m.RxStatus & TX_MSG_TYPE:
                continue
            if m.DataSize < 4:
                continue
            raw = _msg_get_data(m)
            extra = int(m.ExtraDataIndex)
            if 4 < extra <= len(raw):
                raw = raw[:extra]
            can_id = int.from_bytes(raw[0:4], "big")
            payload = raw[4:]
            frames.append(
                CanFrame(
                    can_id=can_id,
                    data=payload,
                    is_extended=bool(m.RxStatus & CAN_29BIT_ID),
                    timestamp_us=m.Timestamp,
                )
            )
            logger.debug(
                "RX CAN id=0x%X data=%s",
                can_id,
                payload.hex(" ").upper(),
            )
        return frames

    def read_until(
        self,
        expected_id: int,
        timeout_s: float = 1.0,
        poll_ms: int = 50,
    ) -> Optional[CanFrame]:
        """Lê até receber um frame com o ID esperado ou timeout."""
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            remaining_ms = max(1, int((deadline - time.monotonic()) * 1000))
            frames = self.read_can(max_msgs=32, timeout_ms=min(poll_ms, remaining_ms))
            for fr in frames:
                if fr.can_id == expected_id:
                    return fr
        return None

    # -- API bind / errors -------------------------------------------------

    def _bind_api(self) -> None:
        assert self._dll is not None
        dll = self._dll

        self._PassThruOpen = dll.PassThruOpen
        self._PassThruOpen.argtypes = [c_char_p, POINTER(c_ulong)]
        self._PassThruOpen.restype = c_long

        self._PassThruClose = dll.PassThruClose
        self._PassThruClose.argtypes = [c_ulong]
        self._PassThruClose.restype = c_long

        self._PassThruConnect = dll.PassThruConnect
        self._PassThruConnect.argtypes = [
            c_ulong,
            c_ulong,
            c_ulong,
            c_ulong,
            POINTER(c_ulong),
        ]
        self._PassThruConnect.restype = c_long

        self._PassThruDisconnect = dll.PassThruDisconnect
        self._PassThruDisconnect.argtypes = [c_ulong]
        self._PassThruDisconnect.restype = c_long

        self._PassThruReadMsgs = dll.PassThruReadMsgs
        self._PassThruReadMsgs.argtypes = [
            c_ulong,
            POINTER(PassThruMsg),
            POINTER(c_ulong),
            c_ulong,
        ]
        self._PassThruReadMsgs.restype = c_long

        self._PassThruWriteMsgs = dll.PassThruWriteMsgs
        self._PassThruWriteMsgs.argtypes = [
            c_ulong,
            POINTER(PassThruMsg),
            POINTER(c_ulong),
            c_ulong,
        ]
        self._PassThruWriteMsgs.restype = c_long

        self._PassThruStartMsgFilter = dll.PassThruStartMsgFilter
        self._PassThruStartMsgFilter.argtypes = [
            c_ulong,
            c_ulong,
            POINTER(PassThruMsg),
            POINTER(PassThruMsg),
            POINTER(PassThruMsg),
            POINTER(c_ulong),
        ]
        self._PassThruStartMsgFilter.restype = c_long

        self._PassThruIoctl = dll.PassThruIoctl
        self._PassThruIoctl.argtypes = [c_ulong, c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        self._PassThruIoctl.restype = c_long

        self._PassThruGetLastError = dll.PassThruGetLastError
        self._PassThruGetLastError.argtypes = [ctypes.c_char_p]
        self._PassThruGetLastError.restype = c_long

    def _check(self, rc: int, op: str) -> None:
        if rc == STATUS_NOERROR:
            return
        detail = ""
        if self._dll is not None:
            buf = create_string_buffer(256)
            try:
                self._PassThruGetLastError(buf)
                detail = buf.value.decode("ascii", errors="replace")
            except Exception:  # noqa: BLE001
                detail = ""
        name = J2534_STATUS_NAMES.get(rc, f"UNKNOWN_0x{rc:02X}")
        hint = J2534_STATUS_HINTS.get(rc, "")
        msg = f"{op} falhou: rc=0x{rc:02X} ({name})"
        if detail:
            msg += f" — {detail}"
        if hint:
            msg += f" | {hint}"
        logger.error(msg)
        raise J2534Error(rc, msg)


def list_common_dll_hints() -> Sequence[str]:
    return (
        r"HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04\*\FunctionLibrary",
        r"C:\ProgramData\VCX\Apps\PASSTHRU\VCXPT32.dll",
        r"C:\Windows\SysWOW64\*.dll (drivers 32-bit)",
    )


@dataclass
class PassThruDeviceInfo:
    """Entrada J2534 descoberta no registro Windows."""

    key_name: str
    name: str
    vendor: str
    dll_path: str
    dll_exists: bool
    can_support: bool = True

    @property
    def label(self) -> str:
        vendor = self.vendor.strip() or "?"
        status = "" if self.dll_exists else " [DLL ausente]"
        return f"{self.name} — {vendor}{status}"


def list_passthru_devices() -> list[PassThruDeviceInfo]:
    """
    Lista todas as interfaces J2534 registradas em
    HKLM\\SOFTWARE\\WOW6432Node\\PassThruSupport.04.04 (e 32-bit nativo).
    """
    try:
        import winreg
    except ImportError:
        return []

    roots = (
        r"SOFTWARE\WOW6432Node\PassThruSupport.04.04",
        r"SOFTWARE\PassThruSupport.04.04",
    )
    found: list[PassThruDeviceInfo] = []
    seen: set[str] = set()

    for root in roots:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root) as base:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(base, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(base, sub) as key:
                            def _q(name: str, default: str = "") -> str:
                                try:
                                    val, _ = winreg.QueryValueEx(key, name)
                                    return str(val)
                                except OSError:
                                    return default

                            dll = _q("FunctionLibrary")
                            name = _q("Name") or sub
                            vendor = _q("Vendor")
                            # Protocolos: muitos drivers expõem CAN / ISO15765
                            # Se a chave existir e for 0, marcar como sem CAN.
                            can_ok = True
                            try:
                                protocols, _ = winreg.QueryValueEx(key, "CAN")
                                can_ok = bool(int(protocols))
                            except OSError:
                                can_ok = True

                            if not dll:
                                continue
                            dedupe = f"{name.lower()}|{dll.lower()}"
                            if dedupe in seen:
                                continue
                            seen.add(dedupe)
                            found.append(
                                PassThruDeviceInfo(
                                    key_name=sub,
                                    name=name,
                                    vendor=vendor,
                                    dll_path=dll,
                                    dll_exists=Path(dll).is_file(),
                                    can_support=can_ok,
                                )
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    found.sort(key=lambda d: (not d.dll_exists, d.name.lower()))
    return found


def resolve_passthru_preferred(
    prefer_names: Sequence[str] = ("VXDIAG", "VXDIAG - J2534", "OpenPort", "Tactrix"),
) -> tuple[str, str]:
    """
    Escolhe a melhor interface instalada.
    Retorna (dll_path, device_name). Levanta FileNotFoundError se nenhuma.
    """
    devices = [d for d in list_passthru_devices() if d.dll_exists]
    if not devices:
        raise FileNotFoundError(
            "Nenhuma interface J2534 encontrada no registro. "
            "Instale o driver PassThru do fabricante do cabo."
        )
    prefer_l = [p.lower() for p in prefer_names]
    for pref in prefer_l:
        for d in devices:
            if pref in d.name.lower() or pref in d.key_name.lower():
                return d.dll_path, d.name
    return devices[0].dll_path, devices[0].name


def resolve_vxdiag_from_registry() -> tuple[str, str]:
    """Compat: tenta VXDIAG; senão qualquer J2534 instalado."""
    try:
        import winreg
    except ImportError as exc:
        raise FileNotFoundError("winreg indisponível") from exc

    key_path = r"SOFTWARE\WOW6432Node\PassThruSupport.04.04\VXDIAG - J2534"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            dll, _ = winreg.QueryValueEx(key, "FunctionLibrary")
            try:
                name, _ = winreg.QueryValueEx(key, "Name")
            except OSError:
                name = "VXDIAG"
        return str(dll), str(name)
    except OSError:
        return resolve_passthru_preferred()
