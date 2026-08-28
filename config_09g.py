"""
Configuração específica do TCM Aisin 09G (AQ250 / TF-60SN).

IMPORTANTE — valores marcados como PLACEHOLDER devem ser ajustados com dados
reais obtidos via:
  - Log de sessão ODIS / PCMflash (módulo 94 — Aisin SH705x)
  - Engenharia reversa / documentação proprietária
  - Scan CAN (candump / VCP / VCDS) no veículo ou bancada

Não invente endereços de flash ou checksum sem validação.
Seed/key 09G = SA2 no SGO (@ ~0x1BB) — ver sa2_seed_key.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
def _app_root() -> Path:
    return Path(__file__).resolve().parent


PROJECT_ROOT = _app_root()
LOGS_DIR = PROJECT_ROOT / "logs"
BACKUPS_DIR = PROJECT_ROOT / "backups"
SAMPLES_DIR = PROJECT_ROOT / "samples"

DEFAULT_SGO_DIR: Path = SAMPLES_DIR
DEFAULT_SGO_KM_1703: Path = SAMPLES_DIR / "09G927750KM_1703.sgo"
DEFAULT_SGO_FD_1124: Path = SAMPLES_DIR / "09G927750FD_1124.sgo"
DEFAULT_SGO_JE: Path = SAMPLES_DIR / "09G927750JE_2169.sgo"  # H97, nao usar no H76

# ---------------------------------------------------------------------------
# J2534 / vxdiag (detectado neste PC)
# ---------------------------------------------------------------------------
# Registro: HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04\VXDIAG - J2534
#   Name=VXDIAG
#   Vendor=ALLScanner
#   FunctionLibrary=C:\ProgramData\VCX\Apps\PASSTHRU\VCXPT32.dll
#
# ATENÇÃO: VCXPT32.dll é 32-bit. O Python que carrega a DLL PRECISA ser 32-bit
# (WinError 193 se usar Python 64-bit). Ver README / check_env.py.
J2534_DLL_PATH: str = r"C:\ProgramData\VCX\Apps\PASSTHRU\VCXPT32.dll"

# Nome do dispositivo PassThru (PassThruOpen). Usar Name do registro.
J2534_DEVICE_NAME: str = "VXDIAG"

# CAN raw (0x05). O 09G usa TP2.0 por cima, nao ISO-TP/UDS.
J2534_PROTOCOL_ID: int = 0x05
J2534_FLAGS: int = 0x00000000
J2534_BAUD: int = 500_000  # HS-CAN 500 kbps


# ---------------------------------------------------------------------------
# CAN IDs — PLACEHOLDER: confirmar via scan no veículo/bancada
# ---------------------------------------------------------------------------
# VAG TCM pode usar IDs diretos (ex. 0x7E1/0x7E9) ou via gateway.
# Exemplos a testar (descomente/ajuste conforme scan):
#   TX=0x7E1 RX=0x7E9  (diag clássico TCM)
#   TX=0x7E0 RX=0x7E8  (ECM — não usar no TCM)
#   TX=0x710 RX=0x77A  (gateway UDS — depende do chassis)
CAN_TX_ID: int = 0x7E1  # PLACEHOLDER — ID de request (tester → ECU)
CAN_RX_ID: int = 0x7E9  # PLACEHOLDER — ID de response (ECU → tester)
CAN_ID_IS_EXTENDED: bool = False

# Endereço lógico VAG no TP2.0 (Getriebe / TCM = 0x02)
KWP_TCM_LOGICAL_ADDR: int = 0x02
# Sessão KWP preferida para flash (0x85 programming / 0x89 development)
KWP_FLASH_SESSION: int = 0x85
KWP_DIAG_SESSION: int = 0x89

# ---------------------------------------------------------------------------
# Flash layout — PLACEHOLDER
# ---------------------------------------------------------------------------
# ODIS SgoParser (não é “últimos 0xC0000 do arquivo”):
#   KM/FD/LM (~909805 B) → Datenblock 909312 @ 0x2000
#   JE_2169              → Datenblock 974848 @ 0x2000 (H97 — NRC 0x31 no H76)
# ODIS Engineering (SgoParser / FlashEcu) no 09G H76:
#   DataStartAdr = 8192 (0x2000)  DataSize = 909312 (0xDE000)
#   34 00 20 00 00 0D E0 00  →  74 FE  →  transferBlockSize = 253
#   31 C4 00 20 00 0D FF FF + fingerprint 00 00 00 00 00 2E
FLASH_BASE_ADDRESS: int = 0x002000
KWP_FLASH_ADDRESSES: tuple[int, ...] = (
    0x002000,  # ODIS/VAS — aplicação (pula boot 0x0000..0x1FFF)
)
FLASH_SIZE_BYTES: int = 0xDE000  # 909312 — Datenblock H76 (KM/FD/LM)
FLASH_BLOCK_SIZE: int = 253  # 74 FE no ECU; NÃO capar em 0xF0
# Fingerprint ODIS (workshop 46): 00000000000046 → bytes 00 00 00 00 00 2E
KWP_ERASE_FINGERPRINT: bytes = bytes.fromhex("00000000002E")
H76_MAX_DATA_SIZE: int = 0xDE000
H97_DATA_SIZE: int = 0xEE000  # JE_2169 — NRC 0x31 neste H76
EXPECTED_BIN_SIZES: tuple[int, ...] = (
    0xDE000,   # 909312 — Datenblock ODIS H76 (usar este)
    0xEE000,   # 974848 — H97 / JE_2169 (recusar no brick H76)
    0xC0000,   # extração antiga ERRADA — não gravar
    0x80000,
    0xD0000,
    0x100000,
)


@dataclass(frozen=True)
class MemoryRegion:
    """Região de memória para flash parcial (modo rescue)."""

    name: str
    address: int
    size: int
    description: str = ""


# PLACEHOLDER — regiões críticas para “minimal flash”. Ajuste com mapa real do 09G.
RESCUE_REGIONS: tuple[MemoryRegion, ...] = (
    MemoryRegion(
        name="bootloader",
        address=0x00000000,  # PLACEHOLDER
        size=0x4000,  # PLACEHOLDER — tipicamente poucos KB
        description="Bootloader / vetores — crítico para comunicação",
    ),
    MemoryRegion(
        name="calibration",
        address=0x00010000,  # PLACEHOLDER
        size=0x10000,  # PLACEHOLDER
        description="Calibração / parâmetros de transmissão",
    ),
)


# ---------------------------------------------------------------------------
# UDS — sessões, security, rotinas
# ---------------------------------------------------------------------------
class UdsSession(Enum):
    DEFAULT = 0x01
    PROGRAMMING = 0x02
    EXTENDED = 0x03
    # Algumas ECUs VAG/Aisin usam sessões proprietárias no bootloader:
    BOOTLOADER = 0x60  # PLACEHOLDER — confirmar


SECURITY_LEVEL_REQUEST: int = 0x01  # 0x27 01 — request seed
SECURITY_LEVEL_SEND_KEY: int = 0x02  # 0x27 02 — send key
# Nível alternativo em modo bootloader (PLACEHOLDER):
SECURITY_LEVEL_BOOT_REQUEST: int = 0x11
SECURITY_LEVEL_BOOT_SEND_KEY: int = 0x12

# RoutineControl (0x31) — IDs PLACEHOLDER
ROUTINE_ERASE_MEMORY: int = 0xFF00  # PLACEHOLDER
ROUTINE_CHECK_MEMORY: int = 0xFF01  # PLACEHOLDER
ROUTINE_CHECK_PROGRAMMING_DEPENDENCIES: int = 0xFF02  # PLACEHOLDER

# RequestDownload (0x34) — dataFormatIdentifier e addressAndLengthFormatIdentifier
# ALFID tipicamente 0x44 = 4 bytes endereço + 4 bytes tamanho (comum em flash)
UDS_DATA_FORMAT_ID: int = 0x00  # PLACEHOLDER — uncompressed/unencrypted
UDS_ADDR_LEN_FORMAT_ID: int = 0x44  # 4+4 bytes

# Identificação (0x1A ReadEcuIdentification — legado VAG; ou 0x22 DID)
# 0x1A ainda aparece em TCMs Aisin mais antigos; 0x22 é UDS moderno.
DID_READ_ECU_ID_LEGACY: int = 0x1A
ECU_ID_PART_NUMBER: int = 0x8A  # PLACEHOLDER — option 0x8A “VW ECU Identification”
ECU_ID_SOFTWARE_VERSION: int = 0x9A  # PLACEHOLDER
ECU_ID_HARDWARE: int = 0x91  # PLACEHOLDER

# DIDs UDS 0x22 (se a ECU responder)
DID_F187_PART_NUMBER: int = 0xF187
DID_F189_SW_VERSION: int = 0xF189
DID_F191_HW_NUMBER: int = 0xF191


# ---------------------------------------------------------------------------
# Timeouts / retries por modo
# ---------------------------------------------------------------------------
@dataclass
class TimingProfile:
    """Timeouts e retries por modo de operação."""

    name: str
    isotp_response_timeout_s: float = 1.0
    isotp_fc_timeout_s: float = 1.0
    uds_p2_s: float = 0.05
    uds_p2_star_s: float = 5.0  # após NRC 0x78
    max_block_retries: int = 3
    max_session_retries: int = 3
    inter_frame_delay_s: float = 0.001
    boot_loop_attempts: int = 1
    erase_timeout_s: float = 30.0
    transfer_timeout_s: float = 10.0


TIMING_NORMAL = TimingProfile(
    name="normal",
    isotp_response_timeout_s=1.0,
    uds_p2_star_s=5.0,
    max_block_retries=3,
    max_session_retries=3,
    boot_loop_attempts=1,
)

TIMING_RESCUE = TimingProfile(
    name="rescue",
    isotp_response_timeout_s=2.0,
    uds_p2_star_s=10.0,
    max_block_retries=5,
    max_session_retries=5,
    boot_loop_attempts=3,
    erase_timeout_s=60.0,
    transfer_timeout_s=15.0,
)

TIMING_BENCH = TimingProfile(
    name="bench",
    isotp_response_timeout_s=3.0,
    uds_p2_star_s=15.0,
    max_block_retries=8,
    max_session_retries=10,
    inter_frame_delay_s=0.002,
    boot_loop_attempts=10,
    erase_timeout_s=120.0,
    transfer_timeout_s=20.0,
)


def timing_for_mode(mode: str) -> TimingProfile:
    mode = mode.lower().strip()
    if mode == "rescue":
        return TIMING_RESCUE
    if mode == "bench":
        return TIMING_BENCH
    return TIMING_NORMAL


# ---------------------------------------------------------------------------
# Identidade do TCM brickado (relato do usuário) — alvo da recuperação
# ---------------------------------------------------------------------------
# Part number: 09G927750JE
# Hardware / índice: H76  (rótulo comum: H76S1377)
# Software: 1377
# Tamanho do arquivo original: ~888 KiB (= 909805 B tipicamente, como os SGOs
#   CJ/EL/GJ/LE/LM desta pasta — NÃO o JE_2169 de 952,5 KiB)
#
# SGO original 09G927750JE_1377 / H76S1377: NÃO encontrado neste PC.
# O único JE disponível é 09G927750JE_2169.sgo (SW 2169, arquivo maior).
# Gravá-lo no módulo 1377/H76 é UPGRADE/MISMATCH — risco alto; só com
# confirmação consciente e BIN corretamente extraído.
TARGET_PART_NUMBER: str = "09G927750JE"
TARGET_HARDWARE_ID: str = "H76"
TARGET_SOFTWARE_VERSION: str = "1377"
TARGET_LABEL: str = "H76S1377"  # forma vista em anúncios de peças usadas
TARGET_SGO_SIZE_BYTES: int = 909805  # ~888,5 KiB — família SGO “pequena”
TARGET_FLASH_SIZE_ESTIMATE: int = 0xDE000  # Datenblock ODIS (0x2000 + 909312)

# SGO “mais próximo” local (mesmo PN JE, SW diferente — NÃO é o original 1377)
NEAREST_LOCAL_SGO: Path = DEFAULT_SGO_JE  # ...JE_2169.sgo

# Ranking p/ recuperação H76S1377:
# Critério principal = HARDWARE H76 + ~888 KiB (não H97/~952 KiB).
#
# Confirmados H76:
#   H76S1377 → 09G927750JE   (seu brick)
#   H76S1394 → 09G927750KM
#   H76S1124 → 09G927750FD   (módulo físico encontrado: etiqueta H76/S1124)
#
# JE_2169 / KM_2191 (~952 KiB) → H97 — NÃO usar
RECOMMENDED_RECOVERY_SGO: str = "09G927750KM_1703.sgo"
RECOMMENDED_RECOVERY_SGO_ORDER: tuple[str, ...] = (
    "09G927750KM_1703.sgo",   # H76 / ~888 KiB — melhor SGO de arquivo
    "09G927750FD_1124.sgo",   # H76 confirmado na etiqueta; SW mais antiga que 1377
)
# Doador físico H76 (foto): 09G 927 750 FD · H76/S1124 · 06.09.07
PHYSICAL_H76_DONOR: str = "09G927750FD H76/S1124"
INCOMPATIBLE_FOR_H76: tuple[str, ...] = (
    "09G927750JE_2169.sgo",
    "09G927750KM_2191.sgo",
    "09G927750HF_1128.sgo",  # H67 — outra HW
)


# ---------------------------------------------------------------------------
# Part numbers / família esperada
# ---------------------------------------------------------------------------
EXPECTED_PART_PREFIXES: tuple[str, ...] = (
    "09G927750",  # família 09G TCM
    "09G 927 750",
)

# Checksum — PLACEHOLDER
CHECKSUM_OFFSET: Optional[int] = None  # ex.: 0x7FFFE — definir após RE
CHECKSUM_SIZE: int = 2  # 2 = CRC16, 4 = CRC32
CHECKSUM_ALGORITHM: str = "placeholder_crc16_ccitt"


@dataclass
class RuntimeConfig:
    """Configuração montada em runtime (CLI pode sobrescrever)."""

    dll_path: str = J2534_DLL_PATH
    device_name: str = J2534_DEVICE_NAME
    can_tx_id: int = CAN_TX_ID
    can_rx_id: int = CAN_RX_ID
    baud: int = J2534_BAUD
    flash_base: int = FLASH_BASE_ADDRESS
    flash_size: int = FLASH_SIZE_BYTES
    block_size: int = FLASH_BLOCK_SIZE
    dry_run: bool = False
    skip_backup: bool = False
    skip_confirm: bool = False
    mode: str = "normal"
    timing: TimingProfile = field(default_factory=lambda: TIMING_NORMAL)
