"""Seed/key SA2 do 09G (serviço 0x27). O flash KWP importa compute_key_09g daqui."""

from __future__ import annotations

import logging

from config_09g import SECURITY_LEVEL_REQUEST
from sa2_seed_key import SA2_TAPE_09G, compute_sa2_key
from utils import to_hex

logger = logging.getLogger("09g_recovery.uds")


def compute_key_09g(seed: bytes, level: int = SECURITY_LEVEL_REQUEST) -> bytes:
    if not seed or seed == b"\x00" * len(seed):
        return b"\x00" * 4
    key = compute_sa2_key(seed, tape=SA2_TAPE_09G)
    logger.info(
        "SA2 key level=0x%02X seed=%s -> key=%s",
        level,
        to_hex(seed),
        to_hex(key),
    )
    return key
