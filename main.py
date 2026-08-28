#!/usr/bin/env python3
"""
CLI flash/recovery for the Aisin 09G TCM over J2534 (KWP/TP2.0).

  py -3.12-32 main.py --flash 09G927750KM_1703.sgo --mode rescue
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import sys
from pathlib import Path

from config_09g import (
    DEFAULT_SGO_DIR,
    J2534_BAUD,
    J2534_DEVICE_NAME,
    J2534_DLL_PATH,
    KWP_TCM_LOGICAL_ADDR,
    PROJECT_ROOT,
    RuntimeConfig,
    SAMPLES_DIR,
    timing_for_mode,
)
from utils import (
    explain_vcp_error_22,
    setup_logging,
)


def _ensure_python32() -> None:
    if struct.calcsize("P") * 8 == 32:
        return
    from diag_j2534 import find_python32

    py32 = find_python32()
    if not py32:
        print(
            "ERROR: 32-bit Python is required for the J2534 DLL.\n"
            "winget install Python.Python.3.12 --architecture x86 --force",
            file=sys.stderr,
        )
        raise SystemExit(1)
    script = Path(__file__).resolve()
    cmd = [py32, str(script), *sys.argv[1:]]
    raise SystemExit(subprocess.call(cmd, cwd=str(script.parent)))


def resolve_flash_file(name: str) -> Path:
    raw = Path(name)
    if raw.is_file():
        return raw.resolve()

    stem = raw.stem
    suffix = raw.suffix.lower() or ".sgo"
    candidates: list[Path] = []

    search_dirs = [
        Path.cwd(),
        PROJECT_ROOT,
        SAMPLES_DIR,
        DEFAULT_SGO_DIR,
    ]

    for d in search_dirs:
        if not d.is_dir():
            continue
        candidates.append(d / raw.name)
        if suffix == ".bin":
            candidates.append(d / f"{stem}.bin")
            candidates.append(d / f"{stem}.sgo")
        else:
            candidates.append(d / f"{stem}.sgo")
            candidates.append(d / f"{stem}.bin")

    seen: set[str] = set()
    ordered: list[Path] = []
    for c in candidates:
        key = str(c.resolve()) if c.exists() else str(c)
        if key.lower() in seen:
            continue
        seen.add(key.lower())
        ordered.append(c)

    sgo_hit = next((c for c in ordered if c.is_file() and c.suffix.lower() == ".sgo"), None)
    bin_hit = next((c for c in ordered if c.is_file() and c.suffix.lower() == ".bin"), None)
    if sgo_hit:
        return sgo_hit.resolve()
    if bin_hit:
        return bin_hit.resolve()

    searched = ", ".join(str(d) for d in search_dirs if d.is_dir())
    raise FileNotFoundError(f"File not found: {name}\nSearched: {searched}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Flash / identify TCM Aisin 09G (KWP2000 + TP2.0, J2534)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Example:\n"
            "  py -3.12-32 main.py --flash 09G927750KM_1703.sgo --mode rescue\n\n"
            + explain_vcp_error_22()
        ),
    )
    p.add_argument("--identify", action="store_true", help="Read 1A 9B/9C (KWP)")
    p.add_argument("--flash", type=str, default="", help="H76 SGO (KM_1703 or FD_1124)")
    p.add_argument(
        "--checksum-only",
        action="store_true",
        help="Try 31 C5 only. Does not replace a full 09G flash.",
    )
    p.add_argument(
        "--kwp-addr",
        type=str,
        default=hex(KWP_TCM_LOGICAL_ADDR),
        help="TP2.0 logical address (default 0x02)",
    )
    p.add_argument(
        "--mode",
        choices=("normal", "rescue", "bench"),
        default="rescue",
        help="rescue/bench = longer timeout",
    )
    p.add_argument("--dry-run", action="store_true", help="Simulate, do not write")
    p.add_argument("--yes", action="store_true", help="Skip FLASH confirmation")
    p.add_argument("--dll", type=str, default=J2534_DLL_PATH, help="J2534 DLL")
    p.add_argument("--device", type=str, default=J2534_DEVICE_NAME, help="PassThru name")
    p.add_argument("--baud", type=int, default=J2534_BAUD, help="CAN baud")
    p.add_argument("--explain-22", action="store_true")
    p.add_argument(
        "--sgo-info",
        nargs="?",
        const=str(SAMPLES_DIR),
        default=None,
    )
    p.add_argument("--extract-sgo", type=str, default="")
    p.add_argument("--output", "-o", type=str, default="", help="--extract-sgo output")
    p.add_argument("-v", "--verbose", action="store_true")
    return p


def make_config(args: argparse.Namespace) -> RuntimeConfig:
    from config_09g import CAN_RX_ID, CAN_TX_ID

    timing = timing_for_mode(args.mode)
    return RuntimeConfig(
        dll_path=args.dll,
        device_name=args.device,
        can_tx_id=CAN_TX_ID,
        can_rx_id=CAN_RX_ID,
        baud=args.baud,
        dry_run=args.dry_run,
        skip_backup=True,
        skip_confirm=args.yes,
        mode=args.mode,
        timing=timing,
    )


def _parse_addr(s: str) -> int:
    s = s.strip().lower()
    return int(s, 16) if s.startswith("0x") else int(s)


def main(argv: list[str] | None = None) -> int:
    pre = argv if argv is not None else sys.argv[1:]
    offline = any(
        a in ("-h", "--help", "--explain-22", "--sgo-info", "--extract-sgo")
        or a.startswith("--sgo-info=")
        or a.startswith("--extract-sgo=")
        for a in pre
    )
    if not offline and any(
        a in ("--flash", "--identify") or a.startswith("--flash=")
        for a in pre
    ):
        _ensure_python32()

    args = build_parser().parse_args(argv)

    if args.explain_22:
        print(explain_vcp_error_22())
        return 0

    if args.sgo_info is not None:
        from sgo_loader import list_sgo_dir, parse_sgo_metadata

        target = Path(args.sgo_info)
        if target.is_file():
            print(parse_sgo_metadata(target))
            return 0
        if target.is_dir():
            for info in list_sgo_dir(target):
                print(
                    f"{Path(info['path']).name}: PN={info.get('part_number')} "
                    f"SW={info.get('software_version')} "
                    f"size={info.get('file_size_hex')} "
                    f"payload~{info.get('estimated_payload_hex')}"
                )
            return 0
        print(f"Invalid SGO path: {target}")
        return 1

    if args.extract_sgo:
        from sgo_extract import extract_result_summary, extract_sgo_to_bin

        try:
            res = extract_sgo_to_bin(args.extract_sgo, output_path=args.output or None)
        except Exception as exc:  # noqa: BLE001
            print(f"ERROR: {exc}")
            return 1
        print(extract_result_summary(res))
        return 0

    import logging

    level = logging.DEBUG if args.verbose else logging.INFO
    logger = setup_logging(console_level=level)

    if args.checksum_only and not args.flash:
        logger.error("--checksum-only needs --flash (same SGO)")
        return 2

    if not any([args.identify, args.flash]):
        logger.error("Use: py -3.12-32 main.py --flash samples/09G927750KM_1703.sgo --mode rescue")
        return 2

    cfg = make_config(args)
    if args.mode in ("rescue", "bench"):
        cfg.timing = timing_for_mode(args.mode)

    kwp_addr = _parse_addr(args.kwp_addr)
    logger.info(
        "mode=%s addr=0x%02X baud=%s dry_run=%s",
        args.mode,
        kwp_addr,
        cfg.baud,
        cfg.dry_run,
    )

    try:
        if args.identify:
            from flash_kwp_09g import identify_kwp

            info = identify_kwp(cfg, ecu_addr=kwp_addr)
            if not info:
                logger.error("No identification")
                return 1
            logger.info("Identification: %s", info)
            return 0

        if args.flash:
            try:
                flash_path = resolve_flash_file(args.flash)
            except FileNotFoundError as exc:
                logger.error("%s", exc)
                return 1
            logger.info("File: %s", flash_path)

            from flash_kwp_09g import commit_checksum_kwp, flash_kwp

            if args.checksum_only:
                logger.info("checksum-only (no 34/erase/36)")
                ok = commit_checksum_kwp(flash_path, cfg=cfg, ecu_addr=kwp_addr)
            else:
                ok = flash_kwp(flash_path, cfg=cfg, ecu_addr=kwp_addr)
            return 0 if ok else 1

    except KeyboardInterrupt:
        logger.warning("Interrupted")
        return 130
    except Exception as exc:  # noqa: BLE001
        logger.exception("Error: %s", exc)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
