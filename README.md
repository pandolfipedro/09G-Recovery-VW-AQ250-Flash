# 09g_recovery

Command-line tool to read and flash the Aisin **09G** TCM (AQ250 / TF-60SN gearbox) on Windows.

It uses KWP2000 over TP 2.0, through a **J2534** interface (vxdiag and similar). It does not use UDS. There is no GUI.

Tested on an H76 module: part `09G927750JE` software 1377 (emergency mode `GETRIEBENOTLAUF`) flashed with `09G927750KM` software 1703. After the flash, VCDS can code the module.

## Warning

Flashing erases the TCM memory. 12 V must stay stable the whole time. If USB, power, or the script drops during the transfer, the module can get worse. Use at your own risk.

## Install

### 1. Python 3.12 32-bit

The vxdiag DLL (`VCXPT32.dll`) is 32-bit. 64-bit Python will not load it (`WinError 193`).

**Option A:** [winget](https://learn.microsoft.com/windows/package-manager/winget/)

```text
winget install Python.Python.3.12 --architecture x86 --force
```

**Option B:** installer from the Python site, [Python 3.12.10](https://www.python.org/downloads/release/python-31210/) page, file **Windows installer (32-bit)**  
([direct download](https://www.python.org/ftp/python/3.12.10/python-3.12.10-win32.exe)).

Check **Add python.exe to PATH**. Verify:

```text
py -0p
py -3.12-32 --version
```

No `pip install` is needed. The project only uses the Python standard library.

### 2. J2534 interface

Install the cable driver (vxdiag / VCX or another PassThru). The DLL must show up in the `PassThruSupport.04.04` registry.

Close ODIS, VCP, and VCDS before you start.

Test:

```text
py -3.12-32 check_env.py
```

It must show 32-bit Python and the DLL found.

### 3. SGO file

SGOs can be downloaded from [vagflashfile.com](https://vagflashfile.com/home).

Always flash with the same **hardware number (HW)** as the module. The TCM label shows something like `H76` or `H97` (in German, *Hardwarestand*). That code sets the flash size:

- H76 uses a smaller file (map `0xDE000`). Example: KM 1703, FD 1124.
- H97 uses a larger file (map `0xEE000`). Example: JE 2169.

H76 only with an H76 file. H97 only with an H97 file. Mixing them changes the file size, `34` returns `7F 34 31` (request out of range), and the module will not flash.

Put the `.sgo` in the project folder.

| File | Hardware | Use |
|------|----------|-----|
| `09G927750KM_1703.sgo` | H76 | flash that worked (KM 1703) |
| `09G927750FD_1124.sgo` | H76 | alternative |

For example, do not use `09G927750JE_2169.sgo` at 952 kb on an H76, because the original is 888 kb.

## Usage

In the project folder:

```text
py -3.12-32 main.py --identify --mode rescue
```

Flash (you must type `FLASH`, or add `--yes` to the command):

```text
py -3.12-32 main.py --flash 09G927750KM_1703.sgo --mode rescue
```

The data transfer takes about 45 to 55 minutes. Do not unplug the cable and do not close the window.

Other commands:

```text
py -3.12-32 main.py --sgo-info samples
py -3.12-32 main.py --flash 09G927750KM_1703.sgo --mode rescue --dry-run
py -3.12-32 main.py --help
```

Logs: `logs/recovery_09G_YYYYMMDD_HHMMSS.log`

## What must show up in the log

In this order:

1. `50 85` programming session ok
2. `74 FE` 253-byte block
3. `73 C4 00` erase ok
4. transfer 100%
5. `77` transfer exit ok
6. `73 C5 00` checksum ok (the new image is only valid after this)
7. `82` only after step 6

`7F 33 23` during checksum means "still calculating". The script waits. Without `73 C5 00`, identify still shows the old part number.

After that: ignition OFF for about 10 seconds, ON, `--identify` again. It must show KM 1703 (or FD, if that was the file).

## Hardware

- Car with a bad TCU
- J2534 PassThru cable
- Notebook

## License

MIT. See [LICENSE](LICENSE). No warranty.
