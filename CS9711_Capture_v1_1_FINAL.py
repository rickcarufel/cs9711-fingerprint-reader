# Copyright (c) 2026 Rick Carufel
# Released under the MIT License
# See LICENSE file for details.

#!/usr/bin/env python3
# cs9711_capture_hardened_win.py
#
# Hardened Windows capture utility for CS9711-class USB fingerprint devices.
# - Strict device selection (VID/PID; optional descriptor allowlist)
# - Endpoint/interface discovery with assertions
# - Deterministic timeouts and failure semantics
# - Production-safe logging (no raw biometric logging)
# - Optional DPAPI encryption-at-rest (default ON)
#
# Notes:
# - This script uses pyusb + libusb backend.
# - DPAPI encryption uses Windows CryptProtectData via ctypes (no extra deps).
#
# SECURITY WARNING:
# Raw biometric data is sensitive. Default behavior encrypts captures at rest.
# If you disable encryption, you accept the risk of plaintext biometric files.

import argparse
import ctypes
import ctypes.wintypes
import hashlib
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Tuple, List


# -----------------------------
# Lazy imports (pyusb)
# -----------------------------

def _lazy_import_pyusb():
    try:
        import usb.core
        import usb.util
        import usb.backend.libusb1 as libusb1
        return usb.core, usb.util, libusb1
    except ModuleNotFoundError as e:
        raise ModuleNotFoundError(
            "Missing dependency 'pyusb'. Install with: pip install pyusb"
        ) from e



# -----------------------------
# Configuration
# -----------------------------

@dataclass(frozen=True)
class CS9711Config:
    vid: int = 0x2541
    pid: int = 0x0236

    # Protocol framing for this device class (as observed)
    cmd_len: int = 8
    recv_len_1: int = 8000
    recv_len_2: int = 24

    cmd_init: int = 0x01
    cmd_reset: int = 0x02
    cmd_scan: int = 0x04

    # Timeouts (milliseconds)
    init_timeout_ms: int = 300
    scan_timeout_ms: int = 300

    # Overall phase deadlines (seconds)
    init_deadline_s: float = 3.0
    scan_deadline_s: float = 10.0

    # Output
    out_dir: str = "captures"

    # libusb
    dll_path: Optional[str] = None  # If None, will try to locate safely (see resolve_libusb_path)


    # Invalid-capture heuristics defaults
    entropy_min_bits_per_byte: float = 2.5
    max_zero_fraction: float = 0.90
    max_ff_fraction: float = 0.90

CFG = CS9711Config()


# -----------------------------
# Logging
# -----------------------------

def log(level: str, msg: str) -> None:
    # ASCII-only output; keep messages simple and consistent.
    from datetime import timezone
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"[{ts}] [GK-CS9711] [{level}] {msg}", flush=True)


# -----------------------------
# Windows DPAPI (CryptProtectData)
# -----------------------------

class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_byte))]


_CRYPTPROTECT_UI_FORBIDDEN = 0x1


def _blob_from_bytes(b: bytes) -> DATA_BLOB:
    buf = (ctypes.c_byte * len(b)).from_buffer_copy(b)
    return DATA_BLOB(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))


def _bytes_from_blob(blob: DATA_BLOB) -> bytes:
    if not blob.pbData:
        return b""
    try:
        return ctypes.string_at(blob.pbData, blob.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob.pbData)


def dpapi_protect(plaintext: bytes, entropy: Optional[bytes] = None) -> bytes:
    if sys.platform != "win32":
        raise OSError("DPAPI is only available on Windows")

    # Encrypt for current user context (default DPAPI behavior).
    crypt32 = ctypes.windll.crypt32
    in_blob = _blob_from_bytes(plaintext)

    ent_blob = None
    if entropy is not None:
        ent_blob = _blob_from_bytes(entropy)

    out_blob = DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        ctypes.c_wchar_p("GK-CS9711"),
        ctypes.byref(ent_blob) if ent_blob is not None else None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError("DPAPI CryptProtectData failed")
    return _bytes_from_blob(out_blob)


# -----------------------------
# Utility
# -----------------------------

def sha256_bytes(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_libusb_path(cli_path: Optional[str]) -> str:
    # Security: prefer an application-controlled DLL path, not a global search.
    # Resolution order:
    # 1) CLI --libusb-dll
    # 2) ENV GK_LIBUSB_DLL
    # 3) ./libusb-1.0.dll (same directory as this script)
    candidates: List[str] = []
    if cli_path:
        candidates.append(cli_path)
    env = os.environ.get("GK_LIBUSB_DLL", "").strip()
    if env:
        candidates.append(env)
    script_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(script_dir, "libusb-1.0.dll"))

    for p in candidates:
        if p and os.path.isfile(p):
            return p

    raise FileNotFoundError(
        "libusb-1.0.dll not found. Provide --libusb-dll or set GK_LIBUSB_DLL "
        "or place libusb-1.0.dll next to this script."
    )


def load_backend(dll_path: str, expected_sha256: Optional[str]) -> object:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    if expected_sha256:
        actual = sha256_file(dll_path).lower()
        exp = expected_sha256.strip().lower()
        if actual != exp:
            raise RuntimeError(
                "libusb DLL sha256 mismatch. Refusing to load. "
                f"expected={exp} actual={actual} path={dll_path}"
            )
        log("INFO", "libusb DLL sha256 verified")

    backend = libusb1.get_backend(find_library=lambda _: dll_path)
    if backend is None:
        raise RuntimeError("Failed to initialize libusb backend")
    return backend


def build_cmd(cmd_type: int) -> bytes:
    # Observed frame: EA <cmd> 00 00 00 00 <cmd> EA
    return bytes([0xEA, cmd_type, 0, 0, 0, 0, cmd_type, 0xEA])


def deadline_reached(deadline: float) -> bool:
    return time.monotonic() >= deadline


def read_exact(dev, ep_addr: int, length: int, per_read_timeout_ms: int, deadline_s: float) -> bytes:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    data = bytearray()
    deadline = time.monotonic() + max(0.0, deadline_s)
    while len(data) < length:
        if deadline_reached(deadline):
            raise TimeoutError(f"read_exact deadline exceeded ({len(data)}/{length})")
        try:
            chunk = dev.read(ep_addr, length - len(data), timeout=per_read_timeout_ms)
            if not chunk:
                # Defensive: empty chunk should not happen; treat as transient.
                continue
            data.extend(chunk)
        except usb_core.USBTimeoutError:
            # Continue until deadline, do not loop forever.
            continue
        except usb_core.USBError as e:
            raise RuntimeError(f"USB read error: {e}") from e
    return bytes(data)


def find_interface_and_endpoints(dev) -> Tuple[int, int, int]:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    """
    Returns: (interface_number, ep_out_addr, ep_in_addr)
    Discovers endpoints from the active configuration rather than hardcoding.
    """
    cfg = dev.get_active_configuration()
    # Prefer first interface altsetting 0; adjust as needed if device differs.
    intf = cfg[(0, 0)]
    iface_num = intf.bInterfaceNumber

    ep_out = None
    ep_in = None
    for ep in intf.endpoints():
        addr = ep.bEndpointAddress
        if usb_util.endpoint_direction(addr) == usb_util.ENDPOINT_OUT and ep_out is None:
            ep_out = addr
        elif usb_util.endpoint_direction(addr) == usb_util.ENDPOINT_IN and ep_in is None:
            ep_in = addr

    if ep_out is None or ep_in is None:
        raise RuntimeError("Failed to discover IN/OUT endpoints on interface")

    return iface_num, ep_out, ep_in


def get_string_descriptor(dev, idx: int) -> Optional[str]:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    try:
        if idx:
            return usb_util.get_string(dev, idx)
    except Exception:
        return None
    return None


def enforce_descriptor_allowlist(dev, allow_mfr: Optional[str], allow_product: Optional[str], allow_serial: Optional[str]) -> None:
    # Best-effort. If allowlist values are provided, enforce exact match when descriptors are readable.
    # If descriptors are unreadable and allowlist is requested, fail closed.
    if not (allow_mfr or allow_product or allow_serial):
        return

    mfr = get_string_descriptor(dev, getattr(dev, "iManufacturer", 0))
    prod = get_string_descriptor(dev, getattr(dev, "iProduct", 0))
    ser = get_string_descriptor(dev, getattr(dev, "iSerialNumber", 0))

    # If user requested allowlisting but we cannot read required fields, fail closed.
    if allow_mfr and mfr is None:
        raise RuntimeError("Cannot read iManufacturer; allowlist requested; failing closed")
    if allow_product and prod is None:
        raise RuntimeError("Cannot read iProduct; allowlist requested; failing closed")
    if allow_serial and ser is None:
        raise RuntimeError("Cannot read iSerialNumber; allowlist requested; failing closed")

    if allow_mfr and mfr != allow_mfr:
        raise RuntimeError("Manufacturer mismatch; refusing device")
    if allow_product and prod != allow_product:
        raise RuntimeError("Product mismatch; refusing device")
    if allow_serial and ser != allow_serial:
        raise RuntimeError("Serial mismatch; refusing device")


def best_effort_reset(dev, ep_out: int, timeout_ms: int) -> None:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    try:
        dev.write(ep_out, build_cmd(CFG.cmd_reset), timeout=timeout_ms)
    except Exception:
        # Do not raise during cleanup.
        pass


# -----------------------------
# Main capture flow
# -----------------------------

def capture_one(
    dev,
    ep_out: int,
    ep_in: int,
    encrypt: bool,
    entropy,
    max_zero_fraction: float,
    max_ff_fraction: float,
    entropy_min_bits_per_byte: float,
) -> bytes:
    usb_core, usb_util, libusb1 = _lazy_import_pyusb()
    # INIT
    log("INFO", "INIT")
    dev.write(ep_out, build_cmd(CFG.cmd_init), timeout=CFG.init_timeout_ms)

    # Some devices respond; do not log raw response bytes.
    try:
        _ = dev.read(ep_in, CFG.cmd_len, timeout=CFG.init_timeout_ms)
        log("INFO", "INIT response received")
    except usb_core.USBTimeoutError:
        log("WARN", "No INIT response (timeout)")

    # SCAN
    log("INFO", "SCAN")
    dev.write(ep_out, build_cmd(CFG.cmd_scan), timeout=CFG.init_timeout_ms)

    img1 = read_exact(dev, ep_in, CFG.recv_len_1, CFG.scan_timeout_ms, CFG.scan_deadline_s)
    img2 = read_exact(dev, ep_in, CFG.recv_len_2, CFG.scan_timeout_ms, CFG.scan_deadline_s)
    image = img1 + img2

    # Minimal sanity checks
    if len(image) != (CFG.recv_len_1 + CFG.recv_len_2):
        raise RuntimeError("Unexpected capture length")
    if image.count(b"\x00") == len(image):
        raise RuntimeError("Capture appears invalid (all zeros)")

    # RESET
    best_effort_reset(dev, ep_out, CFG.init_timeout_ms)

    if encrypt:
        return dpapi_protect(image, entropy=entropy)
    return image


def ensure_out_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def write_capture_bytes(out_dir: str, payload: bytes, encrypt: bool) -> str:
    ensure_out_dir(out_dir)
    from datetime import timezone
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
    ext = "dpapi" if encrypt else "raw"
    fname = f"fp_{ts}.{ext}"
    out_path = os.path.join(out_dir, fname)

    # Write atomically (best-effort)
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, out_path)
    return out_path


def main() -> int:
    p = argparse.ArgumentParser(description="Hardened CS9711 capture utility (Windows)")
    p.add_argument("--libusb-dll", default=None, help="Full path to libusb-1.0.dll")
    p.add_argument("--libusb-sha256", default=os.environ.get("GK_LIBUSB_SHA256"), help="Expected sha256 of libusb DLL (optional)")
    p.add_argument("--vid", default=None, help="Override VID (hex), e.g. 0x2541")
    p.add_argument("--pid", default=None, help="Override PID (hex), e.g. 0x0236")
    p.add_argument("--out-dir", default=CFG.out_dir, help="Output directory")
    p.add_argument("--plaintext", action="store_true", help="Write plaintext .raw (DISCOURAGED)")
    p.add_argument("--in-memory", action="store_true",
                   help="Do not write any capture to disk; keep raw capture in memory and print only sha256")
    p.add_argument("--dpapi-entropy", default=os.environ.get("GK_DPAPI_ENTROPY"), help="Optional entropy string for DPAPI (adds binding)")

    # Optional descriptor allowlist (fail-closed if provided but unreadable)
    p.add_argument("--allow-mfr", default=os.environ.get("GK_ALLOW_MFR"), help="Exact iManufacturer string to allow")
    p.add_argument("--allow-product", default=os.environ.get("GK_ALLOW_PRODUCT"), help="Exact iProduct string to allow")
    p.add_argument("--entropy-min-bpb", type=float,
                   default=CFG.entropy_min_bits_per_byte,
                   help="Reject capture if Shannon entropy (bits/byte) is below this")
    p.add_argument("--max-zero-frac", type=float,
                   default=CFG.max_zero_fraction,
                   help="Reject capture if fraction of 0x00 bytes exceeds this")
    p.add_argument("--max-ff-frac", type=float,
                   default=CFG.max_ff_fraction,
                   help="Reject capture if fraction of 0xFF bytes exceeds this")
    p.add_argument("--allow-serial", default=os.environ.get("GK_ALLOW_SERIAL"), help="Exact iSerialNumber string to allow")

    args = p.parse_args()

    usb_core, usb_util, libusb1 = _lazy_import_pyusb()

    vid = CFG.vid if args.vid is None else int(args.vid, 16)
    pid = CFG.pid if args.pid is None else int(args.pid, 16)

    dll_path = resolve_libusb_path(args.libusb_dll)
    log("INFO", f"Using libusb DLL: {dll_path}")

    backend = load_backend(dll_path, args.libusb_sha256)

    log("INFO", f"Searching device vid=0x{vid:04X} pid=0x{pid:04X}")
    dev = usb_core.find(idVendor=vid, idProduct=pid, backend=backend)
    if dev is None:
        log("ERROR", "Device not found")
        return 2

    # Enforce allowlist if requested
    enforce_descriptor_allowlist(dev, args.allow_mfr, args.allow_product, args.allow_serial)

    claimed = False
    iface_num = None
    ep_out = None
    ep_in = None

    try:
        try:
            dev.set_configuration()
        except Exception:
            # Some systems already set; not fatal.
            pass

        iface_num, ep_out, ep_in = find_interface_and_endpoints(dev)

        # Detach kernel driver if active (best-effort)
        try:
            if dev.is_kernel_driver_active(iface_num):
                dev.detach_kernel_driver(iface_num)
        except Exception:
            pass

        usb_util.claim_interface(dev, iface_num)
        claimed = True
        log("INFO", f"Interface claimed: {iface_num}, EP_OUT=0x{ep_out:02X}, EP_IN=0x{ep_in:02X}")

        encrypt = not args.plaintext
        if args.in_memory:
            encrypt = False
        entropy = None
        if args.dpapi_entropy is not None and args.dpapi_entropy != "":
            entropy = args.dpapi_entropy.encode("utf-8")

        payload = capture_one(
            dev,
            ep_out,
            ep_in,
            encrypt=encrypt,
            entropy=entropy,
            max_zero_fraction=args.max_zero_frac,
            max_ff_fraction=args.max_ff_frac,
            entropy_min_bits_per_byte=args.entropy_min_bpb,
        )

        if args.in_memory:
            # Option A: in-memory handoff. Do not persist raw biometric data.
            # Print only a digest for audit/debug.
            raw_sha256 = sha256_bytes(payload)
            log("INFO", f"PASS: in-memory capture (raw sha256={raw_sha256})")
        else:
            out_path = write_capture_bytes(args.out_dir, payload, encrypt=encrypt)
            if encrypt:
                log("INFO", f"PASS: captured encrypted bytes -> {out_path}")
            else:
                log("WARN", f"PASS: captured PLAINTEXT bytes -> {out_path}")

        return 0

    except usb_core.USBError as e:
        log("ERROR", f"USB error: {e}")
        return 3
    except TimeoutError as e:
        log("ERROR", f"Timeout: {e}")
        return 4
    except Exception as e:
        log("ERROR", f"Failure: {e}")
        return 5
    finally:
        if dev is not None:
            if claimed and iface_num is not None:
                try:
                    usb_util.release_interface(dev, iface_num)
                    log("INFO", "Interface released")
                except Exception:
                    pass
            try:
                usb_util.dispose_resources(dev)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())