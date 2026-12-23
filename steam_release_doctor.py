#!/usr/bin/env python3
"""steam-release-doctor: pre-flight checks for a Steam release build.

Scans a build (depot) directory -- and optionally a folder of Steam store /
library artwork plus an AI-disclosure draft -- for the mechanical mistakes
that most often break a Steam launch: a shipped ``steam_appid.txt``, missing
DLL dependencies, debug symbols and secret files in the depot, wrong capsule
sizes, an unprepared generative-AI disclosure, and SteamPipe build
scripts (app_build / depot_build VDF) whose mappings would ship the
wrong files.

Standard library only.  Nothing is uploaded or executed; the tool only reads.
"""

from __future__ import annotations

import argparse
import base64
import fnmatch
import hashlib
import html
import json
import math
import os
import re
import stat
import struct
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

__version__ = "1.7.0"
TOOL = "steam-release-doctor"

MIB = 1024 * 1024

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

SEVERITIES = ("error", "warning", "info")

_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _clean_text(value):
    """Return text that can always be encoded as UTF-8.

    POSIX filenames that are not valid UTF-8 reach Python as lone
    surrogates (surrogateescape).  Left alone they make JSON/SARIF
    output invalid and crash UTF-8 file writes, so every rendered
    string replaces them with U+FFFD.  The displayed path then
    differs from the raw filename bytes, which is acceptable for a
    report; internal matching (for example baselines) still uses
    the original strings.
    """
    return _SURROGATE_RE.sub("\ufffd", str(value))


@dataclass
class Finding:
    code: str
    severity: str
    path: str
    message: str
    hint: str = ""

    def as_dict(self):
        return {
            "code": _clean_text(self.code),
            "severity": _clean_text(self.severity),
            "path": _clean_text(self.path),
            "message": _clean_text(self.message),
            "hint": _clean_text(self.hint),
        }


@dataclass
class Report:
    build_dir: str
    label: str = "Build"
    files: int = 0
    total_bytes: int = 0
    findings: list = field(default_factory=list)
    suppressed_findings: list = field(default_factory=list)
    baseline_applied: bool = False
    # Artwork inventory for the HTML contact sheet only.  It is not
    # part of as_dict(): the JSON schema is a stability contract.
    # None means no --assets folder was scanned.
    asset_preview: object = None
    # Profile the artwork was scanned with ("default"/"release");
    # drives the HTML contact-sheet labels only.
    asset_profile: str = "default"

    def add(self, code, severity, path, message, hint=""):
        self.findings.append(Finding(code, severity, path, message, hint))

    def count(self, severity):
        return sum(1 for f in self.findings if f.severity == severity)

    def summary(self):
        return {
            "files": self.files,
            "total_bytes": self.total_bytes,
            "errors": self.count("error"),
            "warnings": self.count("warning"),
            "infos": self.count("info"),
            "suppressed": len(self.suppressed_findings),
        }

    def as_dict(self):
        return {
            "tool": TOOL,
            "version": __version__,
            "build_dir": _clean_text(self.build_dir),
            "summary": self.summary(),
            "findings": [f.as_dict() for f in self.findings],
            "suppressed_findings": [f.as_dict()
                                    for f in self.suppressed_findings],
        }


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULTS = {
    "ignore": [],
    "max_file_mb": 500,
    "max_total_mb": 0,
    "expect_exe": [],
    "require_steam_api": False,
    "fail_on": "error",
    "assets": None,
    "assets_profile": "default",
    "ai_disclosure": None,
    "require_ai_disclosure": False,
    "store_copy": None,
    "cloud_config": None,
    "scripts": None,
    "scan_content": False,
    "duplicates": False,
}

CONFIG_TEMPLATE = {
    "ignore": [],
    "max_file_mb": 500,
    "max_total_mb": 0,
    "expect_exe": [],
    "require_steam_api": False,
    "fail_on": "error",
    "assets": None,
    "assets_profile": "default",
    "ai_disclosure": None,
    "require_ai_disclosure": False,
    "store_copy": None,
    "cloud_config": None,
    "scripts": None,
    "scan_content": False,
    "duplicates": False,
}

ASSETS_PROFILES = ("default", "release")
CONFIG_PATH_KEYS = ("assets", "ai_disclosure", "scripts",
                    "store_copy", "cloud_config")
CONFIG_BOOL_KEYS = (
    "require_steam_api",
    "require_ai_disclosure",
    "scan_content",
    "duplicates",
)


class ConfigError(Exception):
    pass


def _validate_ignore_glob(pattern, original):
    """Reject glob syntax fnmatch would silently treat as literal.

    ``fnmatch`` never raises for an unterminated or reversed
    character class; it just produces a pattern that matches
    nothing useful.  For an ignore list that is a silent failure:
    the user believes a path is excluded when it is not.  Validate
    the bracket expressions (the only place fnmatch syntax can be
    malformed) so the caller can report a usage error instead.
    """
    i = 0
    while i < len(pattern):
        if pattern[i] != "[":
            i += 1
            continue
        j = i + 1
        if j < len(pattern) and pattern[j] == "!":
            j += 1
        content_start = j
        # A ']' immediately after '[' or '[!' is a literal member.
        if j < len(pattern) and pattern[j] == "]":
            j += 1
        while j < len(pattern) and pattern[j] != "]":
            j += 1
        if j >= len(pattern) or j == content_start:
            raise ConfigError(
                "invalid ignore pattern %r: unterminated or empty "
                "character class" % (original,))
        # A '-' between two members is a range; reversed ranges
        # such as [z-a] are malformed.  A leading or trailing '-'
        # is a literal member.
        for pos in range(content_start + 1, j - 1):
            if pattern[pos] == "-" and \
                    pattern[pos - 1] > pattern[pos + 1]:
                raise ConfigError(
                    "invalid ignore pattern %r: reversed character "
                    "range %r" % (original, pattern[pos - 1:pos + 2]))
        i = j + 1


def _normalize_ignore_pattern(pattern):
    """Normalize one ignore glob, or raise ConfigError.

    Matching is case-insensitive on every platform (the depot
    targets Windows and default macOS volumes), so patterns are
    stored NFC-normalized and case-folded and subjects are folded
    the same way in _ignored.  Common spellings that used to
    match nothing are normalized: surrounding whitespace,
    backslash separators, duplicate slashes, a leading ``./`` or
    ``/``, ``/./`` segments and a trailing slash (``cache/``
    names the cache folder).  Empty patterns, a bare ``.`` and
    ``..`` segments cannot name anything inside the build and are
    usage errors, as is malformed glob syntax.
    """
    if not isinstance(pattern, str):
        raise ConfigError(
            "ignore patterns must be strings, got %r" % (pattern,))
    original = pattern
    pat = unicodedata.normalize("NFC", pattern.strip())
    pat = pat.replace("\\", "/")
    pat = re.sub(r"/+", "/", pat)
    while pat.startswith("./"):
        pat = pat[2:]
    pat = pat.lstrip("/")
    while pat.startswith("./"):
        pat = pat[2:]
    pat = pat.replace("/./", "/")
    if pat.endswith("/."):
        pat = pat[:-2]
    if len(pat) > 1:
        pat = pat.rstrip("/")
    if not pat or pat == ".":
        raise ConfigError(
            "invalid ignore pattern %r: pattern must not be empty"
            % (original,))
    if "\x00" in pat:
        raise ConfigError(
            "invalid ignore pattern %r: NUL byte in pattern"
            % (original,))
    if pat.startswith("!"):
        # gitignore-style negation is not supported; silently
        # treating it as a literal name would exclude nothing.
        raise ConfigError(
            "invalid ignore pattern %r: negation is not supported; "
            "use a character class such as [!x] for a literal '!'"
            % (original,))
    if ".." in pat.split("/"):
        raise ConfigError(
            "invalid ignore pattern %r: '..' cannot name a path "
            "inside the build directory" % (original,))
    pat = pat.casefold()
    _validate_ignore_glob(pat, original)
    return pat


def _normalize_ignore_patterns(patterns):
    return [_normalize_ignore_pattern(pattern) for pattern in patterns]


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_regular_file(path):
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _validate_write_target(path):
    """Validate a file the tool is about to write.

    Returns (normalized_path, overwrote_existing, error_message).
    The path is normalized first: lexists/lstat report False for a
    non-directory path with a trailing separator ("fifo/",
    "link/.") while open() would normalize and follow it, which
    used to bypass the non-regular-file protection entirely
    (blocking forever on a FIFO, following symlinks).
    """
    raw = str(path)
    normalized = os.path.normpath(raw)
    overwrote = os.path.lexists(normalized)
    if overwrote and not _is_regular_file(normalized):
        return normalized, overwrote, (
            "exists and is not a regular file")
    if not overwrote and raw != normalized and (
            raw.endswith(os.sep)
            or (os.altsep and raw.endswith(os.altsep))
            or raw.endswith(os.sep + ".")):
        return normalized, overwrote, (
            "ends with a separator but does not name an existing "
            "regular file")
    parent = Path(normalized).parent
    if str(parent) and not parent.is_dir():
        return normalized, overwrote, (
            "parent is not an existing directory")
    return normalized, overwrote, None


def _atomic_write_text(path, text):
    """Write text via a temporary file in the same directory.

    The target is replaced only once the new content is complete,
    so an interruption cannot leave a truncated report or
    baseline behind, and a target swapped for a symlink or FIFO
    after validation is replaced itself rather than followed or
    blocked on.  An existing file's permission bits are kept.
    Raises OSError on failure; the temporary file is removed.
    """
    normalized = os.path.normpath(str(path))
    parent = str(Path(normalized).parent) or "."
    try:
        mode = stat.S_IMODE(os.lstat(normalized).st_mode)
    except OSError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(
        dir=parent,
        prefix=".%s." % Path(normalized).name,
        suffix=".tmp")
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, normalized)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_config(path):
    """Load and validate a JSON config file. Raises ConfigError."""
    if not _is_regular_file(path):
        raise ConfigError("cannot read config %s: not a regular file" % path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ConfigError(
            "config %s is not valid UTF-8: %s" % (path, exc))
    except OSError as exc:
        raise ConfigError("cannot read config %s: %s" % (path, exc))
    try:
        data = json.loads(text)
    except RecursionError:
        # Deeply nested JSON exhausts the decoder's recursion; that
        # is malformed input (exit 2), not a checker crash.
        raise ConfigError(
            "config %s is not valid JSON: nested too deeply" % path)
    except ValueError as exc:
        raise ConfigError("config %s is not valid JSON: %s" % (path, exc))
    if not isinstance(data, dict):
        raise ConfigError("config %s must contain a JSON object" % path)
    unknown = sorted(set(data) - set(DEFAULTS))
    if unknown:
        raise ConfigError(
            "config %s has unknown key(s): %s (allowed: %s)"
            % (path, ", ".join(unknown), ", ".join(sorted(DEFAULTS)))
        )
    cfg = dict(DEFAULTS)
    for key, value in data.items():
        if key == "ignore":
            if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value
            ):
                raise ConfigError(
                    "config key 'ignore' must be a list of strings")
            try:
                value = _normalize_ignore_patterns(value)
            except ConfigError as exc:
                raise ConfigError("config %s: %s" % (path, exc))
        elif key == "expect_exe":
            if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value
            ):
                raise ConfigError("config key %r must be a list of strings" % key)
        elif key in ("max_file_mb", "max_total_mb"):
            if not _is_number(value) or not math.isfinite(value) or value < 0:
                raise ConfigError(
                    "config key %r must be a finite number >= 0" % key)
        elif key in CONFIG_BOOL_KEYS:
            if not isinstance(value, bool):
                raise ConfigError("config key %r must be true or false" % key)
        elif key in CONFIG_PATH_KEYS:
            if value is not None and (
                    not isinstance(value, str) or not value.strip()):
                raise ConfigError(
                    "config key %r must be a non-empty path string or null"
                    % key)
            if isinstance(value, str) and not os.path.isabs(value):
                # Paths in a config file are relative to the folder that
                # contains the config file, not the caller's cwd, so a
                # checked-in config keeps working from anywhere.
                value = str(Path(path).parent / value)
        elif key == "fail_on":
            if value not in ("error", "warning", "never"):
                raise ConfigError(
                    "config key 'fail_on' must be error, warning or never"
                )
        elif key == "assets_profile":
            if value not in ASSETS_PROFILES:
                raise ConfigError(
                    "config key 'assets_profile' must be default "
                    "or release")
        cfg[key] = value
    return cfg


# ---------------------------------------------------------------------------
# Binary format sniffing (PE / ELF / Mach-O)
# ---------------------------------------------------------------------------

PE_MACHINE_NAMES = {
    0x014C: "x86",
    0x8664: "x86-64",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
}

# DLLs that ship with Windows itself; a game never needs to bundle these.
SYSTEM_DLLS = {
    "advapi32.dll", "avrt.dll", "bcrypt.dll", "bcryptprimitives.dll",
    "cfgmgr32.dll", "combase.dll", "comctl32.dll", "comdlg32.dll",
    "crypt32.dll", "cryptbase.dll", "d2d1.dll", "d3d8.dll",
    "d3d9.dll", "d3d10.dll", "d3d10_1.dll", "d3d11.dll", "d3d12.dll",
    "dbghelp.dll", "ddraw.dll", "dinput.dll", "dinput8.dll",
    "dnsapi.dll", "dsound.dll", "dwmapi.dll", "dxcore.dll",
    "dxgi.dll", "dxva2.dll", "evr.dll", "gdi32.dll",
    "gdi32full.dll", "glu32.dll", "hid.dll", "imagehlp.dll",
    "imm32.dll", "iphlpapi.dll", "kernel.appcore.dll",
    "kernel32.dll", "kernelbase.dll", "mf.dll", "mfplat.dll",
    "mfreadwrite.dll", "mmdevapi.dll", "msasn1.dll", "mscoree.dll",
    "msvcrt.dll", "mswsock.dll", "ncrypt.dll", "netapi32.dll",
    "ntdll.dll", "ole32.dll", "oleaut32.dll", "opengl32.dll",
    "powrprof.dll", "propsys.dll", "psapi.dll", "rpcrt4.dll",
    "sechost.dll", "secur32.dll", "setupapi.dll", "shell32.dll",
    "shcore.dll", "shlwapi.dll", "sspicli.dll", "ucrtbase.dll",
    "urlmon.dll", "user32.dll", "userenv.dll", "uxtheme.dll",
    "version.dll", "vulkan-1.dll", "win32u.dll", "winhttp.dll",
    "wininet.dll", "winmm.dll", "winspool.drv", "wintrust.dll",
    "wlanapi.dll", "ws2_32.dll", "wsock32.dll", "wtsapi32.dll",
    "xaudio2_8.dll", "xaudio2_9.dll", "xinput1_4.dll",
    "xinput9_1_0.dll",
}


def is_system_dll(name):
    # Import names may carry a relative path; only the basename decides
    # whether Windows itself provides the library.  Redistributable-only
    # libraries (xaudio2_7, xinput1_3, d3dcompiler_47, ...) are
    # deliberately absent: a clean Windows install may not have them.
    low = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if low.startswith("api-ms-") or low.startswith("ext-ms-"):
        return True
    return low in SYSTEM_DLLS


# Debug builds of the Microsoft C/C++ runtime.  The trailing "d"
# variants (msvcp140d.dll, vcruntime140_1d.dll, ucrtbased.dll) only
# exist on machines with Visual Studio installed and must not be
# redistributed; Steam's review expects a Release build instead.
# The release names (msvcp140.dll, ucrtbase.dll) must not match.
DEBUG_CRT_RE = re.compile(
    r"^(?:(?:msvcp|msvcr|vcruntime)\d+(?:_\d+)?d|ucrtbased)\.dll$",
    re.IGNORECASE)


def _is_debug_crt_dll(name):
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return DEBUG_CRT_RE.match(base) is not None


class PEInfo:
    def __init__(self):
        self.machine = None
        self.characteristics = 0
        self.is_dll = False
        self.imports = []
        self.delay_imports = []
        self.error = None
        # Set when the headers parse but the import / delay-import
        # directory is corrupt; reported like ``error`` (SRD008) without
        # discarding the machine type or the imports that did parse.
        self.import_error = None


def parse_pe(path):
    """Parse a PE file's machine type and imported DLL names.

    Returns a PEInfo; on failure ``error`` holds a short reason.  Only the
    headers and the import directory are read, so huge executables are cheap.
    """
    info = PEInfo()
    if not _is_regular_file(path):
        info.error = "not a regular file"
        return info
    try:
        with open(path, "rb") as fh:
            data = _read_pe_regions(fh)
    except OSError as exc:
        info.error = "unreadable: %s" % exc
        return info
    if data is None:
        info.error = "not a PE file (missing MZ/PE signature)"
        return info
    try:
        _parse_pe_bytes(data, info)
    except (struct.error, IndexError, OverflowError) as exc:
        info.error = "malformed PE structure: %s" % exc
    return info


def _read_pe_regions(fh):
    """Return a bytes object covering headers + section data we may need.

    For simplicity and safety with the small import tables involved, files up
    to 64 MiB are read whole; larger files contribute their first 64 MiB,
    which in practice always covers the import directory (it lives in the
    headers / first sections of a normally linked binary).
    """
    head = fh.read(64)
    if len(head) < 64 or head[:2] != b"MZ":
        return None
    fh.seek(0)
    return fh.read(64 * MIB)


def _parse_pe_bytes(data, info):
    if len(data) < 0x40 or data[:2] != b"MZ":
        info.error = "not a PE file (missing MZ signature)"
        return
    (pe_off,) = struct.unpack_from("<I", data, 0x3C)
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        info.error = "not a PE file (missing PE signature)"
        return
    coff = pe_off + 4
    machine, num_sections = struct.unpack_from("<HH", data, coff)
    (opt_size,) = struct.unpack_from("<H", data, coff + 16)
    (info.characteristics,) = struct.unpack_from("<H", data, coff + 18)
    info.is_dll = bool(info.characteristics & 0x2000)
    if machine == 0:
        info.error = "unknown machine type 0x0000"
        return
    info.machine = machine
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 2:
        info.error = "truncated optional header"
        return
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:  # PE32+
        dirs_off = opt + 112
        if opt_size < 112:
            info.error = "truncated optional header"
            return
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    elif magic == 0x10B:  # PE32
        dirs_off = opt + 96
        if opt_size < 96:
            info.error = "truncated optional header"
            return
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    else:
        info.error = "unknown optional-header magic 0x%x" % magic
        return

    sections = []
    sec_off = opt + opt_size
    for i in range(num_sections):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, off + 8
        )
        sections.append((vaddr, max(vsize, raw_size), raw_ptr, raw_size))

    def rva_to_off(rva):
        for vaddr, span, raw_ptr, raw_size in sections:
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta < raw_size:
                    return raw_ptr + delta
                return None
        # RVA inside the headers themselves maps 1:1.
        if rva < sec_off + num_sections * 40:
            return rva
        return None

    def read_cstr(off):
        if off is None or off < 0 or off >= len(data):
            return None
        end = data.find(b"\x00", off, min(len(data), off + 512))
        if end == -1:
            return None
        try:
            return data[off:end].decode("ascii")
        except UnicodeDecodeError:
            return data[off:end].decode("latin-1")

    def directory(index):
        off = dirs_off + index * 8
        if off + 8 > opt + opt_size or off + 8 > len(data):
            return 0, 0
        return struct.unpack_from("<II", data, off)

    def import_name(name_rva, kind):
        """Resolve an import name RVA, flagging corrupt structures.

        A zero / unmapped / unterminated name must not silently read
        as "no imports" (or as the header bytes at offset 0): the
        binary is corrupt and earns an SRD008 warning instead.
        """
        if name_rva <= 0:
            info.import_error = "%s descriptor has no name RVA" % kind
            return None
        name = read_cstr(rva_to_off(name_rva))
        if not name:
            info.import_error = (
                "%s name RVA 0x%x does not resolve to a "
                "NUL-terminated string" % (kind, name_rva))
            return None
        return name

    # Normal imports: array of 20-byte descriptors, name RVA at +12.
    imp_rva, _ = directory(1)
    if imp_rva:
        off = rva_to_off(imp_rva)
        if off is None:
            info.import_error = (
                "import directory RVA 0x%x is not mapped by any "
                "section" % imp_rva)
        else:
            for _ in range(4096):
                if off + 20 > len(data):
                    info.import_error = (
                        "import descriptor table is truncated")
                    break
                fields = struct.unpack_from("<IIIII", data, off)
                if fields == (0, 0, 0, 0, 0):
                    break
                name = import_name(fields[3], "import")
                if name:
                    info.imports.append(name)
                off += 20
            else:
                info.import_error = (
                    "import descriptor table has no terminator")

    # Delay-load imports: array of 32-byte descriptors, name at +4.
    delay_rva, _ = directory(13)
    if delay_rva:
        off = rva_to_off(delay_rva)
        if off is None:
            info.import_error = (
                "delay-import directory RVA 0x%x is not mapped by "
                "any section" % delay_rva)
        else:
            for _ in range(4096):
                if off + 32 > len(data):
                    info.import_error = (
                        "delay-import descriptor table is truncated")
                    break
                attrs, name_field = struct.unpack_from("<II", data, off)
                if attrs == 0 and name_field == 0:
                    break
                # Attribute bit 0 set: fields are RVAs.  Clear: virtual
                # addresses, so subtract the image base.
                name_rva = (name_field if attrs & 1
                            else name_field - image_base)
                name = import_name(name_rva, "delay-import")
                if name:
                    info.delay_imports.append(name)
                off += 32
            else:
                info.import_error = (
                    "delay-import descriptor table has no terminator")


def sniff_executable(path):
    """Classify a file as ('pe'|'elf'|'macho', arch-key) or None."""
    if not _is_regular_file(path):
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return None
    if len(head) < 4:
        return None
    if head[:2] == b"MZ":
        info = parse_pe(path)
        if info.machine is not None:
            return ("pe", info.machine)
        return ("pe", None)
    if head[:4] == b"\x7fELF" and len(head) >= 20:
        elf_class = head[4]
        encoding = head[5]
        endian = "<" if encoding != 2 else ">"
        e_type, e_machine = struct.unpack_from(endian + "HH", head, 16)
        if e_type in (2, 3):  # EXEC or DYN (PIE / shared object)
            return ("elf", (elf_class, e_machine))
        return None
    macho_magics = {
        b"\xfe\xed\xfa\xce": ">", b"\xce\xfa\xed\xfe": "<",
        b"\xfe\xed\xfa\xcf": ">", b"\xcf\xfa\xed\xfe": "<",
    }
    if head[:4] in macho_magics and len(head) >= 8:
        endian = macho_magics[head[:4]]
        (cpu_type,) = struct.unpack_from(endian + "I", head, 4)
        return ("macho", cpu_type)
    if head[:4] in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                    b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
        return ("macho", "fat")
    return None


_MACHO_THIN_32 = {b"\xfe\xed\xfa\xce": ">", b"\xce\xfa\xed\xfe": "<"}
_MACHO_THIN_64 = {b"\xfe\xed\xfa\xcf": ">", b"\xcf\xfa\xed\xfe": "<"}
# Fat magics map to (field endianness, fat_arch entry size).  The
# 64-bit fat format (CAFEBABF) uses 32-byte entries, the classic
# fat format 20-byte entries; cputype is the first field either way.
_MACHO_FAT = {
    b"\xca\xfe\xba\xbe": (">", 20), b"\xbe\xba\xfe\xca": ("<", 20),
    b"\xca\xfe\xba\xbf": (">", 32), b"\xbf\xba\xfe\xca": ("<", 32),
}
_CPU_ARCH_ABI64 = 0x01000000


def _macho_is_32bit_only(path):
    """True if the file is a Mach-O with no 64-bit slice, else False.

    Returns None when the file is not a Mach-O or the fat header is
    malformed, so callers only error on a positive identification.
    Modern macOS (10.15+) cannot run 32-bit code at all, so a
    32-bit-only binary or library will never launch for players; a
    fat binary that also carries a 64-bit slice is fine.
    """
    if not _is_regular_file(path):
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return None
    if len(head) < 4:
        return None
    magic = head[:4]
    if magic in _MACHO_THIN_32:
        return True
    if magic in _MACHO_THIN_64:
        return False
    if magic not in _MACHO_FAT or len(head) < 8:
        return None
    endian, entry_size = _MACHO_FAT[magic]
    (count,) = struct.unpack_from(endian + "I", head, 4)
    if count == 0 or count > 256:
        return None
    if len(head) < 8 + count * entry_size:
        return None
    for index in range(count):
        (cpu_type,) = struct.unpack_from(
            endian + "I", head, 8 + index * entry_size)
        if cpu_type & _CPU_ARCH_ABI64:
            return False
    return True


def arch_label(kind, arch):
    if kind == "pe":
        return PE_MACHINE_NAMES.get(arch, "machine 0x%04x" % (arch or 0))
    if kind == "elf" and isinstance(arch, tuple):
        bits = {1: "32-bit", 2: "64-bit"}.get(arch[0], "class %s" % arch[0])
        return "ELF %s (machine %s)" % (bits, arch[1])
    if kind == "macho":
        return "Mach-O %s" % (arch,)
    return str(arch)


# ---------------------------------------------------------------------------
# Image header parsing (PNG / JPEG / WebP / GIF / BMP)
# ---------------------------------------------------------------------------

@dataclass
class ImageInfo:
    format: str
    width: int
    height: int
    has_alpha: object = None  # True / False / None (unknown)


def image_info(path):
    """Return ImageInfo or None if the header cannot be understood
    or the file is truncated (header only, no image data/end mark)."""
    if not _is_regular_file(path):
        return None
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            # 1 MiB so a JPEG whose SOF segment sits behind large
            # APPn/COM segments is still recognised.
            head = fh.read(1024 * 1024)
    except OSError:
        return None
    if len(head) < 10:
        return None
    info = None
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        info = _png_info(head)
    elif head[:2] == b"\xff\xd8":
        info = _jpeg_info(head)
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        info = _webp_info(head)
    elif head[:6] in (b"GIF87a", b"GIF89a"):
        width, height = struct.unpack_from("<HH", head, 6)
        info = ImageInfo("gif", width, height)
    elif head[:2] == b"BM" and len(head) >= 26:
        (dib_size,) = struct.unpack_from("<I", head, 14)
        if dib_size >= 40:
            width, height = struct.unpack_from("<ii", head, 18)
            info = ImageInfo("bmp", width, abs(height))
        else:
            width, height = struct.unpack_from("<HH", head, 18)
            info = ImageInfo("bmp", width, height)
    if info is None or not _image_complete(path, head, size, info.format):
        return None
    return info


def _image_complete(path, head, size, fmt):
    """Minimum completeness check: image data and an end mark must
    be present, so a header-only truncated file does not pass."""
    try:
        if fmt == "png":
            # Walk chunk headers (seeking over payloads): at least
            # one IDAT and a closing IEND, all within the file.
            seen_idat = False
            off = 8
            with open(path, "rb") as fh:
                while off + 8 <= size:
                    fh.seek(off)
                    header = fh.read(8)
                    if len(header) < 8:
                        return False
                    (length,) = struct.unpack(">I", header[:4])
                    chunk_type = header[4:8]
                    if off + 12 + length > size:
                        return False
                    if chunk_type == b"IDAT":
                        seen_idat = True
                    elif chunk_type == b"IEND":
                        return seen_idat
                    off += 12 + length
            return False
        if fmt == "jpeg":
            with open(path, "rb") as fh:
                fh.seek(max(0, size - 2))
                return fh.read(2) == b"\xff\xd9"  # EOI
        if fmt == "gif":
            with open(path, "rb") as fh:
                fh.seek(max(0, size - 1))
                return fh.read(1) == b"\x3b"  # trailer
        if fmt == "webp":
            (riff_size,) = struct.unpack_from("<I", head, 4)
            return riff_size + 8 <= size
        if fmt == "bmp":
            (declared,) = struct.unpack_from("<I", head, 2)
            return declared == 0 or declared <= size
    except (OSError, struct.error):
        return False
    return True


def _png_info(data):
    if len(data) < 33 or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack_from(">II", data, 16)
    color_type = data[25]
    has_alpha = color_type in (4, 6)
    # Walk chunks looking for tRNS (transparency in palette/grey images).
    off = 8
    while off + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, off)
        chunk_type = data[off + 4:off + 8]
        if chunk_type == b"tRNS":
            has_alpha = True
            break
        if chunk_type == b"IEND" or length > 64 * MIB:
            break
        off += 12 + length
    return ImageInfo("png", width, height, has_alpha)


def _jpeg_info(data):
    off = 2
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                   0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    while off + 4 <= len(data):
        if data[off] != 0xFF:
            return None
        marker = data[off + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            off += 2
            continue
        if marker == 0xD9 or marker == 0xDA:  # EOI / SOS: no SOF found
            return None
        (seg_len,) = struct.unpack_from(">H", data, off + 2)
        if seg_len < 2:
            return None
        if marker in sof_markers:
            if off + 9 > len(data):
                return None
            height, width = struct.unpack_from(">HH", data, off + 5)
            return ImageInfo("jpeg", width, height, False)
        off += 2 + seg_len
    return None


def _webp_info(data):
    if len(data) < 21:
        return None
    chunk = data[12:16]
    if chunk == b"VP8X" and len(data) >= 30:
        width = int.from_bytes(data[24:27], "little") + 1
        height = int.from_bytes(data[27:30], "little") + 1
        has_alpha = bool(data[20] & 0x10)
        return ImageInfo("webp", width, height, has_alpha)
    if chunk == b"VP8L" and len(data) >= 25:
        if data[20] != 0x2F:
            return None
        bits = int.from_bytes(data[21:25], "little")
        width = (bits & 0x3FFF) + 1
        height = ((bits >> 14) & 0x3FFF) + 1
        has_alpha = bool((bits >> 28) & 1)
        return ImageInfo("webp", width, height, has_alpha)
    if chunk == b"VP8 " and len(data) >= 30:
        if data[23:26] != b"\x9d\x01\x2a":
            return None
        width = struct.unpack_from("<H", data, 26)[0] & 0x3FFF
        height = struct.unpack_from("<H", data, 28)[0] & 0x3FFF
        return ImageInfo("webp", width, height, False)
    return None


# ---------------------------------------------------------------------------
# Build directory scan
# ---------------------------------------------------------------------------

RESERVED_NAMES = (
    {"CON", "PRN", "AUX", "NUL"}
    | {"COM%d" % i for i in range(1, 10)}
    | {"LPT%d" % i for i in range(1, 10)}
)

DEBUG_SYMBOL_EXTS = {".pdb", ".debug", ".ilk", ".sym", ".map",
                     ".dwp", ".dsym"}
# Development residue: logs/dumps/temp files, source and project
# files, editor backups and archives.  Some games ship archives or
# scripts on purpose, so these are warnings, never errors.
RESIDUE_EXTS = {
    ".log", ".dmp", ".mdmp", ".tmp", ".bak", ".orig", ".rej",
    ".swp", ".swo", ".old", ".part", ".crdownload", ".pyc", ".pyo",
    ".cs", ".cpp", ".cxx", ".cc", ".h", ".hpp", ".py", ".sln",
    ".csproj", ".vcxproj", ".psd", ".blend", ".unity", ".uasset",
    ".umap", ".zip", ".7z", ".rar", ".iso", ".tar", ".suo", ".user",
}
RESIDUE_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}
RESIDUE_DIRS = {
    ".git", ".svn", ".hg", "__pycache__", ".vs", ".idea", ".vscode",
    "node_modules", "library", "temp", "logs", "obj", "deriveddata",
    ".gradle", ".terraform", ".cache",
}
SECRET_EXTS = {
    ".pem", ".key", ".pfx", ".p12", ".keystore", ".jks", ".ppk",
    ".asc", ".gpg",
}
SECRET_NAMES = {
    ".npmrc", ".pypirc", ".netrc", "auth.json", "token.txt",
    "secret.txt", "wallet.dat",
}
STEAM_API_NAMES = {
    "steam_api64.dll", "steam_api.dll",
    "libsteam_api.so", "libsteam_api.dylib",
}
DEV_MARKER_RE = re.compile(
    r"(?<![A-Za-z])(debug|development|dev-build|test-build|testbuild"
    r"|internal-build)(?![A-Za-z])",
    re.IGNORECASE,
)

# Valve's build-review guidance says not to ship a single large
# executable when the app is around 2 GB or more: assets should sit
# in depot files the app reads directly instead of being unpacked
# from the binary at launch.  The wording is approximate, so this
# is a warning at the decimal 2 GB mark, not an error.
SINGLE_EXECUTABLE_WARN_BYTES = 2_000_000_000

# Installer packages and standalone installer / downloader programs.
# Steam must install everything the game needs: a third-party
# installer must not open in place of the game, and required
# content must not be downloaded from outside Steam.  A filename
# alone cannot prove either happens (a setup tool may only be a
# silent InstallScript step), so these are warnings to verify.
# Known common-redistributable installers are exempt here; they are
# already covered by the SRD086 package estimate.
_INSTALLER_PACKAGE_EXTS = {
    ".msi", ".msix", ".msixbundle", ".appx", ".appxbundle",
    ".pkg", ".dmg", ".deb", ".rpm",
}
_INSTALLER_PROGRAM_EXTS = {
    "", ".exe", ".bat", ".cmd", ".ps1", ".sh", ".command",
    ".x86", ".x86_64",
}
_INSTALLER_NAME_TOKENS = {
    "setup", "websetup", "installer", "install", "uninstall",
    "uninstaller", "downloader", "download", "bootstrap",
    "bootstrapper", "patcher", "updater", "installwizard",
    "setupwizard", "onlineinstaller", "installshield",
}
_INSTALLER_TRACE_NAMES = {
    "setup.inx", "setup.iss", "_setup.dll", "issetup.dll",
}
_KNOWN_REDISTRIBUTABLE_INSTALLER_RE = re.compile(
    r"^(?:vc_?redist.*|vcredist.*|dxsetup|dotnetfx.*|ndp\d.*"
    r"|dotnet-runtime-.*|windowsdesktop-runtime-.*|xnafx.*"
    r"|oalinst.*)\.(?:exe|msi)$")


def _filename_tokens(name):
    """Lowercase word tokens of a filename stem, splitting
    separators and camelCase humps (``GameSetup`` -> game, setup)."""
    stem = os.path.splitext(name)[0]
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", stem)
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)
    return {token.lower()
            for token in re.split(r"[^A-Za-z0-9]+", spaced) if token}


@lru_cache(maxsize=8192)
def _is_external_installer_trace(name):
    """True for installer packages and installer/downloader program
    names, excluding known common-redistributable installers."""
    low = name.lower()
    if _KNOWN_REDISTRIBUTABLE_INSTALLER_RE.match(low):
        return False
    if low in _INSTALLER_TRACE_NAMES:
        return True
    if re.fullmatch(r"unins\d+\.(?:exe|dat)", low):
        return True
    ext = os.path.splitext(low)[1]
    if ext in _INSTALLER_PACKAGE_EXTS:
        return True
    if ext not in _INSTALLER_PROGRAM_EXTS:
        return False
    return bool(_filename_tokens(name) & _INSTALLER_NAME_TOKENS)


def _is_huge_executable(path, name, size):
    """True for a launchable binary at/over the single-executable
    review threshold.  A huge data file or DLL is not this finding:
    only the executable itself packing the whole app is."""
    if size < SINGLE_EXECUTABLE_WARN_BYTES:
        return False
    low = name.lower()
    ext = os.path.splitext(low)[1]
    if ext == ".exe":
        info = parse_pe(path)
        return info.machine is not None and info.error is None \
            and not info.is_dll
    if ext in ("", ".x86", ".x86_64"):
        return sniff_executable(path) is not None
    return False

# Content patterns for leaked secrets.  Only the pattern *kind* is ever
# reported -- never the matched value.
#
# Each pattern also carries lowercase byte substrings that are *necessary*
# for that pattern to match.  They form a cheap prefilter: on a large
# build, decoding every file and running every regex dominates the run
# time, while ``bytes.__contains__`` is a fast C scan.  A pattern's regex
# only runs when one of its substrings is present, so a file with no
# candidate substring is never decoded.  The substrings must stay
# necessary conditions -- broadening one only costs a regex run, but
# narrowing one past what the regex can match would silently drop
# detections.  Keep them tight all the same: a broad substring such
# as GitHub's ``gh`` occurs in ordinary words ("through", "night"),
# so nearly every text file would be decoded and regex-scanned.
# The ``gh[pousr]_`` prefixes are therefore listed individually
# (``_secret_candidates`` gates them behind one ``gh`` scan), and
# ``github_pat_`` is separate because it does not contain ``gh``.
#
# A variable-length run that a match can start *inside* (a JWT header,
# a URL scheme) has an upper bound: otherwise every possible start in
# a long run rescans the rest of it, and one crafted or merely odd
# file takes hours.
SECRET_PATTERNS = [
    ("private key block",
     re.compile(r"-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE KEY-----"),
     (b"private key-----",)),
    ("AWS access key id",
     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
     (b"akia", b"asia")),
    ("GitHub token",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
     (b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_", b"github_pat_")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
     (b"xox",)),
    ("JWT",
     re.compile(r"\beyJ[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{10,}"
                r"\.[A-Za-z0-9_-]{10,}\b"),
     (b"eyj",)),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
     (b"aiza",)),
    # ``k_live_`` is the substring both Stripe prefixes share, so
    # one scan covers the family.
    ("Stripe live key",
     re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b"),
     (b"k_live_",)),
    ("OpenAI API key",
     re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
     (b"sk-",)),
    # The capture group is the credential itself; it is only used for
    # placeholder suppression and is never reported.
    ("Bearer token",
     re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\s+"
                r"([A-Za-z0-9._~+/=-]{16,})"),
     (b"bearer",)),
    ("URL basic-auth password",
     re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]{0,30}://[^\s/@:]+:"
                r"([^\s/@]{8,})@[^\s/]+"),
     (b"://",)),
]

# Keys may be quoted (JSON/YAML) and may carry a descriptive prefix
# (DB_PASSWORD, client_secret, aws_secret_access_key, clientSecret).
# The separator must follow the secret-bearing part of the key (apart
# from a trailing key/value segment), so descriptor keys such as
# access_token_count and api_key_label do not match.  Groups are the
# key, the value quote (if any), the quoted value and the bare value.
ASSIGNMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])[\"']?"
    r"([A-Za-z0-9_-]*?(?:secret[_-]?access[_-]?key|api[_-]?key"
    r"|access[_-]?token|auth[_-]?token|secret[_-]?key|password|passwd"
    r"|secret|token)(?:[_-](?:key|value))?)"
    r"[\"']?\s*[:=]\s*"
    r"(?:([\"'])([^\s\"',;]{8,})\2|([^\s\"',;]{8,}))"
)
# Necessary substrings for ASSIGNMENT_RE, one per alternative family:
# api[_-]?key contains "api", password/passwd contain "passw", and both
# token alternatives contain "token".
ASSIGNMENT_KEYWORDS = (b"api", b"secret", b"passw", b"token")


def _secret_candidates(raw):
    """Which secret regexes could possibly match ``raw``?

    Returns ``(kinds, assignment)``: the set of SECRET_PATTERNS kinds
    worth running, and whether ASSIGNMENT_RE is worth running.

    Pure-ASCII input is lowercased once and checked against each
    pattern's necessary substrings, which covers every ASCII case
    variant the regexes accept.  Input with non-ASCII bytes falls back
    to running everything: decoding with ``errors="ignore"`` can join
    text around invalid bytes into a match (``AK<0xff>IA...``), and the
    case-insensitive assignment pattern also matches a few non-ASCII
    case-fold letters (for example ``ſ`` for ``s``).  Neither is
    visible to an ASCII substring filter, so correctness wins there.
    """
    if not raw.isascii():
        return {kind for kind, _pattern, _keywords in SECRET_PATTERNS}, True
    lowered = raw.lower()
    kinds = set()
    for kind, _pattern, keywords in SECRET_PATTERNS:
        if kind == "GitHub token":
            # Five ``gh[pousr]_`` prefixes share the ``gh`` gate:
            # one scan decides whether the prefix scans are worth
            # running at all, instead of five scans per file.
            # ``github_pat_`` has no ``gh`` and is checked directly.
            if b"github_pat_" in lowered or (
                    b"gh" in lowered
                    and any(keyword in lowered
                            for keyword in keywords[:-1])):
                kinds.add(kind)
        elif any(keyword in lowered for keyword in keywords):
            kinds.add(kind)
    assignment = any(keyword in lowered
                     for keyword in ASSIGNMENT_KEYWORDS)
    return kinds, assignment
PLACEHOLDER_VALUES = {
    "example", "placeholder", "changeme", "your-key-here", "xxxxxxxx",
    "todo", "none", "null", "true", "false", "undefined", "redacted",
    "masked", "hidden", "omitted", "not-set", "not_set", "replace-me",
    "insert-here",
}
_PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:todo|test|dummy|fake|sample|mock|demo|placeholder|replace"
    r"|insert|enter|your|example|change|set)(?:[-_:.0-9]|$)")
# Words that mark an unquoted value as a descriptive variable name
# (config_value, userPassword, stored_token) rather than a literal.
_VARIABLE_WORDS = (
    "value", "key", "token", "secret", "password", "passwd", "config",
    "setting", "env", "stored", "current", "user", "auth", "api",
    "credential",
)


def _looks_like_placeholder(value, quoted=False):
    """True for placeholder values and, for unquoted assignments,
    non-literal values such as function calls and variable references.
    Quoted values are literals, so only placeholder wording applies."""
    low = value.lower().strip("\"'<>").rstrip(")]}")
    if low in PLACEHOLDER_VALUES:
        return True
    if low.startswith(("<", "${", "{{", "%(", "{")):
        return True
    if _PLACEHOLDER_PREFIX_RE.match(low):
        return True
    if "example" in low or "placeholder" in low or "your-" in low \
            or "your_" in low:
        return True
    if set(low) <= {"x", "*", ".", "-", "_"}:
        return True
    if len(set(low)) == 1:
        return True
    if quoted:
        return False
    # Function calls and index expressions read the secret from
    # somewhere else; they are not hard-coded values.
    if "(" in value or "[" in value:
        return True
    # Variable references: $name, %NAME%, dotted paths
    # (settings.password, process.env.API_KEY) and descriptive
    # snake_case / camelCase names.
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", value) \
            or re.fullmatch(r"%[A-Za-z_][A-Za-z0-9_]*%", value):
        return True
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*"
                    r"(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+", value):
        return True
    if re.fullmatch(r"[a-z]+(?:_[a-z]+)+", value) \
            or re.fullmatch(r"[a-z]+(?:[A-Z][a-z]+)+", value) \
            or re.fullmatch(r"[A-Za-z]+", value):
        return any(word in low for word in _VARIABLE_WORDS)
    return False


# Segment predicates below run once per path segment per depot
# copy, so the same folder names repeat thousands of times on a
# large build.  They are pure functions of the segment string;
# caching them (bounded, so a pathological tree cannot grow the
# cache without limit) removes that repeated work.
@lru_cache(maxsize=8192)
def _is_secret_filename(name):
    low = name.lower()
    if low.startswith(".env"):
        return low not in (".env.example", ".env.sample", ".env.template")
    if low.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")):
        return not low.endswith(".pub")
    if "credentials" in low or low in SECRET_NAMES:
        return True
    stem = os.path.splitext(low)[0]
    if stem in ("token", "tokens", "secret", "secrets"):
        return True
    return os.path.splitext(low)[1] in SECRET_EXTS


_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_DONOTSHIP_SUFFIX_RE = re.compile(
    r"(?:^|[_-])(?:do_?not_?ship|dont_?ship)(?:it)?\d*$")


@lru_cache(maxsize=8192)
def _is_donotship_name(name):
    """Unity 'do not ship' folders and their common variants.

    Covers the canonical Burst/BackUp names (with or without the
    game-name prefix, with a trailing copy number), a plain
    ``Game_DoNotShip`` suffix, and the same names used for a file.
    """
    low = name.lower()
    # Every variant contains "ship"; ordinary segments (the vast
    # majority on a large build) leave here without any regex work.
    if "ship" not in low:
        return False
    stem = os.path.splitext(low)[0]
    for candidate in (low, stem):
        compact = _NON_ALNUM_RE.sub("", candidate)
        if "burstdebuginformation" in compact and (
                "donotship" in compact or "dontship" in compact):
            return True
        if "backupthisfolder" in compact and "dontship" in compact:
            return True
        if _DONOTSHIP_SUFFIX_RE.search(candidate):
            return True
    return False


def _is_donotship_dir(name):
    return _is_donotship_name(name)


@lru_cache(maxsize=8192)
def _is_flagged_dir_segment(segment):
    """A depot folder that is itself told to leave the depot:
    residue, .dSYM or DoNotShip.  A binary landing inside one does
    not satisfy the depot executable requirement."""
    low = segment.lower()
    return (low in RESIDUE_DIRS or low.endswith(".dsym")
            or _is_donotship_dir(segment))


@lru_cache(maxsize=8192)
def _is_debug_symbol_file(name):
    """Debug symbols, including compound names (.pdb.gz, .ilk.txt,
    x.debug.so) where the symbol marker is not the final suffix."""
    parts = name.lower().split(".")
    return any("." + part in DEBUG_SYMBOL_EXTS for part in parts[1:])


@lru_cache(maxsize=8192)
def _is_residue_file(name):
    low = name.lower()
    return os.path.splitext(low)[1] in RESIDUE_EXTS \
        or low in RESIDUE_NAMES


def _ignored(rel_posix, name, patterns):
    """True when a path matches an ignore glob.

    Patterns arrive normalized by _normalize_ignore_pattern
    (NFC, case-folded, '/' separators); subjects are folded the
    same way here.  fnmatchcase is used deliberately: plain
    fnmatch applies os.path.normcase, which made matching
    case-sensitive on Linux and case-insensitive on Windows for
    the same depot and the same pattern list.
    """
    rel_key = unicodedata.normalize("NFC", rel_posix).casefold()
    name_key = unicodedata.normalize("NFC", name).casefold()
    for pat in patterns:
        if fnmatch.fnmatchcase(rel_key, pat) or \
                fnmatch.fnmatchcase(name_key, pat):
            return True
        if pat.endswith("/*") and (
            rel_key == pat[:-2] or rel_key.startswith(pat[:-1])
        ):
            return True
    return False


@dataclass
class FileEntry:
    abspath: Path
    rel: str          # posix-style, relative to the build dir
    name: str
    size: int
    # Identity for hardlink detection (duplicates check); None when
    # the entry was built without stat data (depot scan).
    dev: int = None
    ino: int = None
    # True when the file sits inside a flagged residue / .dSYM /
    # DoNotShip directory.  Such files still count toward size,
    # duplicates and the secret scan, but they must not satisfy the
    # executable / Steam API / DLL-dependency requirements.
    in_flagged_dir: bool = False


def scan_build(build_dir, cfg, report):
    """Walk the build tree, run all build checks, return file entries."""
    root = Path(build_dir)
    entries = []
    executables = []       # (entry, kind, arch)
    pe_files = []          # (entry, PEInfo)
    steam_libs = []        # (entry, kind, arch)
    app_bundles = []
    directories = []       # rel paths of kept directories
    # Residue / .dSYM / DoNotShip directories are flagged once at
    # their root but still walked: a whole-tree mapping would ship
    # their contents, so the files inside must count toward the
    # totals and pass through the size, duplicate and secret checks.
    flagged_roots = []
    # Normalize (and validate) once here as well as in config/CLI
    # merging, so direct callers get the same pattern semantics.
    ignore_patterns = _normalize_ignore_patterns(cfg["ignore"])

    def in_flagged(rel):
        return any(rel == root_rel or rel.startswith(root_rel + "/")
                   for root_rel in flagged_roots)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dir_path = Path(dirpath)
        rel_dir = dir_path.relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        # Physical child count, before ignore/pruning decisions, so
        # "empty" means the same thing whether the only child is an
        # ignored file, an ignored folder or a flagged folder.
        physical_children = len(dirnames) + len(filenames)

        # --- directory-level checks, pruning where appropriate ---
        kept_dirs = []
        for dirname in sorted(dirnames):
            rel = "%s/%s" % (rel_dir, dirname) if rel_dir else dirname
            full = dir_path / dirname
            if _ignored(rel, dirname, ignore_patterns):
                continue
            if os.path.islink(full):
                report.add("SRD039", "info", rel,
                           "symbolic link to a directory (not followed)",
                           "Steam depots should contain real files; "
                           "replace the link with its contents.")
                continue
            try:
                dir_mode = os.lstat(full).st_mode
            except OSError as exc:
                report.add("SRD040", "warning", rel,
                           "cannot stat directory: %s" % exc)
                continue
            if not stat.S_ISDIR(dir_mode):
                report.add("SRD043", "warning", rel,
                           "special file (not a regular file or "
                           "directory); skipped",
                           "Remove FIFOs, sockets and device files "
                           "from the depot.")
                continue
            _check_name_hazards(report, rel, dirname)
            low = dirname.lower()
            flagged = None
            if _is_donotship_dir(dirname):
                flagged = ("SRD010", "error",
                           "Unity 'do not ship' folder in the build",
                           "Move it out of the depot; it contains debug "
                           "information that must not reach players.")
            elif low in RESIDUE_DIRS:
                flagged = ("SRD011", "warning",
                           "development residue directory %r" % dirname,
                           "Exclude version-control, cache and editor "
                           "folders from the depot.")
            elif low.endswith(".dsym"):
                flagged = ("SRD009", "warning",
                           "debug symbol bundle (.dSYM) in the build",
                           "Keep symbols for crash reports, but outside "
                           "the shipped depot.")
            if flagged is not None:
                if not in_flagged(rel_dir):
                    report.add(flagged[0], flagged[1], rel,
                               flagged[2], flagged[3])
                    flagged_roots.append(rel)
            elif low.endswith(".app") and not in_flagged(rel_dir):
                app_bundles.append(rel)
            if not in_flagged(rel_dir):
                directories.append(rel)
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        # Case-insensitive collisions within this directory.
        # Ignored entries are excluded: dirnames was already pruned
        # of ignored folders above, and ignored files must not
        # collide either -- excluding both spellings (or one of
        # them) is exactly how a user resolves this finding.
        seen = {}
        visible_files = [
            filename for filename in filenames
            if not _ignored(
                "%s/%s" % (rel_dir, filename) if rel_dir else filename,
                filename, ignore_patterns)
        ]
        for name in list(dirnames) + visible_files:
            key = unicodedata.normalize("NFC", name).casefold()
            if key in seen and seen[key] != name:
                rel = "%s/%s" % (rel_dir, name) if rel_dir else name
                report.add("SRD020", "error", rel,
                           "filename collides with %r on case-insensitive "
                           "filesystems" % seen[key],
                           "Rename one of them; Windows and default macOS "
                           "volumes cannot hold both.")
            else:
                seen[key] = name

        if rel_dir and physical_children == 0 \
                and not in_flagged(rel_dir):
            report.add("SRD019", "info", rel_dir, "empty directory",
                       "Empty folders usually mean a mapping mistake; "
                       "remove or fill it.")

        # --- file-level checks ---
        for filename in sorted(filenames):
            rel = "%s/%s" % (rel_dir, filename) if rel_dir else filename
            if _ignored(rel, filename, ignore_patterns):
                continue
            full = dir_path / filename
            if os.path.islink(full):
                report.add("SRD039", "info", rel,
                           "symbolic link (not followed)",
                           "Steam depots should contain real files; "
                           "replace the link with its contents.")
                continue
            try:
                file_stat = os.lstat(full)
            except OSError as exc:
                report.add("SRD040", "warning", rel,
                           "cannot stat file: %s" % exc)
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                report.add("SRD043", "warning", rel,
                           "special file (FIFO, socket or device); "
                           "skipped without opening it",
                           "Remove special files from the depot; only "
                           "regular files can ship to players.")
                continue
            size = file_stat.st_size
            entry = FileEntry(full, rel, filename, size,
                              dev=file_stat.st_dev,
                              ino=file_stat.st_ino,
                              in_flagged_dir=in_flagged(rel_dir))
            entries.append(entry)
            report.files += 1
            report.total_bytes += size
            _check_file(report, cfg, entry, executables, pe_files, steam_libs)

    _check_executables(report, cfg, entries, executables, app_bundles)
    _check_unity_data_pairs(report, entries, executables, directories)
    _check_steam_api(report, cfg, executables, steam_libs)
    _check_dll_dependencies(report, entries, pe_files, executables)
    if cfg.get("duplicates"):
        _check_duplicates(report, entries)
    if cfg["max_total_mb"] and report.total_bytes > cfg["max_total_mb"] * MIB:
        report.add("SRD015", "warning", "",
                   "total build size %.1f MiB exceeds the %.1f MiB budget"
                   % (report.total_bytes / MIB, cfg["max_total_mb"]),
                   "Trim unused content or raise max_total_mb.")
    return entries


def _check_name_hazards(report, rel, name):
    stem = name.split(".")[0].upper()
    if stem in RESERVED_NAMES:
        report.add("SRD021", "error", rel,
                   "%r is a reserved Windows device name" % name,
                   "Rename it; Windows cannot create such a file.")
    if name != name.rstrip(" ."):
        report.add("SRD022", "warning", rel,
                   "name ends with a space or dot",
                   "Windows strips trailing spaces/dots, which breaks "
                   "paths that reference this name.")


def _check_file(report, cfg, entry, executables, pe_files, steam_libs):
    name = entry.name
    low = name.lower()
    ext = os.path.splitext(low)[1]
    rel = entry.rel

    _check_name_hazards(report, rel, name)

    if low == "steam_appid.txt":
        report.add("SRD001", "error", rel,
                   "steam_appid.txt must not ship with the build",
                   "It overrides the App ID Steam provides. Delete it "
                   "from the depot (Valve: 'You should not ship this "
                   "with your builds').")

    # Inside a flagged residue / .dSYM / DoNotShip directory the
    # folder finding already covers these categories; the size,
    # secret and empty checks below still apply to every file.
    if not entry.in_flagged_dir:
        if _is_donotship_name(name):
            report.add("SRD010", "error", rel,
                       "Unity 'do not ship' file in the build",
                       "Move it out of the depot; it contains debug "
                       "information that must not reach players.")
        elif _is_debug_symbol_file(name):
            report.add("SRD009", "warning", rel,
                       "debug symbol file in the build",
                       "Keep symbols for crash reports, but outside "
                       "the shipped depot.")
        elif _is_residue_file(name):
            report.add("SRD011", "warning", rel,
                       "development residue file in the build",
                       "Exclude logs, dumps, source/project files, "
                       "archives and OS junk files from the depot; "
                       "if it ships on purpose, add an ignore "
                       "pattern.")

    if _is_secret_filename(name):
        report.add("SRD012", "error", rel,
                   "secret / credential file in the build",
                   "Remove it and rotate the credential if it was ever "
                   "uploaded; players receive everything in the depot.")

    if _is_debug_crt_dll(name):
        report.add("SRD061", "warning", rel,
                   "debug C/C++ runtime DLL in the build",
                   "This looks like a Debug build: the debug runtime "
                   "only exists on machines with Visual Studio and "
                   "must not be redistributed. Ship a Release build "
                   "linked against the release runtime instead.")

    if entry.size == 0:
        if ext in (".exe", ".dll", ".so", ".dylib") \
                or ".so." in low:
            report.add("SRD018", "error", rel,
                       "zero-byte %s file" % (ext or "shared library"),
                       "The file is empty and will fail to load; "
                       "re-export the build.")
        else:
            report.add("SRD017", "warning", rel, "empty file",
                       "Remove it or check the export step that "
                       "produced it.")

    if cfg["max_file_mb"] and entry.size > cfg["max_file_mb"] * MIB:
        report.add("SRD014", "warning", rel,
                   "file is %.1f MiB, over the %.1f MiB single-file budget"
                   % (entry.size / MIB, cfg["max_file_mb"]),
                   "Check for uncompressed media or raise max_file_mb.")

    if _is_huge_executable(entry.abspath, name, entry.size):
        report.add("SRD087", "warning", rel,
                   "single executable is %.2f GiB, around or over "
                   "Valve's 2 GB build-review guidance"
                   % (entry.size / (1024 * MIB),),
                   "Do not pack the whole app into the executable: "
                   "ship assets as depot files the game reads "
                   "directly, without temporarily unpacking them "
                   "at launch.")

    if _is_external_installer_trace(name):
        report.add("SRD088", "warning", rel,
                   "possible external installer/downloader trace "
                   "in the build",
                   "Steam must install everything the game needs: "
                   "do not make players run a separate installer "
                   "or download required content outside Steam. "
                   "Declare common redistributables or use a "
                   "silent InstallScript for dependencies; if "
                   "this is only such a silent step or a tool "
                   "that never opens in place of the game, "
                   "suppress it with a baseline.")

    if DEV_MARKER_RE.search(name):
        report.add("SRD024", "warning", rel,
                   "filename looks like a development/test build",
                   "Ship a release build; if this is intentional, "
                   "rename it or add an ignore pattern.")

    # Executable / library classification.  Binaries inside a
    # flagged residue directory do not count: the folder is being
    # told to leave the depot, so it cannot also be what satisfies
    # the executable, Steam API or DLL-dependency requirements.
    if entry.in_flagged_dir:
        _scan_secret_content(report, entry)
        return
    if ext in (".exe", ".dll"):
        info = parse_pe(entry.abspath)
        pe_files.append((entry, info))
        parse_error = info.error or info.import_error
        if parse_error:
            if entry.size > 0:
                report.add("SRD008", "warning", rel,
                           "cannot parse PE file: %s" % parse_error,
                           "The binary may be corrupt or not a real "
                           "Windows executable.")
        if ext == ".exe" and not info.error:
            if info.is_dll:
                report.add("SRD008", "warning", rel,
                           "PE file has the DLL characteristic flag "
                           "set, so it is not a launchable executable",
                           "Ship the real executable, or rename this "
                           "library to .dll if it is one.")
            else:
                executables.append((entry, "pe", info.machine))
    elif ext == "" or low.endswith((".x86_64", ".x86")):
        sniffed = sniff_executable(entry.abspath)
        if sniffed is not None:
            kind, arch = sniffed
            executables.append((entry, kind, arch))
            if kind == "macho" \
                    and _macho_is_32bit_only(entry.abspath):
                report.add("SRD063", "error", rel,
                           "32-bit-only Mach-O executable",
                           "Modern macOS cannot run 32-bit code at "
                           "all; rebuild as 64-bit (x86_64 and/or "
                           "arm64) before uploading.")
            if kind in ("elf", "macho") and os.name != "nt":
                if not os.access(entry.abspath, os.X_OK):
                    report.add("SRD023", "warning", rel,
                               "executable has no execute permission bit",
                               "chmod +x it before uploading, or the "
                               "game will not launch on Linux/macOS.")
    elif ext in (".dylib", ".bundle"):
        if _macho_is_32bit_only(entry.abspath):
            report.add("SRD063", "error", rel,
                       "32-bit-only Mach-O library",
                       "Modern macOS cannot load 32-bit code at "
                       "all; rebuild the library as 64-bit "
                       "(x86_64 and/or arm64) before uploading.")

    if low in STEAM_API_NAMES:
        sniffed = sniff_executable(entry.abspath)
        if low.endswith(".dll"):
            # A corrupt steam_api*.dll does not satisfy the Steam API
            # requirement just by existing under the right name.
            pe_info = parse_pe(entry.abspath)
            if pe_info.error or pe_info.import_error \
                    or pe_info.machine is None:
                sniffed = None
            else:
                sniffed = ("pe", pe_info.machine)
        if sniffed is not None and sniffed[1] is not None:
            steam_libs.append((entry, sniffed[0], sniffed[1]))
        else:
            steam_libs.append((entry, None, None))
        # The filename itself promises an architecture.
        expected = {"steam_api64.dll": 0x8664, "steam_api.dll": 0x014C}
        if low in expected and sniffed is not None and sniffed[0] == "pe":
            if sniffed[1] != expected[low]:
                report.add("SRD005", "error", rel,
                           "%s is actually a %s binary" % (
                               name, arch_label("pe", sniffed[1])),
                           "Copy the redistributable that matches the "
                           "filename from the Steamworks SDK.")

    # Leaked-secret content scan.  Extension is not trusted: a secret in
    # a .dat file ships just as surely as one in a .txt file.  Binary
    # files (NUL bytes up front) are skipped inside the scan.
    _scan_secret_content(report, entry)


SECRET_SCAN_FULL_LIMIT = 4 * MIB
SECRET_SCAN_EDGE = 512 * 1024


def _detect_utf16(segments):
    """Return "utf-16-le"/"utf-16-be" if the byte segments look like
    UTF-16 text, else None.  A BOM decides outright; without one, the
    NUL pattern of ASCII-heavy UTF-16 (every second byte zero, the
    other side printable) is required, so ordinary binary data with
    scattered NUL bytes is not mistaken for text."""
    if segments and segments[0][:2] == b"\xff\xfe":
        return "utf-16-le"
    if segments and segments[0][:2] == b"\xfe\xff":
        return "utf-16-be"
    if not any(b"\x00" in segment for segment in segments):
        return None
    raw = b"".join(segments)
    pairs = len(raw) // 2
    if pairs < 8:
        return None
    even, odd = raw[0::2], raw[1::2]
    printable = bytes([9, 10, 13]) + bytes(range(32, 127))

    def stats(side):
        return side.count(0), len(side) - len(
            side.translate(None, delete=printable))

    even_nul, even_print = stats(even)
    odd_nul, odd_print = stats(odd)
    for encoding, nul, other_nul, print_side in (
            ("utf-16-le", odd_nul, even_nul, even_print),
            ("utf-16-be", even_nul, odd_nul, odd_print)):
        if nul >= 8 and nul >= pairs * 0.05 \
                and other_nul <= max(2, nul * 0.1) \
                and print_side >= nul * 0.7:
            return encoding
    return None


def _scan_secret_content(report, entry, code="SRD013",
                         partial_code="SRD042", depot_id=None):
    if not _is_regular_file(entry.abspath):
        report.add("SRD043", "warning", entry.rel,
                   "special file (FIFO, socket or device); "
                   "secret scan skipped without opening it",
                   "Remove special files from the depot.")
        return
    partial = entry.size > SECRET_SCAN_FULL_LIMIT
    try:
        with open(entry.abspath, "rb") as fh:
            if partial:
                head = fh.read(SECRET_SCAN_EDGE)
                fh.seek(entry.size - SECRET_SCAN_EDGE)
                tail = fh.read(SECRET_SCAN_EDGE)
                segments = [head, tail]
            else:
                segments = [fh.read()]
    except OSError as exc:
        report.add("SRD040", "warning", entry.rel,
                   "cannot read file: %s" % exc)
        return
    # UTF-16 text (common for Windows config files) is full of NUL
    # bytes but is still readable text; decode it instead of treating
    # it as binary.  Head and tail are decoded separately so the
    # partial-scan join cannot shift the tail out of alignment.
    encoding = _detect_utf16(segments)
    if encoding is None and b"\x00" in segments[0][:8192]:
        if partial:
            report.add(partial_code, "info", entry.rel,
                       "secret scan did not cover this %.1f MiB "
                       "binary file beyond its first and last "
                       "512 KiB" % (entry.size / MIB),
                       "Binary files are not secret-scanned; check "
                       "large binary files for embedded secrets by "
                       "hand.")
        return  # binary file, not text carrying a readable secret
    if partial:
        report.add(partial_code, "info", entry.rel,
                   "secret scan covered only the first and last "
                   "512 KiB of this %.1f MiB file"
                   % (entry.size / MIB),
                   "The middle was not scanned; check large text "
                   "files for secrets by hand.")
    if depot_id is None:
        subject = "file"
        removal = "Remove it from the build"
    else:
        subject = "file mapped into depot %s" % depot_id
        removal = "Remove it from the depot"
    if encoding is not None:
        text = "\n".join(segment.decode(encoding, errors="ignore")
                         for segment in segments).lstrip("\ufeff")
        raw = text.encode("utf-8", errors="ignore")
    else:
        raw = segments[0] if len(segments) == 1 \
            else b"\n".join(segments)
        text = None
    candidate_kinds, candidate_assignment = _secret_candidates(raw)
    if not candidate_kinds and not candidate_assignment:
        return
    if text is None:
        text = raw.decode("utf-8", errors="ignore")
    for kind, pattern, _keywords in SECRET_PATTERNS:
        if kind not in candidate_kinds:
            continue
        for match in pattern.finditer(text):
            # Patterns that capture the credential (Bearer, URL
            # basic-auth) skip placeholder values.
            if pattern.groups and _looks_like_placeholder(
                    match.group(1), quoted=True):
                continue
            report.add(code, "error", entry.rel,
                       "%s appears to contain a %s" % (subject, kind),
                       "%s and rotate the credential; the value is "
                       "not shown here." % removal)
            break
    if not candidate_assignment:
        return
    for match in ASSIGNMENT_RE.finditer(text):
        quoted_value = match.group(3)
        value = quoted_value if quoted_value is not None \
            else match.group(4)
        if not _looks_like_placeholder(
                value, quoted=quoted_value is not None):
            report.add(code, "error", entry.rel,
                       "%s appears to contain a hard-coded %s value"
                       % (subject, match.group(1).lower()),
                       "Move secrets out of shipped files and rotate "
                       "the credential; the value is not shown here.")
            break


def _app_bundle_has_executable(bundle_rel, entries):
    """A .app only counts if Contents/MacOS holds a real executable:
    a regular file with Mach-O magic or an execute permission bit."""
    macos_prefix = bundle_rel + "/Contents/MacOS/"
    for entry in entries:
        if not entry.rel.startswith(macos_prefix):
            continue
        if "/" in entry.rel[len(macos_prefix):]:
            continue  # must sit directly in Contents/MacOS
        sniffed = sniff_executable(entry.abspath)
        if sniffed is not None and sniffed[0] == "macho":
            return True
        if os.name != "nt" and os.access(entry.abspath, os.X_OK):
            return True
    return False


# Files whose presence next to an executable marks a Unity player
# build, which always loads its content from "<name>_Data" beside
# the executable of the same name.
UNITY_MARKER_NAMES = {
    "unityplayer.dll", "gameassembly.dll",
    "unityplayer.so", "libunity.so",
}


def _check_unity_data_pairs(report, entries, executables, directories):
    """Unity "<name>.exe" + "<name>_Data" pairing (SRD062).

    A renamed executable (or a data folder copied from another
    build) leaves the player unable to find its content.  Only
    positive Unity evidence is judged: an orphan "*_Data" folder,
    or Unity runtime files beside an executable with no matching
    data folder.  A plain non-Unity executable with no data folder
    is not flagged.
    """
    def parent_of(rel):
        return rel.rsplit("/", 1)[0] if "/" in rel else ""

    exe_stems = {}         # parent -> {stem_lower: (stem, entry)}
    for entry, kind, _arch in executables:
        if any(seg.lower().endswith(".app")
               for seg in entry.rel.split("/")[:-1]):
            continue  # macOS bundle layout is not "<name>_Data"
        name = entry.name
        low = name.lower()
        if low.endswith(".exe"):
            stem = name[:-4]
        elif low.endswith(".x86_64"):
            stem = name[:-7]
        elif low.endswith(".x86"):
            stem = name[:-4]
        elif kind in ("elf", "macho"):
            stem = name
        else:
            continue
        exe_stems.setdefault(parent_of(entry.rel), {}) \
            .setdefault(stem.lower(), (stem, entry))

    data_dirs = {}         # parent -> [(stem_lower, rel, dirname)]
    for rel in directories:
        dirname = rel.rsplit("/", 1)[-1]
        if dirname.lower().endswith("_data") and len(dirname) > 5:
            data_dirs.setdefault(parent_of(rel), []).append(
                (dirname[:-5].lower(), rel, dirname))

    for parent, folders in sorted(data_dirs.items()):
        stems = exe_stems.get(parent, {})
        for stem, rel, dirname in folders:
            if stem not in stems:
                report.add(
                    "SRD062", "warning", rel,
                    "Unity data folder %r has no matching executable "
                    "%r beside it" % (dirname, dirname[:-5] + ".exe"),
                    "Unity loads content from the folder named after "
                    "the executable; a renamed executable or a data "
                    "folder from another build will not start. "
                    "Rename one side so they match.")

    markers = {}           # parent -> marker filename
    for entry in entries:
        if not entry.in_flagged_dir \
                and entry.name.lower() in UNITY_MARKER_NAMES:
            markers.setdefault(parent_of(entry.rel), entry.name)
    for parent, marker in sorted(markers.items()):
        if parent in data_dirs:
            continue  # pairing already judged folder by folder
        for stem, entry in sorted(exe_stems.get(parent, {}).values(),
                                  key=lambda pair: pair[0].lower()):
            report.add(
                "SRD062", "warning", entry.rel,
                "Unity runtime %r ships beside %r but no %r data "
                "folder is present" % (marker, entry.name,
                                       stem + "_Data"),
                "A Unity player build needs its '<name>_Data' "
                "folder next to the executable; check the export "
                "and the depot mapping include it.")


def _check_executables(report, cfg, entries, executables, app_bundles):
    valid_bundles = [b for b in app_bundles
                     if _app_bundle_has_executable(b, entries)]
    if not executables and not valid_bundles:
        report.add("SRD002", "error", "",
                   "no executable found in the build",
                   "Expected a Windows .exe, a macOS .app bundle, or an "
                   "extensionless ELF/Mach-O binary.")
    names = {e.name.lower() for e in entries if not e.in_flagged_dir}
    rels = {e.rel.lower() for e in entries if not e.in_flagged_dir}
    for expected in cfg["expect_exe"]:
        if expected.lower() not in names and expected.lower() not in rels:
            report.add("SRD003", "error", expected,
                       "expected executable %r is missing" % expected,
                       "Check the export output name and the Steam "
                       "launch option that points at it.")


def _check_steam_api(report, cfg, executables, steam_libs):
    valid_libs = [lib for lib in steam_libs
                  if lib[1] is not None and lib[2] is not None]
    if cfg["require_steam_api"] and not valid_libs:
        report.add("SRD004", "error", "",
                   "Steam API library is missing or unparseable "
                   "(steam_api64.dll / libsteam_api.so / .dylib)",
                   "Copy the redistributable for your platform from the "
                   "Steamworks SDK next to the executable.")
    for lib_entry, lib_kind, lib_arch in steam_libs:
        if lib_kind is None or lib_arch is None or lib_arch == "fat":
            continue
        same_family = [(e, a) for (e, k, a) in executables if k == lib_kind]
        if not same_family:
            continue
        if any(a == lib_arch or a == "fat" for _, a in same_family):
            continue
        exe_entry, exe_arch = same_family[0]
        report.add("SRD005", "error", lib_entry.rel,
                   "architecture mismatch: %s is %s but %s is %s" % (
                       lib_entry.name, arch_label(lib_kind, lib_arch),
                       exe_entry.name, arch_label(lib_kind, exe_arch)),
                   "Ship the Steam API redistributable that matches the "
                   "executable's architecture.")


# ---------------------------------------------------------------------------
# Redistributable package estimation (SRD086)
#
# Some missing DLLs are not game files at all: they come from a
# runtime package Steam can install for the player (Steamworks >
# Installation > Redistributables), from DLLs bundled beside the
# executable, or from an InstallScript.  Whether the package is
# declared in App Admin cannot be seen locally, so an unbundled
# redistributable DLL is reported once per package and architecture
# as information instead of as a missing-DLL error per import.
# A bundled copy of the wrong architecture, or a corrupt bundled
# copy in a loader-searched folder, still earns the existing
# SRD005 / SRD006 error: the app-local copy shadows any installed
# package, so declaring the package would not fix it.

_VC_GENERATIONS = {
    80: "2005", 90: "2008", 100: "2010", 110: "2012",
    120: "2013", 140: "2015-2022",
}
_VC_DLL_RE = re.compile(
    r"^(?:msvcr|msvcp|concrt|vcomp|atl|mfc|mfcm)(\d{2,3})"
    r"(?:u|_1|_2|_atomic_wait|_codecvt_ids|_clr0400|_threads)?\.dll$")
_VCRUNTIME_RE = re.compile(r"^vcruntime140(?:_1|_threads)?\.dll$")
# DirectX End-User Runtimes (June 2010) libraries.  The Windows
# inbox DirectX DLLs (d3d11, dxgi, xinput1_4, xaudio2_8/9, ...)
# are in SYSTEM_DLLS and never reach this table.  d3dcompiler_47
# is deliberately absent: it is inbox since Windows 8.1 and is
# not part of the June 2010 package, so it keeps the plain
# missing-DLL judgement.
_DIRECTX_DLL_RE = re.compile(
    r"^(?:d3dx9_(?:2[4-9]|3\d|4[0-3])|d3dx10_\d+|d3dx11_43"
    r"|d3dcompiler_(?:3[3-9]|4[0-3])|xinput1_[123]"
    r"|xaudio2_[0-7]|x3daudio1_\d+|xactengine\d+_\d+"
    r"|d3dcsx_43)\.dll$")
_REDISTRIBUTABLE_ARCH = {0x8664: "x64", 0x014C: "x86", 0xAA64: "ARM64"}
# Shipped installer filenames that suggest the package may be
# installed by an InstallScript.  Presence alone does not prove
# the script runs it, so it only annotates the finding.
_REDISTRIBUTABLE_INSTALLER_RES = {
    "vc": re.compile(r"^vc_?redist.*\.(?:exe|msi)$"),
    "directx": re.compile(r"^dxsetup\.exe$"),
    "dotnet_framework": re.compile(
        r"^(?:dotnetfx.*|ndp\d.*)\.(?:exe|msi)$"),
    "dotnet": re.compile(
        r"^(?:dotnet-runtime-.*|windowsdesktop-runtime-.*)"
        r"\.(?:exe|msi)$"),
}


def _redistributable_package(base):
    """(kind, generation) for a redistributable DLL basename.

    Kinds are "vc", "directx" and "dotnet" (the modern .NET host
    resolver).  .NET Framework is handled by the caller: its
    mscoree.dll import is a Windows system DLL, so it never
    reaches the missing-DLL path this table serves.
    """
    match = _VC_DLL_RE.match(base)
    if match and int(match.group(1)) in _VC_GENERATIONS:
        return ("vc", _VC_GENERATIONS[int(match.group(1))])
    if _VCRUNTIME_RE.match(base):
        return ("vc", _VC_GENERATIONS[140])
    if _DIRECTX_DLL_RE.match(base):
        return ("directx", "June 2010")
    if base == "hostfxr.dll":
        return ("dotnet", None)
    return None


def _redistributable_label(kind, generation, machine):
    arch = _REDISTRIBUTABLE_ARCH.get(
        machine, arch_label("pe", machine) if machine else None)
    suffix = " (%s)" % arch if arch else ""
    if kind == "vc":
        return ("Microsoft Visual C++ %s Redistributable%s"
                % (generation, suffix))
    if kind == "directx":
        return "DirectX End-User Runtimes (%s)%s" % (generation, suffix)
    if kind == "dotnet_framework":
        version = generation or "version unknown"
        return "Microsoft .NET Framework %s%s" % (version, suffix)
    if kind == "dotnet":
        # generation is (framework name, version) from a
        # runtimeconfig, or None for a bare hostfxr import.
        if generation:
            name, version = generation
            short = ".".join(version.split(".")[:2]) if version else ""
            label = ".NET %s runtime" % short if short else ".NET runtime"
            return "%s (%s)%s" % (label, name, suffix)
        return ".NET runtime (version unknown)%s" % suffix
    return kind + suffix


def _read_small_text(entry, cap=1024 * 1024):
    if entry.in_flagged_dir or entry.size > cap \
            or not _is_regular_file(entry.abspath):
        return None
    try:
        with open(entry.abspath, "rb") as fh:
            raw = fh.read(cap + 1)
    except OSError:
        return None
    if len(raw) > cap:
        return None
    if b"\x00" in raw[:512]:
        return raw.decode("utf-16", "ignore")
    return raw.decode("utf-8", "ignore")


def _dotnet_framework_version(entries):
    """Version from an *.exe.config supportedRuntime SKU, or None.

    The mscoree.dll import alone cannot distinguish .NET
    Framework 3.5 from 4.8; the config SKU is the local evidence.
    Conflicting SKUs report as unknown rather than guessing.
    """
    versions = set()
    for entry in entries:
        if not entry.name.lower().endswith(".exe.config"):
            continue
        text = _read_small_text(entry, cap=256 * 1024)
        if not text:
            continue
        for version in re.findall(
                r"\.NETFramework\s*,\s*Version\s*=\s*v([0-9][0-9.]*)",
                text, re.IGNORECASE):
            versions.add(version.rstrip("."))
    return versions.pop() if len(versions) == 1 else None


def _check_dll_dependencies(report, entries, pe_files, executables=()):
    shipped = {}
    for e in entries:
        shipped.setdefault(e.name.lower(), []).append(e)
    pe_by_rel = {e.rel.lower(): info for e, info in pe_files}
    # The loader searches the application (executable) folder, so a
    # helper DLL sitting there is reachable even when the importing
    # plugin DLL lives in a subfolder.
    exe_dirs = {os.path.dirname(e.rel)
                for e, kind, _arch in executables if kind == "pe"}

    # Redistributable needs aggregate per (kind, generation,
    # machine): one SRD086 info per package the player may need,
    # not one missing-DLL error per imported runtime DLL.
    redist_needs = {}

    def record_redist(kind, generation, machine, importer_rel,
                      dll=None, delay=False, evidence=None):
        # A bare hostfxr import merges into a runtimeconfig
        # finding for the same architecture when one exists, so
        # the same .NET runtime is not reported twice.
        if kind == "dotnet" and generation is None:
            for key in redist_needs:
                if key[0] == "dotnet" and key[1] is not None \
                        and key[2] == machine:
                    generation = key[1]
                    break
        key = (kind, generation, machine)
        need = redist_needs.setdefault(key, {
            "dlls": set(), "importers": set(), "evidence": set(),
            "delay_only": True,
        })
        if dll:
            need["dlls"].add(dll)
            if not delay:
                need["delay_only"] = False
        else:
            need["delay_only"] = False
        need["importers"].add(importer_rel)
        if evidence:
            need["evidence"].add(evidence)

    # Modern .NET: a framework-dependent runtimeconfig declares
    # the shared framework the player needs installed.  An
    # includedFrameworks entry or a bundled coreclr.dll beside it
    # means the runtime ships with the game (self-contained), so
    # nothing is reported.  Malformed JSON is left to fail at
    # launch; it is not guessed at here.
    shipped_rels = {e.rel.lower() for e in entries
                    if not e.in_flagged_dir}
    for entry in entries:
        if entry.in_flagged_dir \
                or not entry.name.lower().endswith(
                    ".runtimeconfig.json"):
            continue
        text = _read_small_text(entry)
        if not text:
            continue
        try:
            config = json.loads(text)
        except ValueError:
            continue
        if not isinstance(config, dict):
            continue
        options = config.get("runtimeOptions")
        if not isinstance(options, dict) \
                or options.get("includedFrameworks"):
            continue
        folder = os.path.dirname(entry.rel)
        coreclr = (folder + "/coreclr.dll") if folder else "coreclr.dll"
        if coreclr.lower() in shipped_rels:
            continue
        frameworks = []
        single = options.get("framework")
        if isinstance(single, dict):
            frameworks.append(single)
        many = options.get("frameworks")
        if isinstance(many, list):
            frameworks.extend(f for f in many if isinstance(f, dict))
        # Architecture from a sibling executable when there is one.
        machine = None
        for exe_entry, kind, arch in executables:
            if kind == "pe" and os.path.dirname(exe_entry.rel) == folder:
                machine = arch
                break
        for framework in frameworks:
            name = framework.get("name")
            version = framework.get("version")
            if not isinstance(name, str) or not name:
                continue
            if not isinstance(version, str):
                version = ""
            record_redist(
                "dotnet", (name, version), machine, entry.rel,
                evidence="%s declares framework %s %s"
                         % (entry.name, name, version or "(no version)"))

    dotnet_framework_version = _dotnet_framework_version(entries)

    def copy_state(copy, importer_machine):
        """'match' / 'mismatch' / 'invalid' for a shipped copy."""
        info = pe_by_rel.get(copy.rel.lower())
        if info is None or info.error or info.import_error \
                or info.machine is None:
            return "invalid"
        return "match" if info.machine == importer_machine else "mismatch"

    def check_one(entry, info, dll, delay):
        if _is_debug_crt_dll(dll):
            # A shipped copy is already reported as SRD061 at the
            # file itself; only an unshipped import needs its own
            # finding here (instead of a plain missing-DLL error,
            # because shipping the debug runtime is not the fix).
            base = dll.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base not in shipped:
                report.add(
                    "SRD061", "warning", entry.rel,
                    "%s imports the debug C/C++ runtime %s"
                    % (entry.name, dll),
                    "This looks like a Debug build: the debug "
                    "runtime only exists on machines with Visual "
                    "Studio and must not be redistributed. Ship a "
                    "Release build linked against the release "
                    "runtime instead.")
            return
        if dll.replace("\\", "/").rsplit("/", 1)[-1].lower() \
                == "mscoree.dll":
            # The .NET Framework CLR host.  mscoree.dll itself is
            # a Windows system DLL, but importing it means the
            # matching .NET Framework must be installed; Steam
            # can declare it as a common redistributable.
            record_redist("dotnet_framework",
                          dotnet_framework_version, info.machine,
                          entry.rel, dll="mscoree.dll", delay=delay)
            return
        if is_system_dll(dll):
            return
        norm = dll.replace("\\", "/").strip("/")
        while norm.startswith("./"):
            norm = norm[2:]
        base = norm.rsplit("/", 1)[-1].lower()
        importer_dir = os.path.dirname(entry.rel)
        copies = shipped.get(base, [])
        if "/" in norm:
            # Path import (libs\\fmod.dll): the copy at that relative
            # path is the one the loader is pointed at.
            wanted = {norm.lower()}
            if importer_dir:
                wanted.add((importer_dir + "/" + norm).lower())
            for exe_dir in exe_dirs:
                if exe_dir:
                    wanted.add((exe_dir + "/" + norm).lower())
            preferred = [c for c in copies if c.rel.lower() in wanted]
        else:
            preferred = [c for c in copies
                         if os.path.dirname(c.rel) == importer_dir
                         or os.path.dirname(c.rel) in exe_dirs]
        label = "delay-loaded DLL" if delay else "DLL dependency"
        missing_code = "SRD007" if delay else "SRD006"
        missing_sev = "warning" if delay else "error"

        def report_missing(detail):
            report.add(missing_code, missing_sev, entry.rel,
                       "missing %s: %s%s" % (label, dll, detail),
                       "Ship a valid %s next to the executable, or "
                       "declare the matching Steam common "
                       "redistributable." % base)

        def report_mismatch(candidates):
            found = ", ".join(
                "%s (%s)" % (c.rel, arch_label(
                    "pe", pe_by_rel[c.rel.lower()].machine))
                for c in candidates)
            report.add("SRD005", "error", entry.rel,
                       "architecture mismatch: %s is %s but the "
                       "shipped %s is a different architecture "
                       "(found at %s)"
                       % (entry.name, arch_label("pe", info.machine),
                          dll, found),
                       "Ship the %s build that matches %s; the "
                       "Windows loader fails with 0xc000007b on a "
                       "mismatched DLL." % (base, entry.name))

        # A copy in a loader-searched folder shadows copies elsewhere:
        # judge those first.
        pool = preferred if preferred else copies
        states = [(c, copy_state(c, info.machine)) for c in pool]
        if any(state == "match" for _c, state in states):
            if not preferred:
                report.add("SRD041", "warning", entry.rel,
                           "%s %s is shipped, but not next to %s or "
                           "the executable (found at %s)"
                           % (label, dll, entry.name,
                              ", ".join(c.rel for c in copies)),
                           "The Windows loader searches the "
                           "executable's and the importing file's "
                           "folders first; move %s beside one of "
                           "them or make sure the game adds that "
                           "folder to the DLL search path."
                           % base)
                # The matching copy is outside the loader search
                # path, so the package may still be needed.
                package = _redistributable_package(base)
                if package:
                    record_redist(package[0], package[1],
                                  info.machine, entry.rel,
                                  dll=base, delay=delay)
            return
        if not copies:
            package = _redistributable_package(base)
            if package:
                # No bundled copy: declaring the Steam common
                # redistributable (or bundling / installing it)
                # covers this, and the declaration cannot be
                # seen locally, so this is information, not a
                # missing-DLL error.
                record_redist(package[0], package[1], info.machine,
                              entry.rel, dll=base, delay=delay)
                return
        mismatched = [c for c, state in states if state == "mismatch"]
        if mismatched:
            report_mismatch(mismatched)
        elif copies:
            report_missing(" (the shipped copy is not a parseable "
                           "PE file)")
        else:
            report_missing("")

    for entry, info in pe_files:
        if info.error or info.machine is None:
            continue
        seen = set()
        for dll in info.imports:
            key = dll.replace("\\", "/").lower()
            if key in seen:
                continue
            seen.add(key)
            check_one(entry, info, dll, delay=False)
        seen = set()
        for dll in info.delay_imports:
            key = dll.replace("\\", "/").lower()
            if key in seen:
                continue
            seen.add(key)
            check_one(entry, info, dll, delay=True)

    installers = [e for e in entries if not e.in_flagged_dir]
    for (kind, generation, machine), need in sorted(
            redist_needs.items(),
            key=lambda item: (_redistributable_label(
                item[0][0], item[0][1], item[0][2]),
                sorted(item[1]["importers"]))):
        label = _redistributable_label(kind, generation, machine)
        detail = []
        if need["dlls"]:
            detail.append("imported %s%s" % (
                ", ".join(sorted(need["dlls"])),
                " (delay-loaded)" if need["delay_only"] else ""))
        detail.extend(sorted(need["evidence"]))
        message = ("redistributable package may be needed: %s (%s)"
                   % (label, "; ".join(detail)))
        installer_re = _REDISTRIBUTABLE_INSTALLER_RES.get(kind)
        arch_token = _REDISTRIBUTABLE_ARCH.get(machine, "").lower()
        shipped_installers = []
        if installer_re:
            for candidate in installers:
                low = candidate.name.lower()
                if not installer_re.match(low):
                    continue
                # An installer for another architecture does not
                # cover this need.
                named_arch = [token for token in ("x64", "x86", "arm64")
                              if token in low]
                if named_arch and arch_token \
                        and arch_token not in named_arch:
                    continue
                shipped_installers.append(candidate.rel)
        if shipped_installers:
            message += ("; installer shipped (%s), but whether an "
                        "InstallScript runs it cannot be verified "
                        "locally"
                        % ", ".join(sorted(shipped_installers)))
        if kind == "dotnet":
            hint = ("Ship a self-contained build, bundle the "
                    "runtime beside the executable, or install it "
                    "from an InstallScript; modern .NET is not "
                    "covered by the classic Steam common "
                    "redistributables. If the runtime is already "
                    "handled, suppress this with a baseline.")
        else:
            hint = ("Declare it under Steamworks > Installation > "
                    "Redistributables, bundle matching DLLs beside "
                    "the executable, or install it from an "
                    "InstallScript. The App Admin declaration "
                    "cannot be verified locally; if it is already "
                    "declared, suppress this with a baseline.")
        report.add("SRD086", "info",
                   sorted(need["importers"])[0], message, hint)

# Duplicate detection is driven by wasted space, not just file
# size: many copies of a sub-MiB file waste as much depot space as
# one pair of large files.  Same-size grouping runs first, and only
# groups whose potential waste clears the floor are hashed.
DUPLICATE_MIN_SIZE = 64 * 1024
DUPLICATE_MIN_WASTE = 512 * 1024


def _check_duplicates(report, entries):
    by_size = {}
    for entry in entries:
        if entry.size >= DUPLICATE_MIN_SIZE:
            by_size.setdefault(entry.size, []).append(entry)
    for size, group in sorted(by_size.items()):
        # Hardlinks are one file with several names; they waste no
        # extra space, so keep one representative per inode.
        seen_inodes = set()
        distinct = []
        for entry in group:
            if entry.ino is not None:
                key = (entry.dev, entry.ino)
                if key in seen_inodes:
                    continue
                seen_inodes.add(key)
            distinct.append(entry)
        group = distinct
        if len(group) < 2 \
                or size * (len(group) - 1) < DUPLICATE_MIN_WASTE:
            continue
        by_hash = {}
        for entry in group:
            if not _is_regular_file(entry.abspath):
                report.add("SRD043", "warning", entry.rel,
                           "special file (FIFO, socket or device); "
                           "duplicate hashing skipped without opening it",
                           "Remove special files from the depot.")
                continue
            digest = hashlib.sha256()
            try:
                with open(entry.abspath, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        digest.update(chunk)
            except OSError as exc:
                report.add("SRD040", "warning", entry.rel,
                           "cannot read file: %s" % exc)
                continue
            by_hash.setdefault(digest.hexdigest(), []).append(entry)
        for dupes in by_hash.values():
            if len(dupes) > 1 \
                    and size * (len(dupes) - 1) >= DUPLICATE_MIN_WASTE:
                wasted = size * (len(dupes) - 1)
                report.add("SRD016", "warning", dupes[0].rel,
                           "%d identical copies (%.1f MiB wasted): %s" % (
                               len(dupes), wasted / MIB,
                               ", ".join(d.rel for d in dupes)),
                           "Keep one copy and reference it from "
                           "everywhere.")


# ---------------------------------------------------------------------------
# Steam artwork (capsule / library asset) checks
# ---------------------------------------------------------------------------

# Required sizes per Valve's Graphical Assets documentation (the larger
# sizes accepted since August 2024; old dimensions are no longer accepted).
ASSET_SPECS = {
    "header": (920, 430),
    "small": (462, 174),
    "main": (1232, 706),
    "vertical": (748, 896),
    "library_capsule": (600, 900),
    "library_header": (920, 430),
    "hero": (3840, 1240),
    # logo is special: PNG, 1280 wide and/or 720 tall, transparent.
}
# Optional artwork: checked only when a file is present, so a
# missing file never produces a missing-artwork error. The app
# icon additionally has to be a JPG.
OPTIONAL_ASSET_SPECS = {
    "page_background": (1438, 810),
    "bundle_header": (707, 232),
    "app_icon": (184, 184),
    "event_cover": (800, 450),
    "event_header": (1920, 622),
}
ALL_ASSET_SPECS = dict(ASSET_SPECS)
ALL_ASSET_SPECS.update(OPTIONAL_ASSET_SPECS)
# The "release" assets profile (--assets-profile release) treats
# Valve's remaining Required artwork as mandatory: on top of the
# capsules, library artwork and 5+ screenshots that are always
# required, a missing Shortcut Icon, App Icon or Event Cover is an
# SRD025 error; a corrupt or wrong-format file does not count as
# present.  The default profile keeps the historical present-only
# behaviour for these slots.  Page Background, Bundle
# Header, Event Header and the Mac icon stay optional in both.
RELEASE_REQUIRED_ASSET_SLOTS = ("shortcut_icon", "app_icon",
                                "event_cover")
# Shortcut / Mac icons accept either of two square sizes and use
# container formats, so they cannot live in the single-size spec
# tables above. They are checked when present; a missing icon is
# reported only for the shortcut slot under the release profile.
ICON_ASSET_SLOTS = ("shortcut_icon", "mac_icon")
ICON_ASSET_SIZES = ((256, 256), (512, 512))
ICON_EXTS = {".ico", ".icns"}
# Achievement icons are optional and recognised only by an
# achievements/ folder or an _ACHIEVED/_UNACHIEVED filename
# suffix, so ordinary artwork is never swept into the check.
ACHIEVEMENT_ICON_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff",
    ".tif", ".avif", ".heic", ".heif", ".svg", ".psd", ".ico",
    ".icns",
}
ACHIEVEMENT_NAME_RE = re.compile(
    r"^(.+?)[_-](achieved|unachieved)$", re.IGNORECASE)
# ICNS element types whose stored pixel size is known. ic13/ic14
# are the @2x variants of the 128/256 slots, so their stored
# pixels are 256/512. Masks, TOC and version elements are absent
# on purpose: they carry no icon image to judge.
ICNS_ELEMENT_SIZES = {
    b"icp4": (16, 16),
    b"icp5": (32, 32),
    b"ic07": (128, 128),
    b"ic08": (256, 256),
    b"ic09": (512, 512),
    b"ic10": (1024, 1024),
    b"ic11": (32, 32),
    b"ic12": (64, 64),
    b"ic13": (256, 256),
    b"ic14": (512, 512),
}
OLD_ASSET_SIZES = {
    "header": (460, 215),
    "small": (231, 87),
    "main": (616, 353),
    "vertical": (374, 448),
    "library_capsule": (300, 450),
    "library_header": (460, 215),
    "hero": (1920, 620),
}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}
ASSET_PREVIEW_SLOTS = (
    "header", "small", "main", "vertical", "library_capsule",
    "library_header", "hero", "logo", "screenshot",
    "page_background", "bundle_header", "app_icon",
    "event_cover", "event_header",
    "shortcut_icon", "mac_icon",
)
ASSET_PREVIEW_LABELS = {
    "header": "Header capsule",
    "small": "Small capsule",
    "main": "Main capsule",
    "vertical": "Vertical capsule",
    "library_capsule": "Library capsule",
    "library_header": "Library header",
    "hero": "Library hero",
    "logo": "Library logo",
    "screenshot": "Screenshot",
    "page_background": "Page background (optional)",
    "bundle_header": "Bundle header (optional)",
    "app_icon": "App icon (optional)",
    "event_cover": "Event cover (optional)",
    "event_header": "Event header (optional)",
    "shortcut_icon": "Shortcut icon (optional)",
    "mac_icon": "Mac icon (optional)",
}
# The HTML preview embeds original artwork, so cap both each file
# and the raw-byte total (base64 adds about a third on top).
ASSET_PREVIEW_MAX_FILE_BYTES = 5 * MIB
ASSET_PREVIEW_MAX_TOTAL_BYTES = 20 * MIB
ASSET_PREVIEW_MAX_SCREENSHOTS = 10
TRAILER_EXTS = {".mp4", ".mov", ".wmv"}
# Documents that merely mention the trailer (trailer_notes.txt,
# trailer_script.docx) are not trailer containers.
DOCUMENT_EXTS = {".txt", ".md", ".doc", ".docx", ".pdf", ".rtf",
                 ".odt", ".pages", ".xls", ".xlsx", ".ppt", ".pptx",
                 ".csv", ".json", ".xml", ".html", ".htm", ".srt",
                 ".vtt", ".ass", ".log"}
# Store-description ("About This Game") assets: Valve accepts PNG,
# JPG, GIF, WEBP, MP4 and WEBM, recommends 1170px wide (780 logical
# px at 150% DPI) up to 4096px, animations up to 12 seconds, each
# image under 5 MB, and screenshots plus GIFs under 15 MB in total.
DESCRIPTION_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".gif"}
DESCRIPTION_VIDEO_EXTS = {".mp4", ".webm"}
ASF_HEADER_GUID = bytes.fromhex("3026b2758e66cf11a6d900aa0062ce6c")
# ASF object GUIDs in on-disk (mixed-endian) byte order.
ASF_DATA_GUID = bytes.fromhex("3626b2758e66cf11a6d900aa0062ce6c")
ASF_FILE_PROPERTIES_GUID = bytes.fromhex(
    "a1dcab8c47a9cf118ee400c00c205365")
ASF_STREAM_PROPERTIES_GUID = bytes.fromhex(
    "9107dcb7b7a9cf118ee600c00c205365")
ASF_VIDEO_MEDIA_GUID = bytes.fromhex("c0ef19bc4d5bcf11a8fd00805f5c442b")
ASF_AUDIO_MEDIA_GUID = bytes.fromhex("409e69f84d5bcf11a8fd00805f5c442b")
# WAVEFORMATEX format tags seen in ASF audio streams.
ASF_AUDIO_CODECS = {
    0x0001: "PCM",
    0x0055: "MP3",
    0x00FF: "AAC",
    0x0160: "WMA1",
    0x0161: "WMA2",
    0x0162: "WMA Pro",
    0x0163: "WMA Lossless",
    0x2000: "AC-3",
}
# MPEG objectTypeIndication values that are AAC: MPEG-4 Audio and
# the MPEG-2 AAC profiles. Anything else inside mp4a (0x69/0x6B
# MP3, ...) is not AAC.
AAC_OBJECT_TYPES = {0x40, 0x66, 0x67, 0x68}


@dataclass
class TrailerInfo:
    duration: object = None       # seconds (float) or None
    width: object = None
    height: object = None
    fps: object = None
    video_codec: object = None
    audio_codec: object = None
    # MPEG objectTypeIndication from the mp4a esds box, if present.
    # MP3 audio hides inside an mp4a sample entry, so the entry type
    # alone cannot tell AAC from MP3.
    audio_object_type: object = None
    sample_rate: object = None
    # Every video/audio track, in file order. The scalar fields
    # above mirror the first track of each kind for callers that
    # only need one (description assets); the trailer checks walk
    # these lists so a bad second track cannot hide behind a good
    # first one.
    video_tracks: list = field(default_factory=list)
    audio_tracks: list = field(default_factory=list)
    # Fragmented MP4 (mvex/moof): duration and fps are estimated
    # from fragment headers instead of the (often empty) moov.
    fragmented: bool = False
    # File bytes that carry media/metadata, excluding free/skip
    # padding boxes and trailing zero padding, for bitrate maths.
    media_bytes: object = None


def _mp4_boxes(fh, start, end, depth, state, track, parent=None):
    """Walk MP4/MOV boxes between start and end, collecting metadata.

    Raises ValueError on any structural inconsistency; box sizes are
    validated against the enclosing range so corrupt or fuzzed files
    cannot send the walker out of bounds or into deep recursion.
    """
    if depth > 12:
        raise ValueError("box nesting too deep")
    pos = start
    count = 0
    while pos < end:
        count += 1
        if count > 100000:
            raise ValueError("too many boxes")
        if end - pos < 8:
            # A short all-zero tail is appended padding, not a
            # truncated box; it must not inflate the bitrate.
            fh.seek(pos)
            tail = fh.read(end - pos)
            if tail.strip(b"\x00"):
                raise ValueError("truncated box header")
            state["padding_bytes"] = state.get("padding_bytes", 0) \
                + (end - pos)
            break
        fh.seek(pos)
        header = fh.read(8)
        if len(header) < 8:
            raise ValueError("truncated box header")
        size, box_type = struct.unpack(">I4s", header)
        header_len = 8
        if size == 1:
            raw = fh.read(8)
            if len(raw) < 8:
                raise ValueError("truncated largesize")
            (size,) = struct.unpack(">Q", raw)
            header_len = 16
        elif size == 0:
            size = end - pos
        if size < header_len or pos + size > end:
            raise ValueError("box size out of range")
        if box_type == b"\x00\x00\x00\x00":
            # Zero padding appended after the last real box.
            fh.seek(pos)
            remaining = end - pos
            while remaining:
                chunk = fh.read(min(remaining, MIB))
                if not chunk or chunk.strip(b"\x00"):
                    raise ValueError("zero box type")
                remaining -= len(chunk)
            state["padding_bytes"] = state.get("padding_bytes", 0) \
                + (end - pos)
            break
        payload_start = pos + header_len
        payload_len = size - header_len
        if box_type in (b"free", b"skip", b"wide"):
            state["padding_bytes"] = state.get("padding_bytes", 0) \
                + size
        if box_type in (b"mvex", b"moof"):
            state["fragmented"] = True
        containers = {b"moov", b"trak", b"mdia", b"minf", b"stbl",
                      b"edts", b"dinf", b"udta", b"mvex", b"moof",
                      b"traf"}
        if box_type in containers:
            if box_type == b"moov":
                state["saw_moov"] = True
            if box_type == b"trak":
                child_track = {}
                state["tracks"].append(child_track)
            elif box_type == b"traf":
                child_track = {"samples": 0, "explicit_duration": 0,
                               "missing_duration_samples": 0}
                state.setdefault("fragments", []).append(child_track)
            elif box_type in (b"mvex", b"moof"):
                child_track = None
            else:
                child_track = track
            _mp4_boxes(fh, payload_start, pos + size, depth + 1,
                       state, child_track, parent=box_type)
        elif box_type == b"meta":
            if payload_len < 4:
                raise ValueError("short meta box")
            _mp4_boxes(fh, payload_start + 4, pos + size, depth + 1,
                       state, track, parent=box_type)
        elif box_type in (b"mvhd", b"tkhd", b"mdhd", b"hdlr",
                          b"stsd", b"stts", b"mehd", b"trex",
                          b"tfhd", b"tfdt", b"trun"):
            if payload_len > 16 * MIB:
                raise ValueError("metadata box too large")
            fh.seek(payload_start)
            payload = fh.read(payload_len)
            if len(payload) < payload_len:
                raise ValueError("truncated box payload")
            _mp4_leaf(box_type, payload, state, track, parent)
        pos += size


def _descriptor_length(data, pos, end):
    """Read an MPEG descriptor expandable length; (length, next) or
    (None, pos) if malformed."""
    length = 0
    for _ in range(4):
        if pos >= end:
            return None, pos
        byte = data[pos]
        pos += 1
        length = (length << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return length, pos
    return None, pos


def _esds_object_type(entry):
    """MPEG objectTypeIndication from an mp4a entry's esds box.

    The esds box may sit directly in the sample entry (MP4) or nested
    inside a wave box (QuickTime MOV), so search the entry bytes and
    validate the box size and descriptor structure before trusting
    the value. Returns None when there is no usable esds box.
    """
    start = 0
    while True:
        idx = entry.find(b"esds", start)
        if idx < 4:
            return None
        (box_size,) = struct.unpack_from(">I", entry, idx - 4)
        box_end = idx - 4 + box_size
        if 13 <= box_size and box_end <= len(entry):
            break
        start = idx + 4
    # esds payload: version/flags, then an ES_Descriptor (tag 0x03)
    # holding a DecoderConfigDescriptor (tag 0x04) whose first byte
    # is the objectTypeIndication (0x40 = AAC, 0x6B = MP3, ...).
    pos = idx + 4 + 4
    if pos >= box_end or entry[pos] != 0x03:
        return None
    length, pos = _descriptor_length(entry, pos + 1, box_end)
    if length is None or pos + length > box_end or length < 3:
        return None
    desc_end = pos + length
    flags = entry[pos + 2]
    pos += 3
    if flags & 0x80:        # streamDependenceFlag: dependsOn_ES_ID
        pos += 2
    if flags & 0x40:        # URL_Flag: URLlength + URLstring
        if pos >= desc_end:
            return None
        pos += 1 + entry[pos]
    if flags & 0x20:        # OCRstreamFlag: OCR_ES_Id
        pos += 2
    if pos >= desc_end or entry[pos] != 0x04:
        return None
    length, pos = _descriptor_length(entry, pos + 1, desc_end)
    if length is None or length < 1 or pos + length > desc_end:
        return None
    return entry[pos]


def _mp4_leaf(box_type, payload, state, track, parent=None):
    if box_type == b"mvhd":
        if len(payload) < 20:
            raise ValueError("short mvhd")
        if payload[0] == 1:
            if len(payload) < 32:
                raise ValueError("short mvhd v1")
            timescale, duration = struct.unpack_from(">IQ", payload, 20)
        else:
            timescale, duration = struct.unpack_from(">II", payload, 12)
        if timescale:
            state["duration"] = duration / timescale
            state["movie_timescale"] = timescale
    elif box_type == b"tkhd":
        if len(payload) < 8:
            raise ValueError("short tkhd")
        width, height = struct.unpack_from(">II", payload,
                                           len(payload) - 8)
        if track is not None:
            track["width"] = width >> 16
            track["height"] = height >> 16
            # Track ID follows the creation/modification times;
            # fragmented files key their traf boxes by it.
            id_offset = 20 if payload[0] == 1 else 12
            if len(payload) >= id_offset + 4:
                (track["track_id"],) = struct.unpack_from(
                    ">I", payload, id_offset)
    elif box_type == b"mdhd":
        if len(payload) < 24:
            raise ValueError("short mdhd")
        if payload[0] == 1:
            if len(payload) < 36:
                raise ValueError("short mdhd v1")
            timescale, duration = struct.unpack_from(">IQ", payload, 20)
        else:
            timescale, duration = struct.unpack_from(">II", payload, 12)
        if track is not None and timescale:
            track["timescale"] = timescale
            track["duration"] = duration / timescale
    elif box_type == b"hdlr":
        if len(payload) < 12:
            raise ValueError("short hdlr")
        # Only the hdlr directly inside mdia names the track type
        # (vide/soun). QuickTime MOV files also carry a data handler
        # (dhlr/url ) inside minf, which must not overwrite it.
        if track is not None and parent == b"mdia":
            track["handler"] = payload[8:12]
    elif box_type == b"stsd":
        if len(payload) < 16:
            raise ValueError("short stsd")
        (entry_count,) = struct.unpack_from(">I", payload, 4)
        if entry_count < 1:
            return
        entry_size, entry_type = struct.unpack_from(">I4s", payload, 8)
        if entry_size < 8 or 8 + entry_size > len(payload):
            raise ValueError("stsd entry out of range")
        if track is None:
            return
        track["codec"] = entry_type.decode("ascii", "replace")
        if entry_type == b"mp4a":
            track["audio_object_type"] = _esds_object_type(
                payload[8:8 + entry_size])
        # Audio sample entry: the ISO layout carries the sample
        # rate as a 16.16 fixed-point value at entry offset 32.
        # The layout is shared by audio codecs (mp4a, ac-3, ...), so
        # read it regardless of codec; only the sound track's rate is
        # used, so a video entry's bytes here are harmless.
        if entry_size >= 36:
            entry = payload[8:8 + entry_size]
            (rate,) = struct.unpack_from(">I", entry, 32)
            track["sample_rate"] = rate >> 16
            (version,) = struct.unpack_from(">H", entry, 16)
            if version == 2 and entry_size >= 48:
                # QuickTime version-2 sound description (lpcm):
                # offset 32 holds a placeholder 1.0 and the real
                # rate is a float64 at offset 40.
                (float_rate,) = struct.unpack_from(">d", entry, 40)
                if math.isfinite(float_rate) and float_rate > 0:
                    track["sample_rate"] = int(round(float_rate))
            elif version in (0, 1):
                # Classic QuickTime sound descriptions put the
                # 16.16 rate at offset 30 instead. Trust it only
                # when the ISO offset does not hold a plausible
                # rate, so ISO entries keep their reading.
                (qt_rate,) = struct.unpack_from(">I", entry, 30)
                qt_rate >>= 16
                if (8000 <= qt_rate <= 384000
                        and not 8000 <= track["sample_rate"] <= 384000):
                    track["sample_rate"] = qt_rate
    elif box_type == b"mehd":
        # Fragmented MP4 movie duration, in movie timescale units.
        if len(payload) < 4:
            raise ValueError("short mehd")
        if payload[0] == 1:
            if len(payload) < 12:
                raise ValueError("short mehd v1")
            (state["mehd_duration_ticks"],) = struct.unpack_from(
                ">Q", payload, 4)
        else:
            if len(payload) < 8:
                raise ValueError("short mehd")
            (state["mehd_duration_ticks"],) = struct.unpack_from(
                ">I", payload, 4)
    elif box_type == b"trex":
        if len(payload) < 24:
            raise ValueError("short trex")
        track_id, default_duration = struct.unpack_from(
            ">I4xI", payload, 4)
        state.setdefault("trex_defaults", {})[track_id] = \
            default_duration
    elif box_type == b"tfhd":
        if track is None:
            return
        if len(payload) < 8:
            raise ValueError("short tfhd")
        flags = int.from_bytes(payload[1:4], "big")
        (track["track_id"],) = struct.unpack_from(">I", payload, 4)
        pos = 8
        if flags & 0x000001:      # base-data-offset-present
            pos += 8
        if flags & 0x000002:      # sample-description-index-present
            pos += 4
        if flags & 0x000008:      # default-sample-duration-present
            if pos + 4 > len(payload):
                raise ValueError("short tfhd defaults")
            (track["default_duration"],) = struct.unpack_from(
                ">I", payload, pos)
    elif box_type == b"tfdt":
        if track is None:
            return
        if len(payload) < 4:
            raise ValueError("short tfdt")
        if payload[0] == 1:
            if len(payload) < 12:
                raise ValueError("short tfdt v1")
            (track["base_decode_time"],) = struct.unpack_from(
                ">Q", payload, 4)
        else:
            if len(payload) < 8:
                raise ValueError("short tfdt")
            (track["base_decode_time"],) = struct.unpack_from(
                ">I", payload, 4)
    elif box_type == b"trun":
        if track is None:
            return
        if len(payload) < 8:
            raise ValueError("short trun")
        flags = int.from_bytes(payload[1:4], "big")
        (sample_count,) = struct.unpack_from(">I", payload, 4)
        pos = 8
        if flags & 0x000001:      # data-offset-present
            pos += 4
        if flags & 0x000004:      # first-sample-flags-present
            pos += 4
        fields = [bool(flags & bit) for bit in
                  (0x000100, 0x000200, 0x000400, 0x000800)]
        stride = 4 * sum(fields)
        if pos > len(payload) or \
                sample_count * stride > len(payload) - pos:
            raise ValueError("trun samples out of range")
        track["samples"] = track.get("samples", 0) + sample_count
        if fields[0]:
            total = 0
            for index in range(sample_count):
                (duration,) = struct.unpack_from(
                    ">I", payload, pos + index * stride)
                total += duration
            track["explicit_duration"] = \
                track.get("explicit_duration", 0) + total
        else:
            track["missing_duration_samples"] = \
                track.get("missing_duration_samples", 0) + sample_count
    elif box_type == b"stts":
        if len(payload) < 8:
            raise ValueError("short stts")
        (entry_count,) = struct.unpack_from(">I", payload, 4)
        if 8 + entry_count * 8 > len(payload):
            raise ValueError("stts entries out of range")
        total = 0
        for i in range(entry_count):
            (sample_count,) = struct.unpack_from(
                ">I", payload, 8 + i * 8)
            total += sample_count
        if track is not None:
            track["samples"] = total


def trailer_info(path, size):
    """Parse MP4/MOV metadata; return TrailerInfo or None if corrupt."""
    if not _is_regular_file(path) or size < 8:
        return None
    state = {"tracks": [], "duration": None, "saw_moov": False,
             "fragments": [], "padding_bytes": 0,
             "fragmented": False}
    try:
        with open(path, "rb") as fh:
            _mp4_boxes(fh, 0, size, 0, state, None)
    except (OSError, ValueError, struct.error):
        return None
    if not state["saw_moov"]:
        return None
    # Fragmented MP4 (OBS and friends): the moov often declares a
    # zero duration and no samples, so duration/fps come from the
    # moof fragment headers. Each traf contributes its sample
    # count and duration (explicit trun durations, else the tfhd
    # or trex default) starting at its tfdt decode time.
    trex_defaults = state.get("trex_defaults", {})
    tracks_by_id = {track.get("track_id"): track
                    for track in state["tracks"]
                    if track.get("track_id") is not None}
    for fragment in state["fragments"]:
        track = tracks_by_id.get(fragment.get("track_id"))
        if track is None and len(state["tracks"]) == 1:
            track = state["tracks"][0]
        if track is None:
            continue
        default = fragment.get("default_duration") or \
            trex_defaults.get(fragment.get("track_id")) or 0
        ticks = fragment.get("explicit_duration", 0) + \
            fragment.get("missing_duration_samples", 0) * default
        track["fragment_samples"] = \
            track.get("fragment_samples", 0) + \
            fragment.get("samples", 0)
        if ticks:
            end_ticks = fragment.get("base_decode_time", 0) + ticks
            track["fragment_end_ticks"] = max(
                track.get("fragment_end_ticks", 0), end_ticks)
            track["fragment_ticks"] = \
                track.get("fragment_ticks", 0) + ticks
    durations = []
    if state["duration"]:
        durations.append(state["duration"])
    if state.get("mehd_duration_ticks") and \
            state.get("movie_timescale"):
        durations.append(state["mehd_duration_ticks"]
                         / state["movie_timescale"])
    info = TrailerInfo(fragmented=state["fragmented"],
                       media_bytes=max(
                           0, size - state["padding_bytes"]))
    for track in state["tracks"]:
        timescale = track.get("timescale")
        track_duration = track.get("duration") or None
        if timescale and track.get("fragment_end_ticks"):
            track_duration = max(
                track_duration or 0,
                track["fragment_end_ticks"] / timescale)
        if track_duration:
            durations.append(track_duration)
        handler = track.get("handler")
        if handler == b"vide" or (handler is None
                                  and track.get("width")):
            samples = track.get("samples") or \
                track.get("fragment_samples")
            fps = None
            if samples and track_duration:
                fps = samples / track_duration
            elif samples and timescale and \
                    track.get("fragment_ticks"):
                fps = samples / (track["fragment_ticks"] / timescale)
            info.video_tracks.append({
                "width": track.get("width"),
                "height": track.get("height"),
                "codec": track.get("codec"),
                "fps": fps,
                "duration": track_duration,
            })
        elif handler == b"soun":
            info.audio_tracks.append({
                "codec": track.get("codec"),
                "audio_object_type": track.get(
                    "audio_object_type"),
                "sample_rate": track.get("sample_rate"),
                "duration": track_duration,
            })
    if durations:
        info.duration = max(durations)
    # Scalar fields mirror the first track of each kind.
    if info.video_tracks:
        first = info.video_tracks[0]
        info.width = first["width"]
        info.height = first["height"]
        info.video_codec = first["codec"]
        info.fps = first["fps"]
    if info.audio_tracks:
        first = info.audio_tracks[0]
        info.audio_codec = first["codec"]
        info.audio_object_type = first["audio_object_type"]
        info.sample_rate = first["sample_rate"]
    return info


# EBML element IDs used by the WEBM metadata parser. IDs keep their
# vint marker bits, unlike element sizes.
EBML_HEADER_ID = 0x1A45DFA3
EBML_DOCTYPE_ID = 0x4282
EBML_SEGMENT_ID = 0x18538067
EBML_SEEK_HEAD_ID = 0x114D9B74
EBML_SEEK_ID = 0x4DBB
EBML_SEEK_TARGET_ID = 0x53AB
EBML_SEEK_POSITION_ID = 0x53AC
EBML_INFO_ID = 0x1549A966
EBML_TIMESTAMP_SCALE_ID = 0x2AD7B1
EBML_DURATION_ID = 0x4489
EBML_TRACKS_ID = 0x1654AE6B
EBML_TRACK_ENTRY_ID = 0xAE
EBML_TRACK_TYPE_ID = 0x83
EBML_CODEC_ID = 0x86
EBML_VIDEO_ID = 0xE0
EBML_PIXEL_WIDTH_ID = 0xB0
EBML_PIXEL_HEIGHT_ID = 0xBA
EBML_CLUSTER_ID = 0x1F43B675
EBML_VOID_ID = 0xEC
EBML_CRC_ID = 0xBF


def _ebml_vint(fh, pos, end, for_id):
    """Read one EBML variable-length integer at pos.

    Element IDs keep the marker bit; element sizes strip it, and an
    all-ones size means "unknown". Raises ValueError on truncation
    or an invalid leading byte.
    """
    if pos >= end:
        raise ValueError("truncated EBML vint")
    fh.seek(pos)
    raw = fh.read(min(8, end - pos))
    if not raw or raw[0] == 0:
        raise ValueError("invalid EBML vint")
    length = 1
    mask = 0x80
    while not raw[0] & mask:
        length += 1
        mask >>= 1
    if for_id and length > 4:
        raise ValueError("EBML element ID too long")
    if len(raw) < length:
        raise ValueError("truncated EBML vint")
    raw = raw[:length]
    if for_id:
        return int.from_bytes(raw, "big"), length
    value = raw[0] & (mask - 1)
    for byte in raw[1:]:
        value = (value << 8) | byte
    if value == (1 << (7 * length)) - 1:
        return None, length
    return value, length


def _ebml_element(fh, pos, end):
    """Read an element header; return (id, body_start, body_end,
    unknown_size). A known size must fit inside the parent range;
    an unknown size extends to the parent end and the caller
    decides whether that is acceptable for the element."""
    element_id, id_len = _ebml_vint(fh, pos, end, True)
    size, size_len = _ebml_vint(fh, pos + id_len, end, False)
    body_start = pos + id_len + size_len
    if body_start > end:
        raise ValueError("EBML element header overruns parent")
    if size is None:
        return element_id, body_start, end, True
    if size > end - body_start:
        raise ValueError("EBML element size overruns parent")
    return element_id, body_start, body_start + size, False


def _ebml_children(fh, start, end):
    pos = start
    count = 0
    while pos < end:
        count += 1
        if count > 100000:
            raise ValueError("too many EBML elements")
        element_id, body_start, body_end, unknown = _ebml_element(
            fh, pos, end)
        yield element_id, body_start, body_end, unknown
        pos = body_end


def _ebml_leaf(fh, start, end, limit):
    if end - start > limit:
        raise ValueError("EBML leaf element too large")
    fh.seek(start)
    raw = fh.read(end - start)
    if len(raw) != end - start:
        raise ValueError("truncated EBML leaf element")
    return raw


def _ebml_uint(fh, start, end):
    raw = _ebml_leaf(fh, start, end, 8)
    return int.from_bytes(raw, "big") if raw else 0


def _ebml_float(fh, start, end):
    raw = _ebml_leaf(fh, start, end, 8)
    if len(raw) == 4:
        return struct.unpack(">f", raw)[0]
    if len(raw) == 8:
        return struct.unpack(">d", raw)[0]
    raise ValueError("bad EBML float size")


def _ebml_string(fh, start, end):
    raw = _ebml_leaf(fh, start, end, 1024)
    try:
        return raw.decode("ascii").rstrip("\x00")
    except UnicodeDecodeError:
        raise ValueError("non-ASCII EBML string")


def _parse_ebml_header(fh, start, end):
    doc_type = None
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in EBML header")
        if element_id == EBML_DOCTYPE_ID:
            doc_type = _ebml_string(fh, body_start, body_end)
    if doc_type != "webm":
        raise ValueError("EBML DocType is not webm")


def _parse_ebml_info(fh, start, end, state):
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in Info")
        if element_id == EBML_TIMESTAMP_SCALE_ID:
            scale = _ebml_uint(fh, body_start, body_end)
            if not 0 < scale <= 10 ** 12:
                raise ValueError("bad TimestampScale")
            state["timestamp_scale"] = scale
        elif element_id == EBML_DURATION_ID:
            duration = _ebml_float(fh, body_start, body_end)
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("bad Duration")
            state["duration_raw"] = duration


def _parse_ebml_video(fh, start, end, track):
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in Video")
        if element_id == EBML_PIXEL_WIDTH_ID:
            track["width"] = _ebml_uint(fh, body_start, body_end)
        elif element_id == EBML_PIXEL_HEIGHT_ID:
            track["height"] = _ebml_uint(fh, body_start, body_end)


def _parse_ebml_track_entry(fh, start, end):
    track = {}
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in TrackEntry")
        if element_id == EBML_TRACK_TYPE_ID:
            track["type"] = _ebml_uint(fh, body_start, body_end)
        elif element_id == EBML_CODEC_ID:
            track["codec"] = _ebml_string(fh, body_start, body_end)
        elif element_id == EBML_VIDEO_ID:
            _parse_ebml_video(fh, body_start, body_end, track)
    return track


def _parse_ebml_tracks(fh, start, end, state):
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in Tracks")
        if element_id != EBML_TRACK_ENTRY_ID:
            continue
        track = _parse_ebml_track_entry(fh, body_start, body_end)
        is_video = track.get("type") == 1 or (
            "type" not in track and track.get("width"))
        if is_video and track.get("width") and not state.get("width"):
            state["width"] = track["width"]
            state["height"] = track.get("height") or None
            state["video_codec"] = track.get("codec")


def _parse_ebml_seek_head(fh, start, end, positions):
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if unknown:
            raise ValueError("unknown-size element in SeekHead")
        if element_id != EBML_SEEK_ID:
            continue
        target_id = None
        target_pos = None
        for child_id, child_start, child_end, child_unknown in \
                _ebml_children(fh, body_start, body_end):
            if child_unknown:
                raise ValueError("unknown-size element in Seek")
            if child_id == EBML_SEEK_TARGET_ID:
                raw = _ebml_leaf(fh, child_start, child_end, 4)
                if not raw or raw[0] == 0:
                    raise ValueError("bad SeekID")
                length = 1
                mask = 0x80
                while not raw[0] & mask:
                    length += 1
                    mask >>= 1
                if length != len(raw):
                    raise ValueError("bad SeekID length")
                target_id = int.from_bytes(raw, "big")
            elif child_id == EBML_SEEK_POSITION_ID:
                target_pos = _ebml_uint(fh, child_start, child_end)
        if target_id in (EBML_INFO_ID, EBML_TRACKS_ID) \
                and target_pos is not None \
                and target_id not in positions:
            positions[target_id] = target_pos


def _parse_ebml_seek_target(fh, segment_start, segment_end,
                            expected_id, relative_pos, state):
    pos = segment_start + relative_pos
    if not segment_start <= pos < segment_end:
        raise ValueError("SeekPosition out of range")
    element_id, body_start, body_end, unknown = _ebml_element(
        fh, pos, segment_end)
    if element_id != expected_id or unknown:
        raise ValueError("SeekPosition does not point at its element")
    if expected_id == EBML_INFO_ID:
        _parse_ebml_info(fh, body_start, body_end, state)
    else:
        _parse_ebml_tracks(fh, body_start, body_end, state)


def _ebml_metadata_complete(state):
    return bool(state.get("width")) \
        and state.get("duration_raw") is not None


def _parse_ebml_segment(fh, start, end, state):
    seek_positions = {}
    for element_id, body_start, body_end, unknown in _ebml_children(
            fh, start, end):
        if element_id == EBML_SEEK_HEAD_ID:
            if unknown:
                raise ValueError("unknown-size SeekHead")
            _parse_ebml_seek_head(fh, body_start, body_end,
                                  seek_positions)
        elif element_id == EBML_INFO_ID:
            if unknown:
                raise ValueError("unknown-size Info")
            _parse_ebml_info(fh, body_start, body_end, state)
        elif element_id == EBML_TRACKS_ID:
            if unknown:
                raise ValueError("unknown-size Tracks")
            _parse_ebml_tracks(fh, body_start, body_end, state)
        elif element_id == EBML_CLUSTER_ID:
            if unknown:
                # An unknown-size Cluster runs to the end of the
                # Segment, so metadata after it is only reachable
                # through the SeekHead. Without one, whatever was
                # already read stands (a missing Duration stays
                # unknown rather than becoming a parse failure).
                for target_id, missing in (
                        (EBML_INFO_ID,
                         state.get("duration_raw") is None),
                        (EBML_TRACKS_ID, not state.get("width"))):
                    if missing and target_id in seek_positions:
                        _parse_ebml_seek_target(
                            fh, start, end, target_id,
                            seek_positions[target_id], state)
                return
            # Known-size Cluster: skip the media data by size.
        elif unknown:
            raise ValueError("unknown-size Segment child")
        if _ebml_metadata_complete(state):
            return


def webm_info(path, size):
    """Parse WEBM/EBML metadata; return TrailerInfo or None.

    Width comes from the first video track's PixelWidth and the
    duration from Info/Duration scaled by TimestampScale (a
    missing Duration leaves the length unknown, not corrupt).
    Every element size is checked against its parent range and
    Cluster media data is skipped by size, never read.
    """
    if not _is_regular_file(path) or size < 4:
        return None
    state = {"timestamp_scale": 1000000}
    try:
        with open(path, "rb") as fh:
            pos = 0
            saw_header = False
            saw_segment = False
            while pos < size and not saw_segment:
                element_id, body_start, body_end, unknown = \
                    _ebml_element(fh, pos, size)
                if not saw_header:
                    if element_id != EBML_HEADER_ID or unknown:
                        raise ValueError("missing EBML header")
                    _parse_ebml_header(fh, body_start, body_end)
                    saw_header = True
                elif element_id == EBML_SEGMENT_ID:
                    _parse_ebml_segment(fh, body_start, body_end,
                                        state)
                    saw_segment = True
                elif element_id in (EBML_VOID_ID, EBML_CRC_ID):
                    if unknown:
                        raise ValueError("unknown-size top element")
                else:
                    raise ValueError("unexpected top-level element")
                pos = body_end
            if not saw_segment:
                raise ValueError("missing Segment")
    except (OSError, ValueError, struct.error):
        return None
    if not state.get("width"):
        return None
    duration = None
    if state.get("duration_raw") is not None:
        duration = state["duration_raw"] \
            * state["timestamp_scale"] / 1_000_000_000
        if not math.isfinite(duration):
            return None
    return TrailerInfo(duration=duration, width=state["width"],
                       height=state.get("height"),
                       video_codec=state.get("video_codec"))


def _asf_packet_fps(fh, data_start, data_end, total_packets,
                    packet_size, video_stream):
    """Estimate fps from ASF data-packet presentation times.

    Returns None when the estimate would be unreliable (parse
    failure, compressed payloads, too few frames): a missing fps
    must not turn into a false SRD049 warning. The scan is bounded
    in packets and bytes; when those bounds cannot cover the whole
    data object, the sampled packets are spread over its full
    length instead of stopping early, so a variable frame rate
    that changes later in the trailer cannot bias the estimate
    toward the opening seconds.
    """
    if not packet_size or packet_size > MIB or video_stream is None:
        return None
    available_packets = (data_end - data_start) // packet_size
    if total_packets:
        available_packets = min(available_packets, total_packets)
    scan_budget = min(20000, (32 * MIB) // packet_size)
    if available_packets <= 0 or scan_budget < 2:
        return None
    full_coverage = available_packets <= scan_budget
    if full_coverage:
        packet_indices = range(available_packets)
    else:
        packet_indices = [
            (index * (available_packets - 1)) // (scan_budget - 1)
            for index in range(scan_budget)
        ]
    field_sizes = (0, 1, 2, 4)

    def read_field(packet, pos, type_code):
        length = field_sizes[type_code]
        if pos + length > len(packet):
            raise ValueError("packet field overrun")
        if not length:
            return 0, pos
        return (int.from_bytes(packet[pos:pos + length], "little"),
                pos + length)

    frames = []
    for packet_index in packet_indices:
        pos = data_start + packet_index * packet_size
        fh.seek(pos)
        packet = fh.read(packet_size)
        if len(packet) < packet_size:
            return None
        try:
            cursor = 0
            ec_flags = packet[cursor]
            cursor += 1
            if ec_flags & 0x80:
                cursor += ec_flags & 0x0F
            if cursor + 2 > len(packet):
                raise ValueError("short packet header")
            flags = packet[cursor]
            properties = packet[cursor + 1]
            cursor += 2
            packet_len_type = (flags >> 5) & 3
            padding_type = (flags >> 3) & 3
            sequence_type = (flags >> 1) & 3
            multiple = flags & 1
            replicated_type = properties & 3
            offset_type = (properties >> 2) & 3
            object_type = (properties >> 4) & 3
            declared_len, cursor = read_field(
                packet, cursor, packet_len_type)
            if declared_len and declared_len != packet_size:
                # Variable packet sizes are not scanned; the fps
                # estimate would rest on a guessed packet walk.
                return None
            _sequence, cursor = read_field(
                packet, cursor, sequence_type)
            padding, cursor = read_field(packet, cursor, padding_type)
            if padding >= packet_size or cursor + 6 > len(packet):
                raise ValueError("bad packet padding/header")
            cursor += 6  # send time (4) + duration (2)
            if multiple:
                if cursor >= len(packet):
                    raise ValueError("short payload flags")
                payload_flags = packet[cursor]
                cursor += 1
                payload_count = payload_flags & 0x3F
                payload_len_type = (payload_flags >> 6) & 3
                if not payload_count:
                    raise ValueError("zero payloads")
            else:
                payload_count = 1
                payload_len_type = 0
            for _payload in range(payload_count):
                if cursor >= len(packet):
                    raise ValueError("short payload header")
                stream_number = packet[cursor] & 0x7F
                cursor += 1
                object_number, cursor = read_field(
                    packet, cursor, object_type)
                offset, cursor = read_field(
                    packet, cursor, offset_type)
                replicated_len, cursor = read_field(
                    packet, cursor, replicated_type)
                if cursor + replicated_len > len(packet):
                    raise ValueError("replicated data overrun")
                if stream_number == video_stream:
                    if replicated_len == 1:
                        # Compressed payload: several frames share
                        # one header, so frame counting under-reads.
                        return None
                    if replicated_len >= 8 and offset == 0:
                        _object_size, pts = struct.unpack_from(
                            "<II", packet, cursor)
                        frames.append(
                            (object_number, pts,
                             field_sizes[object_type]))
                cursor += replicated_len
                if multiple:
                    payload_len, cursor = read_field(
                        packet, cursor, payload_len_type)
                else:
                    payload_len = len(packet) - padding - cursor
                if payload_len < 0 or cursor + payload_len > len(packet):
                    raise ValueError("payload overrun")
                cursor += payload_len
        except (ValueError, struct.error, IndexError):
            return None
    frames = sorted(set(frames), key=lambda frame: (frame[1], frame[0]))
    if len(frames) < 10:
        return None
    span_ms = frames[-1][1] - frames[0][1]
    if span_ms < 500:
        return None
    if full_coverage:
        frame_intervals = len(frames) - 1
    else:
        # Sampled packets skip frames, so count intervals from the
        # media object numbers between the first and last sampled
        # frames. That stays exact for variable frame rates, but
        # only while the object-number field cannot have wrapped
        # an unknown number of times between two samples.
        frame_intervals = 0
        previous_number, previous_pts, _size = frames[0]
        for object_number, pts, field_size in frames[1:]:
            if not field_size:
                return None
            delta_pts = pts - previous_pts
            if delta_pts < 0:
                return None
            if field_size < 4:
                modulus = 1 << (8 * field_size)
                if delta_pts * 240 >= modulus * 1000:
                    return None
                delta = (object_number - previous_number) % modulus
                if not delta:
                    return None
            else:
                delta = object_number - previous_number
                if delta <= 0:
                    return None
            frame_intervals += delta
            previous_number, previous_pts = object_number, pts
    fps = frame_intervals / (span_ms / 1000)
    if not 1 <= fps <= 240:
        return None
    return fps


def asf_trailer_info(path, size):
    """Parse WMV/ASF metadata; return TrailerInfo or None if corrupt.

    Resolution, codecs and sample rate come from the header's
    Stream Properties objects, duration from File Properties (the
    longer of Send Duration and Play Duration minus preroll, so
    the bitrate is not flattered by a short send window), and fps
    from a bounded scan of data-packet presentation times. Every
    size field is checked against its enclosing object so fuzzed
    files cannot send the walker out of bounds.
    """
    if not _is_regular_file(path) or size < 30:
        return None
    info = TrailerInfo(media_bytes=size)
    packet_size = None
    total_packets = 0
    try:
        with open(path, "rb") as fh:
            header = fh.read(30)
            if len(header) < 30 or header[:16] != ASF_HEADER_GUID:
                return None
            header_size, object_count = struct.unpack_from(
                "<QI", header, 16)
            if (header_size < 30 or header_size > size
                    or object_count > 10000):
                return None
            pos = 30
            seen = 0
            while pos < header_size:
                if header_size - pos < 24:
                    return None
                fh.seek(pos)
                object_header = fh.read(24)
                if len(object_header) < 24:
                    return None
                guid = object_header[:16]
                (object_size,) = struct.unpack_from(
                    "<Q", object_header, 16)
                if (object_size < 24
                        or pos + object_size > header_size):
                    return None
                payload_len = object_size - 24
                if guid == ASF_FILE_PROPERTIES_GUID:
                    if payload_len < 80:
                        return None
                    fh.seek(pos + 24)
                    payload = fh.read(80)
                    if len(payload) < 80:
                        return None
                    (_file_size, _created, total_packets,
                     play_duration, send_duration, preroll) = \
                        struct.unpack_from("<QQQQQQ", payload, 16)
                    (_flags, min_packet, max_packet,
                     _max_bitrate) = struct.unpack_from(
                        "<IIII", payload, 64)
                    candidates = []
                    if send_duration:
                        candidates.append(
                            send_duration / 10_000_000)
                    if play_duration:
                        duration = (play_duration / 10_000_000
                                    - preroll / 1000)
                        if duration > 0:
                            candidates.append(duration)
                    if candidates:
                        info.duration = max(candidates)
                    if min_packet and min_packet == max_packet:
                        packet_size = min_packet
                elif guid == ASF_STREAM_PROPERTIES_GUID:
                    if payload_len < 54:
                        return None
                    fh.seek(pos + 24)
                    payload = fh.read(min(payload_len, 64 * 1024))
                    if len(payload) < 54:
                        return None
                    stream_type = payload[:16]
                    type_len, error_len = struct.unpack_from(
                        "<II", payload, 40)
                    (stream_flags,) = struct.unpack_from(
                        "<H", payload, 48)
                    if 54 + type_len + error_len > payload_len:
                        return None
                    if 54 + type_len > len(payload):
                        return None
                    type_data = payload[54:54 + type_len]
                    if stream_type == ASF_VIDEO_MEDIA_GUID:
                        if type_len < 11 + 20:
                            return None
                        width, height = struct.unpack_from(
                            "<II", type_data, 0)
                        (format_size,) = struct.unpack_from(
                            "<H", type_data, 9)
                        if (format_size < 20
                                or 11 + format_size > type_len):
                            return None
                        bi_width, bi_height = struct.unpack_from(
                            "<ii", type_data, 11 + 4)
                        fourcc = type_data[11 + 16:11 + 20]
                        info.video_tracks.append({
                            "width": width or abs(bi_width),
                            "height": height or abs(bi_height),
                            "codec": fourcc.decode(
                                "ascii", "replace").strip("\x00"),
                            "fps": None,
                            "stream": stream_flags & 0x7F,
                        })
                    elif stream_type == ASF_AUDIO_MEDIA_GUID:
                        if type_len < 14:
                            return None
                        (format_tag, _channels,
                         sample_rate) = struct.unpack_from(
                            "<HHI", type_data, 0)
                        info.audio_tracks.append({
                            "codec": ASF_AUDIO_CODECS.get(
                                format_tag,
                                "WAVE format 0x%04x" % format_tag),
                            "audio_object_type": None,
                            "sample_rate": sample_rate,
                        })
                pos += object_size
                seen += 1
            if seen != object_count:
                return None
            # The Data Object follows the header; it only feeds the
            # fps estimate, so its absence is not corruption.
            if header_size + 50 <= size:
                fh.seek(header_size)
                data_header = fh.read(50)
                if (len(data_header) == 50
                        and data_header[:16] == ASF_DATA_GUID):
                    (data_size,) = struct.unpack_from(
                        "<Q", data_header, 16)
                    (declared_packets,) = struct.unpack_from(
                        "<Q", data_header, 40)
                    if (50 <= data_size
                            and header_size + data_size <= size):
                        # Anything past the Data Object is appended
                        # padding; it must not inflate the bitrate.
                        info.media_bytes = header_size + data_size
                        if not total_packets:
                            total_packets = declared_packets
                        for track in info.video_tracks:
                            track["fps"] = _asf_packet_fps(
                                fh, header_size + 50,
                                header_size + data_size,
                                total_packets, packet_size,
                                track["stream"])
    except (OSError, ValueError, struct.error):
        return None
    if info.video_tracks:
        first = info.video_tracks[0]
        info.width = first["width"]
        info.height = first["height"]
        info.video_codec = first["codec"]
        info.fps = first["fps"]
    if info.audio_tracks:
        first = info.audio_tracks[0]
        info.audio_codec = first["codec"]
        info.sample_rate = first["sample_rate"]
    return info


def _check_trailer(report, full, rel, ext, size):
    if ext not in TRAILER_EXTS:
        report.add("SRD045", "warning", rel,
                   "trailer container %s is not one Steam accepts "
                   "(.mp4, .mov or .wmv)" % (ext or "(no extension)"),
                   "Export the trailer as .mp4 (H.264 video, AAC "
                   "audio).")
        return
    if ext == ".wmv":
        info = asf_trailer_info(full, size)
        structure = "WMV/ASF"
    else:
        info = trailer_info(full, size)
        structure = "MP4/MOV"
    if info is None or not info.video_tracks or \
            not any(track.get("width") and track.get("height")
                    for track in info.video_tracks):
        report.add("SRD046", "warning", rel,
                   "cannot parse trailer metadata (corrupt or "
                   "unsupported %s structure)" % structure,
                   "Re-export as .mp4 (H.264 video, AAC audio) and "
                   "check it plays.")
        return
    # Every track is checked: a conforming first track must not
    # hide an oversized, off-rate or wrong-codec second one.
    for index, track in enumerate(info.video_tracks, 1):
        label = "trailer" if len(info.video_tracks) == 1 else \
            "trailer video track %d" % index
        width, height = track.get("width"), track.get("height")
        if not width or not height:
            report.add("SRD046", "warning", rel,
                       "%s has no readable dimensions" % label,
                       "Re-export as .mp4 (H.264 video, AAC audio) "
                       "and check it plays.")
            continue
        if width > 1920 or height > 1080:
            report.add("SRD047", "warning", rel,
                       "%s is %dx%d, over Steam's 1920x1080 maximum"
                       % (label, width, height),
                       "Export at 1920x1080 or smaller.")
        elif width < 1280 or height < 720:
            report.add("SRD047", "warning", rel,
                       "%s is %dx%d, below the recommended "
                       "1280x720 minimum" % (label, width, height),
                       "Export at 1920x1080 (or at least 1280x720).")
        ratio = width / height
        if abs(ratio - 16 / 9) > 0.02 and abs(ratio - 4 / 3) > 0.02:
            report.add("SRD048", "warning", rel,
                       "%s aspect ratio %.2f:1 is neither 16:9 "
                       "(preferred) nor 4:3" % (label, ratio),
                       "Export at 16:9, e.g. 1920x1080 or 1280x720.")
        fps = track.get("fps")
        if fps is not None and min(abs(fps - 30),
                                   abs(fps - 60)) > 0.75:
            report.add("SRD049", "warning", rel,
                       "%s frame rate is about %.2f fps; Steam "
                       "expects 30/29.97 or 60/59.94" % (label, fps),
                       "Export at 30 or 60 fps.")
        elif fps is None and info.fragmented:
            report.add("SRD049", "warning", rel,
                       "%s is fragmented MP4 and its frame rate "
                       "could not be verified; Steam expects "
                       "30/29.97 or 60/59.94" % label,
                       "Export at 30 or 60 fps, ideally as a "
                       "non-fragmented .mp4.")
        codec = track.get("codec")
        if codec and codec.lower() not in ("avc1", "avc3", "h264"):
            report.add("SRD051", "warning", rel,
                       "%s video codec is %s; Steam prefers H.264"
                       % (label, codec),
                       "Export video as H.264.")
    if info.duration:
        media_bytes = info.media_bytes
        if media_bytes is None:
            media_bytes = size
        kbps = media_bytes * 8 / info.duration / 1000
        if kbps < 5000:
            report.add("SRD050", "warning", rel,
                       "trailer average bitrate is about %.0f Kbps; "
                       "Steam recommends 5,000 Kbps or more" % kbps,
                       "Re-export at a higher bitrate (H.264 around "
                       "20 Mbps works well).")
    elif info.fragmented:
        report.add("SRD050", "warning", rel,
                   "trailer is fragmented MP4 and its duration and "
                   "bitrate could not be verified; Steam "
                   "recommends 5,000 Kbps or more",
                   "Re-export as a non-fragmented .mp4 at a higher "
                   "bitrate (H.264 around 20 Mbps works well).")
    if not info.audio_tracks:
        report.add("SRD051", "warning", rel,
                   "trailer has no audio track; Steam expects AAC "
                   "audio",
                   "Export with an AAC audio track at 44.1 or "
                   "48 kHz stereo.")
    for index, track in enumerate(info.audio_tracks, 1):
        label = "trailer" if len(info.audio_tracks) == 1 else \
            "trailer audio track %d" % index
        codec = track.get("codec")
        if codec and codec not in ("mp4a", "AAC"):
            report.add("SRD051", "warning", rel,
                       "%s audio codec is %s; Steam prefers AAC"
                       % (label, codec),
                       "Export audio as AAC.")
        elif (codec == "mp4a"
              and track.get("audio_object_type") is not None
              and track["audio_object_type"] not in AAC_OBJECT_TYPES):
            # MP3 and friends hide inside an mp4a sample entry; the
            # esds object type is what distinguishes them from AAC.
            # No esds box means no evidence either way, so stay
            # silent.
            name = {0x69: "MP3", 0x6B: "MP3"}.get(
                track["audio_object_type"],
                "MPEG object type 0x%02x" % track["audio_object_type"])
            report.add("SRD051", "warning", rel,
                       "%s audio codec is %s inside an mp4a entry; "
                       "Steam prefers AAC" % (label, name),
                       "Export audio as AAC.")
        sample_rate = track.get("sample_rate")
        if sample_rate and sample_rate not in (44000, 44100, 48000):
            report.add("SRD052", "warning", rel,
                       "%s audio sample rate is %d Hz; Steam "
                       "expects 44.1 or 48 kHz"
                       % (label, sample_rate),
                       "Export audio at 44.1 or 48 kHz stereo.")


def gif_duration(path, size):
    """Total GIF animation length in seconds, or None if unparseable.

    Walks the block stream summing Graphic Control Extension delays
    (hundredths of a second). Every block size is validated against
    the file length and the walk is capped, so corrupt or fuzzed
    files cannot loop or read out of bounds.
    """
    if not _is_regular_file(path) or size < 14:
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read(min(size, 64 * MIB))
    except OSError:
        return None
    if len(data) < 14 or data[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    packed = data[10]
    pos = 13
    if packed & 0x80:  # global colour table
        pos += 3 * (2 ** ((packed & 0x07) + 1))
    total_cs = 0
    frames = 0

    def skip_sub_blocks(pos):
        while True:
            if pos >= len(data):
                return None
            block_len = data[pos]
            pos += 1
            if block_len == 0:
                return pos
            pos += block_len
            if pos > len(data):
                return None

    for _ in range(100000):
        if pos >= len(data):
            return None
        marker = data[pos]
        pos += 1
        if marker == 0x3B:  # trailer
            return total_cs / 100 if frames else None
        if marker == 0x21:  # extension
            if pos >= len(data):
                return None
            label = data[pos]
            pos += 1
            if label == 0xF9:  # graphic control: delay in centiseconds
                if pos + 6 > len(data) or data[pos] != 4:
                    return None
                (delay,) = struct.unpack_from("<H", data, pos + 2)
                total_cs += delay
                pos += 6
            else:
                pos = skip_sub_blocks(pos)
                if pos is None:
                    return None
        elif marker == 0x2C:  # image descriptor
            if pos + 9 > len(data):
                return None
            local_packed = data[pos + 8]
            pos += 9
            if local_packed & 0x80:  # local colour table
                pos += 3 * (2 ** ((local_packed & 0x07) + 1))
            if pos >= len(data):
                return None
            pos += 1  # LZW minimum code size
            pos = skip_sub_blocks(pos)
            if pos is None:
                return None
            frames += 1
        else:
            return None
    return None


def webp_animation_duration(path, size):
    """Animated WEBP length in seconds.

    Returns False for a static WEBP (no duration to check), the
    total frame delay in seconds for an animated one, or None when
    the RIFF chunk structure is corrupt or inconsistent (animation
    flag set without ANIM/ANMF chunks, or vice versa). Chunk sizes
    are validated against the RIFF bounds and payloads are skipped
    by seeking, so corrupt or fuzzed files cannot loop, read out
    of bounds, or force a whole-file read.
    """
    if not _is_regular_file(path) or size < 12:
        return None
    try:
        fh = open(path, "rb")
    except OSError:
        return None
    with fh:
        head = fh.read(12)
        if len(head) < 12 or head[:4] != b"RIFF" \
                or head[8:12] != b"WEBP":
            return None
        (riff_size,) = struct.unpack_from("<I", head, 4)
        riff_end = 8 + riff_size
        if riff_size < 4 or riff_end > size:
            return None
        animated = False
        seen_vp8x = False
        seen_anim = False
        frames = 0
        total_ms = 0
        pos = 12
        for index in range(200000):
            if pos >= riff_end:
                break
            if pos + 8 > riff_end:
                return None
            fh.seek(pos)
            header = fh.read(8)
            if len(header) < 8:
                return None
            fourcc = header[:4]
            (chunk_size,) = struct.unpack_from("<I", header, 4)
            payload = pos + 8
            payload_end = payload + chunk_size
            if payload_end > riff_end:
                return None
            if fourcc == b"VP8X":
                if index != 0 or seen_vp8x or chunk_size != 10:
                    return None
                seen_vp8x = True
                fh.seek(payload)
                flags = fh.read(1)
                if len(flags) < 1:
                    return None
                animated = bool(flags[0] & 0x02)
            elif fourcc == b"ANIM":
                if seen_anim or chunk_size != 6:
                    return None
                seen_anim = True
            elif fourcc == b"ANMF":
                if chunk_size < 16:
                    return None
                fh.seek(payload + 12)
                delay = fh.read(3)
                if len(delay) < 3:
                    return None
                total_ms += int.from_bytes(delay, "little")
                frames += 1
            if payload_end == riff_end:
                pos = riff_end
                break
            pos = payload_end + (chunk_size & 1)
            if pos > riff_end:
                return None
        else:
            return None
    if animated:
        if not seen_anim or not frames:
            return None
        return total_ms / 1000
    if seen_anim or frames:
        return None
    return False


def _check_description_asset(report, full, rel, ext, size):
    """Check one store-description asset; return its GIF byte size
    (0 for non-GIFs) for the screenshots-plus-GIFs total."""
    if ext not in DESCRIPTION_IMAGE_EXTS | DESCRIPTION_VIDEO_EXTS:
        report.add("SRD054", "warning", rel,
                   "description asset format %s is not one Steam "
                   "accepts (PNG, JPG, GIF, WEBP, MP4 or WEBM)"
                   % (ext or "(no extension)"),
                   "Re-export as PNG, JPG, GIF, WEBP, MP4 or WEBM.")
        return 0
    if ext in DESCRIPTION_IMAGE_EXTS and size >= 5 * MIB:
        report.add("SRD057", "warning", rel,
                   "description image is %.1f MiB; Steam asks for "
                   "each image to stay under 5 MB" % (size / MIB),
                   "Re-export with stronger compression.")
    if ext == ".webm":
        info = webm_info(full, size)
        if info is None or not info.width:
            report.add("SRD060", "warning", rel,
                       "cannot parse description asset metadata "
                       "(corrupt or unsupported WEBM/EBML structure)",
                       "Re-export as WEBM or MP4 and check it plays.")
            return 0
        width = info.width
        duration = info.duration
    elif ext == ".mp4":
        info = trailer_info(full, size)
        if info is None or info.duration is None:
            report.add("SRD060", "warning", rel,
                       "cannot parse description asset metadata "
                       "(corrupt or unsupported MP4 structure)",
                       "Re-export as MP4 and check it plays.")
            return 0
        width = info.width
        duration = info.duration
    else:
        info = image_info(full)
        if info is None or not info.width:
            report.add("SRD060", "warning", rel,
                       "cannot parse description asset metadata "
                       "(corrupt or unsupported image header)",
                       "Re-export as PNG, JPG, GIF or WEBP and check "
                       "the file opens in an image viewer.")
            return size if ext == ".gif" else 0
        width = info.width
        duration = None
        if ext == ".gif":
            duration = gif_duration(full, size)
            if duration is None:
                report.add("SRD060", "warning", rel,
                           "cannot parse description GIF animation "
                           "(corrupt block structure)",
                           "Re-export the GIF and check it plays.")
        elif ext == ".webp":
            result = webp_animation_duration(full, size)
            if result is None:
                report.add("SRD060", "warning", rel,
                           "cannot parse description WEBP animation "
                           "(corrupt or inconsistent RIFF chunks)",
                           "Re-export the WEBP and check it plays.")
            elif result is not False:
                duration = result
    if width:
        if width < 1170:
            report.add("SRD055", "warning", rel,
                       "description asset is %dpx wide; Steam "
                       "recommends 1170px for the description column"
                       % width,
                       "Export at 1170px wide or larger.")
        elif width > 4096:
            report.add("SRD056", "warning", rel,
                       "description asset is %dpx wide, over "
                       "Steam's 4096px maximum" % width,
                       "Resize to 4096px wide or smaller.")
    if duration is not None and duration > 12:
        report.add("SRD058", "warning", rel,
                   "description animation runs %.1f seconds; Steam "
                   "allows at most 12 seconds" % duration,
                   "Trim the animation to 12 seconds or less.")
    return size if ext == ".gif" else 0


def _asset_tokens(text):
    """Split a name into lowercase word tokens (separators and
    camelCase), dropping trailing digits and plural 's' so keyword
    matching is by whole word: 'domain' must not match 'main'."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", text)
    tokens = []
    for token in re.split(r"[^A-Za-z0-9]+", spaced.lower()):
        token = token.rstrip("0123456789")
        if len(token) > 3 and token.endswith("s"):
            token = token[:-1]
        if token:
            tokens.append(token)
    return tokens


def _classify_tokens(tokens):
    pairs = list(zip(tokens, tokens[1:]))
    if "screenshot" in tokens or ("screen", "shot") in pairs:
        return "screenshot"
    if "libraryheader" in tokens or ("library", "header") in pairs:
        return "library_header"
    if "librarycapsule" in tokens or ("library", "capsule") in pairs:
        return "library_capsule"
    # Optional slots first: their names contain generic words
    # (header, background) that must not fall through to the
    # required capsule slots below.
    if "pagebackground" in tokens or ("page", "background") in pairs \
            or ("store", "background") in pairs \
            or "background" in tokens:
        return "page_background"
    if "bundleheader" in tokens or ("bundle", "header") in pairs:
        return "bundle_header"
    if "shortcuticon" in tokens or ("shortcut", "icon") in pairs:
        return "shortcut_icon"
    if "macicon" in tokens or ("mac", "icon") in pairs \
            or ("macos", "icon") in pairs \
            or ("osx", "icon") in pairs:
        return "mac_icon"
    if "appicon" in tokens or ("app", "icon") in pairs:
        return "app_icon"
    if "eventcover" in tokens or ("event", "cover") in pairs:
        return "event_cover"
    if "eventheader" in tokens or ("event", "header") in pairs:
        return "event_header"
    for keyword in ("hero", "logo", "vertical", "small", "main",
                    "header", "capsule"):
        if keyword in tokens:
            return "library_capsule" if keyword == "capsule" else keyword
    return None


def classify_asset(filename, parent_parts=()):
    """Map an artwork filename to a Steam asset slot, or None.
    Folder names count too (screenshots/1.png, header/image.png);
    the filename itself wins over its folders."""
    stem = os.path.splitext(filename)[0]
    slot = _classify_tokens(_asset_tokens(stem))
    if slot is not None:
        return slot
    for part in reversed(list(parent_parts)):
        slot = _classify_tokens(_asset_tokens(part))
        if slot is not None:
            return slot
    return None


def _file_digest(path):
    if not _is_regular_file(path):
        return None
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()



def _asset_preview_label(slot, profile="default"):
    label = ASSET_PREVIEW_LABELS[slot]
    if profile == "release" \
            and slot in RELEASE_REQUIRED_ASSET_SLOTS:
        label = label.replace(" (optional)", "")
    return label


def _asset_preview_required(slot, profile="default"):
    if slot == "logo":
        return "1280 wide and/or 720 tall, transparent PNG"
    if slot == "screenshot":
        return "at least 1920x1080, 16:9, at least 5"
    release_required = profile == "release" \
        and slot in RELEASE_REQUIRED_ASSET_SLOTS
    if slot == "shortcut_icon":
        if release_required:
            return "256x256 or 512x512 ICO/PNG"
        return "optional; 256x256 or 512x512 ICO/PNG when present"
    if slot == "mac_icon":
        return "optional; 256x256 or 512x512 ICNS when present"
    want_w, want_h = ALL_ASSET_SPECS[slot]
    if slot in OPTIONAL_ASSET_SPECS:
        suffix = ", JPG" if slot == "app_icon" else ""
        if release_required:
            return "%dx%d%s" % (want_w, want_h, suffix)
        return "optional; %dx%d%s when present" % (
            want_w, want_h, suffix)
    return "%dx%d" % (want_w, want_h)


def _asset_preview_status(slot, info, size, ext):
    """Short contact-sheet status mirroring the asset findings."""
    problems = []
    # No confirmed 5 MiB limit for the optional slots, so only
    # the required artwork gets the size problem here.
    if slot not in OPTIONAL_ASSET_SPECS \
            and slot not in ICON_ASSET_SLOTS and size > 5 * MIB:
        problems.append("over 5 MiB")
    ext_format = {".png": "png", ".jpg": "jpeg",
                  ".jpeg": "jpeg"}.get(ext)
    if slot == "app_icon" and info.format != "jpeg":
        problems.append("not JPG")
    elif slot not in OPTIONAL_ASSET_SPECS \
            and slot not in ICON_ASSET_SLOTS \
            and info.format not in ("png", "jpeg"):
        problems.append("format %s" % info.format)
    elif ext_format is not None and ext_format != info.format:
        problems.append("extension mismatch")
    if slot == "screenshot":
        if info.width < 1920 or info.height < 1080:
            problems.append("below 1920x1080")
        elif info.width * 9 != info.height * 16:
            problems.append("not 16:9")
    elif slot == "logo":
        if info.format != "png":
            problems.append("not PNG")
        else:
            if info.width != 1280 and info.height != 720:
                problems.append("wrong size")
            if not info.has_alpha:
                problems.append("no transparency")
    elif slot in ICON_ASSET_SLOTS:
        if (info.width, info.height) not in ICON_ASSET_SIZES:
            problems.append("wrong size")
    elif (info.width, info.height) != ALL_ASSET_SPECS[slot]:
        problems.append("wrong size")
    return "; ".join(problems) if problems else "OK"


def _asset_preview_entry(slot, full, rel, size, info=None,
                         status="OK", embed=True):
    return {
        "slot": slot,
        "path": str(full),
        "rel": rel,
        "size": size,
        "format": info.format if info is not None else None,
        "width": info.width if info is not None else None,
        "height": info.height if info is not None else None,
        "status": status,
        "embed": embed,
    }


@dataclass
class IconInfo:
    format: str            # "ico" / "icns" / "png"
    entries: list          # [(width, height), ...] valid entries
    problems: list         # structural problems in single entries


def _png_entry_size(data):
    """(width, height) from an embedded PNG's IHDR, or None."""
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n" \
            or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack_from(">II", data, 16)
    if width <= 0 or height <= 0:
        return None
    return width, height


def _read_range(fh, offset, length):
    fh.seek(offset)
    return fh.read(length)


def _ico_info(path, size):
    """Parse an ICO container; IconInfo or None if the container
    itself is unreadable. Entry-level damage is reported in
    IconInfo.problems so one bad entry cannot hide a good one."""
    if not _is_regular_file(path) or size < 6:
        return None
    try:
        with open(path, "rb") as fh:
            header = fh.read(6)
            if len(header) < 6:
                return None
            reserved, kind, count = struct.unpack("<HHH", header)
            # kind 1 is ICO; kind 2 is a cursor (.cur), which
            # Steam does not accept as a shortcut icon.
            if reserved != 0 or kind != 1 or count == 0:
                return None
            directory_end = 6 + 16 * count
            if directory_end > size:
                return None
            directory = _read_range(fh, 6, 16 * count)
            if len(directory) < 16 * count:
                return None
            entries = []
            problems = []
            for index in range(count):
                entry = directory[index * 16:(index + 1) * 16]
                # A zero width/height byte means 256: the byte
                # cannot express 256 (or 512) directly.
                want = (entry[0] or 256, entry[1] or 256)
                bytes_in_res, offset = struct.unpack_from(
                    "<II", entry, 8)
                if bytes_in_res == 0 or offset < directory_end \
                        or offset + bytes_in_res > size:
                    problems.append(
                        "entry %d points outside the file"
                        % (index + 1))
                    continue
                head = _read_range(
                    fh, offset, min(bytes_in_res, 40))
                png_size = _png_entry_size(head)
                if png_size is not None:
                    # A 512px PNG entry is recorded as 256 in
                    # the directory (the byte cannot hold 512);
                    # accept that one mismatch, reject others.
                    if png_size != want and not (
                            png_size == (512, 512)
                            and want == (256, 256)):
                        problems.append(
                            "entry %d is %dx%d but its directory "
                            "record says %dx%d"
                            % ((index + 1,) + png_size + want))
                        continue
                    # The embedded PNG must end inside its slot.
                    tail = _read_range(
                        fh, offset + bytes_in_res - 12, 12) \
                        if bytes_in_res >= 12 else b""
                    if tail[4:8] != b"IEND":
                        problems.append(
                            "entry %d PNG is truncated"
                            % (index + 1))
                        continue
                    entries.append(png_size)
                    continue
                if head[:8] == b"\x89PNG\r\n\x1a\n":
                    problems.append(
                        "entry %d PNG header is unreadable"
                        % (index + 1))
                    continue
                # DIB entry: BITMAPINFOHEADER whose height covers
                # the XOR image plus the AND mask, hence /2.
                if len(head) < 40:
                    problems.append(
                        "entry %d is neither PNG nor DIB"
                        % (index + 1))
                    continue
                dib_size, dib_w, dib_h = struct.unpack_from(
                    "<Iii", head, 0)
                if dib_size < 40 or dib_w <= 0 or dib_h <= 0 \
                        or dib_h % 2:
                    problems.append(
                        "entry %d DIB header is unreadable"
                        % (index + 1))
                    continue
                dib = (dib_w, dib_h // 2)
                if dib != want:
                    problems.append(
                        "entry %d is %dx%d but its directory "
                        "record says %dx%d"
                        % ((index + 1,) + dib + want))
                    continue
                entries.append(dib)
    except (OSError, struct.error):
        return None
    return IconInfo("ico", entries, problems)


def _icns_info(path, size):
    """Parse an ICNS container; IconInfo or None if the container
    itself is unreadable (see _ico_info for problems)."""
    if not _is_regular_file(path) or size < 8:
        return None
    try:
        with open(path, "rb") as fh:
            header = fh.read(8)
            if len(header) < 8 or header[:4] != b"icns":
                return None
            (total,) = struct.unpack_from(">I", header, 4)
            if total < 8 or total > size:
                return None
            entries = []
            problems = []
            offset = 8
            while offset + 8 <= total:
                element = _read_range(fh, offset, 8)
                if len(element) < 8:
                    return None
                elem_type = element[:4]
                (length,) = struct.unpack_from(">I", element, 4)
                if length < 8 or offset + length > total:
                    return None
                want = ICNS_ELEMENT_SIZES.get(elem_type)
                if want is not None:
                    payload = _read_range(
                        fh, offset + 8,
                        min(length - 8, 40))
                    png_size = _png_entry_size(payload)
                    if png_size is None:
                        problems.append(
                            "%s element is not a readable PNG"
                            % elem_type.decode("ascii", "replace"))
                    elif png_size != want:
                        problems.append(
                            "%s element is %dx%d, expected %dx%d"
                            % ((elem_type.decode(
                                "ascii", "replace"),)
                               + png_size + want))
                    else:
                        tail = _read_range(
                            fh, offset + length - 12, 12) \
                            if length - 8 >= 12 else b""
                        if tail[4:8] != b"IEND":
                            problems.append(
                                "%s element PNG is truncated"
                                % elem_type.decode(
                                    "ascii", "replace"))
                        else:
                            entries.append(png_size)
                offset += length
            if offset != total:
                return None
    except (OSError, struct.error):
        return None
    return IconInfo("icns", entries, problems)


def _check_icon_asset(report, slot, full, rel, ext, size):
    """Check one shortcut/Mac icon (present-only). Size problems
    reuse SRD026 and format/corruption problems SRD032, matching
    the other artwork slots.

    Returns True only when the file is a readable icon in an
    accepted format, i.e. it counts toward the slot.  A corrupt
    or wrong-format file (garbage PNG/ICO, a .gif, JPEG bytes
    under a .png name) returns False, so under the release
    profile it also leaves the required Shortcut Icon missing
    (SRD025) instead of silently satisfying it with a warning.
    A readable icon of the wrong size still counts: SRD026
    already errors on it, as with the other artwork slots."""
    label = "shortcut icon" if slot == "shortcut_icon" \
        else "Mac icon"
    if slot == "shortcut_icon" and ext == ".png":
        info = image_info(full)
        if info is None:
            report.add("SRD032", "warning", rel,
                       "cannot read shortcut icon PNG (corrupt, "
                       "truncated or unsupported format)",
                       "Re-export the shortcut icon as a 256x256 "
                       "or 512x512 PNG, or as an ICO.")
            report.asset_preview.append(_asset_preview_entry(
                slot, full, rel, size,
                status="corrupt or unreadable", embed=False))
            return False
        if info.format != "png":
            report.add("SRD032", "warning", rel,
                       "shortcut icon format is %s; Steam shortcut "
                       "icons must be ICO or PNG" % info.format,
                       "Re-export the shortcut icon as ICO or PNG.")
            status = "format %s" % info.format
        elif (info.width, info.height) not in ICON_ASSET_SIZES:
            report.add("SRD026", "error", rel,
                       "shortcut icon is %dx%d, must be 256x256 "
                       "or 512x512" % (info.width, info.height),
                       "Resize the shortcut icon to 256x256 or "
                       "512x512.")
            status = "wrong size"
        else:
            status = "OK"
        report.asset_preview.append(_asset_preview_entry(
            slot, full, rel, size, info=info, status=status,
            embed=info.format == "png"))
        return info.format == "png" and info.width > 0 \
            and info.height > 0
    want_ext = ".ico" if slot == "shortcut_icon" else ".icns"
    if ext != want_ext:
        report.add("SRD032", "warning", rel,
                   "%s format %s is not checked; Steam %ss must "
                   "be %s%s" % (label, ext or "(no extension)",
                                label, want_ext[1:].upper(),
                                " or PNG"
                                if slot == "shortcut_icon" else ""),
                   "Re-export the %s as %s%s."
                   % (label, want_ext[1:].upper(),
                      " or PNG" if slot == "shortcut_icon"
                      else ""))
        report.asset_preview.append(_asset_preview_entry(
            slot, full, rel, size,
            status="unsupported format %s" % ext, embed=False))
        return False
    icon = _ico_info(full, size) if slot == "shortcut_icon" \
        else _icns_info(full, size)
    if icon is None:
        report.add("SRD032", "warning", rel,
                   "cannot read %s %s (corrupt or not a real %s "
                   "file)" % (label, want_ext[1:].upper(),
                              want_ext[1:].upper()),
                   "Re-export the %s and check the file opens "
                   "in an icon viewer." % label)
        report.asset_preview.append(_asset_preview_entry(
            slot, full, rel, size,
            status="corrupt or unreadable", embed=False))
        return False
    for problem in icon.problems:
        report.add("SRD032", "warning", rel,
                   "%s %s" % (label, problem),
                   "Re-export the %s; every entry should be a "
                   "complete image matching its record." % label)
    largest = max(icon.entries, key=lambda wh: wh[0] * wh[1]) \
        if icon.entries else None
    if not any(entry in ICON_ASSET_SIZES
               for entry in icon.entries):
        have = ", ".join("%dx%d" % entry
                         for entry in icon.entries) \
            or "no readable entries"
        report.add("SRD026", "error", rel,
                   "%s has no 256x256 or 512x512 entry (found: "
                   "%s)" % (label, have),
                   "Add a 256x256 or 512x512 entry to the %s; "
                   "smaller entries may stay alongside it."
                   % label)
        status = "wrong size"
    elif icon.problems:
        status = "damaged entries"
    else:
        status = "OK"
    preview_info = ImageInfo(
        icon.format,
        largest[0] if largest else 0,
        largest[1] if largest else 0)
    report.asset_preview.append(_asset_preview_entry(
        slot, full, rel, size, info=preview_info, status=status,
        embed=False))
    # A container whose every entry is damaged holds no usable
    # icon, so it does not count toward the slot either.
    return bool(icon.entries)


def _achievement_icon_name(filename, parent_parts):
    """(api_name, state) for an achievement icon, or None.

    state is "achieved", "unachieved", or None for an image in
    an achievements folder whose name carries neither suffix.
    """
    ext = os.path.splitext(filename.lower())[1]
    if ext not in ACHIEVEMENT_ICON_EXTS:
        return None
    stem = os.path.splitext(filename)[0]
    match = ACHIEVEMENT_NAME_RE.match(stem)
    if match and match.group(1).strip("_- "):
        return match.group(1).strip("_- "), match.group(2).lower()
    if any("achievement" in _asset_tokens(part)
           for part in parent_parts):
        return stem, None
    return None


def _check_achievement_icon(report, records, api_name, state,
                            full, rel, ext, size):
    """Record one achievement icon and check its own spec.

    Pair, count and duplicate checks need the whole set and run
    in _finish_achievement_icons after the walk.
    """
    records.append({
        "api": api_name,
        "state": state,
        "rel": rel,
        "digest": _file_digest(full),
    })
    label = "achievement %s icon" % api_name
    if ext not in (".png", ".jpg", ".jpeg"):
        report.add("SRD075", "warning", rel,
                   "%s format %s is not checked; Steam achievement "
                   "icons must be PNG or JPG"
                   % (label, ext or "(no extension)"),
                   "Re-export the achievement icon as PNG or JPG.")
        return
    info = image_info(full)
    if info is None or info.width <= 0 or info.height <= 0:
        report.add("SRD032", "warning", rel,
                   "cannot read %s (corrupt, truncated or "
                   "unsupported format)" % label,
                   "Re-export as PNG or JPG and check the file "
                   "opens in an image viewer.")
        return
    ext_format = "png" if ext == ".png" else "jpeg"
    if info.format not in ("png", "jpeg") \
            or info.format != ext_format:
        report.add("SRD075", "warning", rel,
                   "%s contents are %s under a %s name; Steam "
                   "achievement icons must be PNG or JPG"
                   % (label, info.format, ext),
                   "Rename or re-export so the extension matches "
                   "the actual PNG/JPG format.")
    if info.width != info.height or min(info.width,
                                        info.height) < 64:
        report.add("SRD075", "warning", rel,
                   "%s is %dx%d; achievement icons must be "
                   "square and at least 64x64"
                   % (label, info.width, info.height),
                   "Export a square icon, ideally 256x256.")
    elif info.width < 256:
        report.add("SRD075", "info", rel,
                   "%s is %dx%d; 256x256 is recommended"
                   % (label, info.width, info.height),
                   "Export at 256x256 so Steam does not have to "
                   "upscale the icon.")
    elif info.width > 256:
        report.add("SRD075", "info", rel,
                   "%s is %dx%d; Steam displays achievement icons "
                   "at 256x256 or smaller"
                   % (label, info.width, info.height),
                   "256x256 is enough; larger files only add "
                   "upload size.")


def _finish_achievement_icons(report, records):
    """Pair, count and duplicate checks over the whole set."""
    if not records:
        return
    by_api = {}
    for record in records:
        group = by_api.setdefault(record["api"].casefold(), {
            "api": record["api"], "achieved": [],
            "unachieved": [], "unknown": []})
        group[record["state"] or "unknown"].append(record)
    for group in by_api.values():
        api_name = group["api"]
        for record in group["unknown"]:
            report.add("SRD072", "warning", record["rel"],
                       "achievement icon name does not say whether "
                       "it is the achieved or unachieved image",
                       "Name icons <API_NAME>_ACHIEVED.png and "
                       "<API_NAME>_UNACHIEVED.png so pairs can be "
                       "checked.")
        for state in ("achieved", "unachieved"):
            copies = group[state]
            if len(copies) > 1:
                report.add("SRD072", "warning", copies[0]["rel"],
                           "achievement %s has %d %s icons: %s"
                           % (api_name, len(copies), state,
                              ", ".join(c["rel"] for c in copies)),
                           "Keep one %s icon per achievement."
                           % state)
        if group["achieved"] and not group["unachieved"]:
            report.add("SRD072", "info",
                       group["achieved"][0]["rel"],
                       "achievement %s has no unachieved icon; "
                       "Steam can generate a greyed version from "
                       "the achieved icon" % api_name,
                       "Add %s_UNACHIEVED.png only if the greyed "
                       "version needs custom artwork." % api_name)
        elif group["unachieved"] and not group["achieved"]:
            report.add("SRD072", "warning",
                       group["unachieved"][0]["rel"],
                       "achievement %s has an unachieved icon but "
                       "no achieved icon" % api_name,
                       "Add %s_ACHIEVED.png; the achieved icon is "
                       "the one Steam requires." % api_name)
    count = len(by_api)
    if count > 5000:
        report.add("SRD073", "error", "",
                   "%d achievements; Steam allows at most 5,000"
                   % count,
                   "Remove achievements until at most 5,000 "
                   "remain.")
    elif count > 100:
        report.add("SRD073", "warning", "",
                   "%d achievements; apps that are not yet "
                   "verified are limited to 100" % count,
                   "Confirm the app is verified in Steamworks, "
                   "or trim the list to 100 achievements.")
    else:
        report.add("SRD073", "info", "",
                   "%d achievement icon set(s) checked" % count,
                   "Folder contents cannot be compared with the "
                   "achievements registered in Steamworks.")
    by_digest = {}
    for record in records:
        if record["digest"] is not None:
            by_digest.setdefault(record["digest"],
                                 []).append(record)
    for copies in by_digest.values():
        slots = {(c["api"].casefold(), c["state"])
                 for c in copies}
        if len(copies) > 1 and len(slots) > 1:
            report.add("SRD074", "warning", copies[0]["rel"],
                       "identical achievement icon used for %s: %s"
                       % (", ".join(sorted(
                           "%s %s" % (c["api"],
                                      c["state"] or "unnamed")
                           for c in copies)),
                          ", ".join(c["rel"] for c in copies)),
                       "Give each achievement its own icon; an "
                       "unachieved icon identical to the achieved "
                       "one also defeats the locked look.")


def scan_assets(assets_dir, report, profile="default"):
    if profile not in ASSETS_PROFILES:
        raise ValueError("unknown assets profile: %r" % (profile,))
    report.asset_profile = profile
    root = Path(assets_dir)
    found = {slot: [] for slot in
             list(ALL_ASSET_SPECS) + ["logo", "screenshot"]
             + list(ICON_ASSET_SLOTS)}
    trailers = []
    screenshot_hashes = {}
    screenshot_bytes = 0
    description_gif_bytes = 0
    description_found = False
    achievement_icons = []
    report.asset_preview = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs = []
        for dirname in sorted(dirnames):
            full_dir = Path(dirpath) / dirname
            if os.path.islink(full_dir):
                if classify_asset(dirname) is not None \
                        or "achievement" in _asset_tokens(dirname):
                    report.add(
                        "SRD031", "info",
                        full_dir.relative_to(root).as_posix(),
                        "symbolic link folder is not followed, so "
                        "artwork inside it is not checked",
                        "Copy the artwork into the assets folder "
                        "instead of linking to it.")
                continue
            try:
                dir_mode = os.lstat(full_dir).st_mode
            except OSError as exc:
                report.add("SRD040", "warning",
                           full_dir.relative_to(root).as_posix(),
                           "cannot stat asset directory: %s" % exc)
                continue
            if not stat.S_ISDIR(dir_mode):
                report.add("SRD043", "warning",
                           full_dir.relative_to(root).as_posix(),
                           "special file (FIFO, socket or device); "
                           "skipped without opening it",
                           "Remove special files from the artwork "
                           "folder.")
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            rel = full.relative_to(root).as_posix()
            if os.path.islink(full):
                ext = os.path.splitext(filename.lower())[1]
                if ext in IMAGE_EXTS or ext in ICON_EXTS \
                        or classify_asset(
                            filename,
                            Path(rel).parts[:-1]) is not None:
                    report.add(
                        "SRD031", "info", rel,
                        "symbolic link is not followed, so this "
                        "artwork is not checked and does not count "
                        "toward the required assets",
                        "Copy the artwork into the assets folder "
                        "instead of linking to it.")
                    slot = classify_asset(
                        filename, Path(rel).parts[:-1])
                    if slot is None and ext == ".ico":
                        slot = "shortcut_icon"
                    elif slot is None and ext == ".icns":
                        slot = "mac_icon"
                    if slot is not None:
                        report.asset_preview.append(
                            _asset_preview_entry(
                                slot, full, rel, 0,
                                status="symbolic link, not checked",
                                embed=False))
                continue
            try:
                file_stat = os.lstat(full)
            except OSError as exc:
                report.add("SRD040", "warning", rel,
                           "cannot stat asset: %s" % exc)
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                report.add("SRD043", "warning", rel,
                           "special file (FIFO, socket or device); "
                           "skipped without opening it",
                           "Remove special files from the artwork "
                           "folder.")
                continue
            ext = os.path.splitext(filename.lower())[1]
            stem = os.path.splitext(
                filename.lower().replace("-", "_").replace(" ", "_"))[0]
            # Store-description assets are named after their slot
            # (description_feature.png) or kept in a description/
            # subfolder. They are optional: when none are present
            # the checks below simply never run.
            parent_parts = [
                part.lower().replace("-", "_").replace(" ", "_")
                for part in Path(rel).parts[:-1]]
            achievement = _achievement_icon_name(filename,
                                                 parent_parts)
            if achievement is not None:
                _check_achievement_icon(
                    report, achievement_icons, achievement[0],
                    achievement[1], full, rel, ext,
                    file_stat.st_size)
                continue
            if "description" in stem or "description" in parent_parts:
                description_found = True
                description_gif_bytes += _check_description_asset(
                    report, full, rel, ext, file_stat.st_size)
                continue
            # Shortcut/Mac icons: an .ico/.icns extension names
            # the slot by itself (game.ico, game.icns); PNG and
            # wrong-format icons are recognised by name instead.
            # Absent icons are reported only for the shortcut
            # slot under the release profile (below).
            icon_slot = classify_asset(filename, parent_parts)
            if icon_slot not in ICON_ASSET_SLOTS:
                icon_slot = {".ico": "shortcut_icon",
                             ".icns": "mac_icon"}.get(ext)
            if icon_slot is not None:
                # Only a readable icon in an accepted format
                # counts toward the slot; a corrupt or
                # wrong-format shortcut icon leaves the release
                # profile's required slot missing (SRD025).
                if _check_icon_asset(
                        report, icon_slot, full, rel, ext,
                        file_stat.st_size):
                    found[icon_slot].append(rel)
                continue
            # Images named after the trailer (trailer_thumbnail.jpg)
            # and documents about it (trailer_notes.txt) are not
            # trailer containers. The name must contain "trailer"
            # as a whole word: notatrailer.txt does not count.
            if ext in TRAILER_EXTS or (
                    "trailer" in _asset_tokens(
                        os.path.splitext(filename)[0])
                    and ext not in IMAGE_EXTS
                    and ext not in DOCUMENT_EXTS):
                trailers.append(rel)
                _check_trailer(report, full, rel, ext,
                               file_stat.st_size)
                continue
            if ext not in IMAGE_EXTS:
                if ext in (".tiff", ".tif", ".avif", ".heic", ".heif",
                           ".svg", ".psd"):
                    report.add(
                        "SRD031", "info", rel,
                        "artwork format %s is not checked and does "
                        "not count toward the required assets; "
                        "Steam artwork must be PNG or JPG"
                        % (ext or "(no extension)"),
                        "Re-export as PNG or JPG.")
                    slot = classify_asset(filename, parent_parts)
                    if slot is not None:
                        report.asset_preview.append(
                            _asset_preview_entry(
                                slot, full, rel, file_stat.st_size,
                                status="unsupported format %s" % ext,
                                embed=False))
                continue
            slot = classify_asset(filename, parent_parts)
            size = file_stat.st_size
            if slot is None:
                report.add("SRD031", "info", rel,
                           "image does not match a known Steam asset slot",
                           "Name artwork after its slot (header, small, "
                           "main, vertical, library_capsule, "
                           "library_header, hero, logo, screenshot, "
                           "page_background, bundle_header, app_icon, "
                           "event_cover, event_header, shortcut_icon, "
                           "mac_icon) so "
                           "it can be checked.")
                continue
            if slot not in OPTIONAL_ASSET_SPECS and size > 5 * MIB:
                report.add("SRD030", "warning", rel,
                           "asset is %.1f MiB, over Steam's 5 MiB "
                           "artwork limit" % (size / MIB),
                           "Re-export with stronger compression.")
            info = image_info(full)
            if info is None or info.width <= 0 or info.height <= 0:
                # A corrupt/truncated asset does not satisfy the
                # required slot or the screenshot count.
                report.add("SRD032", "warning", rel,
                           "cannot read image (corrupt, truncated "
                           "or unsupported format)"
                           + ("; it does not count toward the "
                              "required assets"
                              if slot not in OPTIONAL_ASSET_SPECS
                              or (profile == "release"
                                  and slot in
                                  RELEASE_REQUIRED_ASSET_SLOTS)
                              else ""),
                           "Re-export as PNG or JPEG and check the file "
                           "opens in an image viewer.")
                report.asset_preview.append(_asset_preview_entry(
                    slot, full, rel, size,
                    status="corrupt or unreadable", embed=False))
                continue
            found[slot].append(rel)
            preview_entry = _asset_preview_entry(
                slot, full, rel, size, info=info,
                status=_asset_preview_status(slot, info, size, ext))
            report.asset_preview.append(preview_entry)
            ext_format = {".png": "png", ".jpg": "jpeg",
                          ".jpeg": "jpeg"}.get(ext)
            if slot == "app_icon" and info.format != "jpeg":
                report.add("SRD032", "warning", rel,
                           "app icon format is %s; Steam app icons "
                           "must be JPG" % info.format,
                           "Re-export the app icon as JPG.")
            elif slot not in OPTIONAL_ASSET_SPECS \
                    and info.format not in ("png", "jpeg"):
                if slot != "logo":  # logo already errors as SRD027
                    report.add("SRD032", "warning", rel,
                               "artwork format is %s; Steam capsules "
                               "and screenshots must be PNG or JPG"
                               % info.format,
                               "Re-export as PNG or JPG.")
            elif ext_format is not None and ext_format != info.format:
                report.add("SRD032", "warning", rel,
                           "file extension %s does not match its "
                           "%s contents" % (ext, info.format),
                           "Rename or re-export so the extension "
                           "matches the actual format.")
            if slot == "screenshot":
                screenshot_bytes += size
                digest = _file_digest(full)
                if digest is not None:
                    first = screenshot_hashes.get(digest)
                    if first is not None:
                        report.add("SRD053", "warning", rel,
                                   "screenshot is identical to %s; "
                                   "Steam review rejects duplicate "
                                   "screenshots" % first,
                                   "Replace it with a different "
                                   "gameplay screenshot.")
                        if preview_entry["status"] == "OK":
                            preview_entry["status"] = "duplicate"
                        else:
                            preview_entry["status"] += "; duplicate"
                    else:
                        screenshot_hashes[digest] = rel
            _check_asset_size(report, slot, rel, info)

    _finish_achievement_icons(report, achievement_icons)
    for slot, (want_w, want_h) in ASSET_SPECS.items():
        if not found[slot]:
            report.add("SRD025", "error", "",
                       "missing required %s artwork (%dx%d)"
                       % (slot.replace("_", " "), want_w, want_h),
                       "Add a %s image at exactly %dx%d."
                       % (slot.replace("_", " "), want_w, want_h))
    if not found["logo"]:
        report.add("SRD025", "error", "",
                   "missing required library logo "
                   "(transparent PNG, 1280 wide and/or 720 tall)",
                   "Add a logo image; it is layered over the hero "
                   "graphic in the library.")
    if len(found["screenshot"]) < 5:
        report.add("SRD028", "error", "",
                   "only %d screenshot(s); Steam requires at least 5"
                   % len(found["screenshot"]),
                   "Add gameplay screenshots at 1920x1080 or larger.")
    if profile == "release":
        for slot in RELEASE_REQUIRED_ASSET_SLOTS:
            if found[slot]:
                continue
            if slot == "shortcut_icon":
                report.add(
                    "SRD025", "error", "",
                    "missing required shortcut icon artwork "
                    "(256x256 or 512x512 ICO/PNG)",
                    "Add a shortcut icon at 256x256 or 512x512 "
                    "as ICO or PNG.")
            else:
                want_w, want_h = ALL_ASSET_SPECS[slot]
                suffix = ", JPG" if slot == "app_icon" else ""
                report.add(
                    "SRD025", "error", "",
                    "missing required %s artwork (%dx%d%s)"
                    % (slot.replace("_", " "), want_w, want_h,
                       suffix),
                    "Add a %s image at exactly %dx%d%s."
                    % (slot.replace("_", " "), want_w, want_h,
                       suffix))
    if not trailers:
        report.add("SRD044", "info", "",
                   "no trailer found in the artwork folder; Steam "
                   "requires at least one gameplay trailer",
                   "Add a trailer (.mp4, H.264/AAC, up to "
                   "1920x1080) to the artwork folder to have it "
                   "checked.")
    if description_found:
        combined = screenshot_bytes + description_gif_bytes
        if combined >= 15 * MIB:
            report.add("SRD059", "warning", "",
                       "screenshots plus description GIFs total "
                       "%.1f MiB; Steam recommends staying under "
                       "15 MB" % (combined / MIB),
                       "Compress screenshots and description GIFs "
                       "so they total under 15 MB.")


def _check_asset_size(report, slot, rel, info):
    if slot == "screenshot":
        if info.width < 1920 or info.height < 1080:
            report.add("SRD029", "warning", rel,
                       "screenshot is %dx%d, below the 1920x1080 minimum"
                       % (info.width, info.height),
                       "Capture screenshots at 1920x1080 or larger.")
        elif info.width * 9 != info.height * 16:
            report.add("SRD029", "warning", rel,
                       "screenshot is %dx%d, not 16:9"
                       % (info.width, info.height),
                       "Steam screenshots must use a 16:9 aspect ratio.")
        return
    if slot == "logo":
        if info.format != "png":
            report.add("SRD027", "error", rel,
                       "library logo must be a PNG, not %s" % info.format,
                       "Export the logo as a transparent PNG.")
            return
        if info.width != 1280 and info.height != 720:
            report.add("SRD026", "error", rel,
                       "library logo is %dx%d; it must be 1280px wide "
                       "and/or 720px tall" % (info.width, info.height),
                       "Resize the logo canvas to 1280 wide or 720 tall.")
        if not info.has_alpha:
            report.add("SRD027", "error", rel,
                       "library logo has no transparency",
                       "Export with an alpha channel; the logo is "
                       "layered over the hero graphic.")
        return
    want_w, want_h = ALL_ASSET_SPECS[slot]
    if (info.width, info.height) != (want_w, want_h):
        hint = "Resize to exactly %dx%d." % (want_w, want_h)
        if OLD_ASSET_SIZES.get(slot) == (info.width, info.height):
            hint = ("That is the pre-August-2024 size, which Steam no "
                    "longer accepts. Re-export at %dx%d."
                    % (want_w, want_h))
        report.add("SRD026", "error", rel,
                   "%s artwork is %dx%d, must be %dx%d" % (
                       slot.replace("_", " "), info.width, info.height,
                       want_w, want_h),
                   hint)


# ---------------------------------------------------------------------------
# Generative-AI disclosure draft check
# ---------------------------------------------------------------------------

def check_ai_disclosure(path, required, report):
    if path is None:
        if required:
            report.add("SRD037", "error", "",
                       "AI disclosure is required but no draft was given",
                       "Pass --ai-disclosure with your Content Survey "
                       "answers (pre-generated / live-generated / none).")
        else:
            report.add("SRD038", "info", "",
                       "AI disclosure not checked",
                       "Pass --ai-disclosure to verify the draft for "
                       "Steam's Content Survey generative-AI section.")
        return
    disclosure = Path(path)
    if not _is_regular_file(disclosure):
        report.add("SRD033", "error", str(path),
                   "AI disclosure file does not exist or is not a "
                   "regular file",
                   "Create the draft, or fix the --ai-disclosure path.")
        return
    try:
        raw = disclosure.read_bytes()
    except OSError as exc:
        report.add("SRD033", "error", str(path),
                   "cannot read AI disclosure file: %s" % exc)
        return
    text = _decode_disclosure(raw)
    if not text.strip(" \t\r\n\ufeff"):
        report.add("SRD034", "error", str(path),
                   "AI disclosure file is empty",
                   "Describe pre-generated / live-generated AI content, "
                   "or state that none was used.")
        return
    # HTML comments are draft notes, not survey answers.
    body = _drop_html_comments(text)
    if re.search(r"(?i)\b(todos?|tbd|placeholder|lorem ipsum|x{3,})\b"
                 r"|<insert[^>]{0,500}>|_{4,}|미정", body):
        report.add("SRD035", "error", str(path),
                   "AI disclosure still contains TODO/TBD placeholders",
                   "Finish the draft before submitting the Content "
                   "Survey; Valve compares it with the build.")
    _check_disclosure_declaration(body, path, report)


def _decode_disclosure(raw):
    """Decode a disclosure draft as UTF-8 or UTF-16 (BOM or heuristic)."""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="ignore")
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    sample = raw[:4096]
    pairs = len(sample) // 2
    if pairs >= 8:
        odd_zero = sum(1 for i in range(1, len(sample), 2)
                       if sample[i] == 0)
        even_zero = sum(1 for i in range(0, len(sample), 2)
                        if sample[i] == 0)
        if odd_zero > pairs * 0.3 and even_zero < pairs * 0.05:
            return raw.decode("utf-16-le", errors="ignore")
        if even_zero > pairs * 0.3 and odd_zero < pairs * 0.05:
            return raw.decode("utf-16-be", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


# Category mentions, English and Korean.  En/em dashes are normalized to
# "-" before matching, so "Pre–generated" and "Pregenerated" both count.
_DISCLOSURE_CATEGORIES = (
    ("pre", re.compile(r"pre[-\s]?generated|사전\s*생성")),
    ("live", re.compile(r"live[-\s]?generated|실시간\s*생성|런타임\s*생성")),
)

# A "none" answer only counts with AI context: a bare "no"/"none"/
# "not used" anywhere in the draft is not a declaration.
_DISCLOSURE_NONE = re.compile(
    r"\bno\s+(?:generative\s+)?ai\b"
    r"|\bno\s+ai[-\s]?generated\b"
    r"|\bwithout\s+(?:generative\s+)?ai\b"
    r"|\b(?:generative\s+)?ai\b[^.\n]{0,40}?\b(?:not used|was not used|"
    r"were not used|is not used|not involved|never used)\b"
    r"|\bai\b[^.:\n]{0,20}?[:\-]\s*(?:none|no)\b"
    r"|생성형\s*ai[^.\n]{0,30}?(?:사용하지\s*않|사용\s*안|미사용|없)"
    r"|ai를?\s*(?:사용하지\s*않|미사용)")

_DISCLOSURE_GUARDRAILS = re.compile(
    r"guardrail|filter|moderat|block|prevent|restrict|illegal|"
    r"prohibit|review|검열|필터|차단|방지|불법|제한|검토")

# Efficiency tools (coding assistants and the like) are outside the
# survey's focus: only AI content shipped with the game and consumed
# by players is.  A draft that says AI was used only that way is a
# valid "none" answer.
_DISCLOSURE_EFFICIENCY_ONLY = re.compile(
    r"\bonly\b[^.\n]{0,60}?\b(?:coding|code|programming|development|"
    r"developer|efficiency|productivity)\b[^.\n]{0,40}?\b(?:assistant|"
    r"tool|tools|copilot)\b"
    r"|\b(?:coding|code)\s+assistant\b[^.\n]{0,60}?\bonly\b"
    r"|\befficiency\s+tools?\s+only\b"
    r"|코딩\s*(?:보조|어시스턴트)[^.\n]{0,30}?(?:만|전용)"
    r"|개발\s*(?:효율|보조)\s*도구[^.\n]{0,20}?(?:만|전용)")

# Content kinds Valve names for the survey (artwork, sound, narrative,
# localization, ...).  An affirmed category should say which kind.
_DISCLOSURE_CONTENT_KINDS = re.compile(
    r"artwork|art|texture|image|sprite|icon|model|animation|"
    r"sound|audio|music|voice|dialogue|narrative|story|text|"
    r"locali[sz]ation|translation|level|map|character|background|"
    r"아트|텍스처|이미지|스프라이트|아이콘|모델|애니메이션|"
    r"사운드|오디오|음악|음성|대사|내러티브|스토리|텍스트|"
    r"현지화|번역|레벨|맵|캐릭터|배경")

_DISCLOSURE_EXTERNAL_SERVICE = re.compile(
    r"external\s+(?:service|api|server|provider)|third[-\s]?party\s+"
    r"(?:service|api|server|provider)|cloud\s+(?:service|api)|"
    r"api\s+(?:call|cost|fee|charge)|per[-\s]?(?:call|request|token)\s+"
    r"(?:cost|fee|charge)|ongoing\s+(?:cost|fee|charge)|"
    r"외부\s*(?:서비스|api|서버)|클라우드\s*(?:서비스|api)|"
    r"지속\s*비용|호출\s*비용")
_DISCLOSURE_STEAM_PAYMENT = re.compile(
    r"steam[^.\n]{0,40}?(?:payment|billing|charge|checkout)|"
    r"charged?\s+(?:through|via)\s+steam|included\s+in\s+the\s+"
    r"(?:price|purchase)|microtransaction|subscription|\bdlc\b|"
    r"스팀\s*(?:결제|과금)|가격에\s*포함|마이크로트랜잭션|구독|"
    r"유료\s*dlc")
_DISCLOSURE_ADULT_LIVE = re.compile(
    r"adult[-\s]?only\s+sexual|sexual\s+content[^.\n]{0,40}?"
    r"adult[-\s]?only|성인\s*전용[^.\n]{0,20}?성적|"
    r"성적\s*콘텐츠[^.\n]{0,20}?성인\s*전용")


def _check_disclosure_declaration(body, path, report):
    low = body.lower().replace("–", "-").replace("—", "-")
    affirmed = set()
    answered = set()  # category explicitly answered, even with "none"
    for name, pattern in _DISCLOSURE_CATEGORIES:
        for match in pattern.finditer(low):
            before = low[max(0, match.start() - 16):match.start()]
            after = low[match.end():match.end() + 24]
            negated_before = re.search(
                r"\b(?:not|no|never)\s+(?:\w+\s+)?$", before)
            negated_after = re.match(
                r"\s*[:\-]?\s*(?:none|no|not used|없음|미사용)\b", after)
            if negated_after:
                answered.add(name)
            elif negated_before:
                pass  # "not pre-generated" alone declares nothing
            else:
                affirmed.add(name)
                answered.add(name)
    none_declared = bool(_DISCLOSURE_NONE.search(low))
    if not affirmed and _DISCLOSURE_EFFICIENCY_ONLY.search(low):
        none_declared = True
    if not answered and not none_declared:
        report.add("SRD036", "warning", str(path),
                   "AI disclosure does not state pre-generated, "
                   "live-generated, or none",
                   "Steam's Content Survey asks which of these applies; "
                   "say so explicitly in the draft.")
        return
    if affirmed and none_declared:
        report.add("SRD036", "warning", str(path),
                   "AI disclosure contradicts itself: it declares "
                   "AI-generated content and also that no AI was used",
                   "Pick the category that applies and remove the "
                   "conflicting statement.")
    if affirmed:
        # A bare category label is not a description Valve can compare
        # with the build; require some descriptive words beyond labels.
        words = [w for w in re.findall(r"[0-9a-z가-힣]+", low)
                 if w not in ("pre", "live", "generated", "pregenerated",
                              "livegenerated", "ai", "none", "no",
                              "사전", "실시간", "런타임", "생성")]
        if len(words) < 4:
            report.add("SRD036", "warning", str(path),
                       "AI disclosure declaration is too brief to "
                       "describe the AI-generated content",
                       "Say what was generated, with what, and how it "
                       "was edited or checked.")
    if affirmed and not _DISCLOSURE_CONTENT_KINDS.search(low):
        report.add("SRD036", "warning", str(path),
                   "AI disclosure does not name the kind of "
                   "AI-generated content (artwork, sound, narrative, "
                   "localization, ...)",
                   "Valve asks what players will consume; name the "
                   "content kind for each affirmed category.")
    if "live" in affirmed and not _DISCLOSURE_GUARDRAILS.search(low):
        report.add("SRD036", "warning", str(path),
                   "AI disclosure declares live-generated content but "
                   "describes no guardrails against illegal generation",
                   "Steam's Content Survey requires the guardrails to "
                   "be described for live-generated content.")
    if "live" in affirmed and _DISCLOSURE_EXTERNAL_SERVICE.search(low) \
            and not _DISCLOSURE_STEAM_PAYMENT.search(low):
        report.add("SRD036", "warning", str(path),
                   "AI disclosure uses an external service for "
                   "live-generated content but does not say how its "
                   "ongoing cost is charged",
                   "Valve requires access to be managed and charged "
                   "through Steam payment methods (price, "
                   "microtransactions, subscription, or DLC).")
    if "live" in affirmed and _DISCLOSURE_ADULT_LIVE.search(low):
        report.add("SRD036", "warning", str(path),
                   "AI disclosure declares live-generated adult-only "
                   "sexual content, which Steam does not currently "
                   "allow to ship",
                   "Remove the live-generated adult-only sexual "
                   "content or confirm current Steam policy before "
                   "submitting.")


# ---------------------------------------------------------------------------
# Store-page copy draft check
# ---------------------------------------------------------------------------
#
# The draft is a plain-text / Markdown file with labelled sections, e.g.
#
#     Name: Parcel Pickup Simulator
#     Short description: Collect parcels and grow your route.
#     About: ...
#     Tags: Simulation, Management, Indie, Casual, Relaxing
#     Support: support@example.com
#
# Headings ("## Tags") and Korean labels ("태그:") work too.  Unlabelled
# text before the first label is treated as the About text, so a bare
# description file still gets the price / date / link checks.  Steam
# review rejects store copy that states a price, a release date or
# links/contacts in the description (price and date live in their own
# fields, support contact in the support field), so those are warnings:
# the patterns are heuristics and an in-game price or story date can
# match, in which case the finding can be baselined.

_STORE_COPY_LABELS = {
    "name": "name", "game name": "name", "title": "name",
    "게임 이름": "name", "이름": "name", "제목": "name",
    "short description": "short", "short": "short",
    "capsule description": "short",
    "짧은 설명": "short", "짧은 소개": "short",
    "about": "about", "about this game": "about",
    "description": "about", "long description": "about",
    "게임 소개": "about", "설명": "about", "상세 설명": "about",
    "tags": "tags", "tag": "tags", "태그": "tags",
    "support": "support", "support contact": "support",
    "customer support": "support", "contact": "support",
    "지원": "support", "고객 지원": "support", "문의": "support",
    "eula": "eula", "end user license agreement": "eula",
    "최종 사용자 사용권 계약": "eula", "사용권 계약": "eula",
    "third-party account": "third_party",
    "third party account": "third_party",
    "third-party accounts": "third_party",
    "제3자 계정": "third_party", "타사 계정": "third_party",
    "drm": "drm", "digital rights management": "drm",
    "anti-cheat": "anti_cheat", "anti cheat": "anti_cheat",
    "anticheat": "anti_cheat", "안티치트": "anti_cheat",
    "legal lines": "legal", "legal": "legal",
    "법적 고지": "legal", "법률 고지": "legal",
    "platforms": "platforms", "platform": "platforms",
    "supported platforms": "platforms",
    "플랫폼": "platforms", "지원 플랫폼": "platforms",
    "languages": "languages", "language": "languages",
    "supported languages": "languages",
    "언어": "languages", "지원 언어": "languages",
    "system requirements": "sysreq",
    "system requirement": "sysreq",
    "minimum system requirements": "sysreq",
    "시스템 요구 사항": "sysreq", "시스템 요구사항": "sysreq",
    "최소 사양": "sysreq", "권장 사양": "sysreq",
}

_STORE_COPY_PRICE = re.compile(
    r"[$€£¥₩]\s?\d[\d,]*(?:\.\d+)?"
    r"|\b\d[\d,]{0,30}(?:\.\d+)?\s*(?:USD|EUR|GBP|JPY|KRW|dollars?|euros?)\b"
    r"|\d[\d,]{0,30}\s*(?:원|달러|유로|엔)(?![가-힣])"
    r"|\b\d+(?:\.\d+)?\s*%\s*(?:off|discount)\b"
    r"|\d{1,30}(?:\.\d{1,30})?\s*%\s*할인|할인율|세일\s*가격"
    r"|\bprice\s*[:\-]?\s*[$€£¥₩]?\s?\d",
    re.IGNORECASE)

_STORE_COPY_DATE = re.compile(
    r"\b\d{4}[-/.]\d{1,2}[-/.]\d{1,2}\b"
    r"|\d{4}\s*년\s*\d{1,2}\s*월(?:\s*\d{1,2}\s*일)?"
    r"|\b(?:January|February|March|April|May|June|July|August|"
    r"September|October|November|December)\s+\d{1,2}(?:st|nd|rd|th)?"
    r"(?:,?\s+\d{4})?\b"
    r"|\b\d{1,2}(?:st|nd|rd|th)?\s+(?:January|February|March|April|"
    r"May|June|July|August|September|October|November|December)"
    r"(?:,?\s+\d{4})?\b"
    r"|\bQ[1-4]\s+\d{4}\b|\b\d{4}\s*Q[1-4]\b"
    r"|\b(?:coming soon|now available|available now|"
    r"pre[-\s]?purchase(?:\s+now)?|release date|launch(?:ing)?\s+on)\b"
    r"|출시\s*예정|출시일|발매일|발매\s*예정|사전\s*구매|곧\s*출시",
    re.IGNORECASE)

_STORE_COPY_LINK = re.compile(
    r"https?://\S+|www\.\S+"
    r"|[\w.+-]{1,64}@[\w-]+\.[\w.-]+"
    r"|discord(?:\.gg|app\.com/invite|\.com/invite)/\S+"
    r"|\b[\w-]{1,63}\.(?:com|net|org|io|gg|kr|co\.kr)\b",
    re.IGNORECASE)

_STORE_COPY_PLACEHOLDER = re.compile(
    r"\b(todos?|tbd|placeholder|lorem ipsum|x{3,})\b"
    r"|<insert[^>]{0,500}>|_{4,}|미정", re.IGNORECASE)

SHORT_DESCRIPTION_LIMIT = 300
STORE_TAGS_MIN = 5
STORE_TAGS_RECOMMENDED_MAX = 20


def _drop_html_comments(text):
    """Replace <!-- ... --> with a space.

    No comment can end after the last "-->"; not looking further
    keeps a draft full of unclosed "<!--" from taking hours.
    """
    end = text.rfind("-->") + 3
    return re.sub(r"<!--.*?-->", " ", text[:end], flags=re.S) + text[end:]


def _parse_store_copy(text):
    """Split a store-copy draft into labelled sections.

    Returns a dict section -> text.  Unlabelled leading text is the
    About section; a repeated label appends to the same section.
    """
    sections = {}
    current = "about"
    for line in text.splitlines():
        stripped = line.strip()
        label = None
        value = ""
        heading = re.match(r"#{1,6}(.+)$", stripped)
        labelled = re.match(r"([^:#]{1,40}?)\s*:\s*(.*)$", stripped)
        title = ""
        if heading:
            title = heading.group(1).strip()
            if title.endswith(":"):
                title = title[:-1].rstrip()
        if title.lower() in _STORE_COPY_LABELS:
            label = _STORE_COPY_LABELS[title.lower()]
        elif labelled and labelled.group(1).strip().lower() \
                in _STORE_COPY_LABELS:
            label = _STORE_COPY_LABELS[labelled.group(1).strip().lower()]
            value = labelled.group(2).strip()
        if label is not None:
            current = label
            if value:
                sections[current] = (
                    sections.get(current, "") + "\n" + value).strip()
            else:
                sections.setdefault(current, "")
        elif stripped:
            sections[current] = (
                sections.get(current, "") + "\n" + stripped).strip()
    return sections


def _store_copy_match(pattern, sections, names):
    """First match of pattern across the named sections, or None."""
    for name in names:
        match = pattern.search(sections.get(name, ""))
        if match:
            return match.group(0)
    return None


_STORE_DISCLOSURE_NONE = re.compile(
    r"^(?:none|no|n/?a|not applicable|없음|해당\s*없음|해당사항\s*없음)"
    r"(?:\b|[.\s]|$)", re.IGNORECASE)
_DISCLOSURE_SECTIONS = (
    ("eula", "EULA"), ("third_party", "Third-party account"),
    ("drm", "DRM"), ("anti_cheat", "Anti-cheat"))
_KNOWN_SERVICES = re.compile(
    r"easy\s*anti-?cheat|battleye|denuvo|vanguard|nprotect|xigncode|"
    r"vmprotect|themida|securom|starforce|ea app|origin|ubisoft|"
    r"epic games|microsoft|xbox|playstation|nintendo|google|apple|"
    r"discord|twitch|카카오|네이버", re.IGNORECASE)
_BUILD_DISCLOSURE_FILES = (
    ("anti_cheat", "SRD085", re.compile(
        r"easyanticheat|beclient|battleye|vanguard|nprotect|"
        r"xigncode", re.IGNORECASE)),
    ("drm", "SRD085", re.compile(
        r"denuvo|vmprotect|themida|securom|safedisc|starforce",
        re.IGNORECASE)),
    ("eula", "SRD083", re.compile(
        r"(?:^|[/_-])eula[^/]*\.(?:txt|md|pdf|rtf)$", re.IGNORECASE)),
)


def _disclosure_state(sections, name):
    """'missing', 'none' or 'declared' for a disclosure section."""
    if name not in sections:
        return "missing"
    value = sections[name].strip()
    if not value:
        return "missing"
    if _STORE_DISCLOSURE_NONE.match(value):
        return "none"
    return "declared"


def _check_disclosures(path, sections, report, build_names):
    states = {name: _disclosure_state(sections, name)
              for name, _label in _DISCLOSURE_SECTIONS}
    missing = [label for name, label in _DISCLOSURE_SECTIONS
               if states[name] == "missing"]
    if len(missing) == len(_DISCLOSURE_SECTIONS):
        report.add("SRD082", "info", str(path),
                   "store copy decides none of EULA, third-party "
                   "account, DRM or anti-cheat disclosure",
                   "Add each section with 'none' or its content; "
                   "Steamworks asks for all four at review.")
    elif missing:
        report.add("SRD082", "warning", str(path),
                   "store copy disclosure is undecided for: %s"
                   % ", ".join(missing),
                   "Add each missing section with 'none' or its "
                   "content.")
    # EULA body: Steamworks has a dedicated EULA field, so a URL or
    # a stub is not a draft of it, and legal lines must not carry it.
    if states["eula"] == "declared":
        eula = sections["eula"].strip()
        if _STORE_COPY_LINK.search(eula) and len(eula) < 200:
            report.add("SRD083", "warning", str(path),
                       "EULA section is only a link; Steamworks "
                       "wants the EULA text itself",
                       "Paste the full EULA text into the draft.")
        elif len(eula) < 200:
            report.add("SRD083", "warning", str(path),
                       "EULA section is only %d characters, too "
                       "short to be a full EULA" % len(eula),
                       "Paste the full EULA text into the draft.")
    legal = sections.get("legal", "")
    if re.search(r"\beula\b|사용권|이용약관", legal, re.IGNORECASE):
        report.add("SRD083", "warning", str(path),
                   "legal lines mention the EULA; it belongs in "
                   "the dedicated EULA field, not legal lines",
                   "Move it to the EULA section.")
    if states["third_party"] == "declared":
        value = sections["third_party"].strip()
        if re.match(r"(?:a\s+)?(?:third[- ]party\s+)?account\b"
                    r"|제3자\s*계정|타사\s*계정", value,
                    re.IGNORECASE) and not _KNOWN_SERVICES.search(value):
            report.add("SRD084", "warning", str(path),
                       "third-party account disclosure names no "
                       "provider",
                       "Name the account provider players must "
                       "register with.")
        if not re.search(r"\b(?:all|every|some|optional)\b|"
                         r"전체|일부|모든|선택", value, re.IGNORECASE):
            report.add("SRD084", "info", str(path),
                       "third-party account disclosure does not "
                       "say whether it applies to all players or "
                       "only some features",
                       "State the scope in the draft.")
    for name, label in (("drm", "DRM"), ("anti_cheat", "anti-cheat")):
        if states[name] != "declared":
            continue
        value = sections[name].strip()
        generic = re.match(
            r"(?:drm|anti[- ]?cheat|anticheat|other|기타|안티치트)"
            r"\b[^A-Za-z가-힣]*$", value, re.IGNORECASE)
        if generic or (re.match(r"other\b", value, re.IGNORECASE)
                       and not _KNOWN_SERVICES.search(value)
                       and not re.search(r"[A-Z][a-z]{2,}", value[5:])):
            report.add("SRD085", "warning", str(path),
                       "%s disclosure names no service" % label,
                       "Name the %s service; 'Other' needs its "
                       "English service name." % label)
    # Build contradiction: an explicit 'none' that the shipped files
    # contradict.  Filename heuristics only, hence warnings.
    for name, code, pattern in _BUILD_DISCLOSURE_FILES:
        if states[name] != "none":
            continue
        hits = [n for n in build_names if pattern.search(n)]
        if hits:
            label = dict(_DISCLOSURE_SECTIONS)[name]
            report.add(code, "warning", str(path),
                       "store copy says %s: none but the build "
                       "ships %s" % (label, hits[0]),
                       "Disclose it, or remove the file from the "
                       "build.")


# ---------------------------------------------------------------------------
# Platform / architecture / language cross-checks (SRD089-SRD091)
#
# The store page declares supported platforms, languages and system
# requirements in Steamworks fields the build cannot see, so the
# --store-copy draft may repeat them in Platforms / Languages /
# System requirements sections.  When present they are crossed
# against the executables actually in the build (PE = Windows,
# ELF = Linux, Mach-O = macOS) and, for languages, against build
# filenames.  Depot OS/language assignment lives in App Admin and
# is not in the VDF scripts, so this judges the build folder only.
# Filename language evidence is a convention, not proof, so a
# declared language with no matching filename is information only.

_PLATFORM_PATTERNS = (
    ("Windows", re.compile(
        r"\bwindows\b|\bwin(?:32|64)\b|윈도우", re.IGNORECASE)),
    ("macOS", re.compile(
        r"\bmac\s?os\b|\bos\s?x\b|\bosx\b|\bmacintosh\b|맥\s?os|"
        r"(?<![A-Za-z])mac(?![A-Za-z])", re.IGNORECASE)),
    ("Linux", re.compile(
        r"\blinux\b|\bsteam\s?os\b|리눅스", re.IGNORECASE)),
)
_PLATFORM_OF_KIND = {"pe": "Windows", "elf": "Linux", "macho": "macOS"}
_PE_ARCH = {0x014C: "x86", 0x8664: "x86-64", 0xAA64: "arm64",
            0x01C0: "arm", 0x01C4: "arm"}
_ELF_ARCH = {3: "x86", 62: "x86-64", 183: "arm64", 40: "arm",
             243: "riscv64"}
_MACHO_ARCH = {7: "x86", 0x01000007: "x86-64", 12: "arm",
               0x0100000C: "arm64"}
_ARCH_64 = {"x86-64", "arm64", "riscv64"}
_ARCH_32 = {"x86", "arm"}


def _macho_cpu_types(path):
    """CPU types of a Mach-O (one per fat slice), or None."""
    if not _is_regular_file(path):
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return None
    if len(head) < 8:
        return None
    magic = head[:4]
    if magic in _MACHO_THIN_32 or magic in _MACHO_THIN_64:
        endian = (_MACHO_THIN_32.get(magic)
                  or _MACHO_THIN_64.get(magic))
        return [struct.unpack_from(endian + "I", head, 4)[0]]
    if magic not in _MACHO_FAT:
        return None
    endian, entry_size = _MACHO_FAT[magic]
    (count,) = struct.unpack_from(endian + "I", head, 4)
    if count == 0 or count > 256:
        return None
    if len(head) < 8 + count * entry_size:
        return None
    return [struct.unpack_from(endian + "I", head,
                                8 + index * entry_size)[0]
            for index in range(count)]


def _build_executable_inventory(entries):
    """[(rel, platform, {arch, ...})] for launchable binaries.

    Mirrors the build-folder classification: a .exe must parse as
    a non-DLL PE, extensionless/.x86/.x86_64 files must sniff as
    ELF or Mach-O, and a shebang launcher directly inside
    <name>.app/Contents/MacOS counts as macOS with unknown arch.
    Binaries in flagged residue folders do not count.
    """
    inventory = []
    for entry in entries or ():
        if getattr(entry, "in_flagged_dir", False):
            continue
        low = entry.name.lower()
        ext = os.path.splitext(low)[1]
        if ext == ".exe":
            info = parse_pe(entry.abspath)
            if not info.error and not info.is_dll:
                arch = _PE_ARCH.get(info.machine)
                inventory.append((entry.rel, "Windows",
                                  {arch} if arch else set()))
            continue
        if ext and not low.endswith((".x86_64", ".x86")):
            continue
        sniffed = sniff_executable(entry.abspath)
        if sniffed is not None:
            kind, arch = sniffed
            archs = set()
            if kind == "pe":
                mapped = _PE_ARCH.get(arch)
                archs = {mapped} if mapped else set()
            elif kind == "elf" and isinstance(arch, tuple):
                mapped = _ELF_ARCH.get(arch[1])
                archs = {mapped} if mapped else set()
            elif kind == "macho":
                archs = {_MACHO_ARCH[cpu] for cpu in
                         (_macho_cpu_types(entry.abspath) or [])
                         if cpu in _MACHO_ARCH}
            inventory.append((entry.rel, _PLATFORM_OF_KIND[kind],
                              archs))
            continue
        rel_low = entry.rel.lower()
        marker = ".app/contents/macos/"
        if marker in rel_low and "/" not in \
                rel_low.split(marker, 1)[1] \
                and os.name != "nt" \
                and os.access(entry.abspath, os.X_OK):
            try:
                with open(entry.abspath, "rb") as fh:
                    if fh.read(2) == b"#!":
                        inventory.append((entry.rel, "macOS", set()))
            except OSError:
                pass
    return inventory


# (canonical name, draft aliases, build-filename tokens).  Short
# codes that are also ordinary filename words (it/no/id) are kept
# out of the token list so they cannot "prove" a language.
_STORE_LANGUAGES = (
    ("English", ("english", "영어"), ("english", "en", "eng")),
    ("Korean", ("korean", "한국어"), ("korean", "ko", "kor")),
    ("Japanese", ("japanese", "일본어"), ("japanese", "ja", "jpn")),
    ("Simplified Chinese",
     ("simplified chinese", "chinese simplified", "schinese",
      "중국어 간체", "간체 중국어"),
     ("schinese", "zh-cn", "zh_cn", "zh-hans")),
    ("Traditional Chinese",
     ("traditional chinese", "chinese traditional", "tchinese",
      "중국어 번체", "번체 중국어"),
     ("tchinese", "zh-tw", "zh_tw", "zh-hant")),
    ("German", ("german", "deutsch", "독일어"),
     ("german", "de", "deu")),
    ("French", ("french", "français", "프랑스어"),
     ("french", "fr", "fra")),
    ("Spanish", ("spanish", "español", "스페인어"),
     ("spanish", "es", "spa")),
    ("Latin American Spanish",
     ("latin american spanish", "spanish latin america",
      "latam spanish", "중남미 스페인어"),
     ("es-419", "es_419", "latam")),
    ("Italian", ("italian", "italiano", "이탈리아어"),
     ("italian", "ita")),
    ("Portuguese", ("portuguese", "português", "포르투갈어"),
     ("portuguese", "pt", "por")),
    ("Brazilian Portuguese",
     ("brazilian portuguese", "portuguese brazil",
      "브라질 포르투갈어"),
     ("pt-br", "pt_br", "brazilian")),
    ("Russian", ("russian", "русский", "러시아어"),
     ("russian", "ru", "rus")),
    ("Polish", ("polish", "polski", "폴란드어"),
     ("polish", "pl", "pol")),
    ("Turkish", ("turkish", "türkçe", "터키어"),
     ("turkish", "tr", "tur")),
    ("Dutch", ("dutch", "nederlands", "네덜란드어"),
     ("dutch", "nl", "nld")),
    ("Swedish", ("swedish", "svenska", "스웨덴어"),
     ("swedish", "sv", "swe")),
    ("Danish", ("danish", "dansk", "덴마크어"),
     ("danish", "da", "dan")),
    ("Norwegian", ("norwegian", "norsk", "노르웨이어"),
     ("norwegian", "nor")),
    ("Finnish", ("finnish", "suomi", "핀란드어"),
     ("finnish", "fi", "fin")),
    ("Czech", ("czech", "čeština", "체코어"),
     ("czech", "cs", "ces")),
    ("Hungarian", ("hungarian", "magyar", "헝가리어"),
     ("hungarian", "hu", "hun")),
    ("Romanian", ("romanian", "română", "루마니아어"),
     ("romanian", "ro", "ron")),
    ("Bulgarian", ("bulgarian", "български", "불가리아어"),
     ("bulgarian", "bg", "bul")),
    ("Greek", ("greek", "ελληνικά", "그리스어"),
     ("greek", "el", "ell")),
    ("Ukrainian", ("ukrainian", "українська", "우크라이나어"),
     ("ukrainian", "uk", "ukr")),
    ("Thai", ("thai", "ไทย", "태국어"), ("thai", "th", "tha")),
    ("Vietnamese", ("vietnamese", "tiếng việt", "베트남어"),
     ("vietnamese", "vi", "vie")),
    ("Indonesian", ("indonesian", "bahasa indonesia",
                    "인도네시아어"),
     ("indonesian", "ind")),
    ("Arabic", ("arabic", "العربية", "아랍어"),
     ("arabic", "ar", "ara")),
    ("Hindi", ("hindi", "हिन्दी", "힌디어"), ("hindi", "hi", "hin")),
)
_LANGUAGE_GRADE_RE = re.compile(
    r"\(.{0,200}?\)|full\s+audio|interface|subtitles?|음성|자막|"
    r"인터페이스|부분|일부", re.IGNORECASE)


def _parse_declared_languages(text):
    """(declared canonical names, unknown chunks, duplicates)."""
    declared, unknown, duplicates = [], [], []
    for chunk in re.split(r"[,;\n]", text or ""):
        cleaned = _LANGUAGE_GRADE_RE.sub(" ", chunk)
        cleaned = " ".join(cleaned.split()).strip(" -*•\t:–—")
        if not cleaned:
            continue
        low = cleaned.casefold()
        match = None
        for canonical, aliases, _tokens in _STORE_LANGUAGES:
            if low in aliases or any(
                    low.startswith(alias + suffix)
                    for alias in aliases
                    for suffix in (" ", ":", "-", "–")):
                match = canonical
                break
        if match is None:
            unknown.append(cleaned)
        elif match in declared:
            duplicates.append(match)
        else:
            declared.append(match)
    return declared, unknown, duplicates


def _check_platform_cross(path, sections, report, build_entries):
    inventory = _build_executable_inventory(build_entries)
    by_platform = {}
    for rel, platform, archs in inventory:
        slot = by_platform.setdefault(platform,
                                      {"archs": set(), "rels": []})
        slot["archs"] |= archs
        slot["rels"].append(rel)

    # --- declared platforms vs shipped executables (SRD089) ---
    if "platforms" in sections:
        text = sections["platforms"]
        declared = [name for name, pattern in _PLATFORM_PATTERNS
                    if pattern.search(text)]
        if not declared:
            report.add(
                "SRD089", "warning", str(path),
                "Platforms section names no recognised platform "
                "(Windows / macOS / Linux)",
                "List the platforms the store page will declare, "
                "or remove the section.")
        elif inventory:
            for platform in declared:
                if platform not in by_platform:
                    report.add(
                        "SRD089", "warning", str(path),
                        "store copy declares %s but the build "
                        "ships no %s executable" % (platform,
                                                    platform),
                        "Ship the %s build, or remove %s from "
                        "the declared platforms."
                        % (platform, platform))
            for platform in sorted(by_platform):
                if platform not in declared:
                    report.add(
                        "SRD089", "info", str(path),
                        "build ships a %s executable (%s) but "
                        "the declared platforms do not list %s"
                        % (platform,
                           by_platform[platform]["rels"][0],
                           platform),
                        "Declare %s, or confirm the file is a "
                        "tool/content binary that needs no store "
                        "platform." % platform)

    # --- system-requirements architecture claims (SRD090) ---
    sysreq = sections.get("sysreq", "")
    if sysreq and inventory:
        if re.search(r"64[-\s]?(?:bit|비트)|\bx64\b|amd64",
                     sysreq, re.IGNORECASE):
            for platform in sorted(by_platform):
                archs = by_platform[platform]["archs"]
                if archs and archs <= _ARCH_32:
                    report.add(
                        "SRD090", "warning", str(path),
                        "system requirements claim 64-bit but "
                        "every %s executable is 32-bit (%s)"
                        % (platform, ", ".join(sorted(archs))),
                        "Ship a 64-bit %s executable, or correct "
                        "the system requirements." % platform)
        mac_archs = by_platform.get("macOS", {}).get("archs", set())
        if mac_archs and re.search(
                r"apple\s+silicon|애플\s*실리콘", sysreq,
                re.IGNORECASE) and "arm64" not in mac_archs:
            report.add(
                "SRD090", "warning", str(path),
                "system requirements claim Apple Silicon but "
                "the macOS executable has no arm64 slice (%s)"
                % ", ".join(sorted(mac_archs)),
                "Ship a universal/arm64 macOS build, or "
                "correct the system requirements.")
        if mac_archs and re.search(
                r"intel[-\s]based\s+mac|intel\s+mac|"
                r"mac[^.\n]{0,200}\bintel\b", sysreq, re.IGNORECASE) \
                and not mac_archs & {"x86", "x86-64"}:
            report.add(
                "SRD090", "warning", str(path),
                "system requirements claim an Intel Mac but "
                "the macOS executable has no Intel slice (%s)"
                % ", ".join(sorted(mac_archs)),
                "Ship a universal/x86-64 macOS build, or "
                "correct the system requirements.")
        if re.search(r"\barm64\b|\baarch64\b", sysreq,
                     re.IGNORECASE) and not any(
                "arm64" in slot["archs"]
                for slot in by_platform.values()):
            known = sorted({arch for slot in by_platform.values()
                            for arch in slot["archs"]})
            if known:
                report.add(
                    "SRD090", "warning", str(path),
                    "system requirements claim ARM64 but no "
                    "executable is arm64 (%s)"
                    % ", ".join(known),
                    "Ship an arm64 executable, or correct the "
                    "system requirements.")

    # --- declared languages (SRD091) ---
    if "languages" in sections:
        declared, unknown, duplicates = _parse_declared_languages(
            sections["languages"])
        if unknown:
            report.add(
                "SRD091", "warning", str(path),
                "Languages section names unrecognised "
                "language(s): %s" % ", ".join(unknown[:5]),
                "Use the language names Steamworks offers; a "
                "typo here usually means the store field will "
                "not match the draft.")
        if duplicates:
            report.add(
                "SRD091", "warning", str(path),
                "Languages section lists %s more than once"
                % ", ".join(sorted(set(duplicates))),
                "List each language once; note its grade "
                "(interface / full audio / subtitles) beside "
                "it.")
        if declared and "English" not in declared:
            report.add(
                "SRD091", "warning", str(path),
                "declared languages do not include English",
                "Steam requires English store copy and "
                "interface support; add English or correct "
                "the list.")
        if build_entries:
            rels = [entry.rel.lower() for entry in build_entries
                    if not getattr(entry, "in_flagged_dir", False)]
            tokens = set()
            for rel in rels:
                tokens.update(re.split(r"[^a-z0-9]+", rel))
            missing = []
            for canonical in declared:
                if canonical == "English":
                    continue
                hints = next(tokens_ for name, _aliases, tokens_
                             in _STORE_LANGUAGES
                             if name == canonical)
                found = any(
                    hint in tokens if "-" not in hint
                    and "_" not in hint
                    else any(hint in rel for rel in rels)
                    for hint in hints)
                if not found:
                    missing.append(canonical)
            if missing:
                report.add(
                    "SRD091", "info", str(path),
                    "no build filename mentions declared "
                    "language(s): %s" % ", ".join(missing),
                    "Filename evidence is only a convention; "
                    "confirm the localization files ship in "
                    "the depot, or baseline this finding.")


def check_store_copy(path, report, build_names=(),
                     build_entries=()):
    if path is None:
        return
    draft = Path(path)
    if not _is_regular_file(draft):
        report.add("SRD064", "error", str(path),
                   "store copy file does not exist or is not a "
                   "regular file",
                   "Create the draft, or fix the --store-copy path.")
        return
    try:
        raw = draft.read_bytes()
    except OSError as exc:
        report.add("SRD064", "error", str(path),
                   "cannot read store copy file: %s" % exc)
        return
    text = _decode_disclosure(raw)
    if not text.strip(" \t\r\n\ufeff"):
        report.add("SRD064", "error", str(path),
                   "store copy file is empty",
                   "Draft the name, short description, about text "
                   "and tags, one labelled section each.")
        return
    # HTML comments are draft notes, not store copy.
    body = _drop_html_comments(text)
    sections = _parse_store_copy(body)
    copy_names = ("name", "short", "about")
    if _store_copy_match(_STORE_COPY_PLACEHOLDER, sections,
                         copy_names + ("tags", "support", "eula",
                                       "third_party", "drm",
                                       "anti_cheat", "legal",
                                       "platforms", "languages",
                                       "sysreq")):
        report.add("SRD065", "warning", str(path),
                   "store copy still contains TODO/TBD placeholders",
                   "Finish the draft before submitting the store "
                   "page for review.")
    price = _store_copy_match(_STORE_COPY_PRICE, sections, copy_names)
    if price:
        report.add("SRD066", "warning", str(path),
                   "store copy states a price or discount (%r); "
                   "Steam review rejects prices in the description"
                   % price[:40],
                   "Remove it; the price lives in its own field. "
                   "If this is an in-game price, baseline the finding.")
    date = _store_copy_match(_STORE_COPY_DATE, sections, copy_names)
    if date:
        report.add("SRD067", "warning", str(path),
                   "store copy states a date or release timing (%r); "
                   "Steam review rejects dates in the description"
                   % date[:40],
                   "Remove it; the release date lives in its own "
                   "field. If this is a story date, baseline the "
                   "finding.")
    link = _store_copy_match(_STORE_COPY_LINK, sections, copy_names)
    if link:
        report.add("SRD068", "warning", str(path),
                   "store copy contains a link or contact (%r) in "
                   "the description" % link[:60],
                   "Move support contacts to the Support section / "
                   "support field; links in the description can fail "
                   "review.")
    support = sections.get("support", "")
    if support and not _STORE_COPY_LINK.search(support):
        report.add("SRD068", "warning", str(path),
                   "support section has no email address or URL",
                   "Give players a reachable support contact.")
    tags = [tag.strip(" -*•\t") for tag in
            re.split(r"[,;\n]", sections.get("tags", ""))]
    tags = [tag for tag in tags if tag]
    if not tags:
        report.add("SRD069", "warning", str(path),
                   "store copy has no Tags section",
                   "List at least %d tags; tags drive discovery and "
                   "the similar-games row." % STORE_TAGS_MIN)
    else:
        unique = {tag.casefold() for tag in tags}
        if len(unique) < STORE_TAGS_MIN:
            report.add("SRD069", "warning", str(path),
                       "only %d store tag(s); at least %d are "
                       "expected" % (len(unique), STORE_TAGS_MIN),
                       "Add tags for genre, features and mood.")
        if len(unique) > STORE_TAGS_RECOMMENDED_MAX:
            report.add("SRD069", "warning", str(path),
                       "%d store tags; more than %d dilutes the "
                       "strongest signals"
                       % (len(unique), STORE_TAGS_RECOMMENDED_MAX),
                       "Keep the %d most accurate tags."
                       % STORE_TAGS_RECOMMENDED_MAX)
        if len(unique) != len(tags):
            report.add("SRD069", "warning", str(path),
                       "store tags contain duplicates",
                       "Remove the repeated tags.")
    short = " ".join(sections.get("short", "").split())
    if not short:
        report.add("SRD070", "warning", str(path),
                   "store copy has no short description",
                   "Add a 'Short description:' section; it is the "
                   "text shown beside the capsule on the store page.")
    else:
        if len(short) > SHORT_DESCRIPTION_LIMIT:
            report.add("SRD070", "warning", str(path),
                       "short description is %d characters, over "
                       "the %d-character field limit"
                       % (len(short), SHORT_DESCRIPTION_LIMIT),
                       "Cut it to %d characters or fewer."
                       % SHORT_DESCRIPTION_LIMIT)
        if re.search(r"\[[a-z/][^\]]*\]|<[^>]+>", short):
            report.add("SRD070", "warning", str(path),
                       "short description contains markup; the "
                       "field is plain text",
                       "Remove BBCode/HTML from the short "
                       "description.")
    if not sections.get("about", "").strip():
        report.add("SRD070", "warning", str(path),
                   "store copy has no about/description text",
                   "Add an 'About:' section describing the game.")
    if not sections.get("name", "").strip():
        report.add("SRD071", "warning", str(path),
                   "store copy has no game name",
                   "Add a 'Name:' section; the name must match the "
                   "capsule artwork text.")
    english_source = " ".join(sections.get(name, "")
                              for name in copy_names)
    if not re.search(r"[A-Za-z]{3,}", english_source):
        report.add("SRD071", "warning", str(path),
                   "store copy has no English name or description",
                   "Steam requires English store copy; add it even "
                   "when other languages are localized.")
    _check_disclosures(path, sections, report, build_names)
    _check_platform_cross(path, sections, report, build_entries)


# ---------------------------------------------------------------------------
# Steam Cloud draft checks
# ---------------------------------------------------------------------------
#
# Steam Cloud (Auto-Cloud) settings live in the Steamworks App Admin:
# a per-user byte quota, a per-user file-count cap, root paths (root +
# subdirectory + file pattern + OS restriction + recursive flag) and
# root overrides that remap a root on another OS.  None of that is in
# the build, so --cloud-config takes a JSON draft of the settings the
# developer intends to type in, for example:
#
#     {
#       "byte_quota_per_user": 104857600,
#       "max_files_per_user": 100,
#       "root_paths": [
#         {"root": "WinAppDataLocalLow", "subdirectory": "MyGame",
#          "pattern": "*.sav", "os": "All", "recursive": false}
#       ],
#       "root_overrides": [
#         {"original_root": "WinAppDataLocalLow", "os": "Mac",
#          "new_root": "MacAppSupport", "add_replace_path": "MyGame"}
#       ],
#       "expected_files": [{"name": "save1.sav", "max_bytes": 1048576}]
#     }
#
# "app_id" and "shared_cloud_app_id" are optional.  The checks are
# mechanical: quota arithmetic, the documented root list, pattern
# shapes that sync machine-local settings or the whole folder, OS
# restrictions that would lock saves to one platform, and overrides
# that point at roots no root path declares.  Whether Steamworks
# accepts the published settings cannot be verified locally.

CLOUD_ROOTS = (
    "App Install Directory", "SteamCloudDocuments",
    "WinMyDocuments", "WinAppDataLocal", "WinAppDataLocalLow",
    "WinAppDataRoaming", "WinSavedGames",
    "MacHome", "MacAppSupport", "MacDocuments",
    "LinuxHome", "LinuxXdgDataHome",
)
_CLOUD_ROOT_BY_LOWER = {root.lower(): root for root in CLOUD_ROOTS}
_CLOUD_OS_ALIASES = {
    "all": "All", "any": "All", "crossplatform": "All",
    "windows": "Windows", "win": "Windows", "win32": "Windows",
    "mac": "Mac", "macos": "Mac", "osx": "Mac", "darwin": "Mac",
    "linux": "Linux",
}
_CLOUD_USER_VARIABLES = ("{64BitSteamID}", "{Steam3AccountID}")
_CLOUD_MACHINE_PATTERNS = (
    "*.ini", "*.cfg", "*.conf", "*.config", "*.log", "*.tmp",
    "*.cache", "steam_autocloud.vdf",
)
# ISteamRemoteStorage FileWrite refuses a single file over 100 MB;
# Auto-Cloud files far beyond that also sync slowly enough that
# Valve's cloud guidance warns about large files generally.
CLOUD_SINGLE_FILE_WARN_BYTES = 100 * 1000 * 1000
CLOUD_SINGLE_FILE_LARGE_BYTES = 256 * MIB


def _cloud_os(value):
    """Normalize an OS restriction spelling, or None if unknown."""
    if value is None:
        return "All"
    if not isinstance(value, str):
        return None
    key = re.sub(r"[\s_-]+", "", value.strip().lower())
    return _CLOUD_OS_ALIASES.get(key)


def _cloud_root_os(root):
    if root.startswith("Win"):
        return "Windows"
    if root.startswith("Mac"):
        return "Mac"
    if root.startswith("Linux"):
        return "Linux"
    return "All"


def _is_positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) \
        and value > 0


def _cloud_subdirectory_problems(value):
    """Problems with a subdirectory / replace path, as strings."""
    problems = []
    if value is None:
        return problems
    if not isinstance(value, str):
        return ["is not a string"]
    text = value.strip()
    if not text:
        return problems
    if text.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", text):
        problems.append("is an absolute path (%r); it must be "
                        "relative to the root" % text[:60])
    parts = re.split(r"[/\\]+", text)
    if ".." in parts:
        problems.append("contains '..' (%r); it must stay under "
                        "the root" % text[:60])
    for variable in re.findall(r"\{[^}]*\}", text[:text.rfind("}") + 1]):
        if variable not in _CLOUD_USER_VARIABLES:
            problems.append(
                "uses unknown variable %s; only %s are substituted"
                % (variable, " and ".join(_CLOUD_USER_VARIABLES)))
    return problems


def check_cloud_config(path, report):
    if path is None:
        return
    draft = Path(path)
    if not _is_regular_file(draft):
        report.add("SRD076", "error", str(path),
                   "Steam Cloud draft file does not exist or is "
                   "not a regular file",
                   "Create the JSON draft, or fix the "
                   "--cloud-config path.")
        return
    try:
        raw = draft.read_bytes()
    except OSError as exc:
        report.add("SRD076", "error", str(path),
                   "cannot read Steam Cloud draft file: %s" % exc)
        return
    text = _decode_disclosure(raw)
    if not text.strip(" \t\r\n\ufeff"):
        report.add("SRD076", "error", str(path),
                   "Steam Cloud draft file is empty",
                   "Draft byte_quota_per_user, max_files_per_user "
                   "and root_paths as JSON.")
        return
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except RecursionError:
        report.add("SRD076", "error", str(path),
                   "Steam Cloud draft is nested too deeply")
        return
    except ValueError as exc:
        report.add("SRD076", "error", str(path),
                   "Steam Cloud draft is not valid JSON: %s" % exc,
                   "Fix the JSON syntax; the draft is one object "
                   "with byte_quota_per_user, max_files_per_user "
                   "and root_paths.")
        return
    if not isinstance(data, dict):
        report.add("SRD076", "error", str(path),
                   "Steam Cloud draft must be a JSON object")
        return
    known = {"app_id", "byte_quota_per_user", "max_files_per_user",
             "shared_cloud_app_id", "root_paths", "root_overrides",
             "expected_files"}
    unknown = sorted(set(data) - known)
    if unknown:
        report.add("SRD076", "warning", str(path),
                   "Steam Cloud draft has unknown key(s): %s "
                   "(possible typo)" % ", ".join(unknown),
                   "Known keys: %s." % ", ".join(sorted(known)))
    if _STORE_COPY_PLACEHOLDER.search(text):
        report.add("SRD076", "warning", str(path),
                   "Steam Cloud draft still contains TODO/TBD "
                   "placeholders",
                   "Replace the placeholders with the real quota, "
                   "roots and patterns before publishing.")

    quota = data.get("byte_quota_per_user")
    max_files = data.get("max_files_per_user")
    for key, value in (("byte_quota_per_user", quota),
                       ("max_files_per_user", max_files)):
        if not _is_positive_int(value):
            report.add("SRD077", "error", str(path),
                       "%s is %r; Steam Cloud needs a positive "
                       "integer" % (key, value),
                       "Set %s in the draft (and in App Admin) "
                       "to the per-user limit you intend." % key)
    if not _is_positive_int(quota):
        quota = None
    if not _is_positive_int(max_files):
        max_files = None

    app_id = data.get("app_id")
    shared = data.get("shared_cloud_app_id")
    if shared is not None:
        if not _is_positive_int(shared):
            report.add("SRD080", "warning", str(path),
                       "shared_cloud_app_id is %r; it must be the "
                       "positive AppID whose cloud storage is "
                       "shared" % (shared,))
        elif _is_positive_int(app_id) and shared == app_id:
            report.add("SRD080", "warning", str(path),
                       "shared_cloud_app_id equals app_id (%d); "
                       "sharing with itself does nothing" % shared,
                       "Point it at the other app (for example "
                       "the demo), or remove it.")

    root_paths = data.get("root_paths")
    declared = {}       # canonical root -> [os restrictions]
    seen_paths = set()
    if not isinstance(root_paths, list) or not root_paths:
        report.add("SRD078", "error", str(path),
                   "Steam Cloud draft has no root_paths; nothing "
                   "would sync",
                   "Add at least one root path (root, "
                   "subdirectory, pattern).")
        root_paths = []
    for index, entry in enumerate(root_paths):
        where = "root_paths[%d]" % index
        if not isinstance(entry, dict):
            report.add("SRD078", "error", str(path),
                       "%s is not an object" % where)
            continue
        extra = sorted(set(entry) - {"root", "subdirectory",
                                     "pattern", "os", "recursive"})
        if extra:
            report.add("SRD076", "warning", str(path),
                       "%s has unknown key(s): %s (possible typo)"
                       % (where, ", ".join(extra)))
        root_value = entry.get("root")
        root = _CLOUD_ROOT_BY_LOWER.get(
            root_value.strip().lower()
            if isinstance(root_value, str) else "")
        if root is None:
            report.add("SRD078", "error", str(path),
                       "%s root is %r; Steam Cloud only offers: %s"
                       % (where, root_value,
                          ", ".join(CLOUD_ROOTS)),
                       "Pick the documented root closest to "
                       "where the game writes saves.")
            continue
        os_value = _cloud_os(entry.get("os"))
        if os_value is None:
            report.add("SRD080", "error", str(path),
                       "%s os is %r; use All, Windows, Mac or Linux"
                       % (where, entry.get("os")))
            os_value = "All"
        declared.setdefault(root, []).append(os_value)
        root_os = _cloud_root_os(root)
        if root_os != "All" and os_value not in ("All", root_os):
            report.add("SRD078", "warning", str(path),
                       "%s root %s only exists on %s but the OS "
                       "restriction is %s; nothing would sync"
                       % (where, root, root_os, os_value),
                       "Match the restriction to the root, or "
                       "use All with a root override per OS.")
        subdirectory = entry.get("subdirectory", "")
        for problem in _cloud_subdirectory_problems(subdirectory):
            report.add("SRD078", "error", str(path),
                       "%s subdirectory %s" % (where, problem))
        if isinstance(subdirectory, str) and subdirectory.strip() \
                and not any(variable in subdirectory
                            for variable in _CLOUD_USER_VARIABLES):
            report.add("SRD078", "info", str(path),
                       "%s subdirectory has no per-user variable; "
                       "accounts sharing one PC would overwrite "
                       "each other's saves" % where,
                       "Consider a {64BitSteamID} subdirectory "
                       "if the game does not separate users "
                       "itself.")
        recursive = entry.get("recursive", False)
        if not isinstance(recursive, bool):
            report.add("SRD079", "error", str(path),
                       "%s recursive is %r; it must be true or "
                       "false" % (where, recursive))
            recursive = bool(recursive)
        pattern = entry.get("pattern")
        if not isinstance(pattern, str) or not pattern.strip():
            report.add("SRD079", "error", str(path),
                       "%s has no file pattern; Steam Cloud "
                       "needs one (for example *.sav)" % where)
            pattern = ""
        else:
            pattern = pattern.strip()
            if "/" in pattern or "\\" in pattern:
                report.add("SRD079", "error", str(path),
                           "%s pattern %r contains a path "
                           "separator; the folder belongs in "
                           "subdirectory, the pattern matches "
                           "file names only" % (where, pattern[:60]))
            if pattern == "*" and recursive:
                report.add("SRD079", "warning", str(path),
                           "%s pattern '*' with recursive syncs "
                           "the whole folder tree, including "
                           "logs, caches and settings" % where,
                           "Narrow the pattern to the save files "
                           "(for example *.sav).")
            lowered = pattern.lower()
            if any(fnmatch.fnmatchcase(lowered, machine)
                   or fnmatch.fnmatchcase(machine, lowered)
                   for machine in _CLOUD_MACHINE_PATTERNS):
                report.add("SRD079", "warning", str(path),
                           "%s pattern %r can sync machine-local "
                           "settings, logs or steam_autocloud.vdf "
                           "between PCs" % (where, pattern[:60]),
                           "Sync save data only; settings that "
                           "name resolutions, paths or hardware "
                           "break on another machine.")
        identity = (root, str(subdirectory).strip().lower(),
                    pattern.lower(), os_value, recursive)
        if identity in seen_paths:
            report.add("SRD079", "warning", str(path),
                       "%s duplicates an earlier root path "
                       "(%s, %r)" % (where, root, pattern[:60]),
                       "Remove the duplicate entry.")
        seen_paths.add(identity)

    overrides = data.get("root_overrides", [])
    if overrides is None:
        overrides = []
    if not isinstance(overrides, list):
        report.add("SRD080", "error", str(path),
                   "root_overrides is not a list")
        overrides = []
    seen_overrides = set()
    overridden = set()
    for index, entry in enumerate(overrides):
        where = "root_overrides[%d]" % index
        if not isinstance(entry, dict):
            report.add("SRD080", "error", str(path),
                       "%s is not an object" % where)
            continue
        extra = sorted(set(entry) - {
            "original_root", "os", "new_root",
            "add_replace_path", "replace_path"})
        if extra:
            report.add("SRD076", "warning", str(path),
                       "%s has unknown key(s): %s (possible typo)"
                       % (where, ", ".join(extra)))
        original_value = entry.get("original_root")
        original = _CLOUD_ROOT_BY_LOWER.get(
            original_value.strip().lower()
            if isinstance(original_value, str) else "")
        new_value = entry.get("new_root")
        new_root = _CLOUD_ROOT_BY_LOWER.get(
            new_value.strip().lower()
            if isinstance(new_value, str) else "")
        os_value = _cloud_os(entry.get("os"))
        if original is None or new_root is None:
            report.add("SRD080", "error", str(path),
                       "%s maps %r to %r; both must be documented "
                       "Steam Cloud roots"
                       % (where, original_value, new_value))
            continue
        if os_value is None or os_value == "All":
            report.add("SRD080", "error", str(path),
                       "%s os is %r; an override targets one OS "
                       "(Windows, Mac or Linux)"
                       % (where, entry.get("os")))
            continue
        overridden.add((original, os_value))
        if original not in declared:
            report.add("SRD080", "warning", str(path),
                       "%s overrides %s, but no root path "
                       "declares that root; the override does "
                       "nothing" % (where, original),
                       "Add the root path, or remove the "
                       "override.")
        elif any(restriction != "All"
                 for restriction in declared[original]):
            report.add("SRD080", "error", str(path),
                       "%s overrides %s, but that root path is "
                       "OS-restricted; overrides only apply to "
                       "cross-platform (All) root paths"
                       % (where, original),
                       "Set the root path OS restriction to All "
                       "and let overrides remap it per OS.")
        if (original, os_value) in seen_overrides:
            report.add("SRD080", "warning", str(path),
                       "%s duplicates the %s override for %s"
                       % (where, os_value, original),
                       "Keep one override per root and OS.")
        seen_overrides.add((original, os_value))
        for key in ("add_replace_path", "replace_path"):
            for problem in _cloud_subdirectory_problems(
                    entry.get(key)):
                report.add("SRD080", "error", str(path),
                           "%s %s %s" % (where, key, problem))
    # A root that only exists on one OS, declared cross-platform
    # with no override for the other desktop OSes, silently stops
    # syncing there; the same holds for an explicit restriction.
    for root, restrictions in declared.items():
        root_os = _cloud_root_os(root)
        for restriction in restrictions:
            if restriction != "All":
                report.add("SRD080", "warning", str(path),
                           "root path %s is restricted to %s; "
                           "saves will not sync to other "
                           "platforms" % (root, restriction),
                           "Use All plus root overrides if the "
                           "game ships on more than one OS; "
                           "baseline this if it does not.")
            elif root_os != "All" and not any(
                    target == root for target, _os in overridden):
                report.add("SRD080", "warning", str(path),
                           "root path %s only exists on %s and "
                           "has no root override; saves will "
                           "not sync to other platforms"
                           % (root, root_os),
                           "Add root overrides for the other "
                           "OSes the game ships on, or baseline "
                           "this for a single-platform game.")

    expected = data.get("expected_files", [])
    if expected is None:
        expected = []
    if not isinstance(expected, list):
        report.add("SRD081", "error", str(path),
                   "expected_files is not a list")
        expected = []
    total = 0
    largest = 0
    valid_expected = 0
    for index, entry in enumerate(expected):
        where = "expected_files[%d]" % index
        if not isinstance(entry, dict):
            report.add("SRD081", "error", str(path),
                       "%s is not an object with name and "
                       "max_bytes" % where)
            continue
        size = entry.get("max_bytes", entry.get("bytes"))
        if not _is_positive_int(size):
            report.add("SRD081", "error", str(path),
                       "%s max_bytes is %r; give the largest "
                       "size this file can reach, in bytes"
                       % (where, size))
            continue
        valid_expected += 1
        total += size
        largest = max(largest, size)
        name = entry.get("name", where)
        if size >= CLOUD_SINGLE_FILE_LARGE_BYTES:
            report.add("SRD081", "warning", str(path),
                       "expected cloud file %s can reach %d "
                       "bytes; files this large sync slowly and "
                       "risk conflicts" % (name, size),
                       "Split the save, or store only the "
                       "changing part in Steam Cloud.")
        elif size > CLOUD_SINGLE_FILE_WARN_BYTES:
            report.add("SRD081", "warning", str(path),
                       "expected cloud file %s can reach %d "
                       "bytes, over the 100 MB single-file "
                       "cloud limit" % (name, size),
                       "Split the save into smaller files.")
    if valid_expected:
        if max_files is not None and valid_expected > max_files:
            report.add("SRD081", "error", str(path),
                       "%d expected cloud files exceed "
                       "max_files_per_user %d; the extra files "
                       "would not sync"
                       % (valid_expected, max_files),
                       "Raise max_files_per_user or sync fewer "
                       "files.")
        if quota is not None and total > quota:
            report.add("SRD081", "error", str(path),
                       "expected cloud files total %d bytes, "
                       "over byte_quota_per_user %d; saves "
                       "would stop syncing once full"
                       % (total, quota),
                       "Raise the quota or shrink the saves.")
        elif quota is not None and total > quota * 4 // 5:
            report.add("SRD077", "warning", str(path),
                       "expected cloud files total %d bytes, "
                       "over 80%% of byte_quota_per_user %d; "
                       "one larger save can fill it"
                       % (total, quota),
                       "Leave headroom above the expected "
                       "total.")
        if quota is not None and max_files is not None \
                and quota < max_files * largest:
            report.add("SRD077", "warning", str(path),
                       "byte_quota_per_user %d cannot hold "
                       "max_files_per_user %d files at the "
                       "largest expected size %d bytes"
                       % (quota, max_files, largest),
                       "Align the quota and file-count cap "
                       "with the real save sizes.")



# ---------------------------------------------------------------------------
# SteamPipe build script (VDF / KeyValues) checks
# ---------------------------------------------------------------------------
#
# SteamPipe upload scripts are Valve KeyValues text: quoted or unquoted
# key/value pairs, nested sections in braces, // comments, duplicate keys
# (FileMapping and FileExclusion are declared repeatedly) and optional
# platform conditionals such as [$WIN32] after a pair.  The parser below
# preserves duplicate keys and key order, looks keys up case-insensitively,
# and reports syntax problems as findings instead of raising.

# Real SteamPipe and install scripts nest only a handful of levels.  Cap
# section nesting well below Python's recursion limit so a hostile or
# corrupt script is reported as a parse finding instead of crashing the
# checker with RecursionError.
VDF_MAX_DEPTH = 100


class VDFError(Exception):
    def __init__(self, message, line):
        super().__init__(message)
        self.message = message
        self.line = line


@dataclass
class VDFNode:
    key: str
    value: object = None        # str for a pair, None for a section
    children: list = field(default_factory=list)
    line: int = 0
    # True when a quoted value contained a backslash that was not part of
    # an escape (\\ or \"): install scripts must escape backslashes.
    unescaped_backslash: bool = False
    # Platform conditional(s) attached to this pair/section, e.g.
    # "[$WIN32]".  SteamCMD evaluates these against the build machine;
    # the checker cannot, so conditional entries are never treated as
    # unconditional facts.
    conditional: str = ""

    @property
    def is_section(self):
        return self.value is None

    def named(self, name):
        low = name.lower()
        return [c for c in self.children if c.key.lower() == low]

    def first(self, name):
        found = self.named(name)
        return found[0] if found else None

    def scalar(self, name, default=None):
        node = self.first(name)
        if node is None or node.is_section:
            return default
        return node.value


def _vdf_tokens(text):
    """Yield (kind, value, line, unescaped_backslash) tokens.

    kind is 'string', '{', '}' or 'conditional'.
    """
    i = 0
    line = 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in "{}":
            yield (ch, ch, line, False)
            i += 1
            continue
        if ch == "[" and i + 1 < n and text[i + 1] in "$!":
            end = text.find("]", i)
            if end == -1:
                raise VDFError("unterminated conditional", line)
            yield ("conditional", text[i:end + 1], line, False)
            i = end + 1
            continue
        if ch == '"':
            start_line = line
            i += 1
            out = []
            unescaped = False
            closed = False
            while i < n:
                c = text[i]
                if c == '"':
                    closed = True
                    i += 1
                    break
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt in ('\\', '"'):
                        out.append(nxt)
                        i += 2
                        continue
                    # Not an escape: keep both characters (a Windows
                    # path such as C:\Games) and remember it happened.
                    unescaped = True
                    out.append(c)
                    i += 1
                    continue
                if c == "\n":
                    line += 1
                out.append(c)
                i += 1
            if not closed:
                raise VDFError("unterminated quoted string", start_line)
            yield ("string", "".join(out), start_line, unescaped)
            continue
        # Unquoted token: runs to whitespace or a brace.
        start = i
        start_line = line
        while i < n and text[i] not in " \t\r\n{}":
            if text.startswith("//", i) and i > start:
                break
            i += 1
        yield ("string", text[start:i], start_line, False)


def parse_vdf(text):
    """Parse KeyValues text and return the single root VDFNode.

    Raises VDFError (with a 1-based line) on any syntax problem.
    """
    tokens = list(_vdf_tokens(text))
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def advance():
        tok = peek()
        pos[0] += 1
        return tok

    def collect_conditionals():
        found = []
        while peek() is not None and peek()[0] == "conditional":
            found.append(advance()[1])
        return found

    def parse_pairs(end_kind, depth):
        pairs = []
        while True:
            tok = peek()
            if tok is None:
                if end_kind is not None:
                    raise VDFError("missing closing '}'",
                                   tokens[-1][2] if tokens else 1)
                return pairs
            if tok[0] == "}":
                if end_kind is None:
                    raise VDFError("unexpected '}'", tok[2])
                advance()
                return pairs
            if tok[0] != "string":
                raise VDFError("expected a key, found %r" % tok[1], tok[2])
            key_tok = advance()
            conditionals = collect_conditionals()
            nxt = peek()
            if nxt is None:
                raise VDFError("key %r has no value or section"
                               % key_tok[1], key_tok[2])
            if nxt[0] == "{":
                if depth >= VDF_MAX_DEPTH:
                    raise VDFError(
                        "section nesting exceeds the maximum depth of %d"
                        % VDF_MAX_DEPTH, key_tok[2])
                advance()
                children = parse_pairs("}", depth + 1)
                node = VDFNode(key_tok[1], None, children, key_tok[2])
            elif nxt[0] == "string":
                value_tok = advance()
                node = VDFNode(key_tok[1], value_tok[1], [],
                               key_tok[2], value_tok[3])
            else:
                raise VDFError("expected a value or '{' after key %r"
                               % key_tok[1], nxt[2])
            conditionals.extend(collect_conditionals())
            node.conditional = " ".join(conditionals)
            pairs.append(node)

    roots = parse_pairs(None, 0)
    if not roots:
        raise VDFError("file is empty", 1)
    if len(roots) > 1:
        raise VDFError("expected one root section, found %d top-level keys"
                       % len(roots), roots[1].line)
    return roots[0]


def _read_vdf_file(path):
    """Return (root_node, error_message, error_line)."""
    if not _is_regular_file(path):
        return None, "not a regular file", 0
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return None, "cannot read file: %s" % exc, 0
    # SteamPipe scripts are usually UTF-8, sometimes with a BOM; fall back
    # to latin-1 so a stray byte never crashes the check.
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    try:
        return parse_vdf(text), None, 0
    except VDFError as exc:
        return None, exc.message, exc.line


def _is_absolute_vdf_path(value):
    v = value.strip()
    return (
        v.startswith("/")
        # A single leading backslash is rooted on the current drive
        # ("\evil"), and "C:evil" is drive-relative; both escape the
        # content root / depot just like a fully absolute path.
        or v.startswith("\\")
        or re.match(r"^[A-Za-z]:", v) is not None
    )


def _normalise_vdf_path(value):
    """Windows separators to posix, drop a leading ./, keep .. visible."""
    v = value.strip().replace("\\", "/")
    while v.startswith("./"):
        v = v[2:]
    return v


def _resolve_vdf_path(base_dir, value):
    """Resolve a script-relative path against the script's folder."""
    v = _normalise_vdf_path(value)
    if _is_absolute_vdf_path(value):
        # A Windows absolute path cannot be resolved on this machine;
        # return it as-is so existence checks simply fail.
        return Path(v)
    return Path(base_dir) / v


def _positive_int(value):
    if value is None:
        return None
    text = str(value).strip()
    if not re.fullmatch(r"[0-9]+", text):
        return None
    number = int(text)
    return number if number > 0 else None


APP_BUILD_KEYS = {
    "appid", "desc", "buildoutput", "contentroot", "setlive",
    "preview", "local", "depots",
}
DEPOT_BUILD_KEYS = {
    "depotid", "contentroot", "filemapping", "fileexclusion",
    "fileproperties", "installscript",
}
FILE_MAPPING_KEYS = {"localpath", "depotpath", "recursive"}
FILE_PROPERTIES_KEYS = {"localpath", "attributes"}


def _check_unknown_keys(report, node, known, where, script_name):
    for child in node.children:
        if child.key.lower() not in known:
            report.add(
                "SRD137", "warning", script_name,
                "unknown key %r in %s (line %d); possible typo"
                % (child.key, where, child.line),
                "SteamPipe silently ignores keys it does not know; "
                "check the spelling against the Steamworks docs.")


def _report_conditional(report, node, what, script_name):
    """Info finding: a platform conditional cannot be evaluated here."""
    report.add(
        "SRD147", "info", script_name,
        "%s at line %d is conditional on %s; whether it applies "
        "depends on the build machine, so it is not treated as "
        "unconditional" % (what, node.line, node.conditional),
        "Check the conditional against every platform this depot "
        "ships to; SteamCMD evaluates it at upload time.")


def _check_duplicate_scalars(report, node, where, script_name,
                             repeatable=()):
    """Warn when a scalar key is declared more than once.

    Only the first value is used by this checker (and, as far as the
    docs say, by SteamPipe), so later values -- a second LocalPath
    pointing at a missing file, a second Recursive -- would otherwise
    be silently ignored.  Variants distinguished only by platform
    conditionals are reported as conditional instead of duplicates.
    """
    groups = {}
    for child in node.children:
        if child.is_section or child.key.lower() in repeatable:
            continue
        groups.setdefault(child.key.lower(), []).append(child)
    for _low, nodes in sorted(groups.items()):
        if len(nodes) < 2:
            continue
        conditionals = [n.conditional for n in nodes]
        if all(conditionals) and len(set(conditionals)) == len(nodes):
            report.add(
                "SRD147", "info", script_name,
                "key %r in %s has %d conditional variants (%s); "
                "which one applies depends on the build machine"
                % (nodes[0].key, where, len(nodes),
                   ", ".join(conditionals)),
                "Verify each variant for the platforms this depot "
                "ships to.")
        else:
            report.add(
                "SRD137", "warning", script_name,
                "key %r in %s is declared %d times (lines %s); "
                "only the first value %r is used"
                % (nodes[0].key, where, len(nodes),
                   ", ".join(str(n.line) for n in nodes),
                   nodes[0].value),
                "Remove the duplicates; later values are ignored "
                "and can hide a wrong path or setting.")


def _path_key(rel):
    """Collision key for depot/content paths.

    Windows and macOS filesystems fold case, and macOS also folds
    Unicode normalization, so paths that differ only in either still
    collide in the depot.
    """
    return unicodedata.normalize("NFC", rel).casefold()


def _list_content_files(root):
    """All non-directory entries under root: {rel_posix: (rel, size)}.

    Keys keep the exact relative path: two files differing only in
    case (A.txt / a.txt) are distinct entries on a case-sensitive
    filesystem and must both be counted (their collision is reported
    separately), not silently merged by a lowercased key.
    Symbolic links are listed but never followed.

    Relative paths are derived by stripping the root prefix from the
    walk's directory string instead of ``Path.relative_to`` per file:
    on a 20,000-file content tree the pathlib call (which re-parses and
    compares path parts for every file) cost several seconds, while
    the walk already hands us each directory as ``root`` plus a suffix.
    """
    root_str = os.path.normpath(os.fspath(root))
    if root_str == ".":
        prefix = ""
    elif root_str.endswith(os.sep):
        prefix = root_str
    else:
        prefix = root_str + os.sep
    files = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(dirpath, d))]
        dir_norm = os.path.normpath(os.fspath(dirpath))
        if dir_norm == root_str:
            rel_dir = ""
        elif prefix:
            rel_dir = dir_norm[len(prefix):]
        else:
            rel_dir = dir_norm
        if os.sep != "/":
            rel_dir = rel_dir.replace(os.sep, "/")
        for filename in filenames:
            rel = "%s/%s" % (rel_dir, filename) if rel_dir else filename
            try:
                size = os.lstat(os.path.join(dirpath, filename)).st_size
            except OSError:
                size = 0
            files[rel] = (rel, size)
    return files


def _pattern_segments(pattern):
    return [seg for seg in _normalise_vdf_path(pattern).split("/")
            if seg not in ("", ".")]


def _has_wildcard(segment):
    # Character classes ([12], [!a]) are wildcards too: x[12].txt must
    # match x1.txt exactly like x[12]*.txt does.
    return ("*" in segment or "?" in segment
            or re.search(r"\[[^\]]+\]", segment) is not None)


def _segments_match(pattern_segments, rel_segments):
    """Segment-wise match; a '**' segment spans zero or more segments.

    Matching is case-insensitive and each pattern segment matches
    exactly one path segment, so 'data/*.pdb' does not reach into
    subfolders the way a plain fnmatch over the whole path would.
    """
    if not pattern_segments:
        return not rel_segments
    head, rest = pattern_segments[0], pattern_segments[1:]
    if head == "**":
        return any(_segments_match(rest, rel_segments[i:])
                   for i in range(len(rel_segments) + 1))
    if not rel_segments:
        return False
    return (fnmatch.fnmatchcase(rel_segments[0].casefold(),
                                head.casefold())
            and _segments_match(rest, rel_segments[1:]))


def _match_mapping(pattern, recursive, content_files):
    """Match a LocalPath pattern against the content tree.

    Returns {source_rel: subpath} where subpath is the part of the
    source path preserved under DepotPath.  With Recursive on, a pattern
    also matches deeper in the tree (a single-segment pattern matches the
    basename at any depth); with it off, only the depth the pattern
    itself reaches is matched.  A '**' segment spans any depth either
    way.  Matching is case-insensitive, so case-only duplicate files
    both match (and then collide in the depot).
    """
    segments = _pattern_segments(pattern)
    if not segments:
        return {}
    wildcard_at = None
    for index, seg in enumerate(segments):
        if _has_wildcard(seg):
            wildcard_at = index
            break
    matched = {}

    if wildcard_at is None:
        exact_key = _path_key("/".join(segments))
        for rel in content_files:
            if _path_key(rel) == exact_key:
                matched[rel] = rel.rsplit("/", 1)[-1]
        if matched:
            return matched
        for rel in content_files:
            rel_segments = rel.split("/")
            if len(rel_segments) <= len(segments):
                continue
            if _path_key("/".join(rel_segments[:len(segments)])) \
                    != exact_key:
                continue
            below = "/".join(rel_segments[len(segments):])
            if recursive or "/" not in below:
                matched[rel] = below
        return matched

    prefix_segments = segments[:wildcard_at]
    rest = segments[wildcard_at:]
    prefix_key = _path_key("/".join(prefix_segments))
    for rel in content_files:
        rel_segments = rel.split("/")
        if prefix_segments:
            if len(rel_segments) <= len(prefix_segments):
                continue
            if _path_key("/".join(rel_segments[:len(prefix_segments)])) \
                    != prefix_key:
                continue
            candidate = rel_segments[len(prefix_segments):]
        else:
            candidate = rel_segments
        if not candidate:
            continue
        if "**" in rest:
            if _segments_match(rest, candidate):
                matched[rel] = "/".join(candidate)
        elif not recursive:
            if len(candidate) == len(rest) \
                    and _segments_match(rest, candidate):
                matched[rel] = "/".join(candidate)
        else:
            head_matches = (
                len(candidate) >= len(rest)
                and _segments_match(rest, candidate[:len(rest)])
            )
            basename_matches = (
                len(rest) == 1
                and fnmatch.fnmatchcase(candidate[-1].casefold(),
                                        rest[0].casefold())
            )
            if head_matches or basename_matches:
                matched[rel] = "/".join(candidate)
    return matched


def _exclusion_matches(pattern, rel):
    """Whether a FileExclusion pattern removes rel from the depot.

    A pattern without a slash matches the basename at any depth
    ('*.pdb'); a pattern with slashes matches segment by segment
    ('data/*.pdb' reaches only direct children, 'data/**/*.pdb' any
    depth under data).  A plain folder pattern ('data/sub') removes
    everything under that folder.
    """
    pat = _normalise_vdf_path(pattern).strip("/")
    if not pat:
        return False
    rel_segments = rel.split("/")
    pat_segments = _pattern_segments(pat)
    if not any(_has_wildcard(seg) for seg in pat_segments):
        if len(pat_segments) == 1:
            return _path_key(rel_segments[-1]) == _path_key(pat)
        return (_path_key("/".join(rel_segments[:len(pat_segments)]))
                == _path_key(pat))
    if len(pat_segments) == 1:
        return fnmatch.fnmatchcase(rel_segments[-1].casefold(),
                                   pat_segments[0].casefold())
    return _segments_match(pat_segments, rel_segments)


@dataclass
class _DepotResult:
    content_root: object = None
    mapped: dict = field(default_factory=dict)      # dest key -> [(src, dest)]
    sources: set = field(default_factory=set)        # final source rels
    excluded: set = field(default_factory=set)       # excluded source rels
    sizes: dict = field(default_factory=dict)        # source rel -> size
    # Depot destination keys an InstallScript runs: a silent
    # first-run dependency installer is the supported pattern, so
    # it is not an external-installer trace (SRD088).
    install_processes: set = field(default_factory=set)

    @property
    def file_count(self):
        """Distinct (source, destination) pairs that will upload.

        Case-only duplicates (A.txt / a.txt) share a destination key
        but are two files, so counting destination keys alone would
        undercount them.
        """
        return len({(src, dest_key)
                    for dest_key, copies in self.mapped.items()
                    for src, _dest in copies})


def _check_install_script(report, value, content_root, content_files,
                          depot, script_name):
    rel = _normalise_vdf_path(value)
    if _is_absolute_vdf_path(value) or rel == ".." \
            or rel.startswith("../") or "/../" in rel:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r points outside the content root"
                   % value,
                   "The install script must live inside ContentRoot "
                   "and ship in the depot.")
        return
    rel_key = _path_key(rel)
    actual = [candidate for candidate in content_files
              if _path_key(candidate) == rel_key]
    if not actual:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r does not exist in the content root"
                   % value,
                   "Create the file or fix the InstallScript path.")
        return
    rel = actual[0]
    if rel in depot.excluded:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r is removed by a FileExclusion" % value,
                   "The install script must be included in the depot; "
                   "narrow the exclusion pattern.")
    elif rel not in depot.sources:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r is not matched by any FileMapping"
                   % value,
                   "Add a FileMapping that includes the install "
                   "script in the depot.")
    else:
        # Steam looks for the script at the path named in the depot
        # script, so a mapping that relocates it to another depot
        # folder leaves Steam unable to find it where it expects.
        dests = [dest for copies in depot.mapped.values()
                 for src_rel, dest in copies if src_rel == rel]
        if dests and _path_key(rel) not in {_path_key(d) for d in dests}:
            report.add("SRD131", "warning", script_name,
                       "InstallScript %r is mapped to %r in the depot "
                       "instead of its own path"
                       % (value, ", ".join(sorted(set(dests)))),
                       "Map the install script to the same depot path "
                       "the InstallScript key names; Steam looks for "
                       "it there.")
    root, error, line = _read_vdf_file(Path(content_root) / rel)
    if error is not None:
        report.add("SRD132", "error", rel,
                   "install script does not parse: %s (line %d)"
                   % (error, line),
                   "Fix the KeyValues syntax; Steam will not run a "
                   "script it cannot parse.")
        return
    if root.key.lower() != "installscript":
        report.add("SRD132", "error", rel,
                   "install script root key is %r, expected "
                   "'InstallScript'" % root.key,
                   "Wrap the script in an InstallScript section.")
        return

    def walk(node):
        if node.unescaped_backslash:
            report.add("SRD134", "warning", rel,
                       "unescaped single backslash in %r value "
                       "(line %d)" % (node.key, node.line),
                       "In install scripts, write paths with doubled "
                       "backslashes (C:\\\\Games\\\\tool.exe).")
        for child in node.children:
            walk(child)

    walk(root)
    if not root.is_section or not root.children:
        report.add("SRD132", "warning", rel,
                   "install script is empty and does nothing",
                   "Add a 'Run Process' or 'Registry' section, or "
                   "remove the InstallScript key.")
        return
    # Steam silently ignores sections it does not know, so a typo
    # such as 'Run Proces' would otherwise pass as a clean script
    # that installs nothing.  Registry subkeys are hive paths and
    # value names, so only the top level is checked there.
    for child in root.children:
        if child.key.lower() not in ("run process", "registry"):
            report.add("SRD137", "warning", rel,
                       "unknown key %r in InstallScript (line %d); "
                       "possible typo" % (child.key, child.line),
                       "Steam only runs 'Run Process' and 'Registry' "
                       "sections; check the spelling.")
    for run in root.named("Run Process"):
        if run.conditional:
            _report_conditional(report, run, "'Run Process'", rel)
            continue
        if not run.is_section or run.scalar("Process 1") is None:
            report.add("SRD132", "error", rel,
                       "'Run Process' has no 'Process 1' entry",
                       "Process 1 is the required key naming the "
                       "installer to run.")
            if not run.is_section:
                continue
        for child in run.children:
            low = child.key.lower()
            if low != "hasrunkey" and not re.fullmatch(
                    r"(process|command) [0-9]+", low):
                report.add("SRD137", "warning", rel,
                           "unknown key %r in 'Run Process' "
                           "(line %d); possible typo"
                           % (child.key, child.line),
                           "Expected 'Process N', 'Command N' or "
                           "'HasRunKey'; Steam ignores other keys.")
        processes = {}
        commands = {}
        for child in run.children:
            match = re.fullmatch(r"(process|command) ([0-9]+)",
                                 child.key.lower())
            if match and not child.is_section:
                target = processes if match.group(1) == "process" \
                    else commands
                target.setdefault(int(match.group(2)), child)
        for number in sorted(processes):
            node = processes[number]
            if node.conditional:
                _report_conditional(
                    report, node, "'Process %d'" % number, rel)
                continue
            _check_install_process(report, rel, number, node.value,
                                   content_files, depot)
            command = commands.get(number)
            command_text = command.value.lower() \
                if command is not None else ""
            if not re.search(
                    r"(^|[\s\"'])(/|--?)"
                    r"(silent|quiet|verysilent|passive|qn)\b",
                    command_text) \
                    and "/s" not in command_text.split():
                report.add("SRD133", "warning", rel,
                           "'Process %d' has no silent/quiet argument"
                           % number,
                           "Install scripts run without user "
                           "interaction; pass the installer's silent "
                           "flag in 'Command %d' (for example /silent, "
                           "/quiet, /qn or /passive)." % number)


# Windows system tools an install script may legitimately run from
# the player's machine instead of shipping in the depot.
_SYSTEM_PROCESS_NAMES = {
    "cmd.exe", "cscript.exe", "dism.exe", "msiexec.exe", "net.exe",
    "pnputil.exe", "powershell.exe", "reg.exe", "regsvr32.exe",
    "robocopy.exe", "rundll32.exe", "sc.exe", "wscript.exe",
    "xcopy.exe",
}


def _check_install_process(report, rel, number, value, content_files,
                           depot):
    """Verify a 'Process N' installer actually ships in the depot.

    The path is resolved against the installed layout (the mapped
    depot destinations), not the content root: a file that exists
    locally but is excluded, unmapped, or mapped elsewhere will not
    be at that path on the player's machine.
    """
    text = str(value).strip().strip('"').strip()
    if not text:
        report.add("SRD132", "error", rel,
                   "'Process %d' is empty" % number,
                   "Name the installer to run, for example "
                   "%INSTALLDIR%\\\\redist\\\\setup.exe.")
        return
    path = text.replace("\\", "/")
    match = re.match(r"(?i)%installdir%(/|$)", path)
    if match:
        path = path[match.end():]
    elif "%" in path:
        # Another environment variable (%WINDIR% and friends) names a
        # file on the player's machine that cannot be checked here.
        return
    elif _is_absolute_vdf_path(text):
        report.add("SRD132", "warning", rel,
                   "'Process %d' path %r is outside the install "
                   "directory and cannot be verified"
                   % (number, value),
                   "Ship the installer in the depot and name it with "
                   "%INSTALLDIR% so it exists on player machines.")
        return
    while path.startswith("./"):
        path = path[2:]
    if not path or path == ".." or path.startswith("../") \
            or "/../" in path:
        report.add("SRD132", "error", rel,
                   "'Process %d' path %r escapes the install "
                   "directory" % (number, value),
                   "The installer must live inside the install "
                   "directory and ship in the depot.")
        return
    if "/" not in path and path.lower() in _SYSTEM_PROCESS_NAMES:
        return
    if _path_key(path) in depot.mapped:
        depot.install_processes.add(_path_key(path))
        return
    actual = [candidate for candidate in content_files
              if _path_key(candidate) == _path_key(path)]
    if actual and actual[0] in depot.excluded:
        reason = "is removed by a FileExclusion"
    elif actual and actual[0] not in depot.sources:
        reason = "is not matched by any FileMapping"
    elif actual:
        dests = sorted({dest for copies in depot.mapped.values()
                        for src_rel, dest in copies
                        if src_rel == actual[0]})
        reason = "is mapped to %s in the depot instead" \
            % ", ".join(dests)
    else:
        reason = "does not exist in the content root"
    report.add("SRD131", "error", rel,
               "'Process %d' installer %r %s, so it will not be at "
               "that path after install" % (number, value, reason),
               "Ship the installer in the depot at the path the "
               "install script runs, or fix the Process path.")


def _depot_has_executable(result, content_root):
    """Whether the final mapped set contains a launchable binary.

    Destination paths decide the .app bundle shape: a macOS executable
    only counts when it still lands directly in
    ``<name>.app/Contents/MacOS/`` in the depot, as a Mach-O binary
    or an executable script with a shebang (a plain text file with
    only the execute bit is not a launcher).  A .exe must really be
    a PE file; extensionless (or .x86/.x86_64) files must sniff as
    ELF or Mach-O, matching the build-folder classification.  A
    binary landing inside a flagged residue / .dSYM / DoNotShip
    folder does not count: that folder is being told to leave the
    depot, so it cannot also satisfy the executable requirement.
    """
    for copies in result.mapped.values():
        for src_rel, dest in copies:
            path = Path(content_root) / src_rel
            segments = dest.split("/")
            if any(_is_flagged_dir_segment(seg)
                   for seg in segments[:-1]):
                continue
            for index, segment in enumerate(segments[:-1]):
                if segment.lower().endswith(".app") \
                        and [s.lower() for s in
                             segments[index + 1:index + 3]] == [
                            "contents", "macos"] \
                        and index + 3 == len(segments) - 1:
                    sniffed = sniff_executable(path)
                    if sniffed is not None and sniffed[0] == "macho" \
                            and not _macho_is_32bit_only(path):
                        return True
                    if os.name != "nt" and _is_regular_file(path) \
                            and os.access(path, os.X_OK):
                        try:
                            with open(path, "rb") as fh:
                                if fh.read(2) == b"#!":
                                    return True
                        except OSError:
                            pass
            name = segments[-1]
            low = name.lower()
            ext = os.path.splitext(low)[1]
            if ext == ".exe":
                # An MZ signature alone is not a launchable PE: the
                # machine type must actually parse, with no parse
                # error and no DLL characteristic flag, before the
                # depot counts as shipping a binary.
                info = parse_pe(path)
                if info.machine is not None and info.error is None \
                        and not info.is_dll:
                    return True
            elif ext == "" or low.endswith((".x86_64", ".x86")):
                sniffed = sniff_executable(path)
                if sniffed is not None and sniffed[0] == "elf":
                    return True
                if sniffed is not None and sniffed[0] == "macho" \
                        and not _macho_is_32bit_only(path):
                    return True
    return False


def _check_depot_final_set(report, result, depot_id, script_name,
                           content_files, scan_content):
    """Deeper checks over the files that will actually ship.

    Runs per depot over the unique mapped sources, so a file excluded
    by FileExclusion is never flagged here and a source copied to
    several destinations is reported once per code, not once per
    copy.  Judgement uses the destination paths -- what players
    actually receive -- so relocating a file into a .git, DoNotShip,
    .env or .pdb folder is still caught, while residue relocated to
    a clean destination is not a false warning.  Dangerous source
    names (steam_appid.txt, secrets, symbols, DoNotShip content)
    still count when renamed, because the content ships either way.
    Content scanning is opt-in (--scan-content) because reading
    every mapped file can be slow on a large depot.
    """
    if not result.mapped:
        return
    if not _depot_has_executable(result, result.content_root):
        report.add("SRD143", "warning", script_name,
                   "depot %s maps no executable (.exe, .app bundle, "
                   "or ELF/Mach-O binary)" % depot_id,
                   "Fine for a content-only depot; otherwise check "
                   "the FileMapping patterns and exclusions so the "
                   "game binary ships.")
    dests_by_source = {}
    for copies in result.mapped.values():
        for src_rel, dest in copies:
            dests_by_source.setdefault(src_rel, []).append(dest)
    for src_rel in sorted(result.sources):
        dests = dests_by_source.get(src_rel, [])
        # A backslash inside a source filename is a separator in
        # the depot, so split it the same way for source checks.
        src_segments = src_rel.replace("\\", "/").split("/")
        name = src_segments[-1]
        low = name.lower()
        ext = os.path.splitext(low)[1]
        dest_segments = [dest.split("/") for dest in dests]
        dest_names = [segs[-1] for segs in dest_segments]
        dest_exts = {os.path.splitext(n.lower())[1]
                     for n in dest_names}
        path = Path(result.content_root) / src_rel
        is_link = os.path.islink(path)
        is_regular = _is_regular_file(path)
        if is_link or not is_regular:
            report.add("SRD043", "warning", src_rel,
                       "%s is mapped into depot %s; only regular "
                       "files can ship to players"
                       % ("symbolic link" if is_link
                          else "special file (FIFO, socket or device)",
                          depot_id),
                       "Replace it with the real file contents; "
                       "SteamPipe cannot upload links or special "
                       "files as game content.")
        if any(seg.lower() == "steam_appid.txt"
               for seg in src_segments) or any(
                seg.lower() == "steam_appid.txt"
                for segs in dest_segments for seg in segs):
            report.add("SRD126", "error", src_rel,
                       "steam_appid.txt is mapped into depot %s"
                       % depot_id,
                       "It overrides the App ID Steam provides. "
                       "Exclude it with a FileExclusion.")
        if low.endswith(".pdb") or any(
                seg.lower().endswith(".pdb")
                for segs in dest_segments for seg in segs):
            report.add("SRD127", "warning", src_rel,
                       "debug symbol file is mapped into depot %s"
                       % depot_id,
                       "Exclude *.pdb from the depot; keep symbols "
                       "for crash reports elsewhere.")
        if any(_is_secret_filename(seg) for seg in src_segments) \
                or any(_is_secret_filename(seg)
                       for segs in dest_segments for seg in segs):
            report.add("SRD128", "error", src_rel,
                       "secret / credential file is mapped into "
                       "depot %s" % depot_id,
                       "Remove it from the content root and rotate "
                       "the credential; players receive everything "
                       "in the depot.")
        if any(_is_donotship_dir(seg) for seg in src_segments) \
                or any(_is_donotship_dir(seg)
                       for segs in dest_segments for seg in segs):
            report.add("SRD129", "error", src_rel,
                       "Unity 'do not ship' content "
                       "is mapped into depot %s" % depot_id,
                       "Exclude the DoNotShip folder from the "
                       "depot.")
        if any(_is_debug_crt_dll(seg) for seg in src_segments) \
                or any(_is_debug_crt_dll(seg)
                       for segs in dest_segments for seg in segs):
            report.add("SRD061", "warning", src_rel,
                       "debug C/C++ runtime DLL is mapped into "
                       "depot %s" % depot_id,
                       "This looks like a Debug build: the debug "
                       "runtime only exists on machines with Visual "
                       "Studio and must not be redistributed. Ship "
                       "a Release build instead.")
        if is_regular and (ext in ("", ".dylib", ".bundle")
                           or dest_exts.intersection(
                               ("", ".dylib", ".bundle"))) \
                and _macho_is_32bit_only(path):
            report.add("SRD063", "error", src_rel,
                       "32-bit-only Mach-O binary is mapped into "
                       "depot %s" % depot_id,
                       "Modern macOS cannot run 32-bit code at "
                       "all; rebuild as 64-bit (x86_64 and/or "
                       "arm64) before uploading.")
        if is_regular and any(
                _is_huge_executable(
                    path, candidate, content_files[src_rel][1])
                for candidate in [name] + dest_names):
            report.add("SRD087", "warning", src_rel,
                       "single executable mapped into depot %s is "
                       "%.2f GiB, around or over Valve's 2 GB "
                       "build-review guidance"
                       % (depot_id,
                          content_files[src_rel][1] / (1024 * MIB)),
                       "Do not pack the whole app into the "
                       "executable: ship assets as depot files "
                       "the game reads directly, without "
                       "temporarily unpacking them at launch.")
        # An installer an InstallScript runs is the supported
        # silent first-run pattern, not an external-installer
        # trace; a copy mapped anywhere else still counts.
        trace_dests = [
            dest for dest, dest_name in zip(dests, dest_names)
            if _is_external_installer_trace(dest_name)
            and _path_key(dest) not in result.install_processes]
        source_trace = _is_external_installer_trace(name) and not any(
            _path_key(dest) in result.install_processes
            for dest in dests)
        if trace_dests or source_trace:
            report.add("SRD088", "warning", src_rel,
                       "possible external installer/downloader "
                       "trace is mapped into depot %s" % depot_id,
                       "Steam must install everything the game "
                       "needs: do not make players run a separate "
                       "installer or download required content "
                       "outside Steam. Declare common "
                       "redistributables or use a silent "
                       "InstallScript for dependencies; if this "
                       "is only such a silent step or a tool that "
                       "never opens in place of the game, "
                       "suppress it with a baseline.")
        if is_regular and content_files[src_rel][1] == 0 \
                and ext not in (".exe", ".dll") \
                and not dest_exts.intersection((".exe", ".dll")):
            report.add("SRD017", "warning", src_rel,
                       "empty file is mapped into depot %s" % depot_id,
                       "Remove it or check the export step that "
                       "produced it.")
        if any(_is_residue_file(dest_name)
               or any(seg.lower() in RESIDUE_DIRS
                      for seg in segs[:-1])
               for dest_name, segs in zip(dest_names,
                                          dest_segments)):
            report.add("SRD144", "warning", src_rel,
                       "development residue file is mapped into "
                       "depot %s" % depot_id,
                       "Exclude logs, dumps, source/project files, "
                       "archives, OS junk and version-control/cache "
                       "folders from the depot.")
        # Plain .pdb already gets SRD127 above; other symbol files
        # and .dSYM segments count from source or destination.
        if ((_is_debug_symbol_file(name)
                and not low.endswith(".pdb"))
                or any(_is_debug_symbol_file(dest_name)
                       and not dest_name.lower().endswith(".pdb")
                       for dest_name in dest_names)
                or any(seg.lower().endswith(".dsym")
                       for seg in src_segments)
                or any(seg.lower().endswith(".dsym")
                       for segs in dest_segments for seg in segs)):
            report.add("SRD145", "warning", src_rel,
                       "debug symbol file is mapped into depot %s"
                       % depot_id,
                       "Exclude debug symbols from the depot; keep "
                       "them for crash reports elsewhere.")
        pe_exts = {e for e in dest_exts | {ext}
                   if e in (".exe", ".dll")}
        if pe_exts and is_regular:
            info = parse_pe(path)
            if info.error or info.import_error:
                report.add("SRD146", "warning", src_rel,
                           "mapped %s in depot %s cannot be parsed "
                           "as a PE file: %s"
                           % (sorted(pe_exts)[0], depot_id,
                              info.error or info.import_error),
                           "The binary may be corrupt or not a real "
                           "Windows executable; re-export it before "
                           "uploading.")
        if scan_content and is_regular:
            size = content_files[src_rel][1]
            entry = FileEntry(path, src_rel, name, size)
            _scan_secret_content(report, entry, code="SRD141",
                                 partial_code="SRD142",
                                 depot_id=depot_id)


_WINDOWS_RESERVED_NAMES = (
    {"con", "prn", "aux", "nul"}
    | {"com%d" % n for n in range(1, 10)}
    | {"lpt%d" % n for n in range(1, 10)})


def _depot_dest_problems(dest):
    """Why a destination path cannot ship as-is on Windows.

    Depot paths land on players' Windows filesystems, so reserved
    device names, forbidden characters and trailing dots/spaces in
    any segment are reported even when the build machine allows them.
    """
    problems = []
    for segment in dest.split("/"):
        if not segment:
            problems.append("empty path segment")
            continue
        stem = segment.split(".", 1)[0].casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            problems.append("reserved Windows name %r" % segment)
        bad = sorted({ch for ch in segment
                      if ch in '<>:"|?*' or ord(ch) < 32})
        if bad:
            problems.append("forbidden character(s) %s in %r"
                            % ("".join(bad), segment))
        if segment != segment.rstrip(" ."):
            problems.append("trailing dot/space in %r" % segment)
    return problems


def _check_depot(report, depot_node, depot_id, script_name, script_dir,
                 app_content_root, app_script_dir, content_cache,
                 scan_content=False):
    """Validate one depot (inline section or separate script).

    Returns a _DepotResult with the final mapped file set.
    """
    result = _DepotResult()
    _check_unknown_keys(report, depot_node, DEPOT_BUILD_KEYS,
                        "DepotBuild", script_name)
    _check_duplicate_scalars(
        report, depot_node, "DepotBuild", script_name,
        repeatable=("filemapping", "fileexclusion", "fileproperties"))

    # --- ContentRoot -------------------------------------------------
    own_root = depot_node.scalar("ContentRoot")
    if own_root is not None and _is_absolute_vdf_path(own_root):
        report.add("SRD109", "warning", script_name,
                   "depot ContentRoot %r is an absolute path" % own_root,
                   "Use a path relative to the build script so the "
                   "scripts work on any machine.")
    root_value = own_root if own_root is not None else app_content_root
    if root_value is None:
        report.add("SRD108", "error", script_name,
                   "no ContentRoot for depot %s" % depot_id,
                   "Set ContentRoot in the app or depot script to the "
                   "folder holding the build files.")
        return result
    # Relative roots resolve against the app script's folder (the depot
    # override is assumed to follow the same rule).
    base_dir = app_script_dir if app_script_dir is not None else script_dir
    content_root = _resolve_vdf_path(base_dir, root_value)
    if not content_root.is_dir():
        report.add("SRD108", "error", script_name,
                   "ContentRoot %r does not exist or is not a directory"
                   % root_value,
                   "Check the path; relative roots are resolved from "
                   "the build script's folder.")
        return result
    result.content_root = content_root
    cache_key = str(content_root)
    if cache_key not in content_cache:
        content_cache[cache_key] = _list_content_files(content_root)
    content_files = content_cache[cache_key]
    # Directory symlinks are not followed, so their contents would
    # silently ship nothing; say so once per content root.
    symlink_key = cache_key + "\0symlinked-dirs"
    if symlink_key not in content_cache:
        linked = []
        for dirpath, dirnames, _filenames in os.walk(
                content_root, followlinks=False):
            for dirname in dirnames:
                if os.path.islink(os.path.join(dirpath, dirname)):
                    linked.append(os.path.relpath(
                        os.path.join(dirpath, dirname), content_root))
        content_cache[symlink_key] = linked
        for rel in linked:
            report.add("SRD130", "warning", rel.replace(os.sep, "/"),
                       "directory symlink in the content root is "
                       "not followed; its contents will not ship",
                       "Copy the real folder into the content root "
                       "or map the files from their real location.")
    result.sizes = {rel: size
                    for rel, (_rel, size) in content_files.items()}
    # Case-only (or normalization-only) duplicate files collide on
    # Windows/macOS even though this filesystem keeps both.
    by_key = {}
    for rel in content_files:
        by_key.setdefault(_path_key(rel), []).append(rel)
    for _key, rels in sorted(by_key.items()):
        if len(rels) > 1:
            report.add("SRD123", "warning", script_name,
                       "content files %s differ only in case or "
                       "Unicode normalization and collide on "
                       "Windows/macOS" % ", ".join(sorted(rels)),
                       "Rename one of them; only one can exist in "
                       "the depot on a case-insensitive filesystem.")

    # --- FileMapping -------------------------------------------------
    mappings = depot_node.named("FileMapping")
    if not mappings:
        report.add("SRD116", "error", script_name,
                   "depot %s has no FileMapping" % depot_id,
                   "Add at least one FileMapping so the depot "
                   "contains files.")
    pre_exclusion = {}   # dest key -> [(src_rel, dest)]
    recursive_off = []   # (pattern, would_match_sources)
    for mapping in mappings:
        if not mapping.is_section:
            report.add("SRD117", "error", script_name,
                       "FileMapping at line %d is not a section"
                       % mapping.line,
                       "FileMapping needs LocalPath, DepotPath and "
                       "Recursive keys inside braces.")
            continue
        _check_unknown_keys(report, mapping, FILE_MAPPING_KEYS,
                            "FileMapping", script_name)
        _check_duplicate_scalars(report, mapping, "FileMapping",
                                 script_name)
        conditional = bool(mapping.conditional) or any(
            child.conditional for child in mapping.children)
        if conditional:
            _report_conditional(
                report,
                mapping if mapping.conditional else next(
                    c for c in mapping.children if c.conditional),
                "FileMapping", script_name)
        local_path = mapping.scalar("LocalPath")
        depot_path = mapping.scalar("DepotPath")
        if local_path is None or depot_path is None:
            missing = [name for name, val in
                       (("LocalPath", local_path),
                        ("DepotPath", depot_path)) if val is None]
            report.add("SRD117", "error", script_name,
                       "FileMapping at line %d is missing %s"
                       % (mapping.line, " and ".join(missing)),
                       "Every FileMapping needs both LocalPath and "
                       "DepotPath.")
            continue
        recursive_nodes = [n for n in mapping.named("Recursive")
                           if not n.is_section]
        recursive_values = [str(n.value).strip()
                            for n in recursive_nodes] or ["0"]
        bad_values = [v for v in recursive_values
                      if v not in ("0", "1")]
        if bad_values:
            report.add("SRD120", "error", script_name,
                       "Recursive value %r is not 0 or 1"
                       % bad_values[0],
                       "Use \"1\" to include subfolders or \"0\" for "
                       "only the depth LocalPath reaches.")
            recursive = False
        else:
            # Conditional variants (1 on one platform, 0 on another)
            # cannot be resolved here; assume the wider mapping so
            # deeper files are not silently dropped from the check.
            recursive = "1" in recursive_values
        if _is_absolute_vdf_path(local_path):
            report.add("SRD118", "error", script_name,
                       "LocalPath %r is an absolute path" % local_path,
                       "LocalPath is relative to ContentRoot; remove "
                       "the drive/leading slash.")
            continue
        depot_norm = _normalise_vdf_path(depot_path)
        depot_segments = [seg for seg in depot_norm.split("/")
                          if seg not in ("", ".")]
        if _is_absolute_vdf_path(depot_path) or ".." in depot_segments:
            report.add("SRD122", "error", script_name,
                       "DepotPath %r escapes the depot" % depot_path,
                       "DepotPath is a folder inside the depot (\"\" or "
                       "\".\" for the root); it cannot be absolute or "
                       "contain '..'.")
            continue
        depot_prefix = "/".join(depot_segments)
        matched = _match_mapping(local_path, recursive, content_files)
        if not matched:
            # A conditional mapping may legitimately match nothing on
            # this platform, so it is a warning, not a build error.
            report.add("SRD119",
                       "warning" if conditional else "error",
                       script_name,
                       "LocalPath %r matches no files in the content "
                       "root%s" % (local_path,
                                   " (conditional mapping)"
                                   if conditional else ""),
                       "Check the pattern and ContentRoot; SteamPipe "
                       "fails the build when a mapping matches "
                       "nothing.")
        if not recursive:
            deeper = _match_mapping(local_path, True, content_files)
            extra = set(deeper) - set(matched)
            if extra:
                recursive_off.append((local_path, extra))
        for src_rel, subpath in sorted(matched.items()):
            # A backslash inside a source filename is a separator in
            # the depot, so a\b.txt and a/b.txt collide there.
            subpath = subpath.replace("\\", "/")
            dest = ("%s/%s" % (depot_prefix, subpath)
                    if depot_prefix else subpath)
            pre_exclusion.setdefault(_path_key(dest), []).append(
                (src_rel, dest))

    # --- FileExclusion -----------------------------------------------
    # Only unconditional exclusions remove files from the checked
    # set: a conditional exclusion ([$LINUX]) may not apply on the
    # build machine, so files it alone would remove -- steam_appid.txt
    # included -- are still checked as shipping.
    exclusions = []
    for node in depot_node.named("FileExclusion"):
        if node.is_section:
            _check_unknown_keys(report, node, {"localpath"},
                                "FileExclusion", script_name)
            _check_duplicate_scalars(report, node, "FileExclusion",
                                     script_name)
            pattern_node = node.first("LocalPath")
            pattern = node.scalar("LocalPath")
            if pattern is None or not str(pattern).strip():
                report.add("SRD124", "warning", script_name,
                           "FileExclusion section at line %d has no "
                           "LocalPath and excludes nothing"
                           % node.line,
                           "Give the section a LocalPath pattern, or "
                           "write the exclusion as a plain "
                           "\"FileExclusion\" \"pattern\" pair.")
                continue
            conditional = bool(node.conditional) or bool(
                pattern_node is not None and pattern_node.conditional)
        else:
            pattern = node.value
            conditional = bool(node.conditional)
            if not str(pattern).strip():
                report.add("SRD124", "warning", script_name,
                           "FileExclusion at line %d is empty and "
                           "excludes nothing" % node.line,
                           "Write the pattern to exclude, for "
                           "example \"*.pdb\".")
                continue
        if conditional:
            _report_conditional(report, node, "FileExclusion",
                                script_name)
            continue
        exclusions.append(pattern)
    for pattern in exclusions:
        if not any(_exclusion_matches(pattern, rel)
                   for rel in content_files):
            report.add("SRD124", "warning", script_name,
                       "FileExclusion %r matches nothing in the "
                       "content root" % pattern,
                       "Check for a typo; an exclusion that matches "
                       "nothing excludes nothing.")
    # Excluded files count as handled even when no mapping reaches
    # them, so they do not reappear as unmapped warnings.
    for rel in content_files:
        if any(_exclusion_matches(pattern, rel)
               for pattern in exclusions):
            result.excluded.add(rel)

    for dest_key, copies in pre_exclusion.items():
        kept = [(src_rel, dest) for src_rel, dest in copies
                if src_rel not in result.excluded]
        if kept:
            result.mapped[dest_key] = kept
            for src_rel, _dest in kept:
                result.sources.add(src_rel)

    # Recursive-off mappings that leave deeper files behind.
    for pattern, extra in recursive_off:
        left = sorted(extra - result.sources - result.excluded)
        if left:
            examples = ", ".join(content_files[rel][0]
                                 for rel in left[:3])
            report.add("SRD121", "warning", script_name,
                       "LocalPath %r has Recursive off and leaves %d "
                       "deeper file(s) unmapped (%s)"
                       % (pattern, len(left), examples),
                       "Set Recursive to \"1\" if subfolder files "
                       "should ship, or add a mapping for them.")

    # --- Final depot set ---------------------------------------------
    if mappings and not result.mapped:
        report.add("SRD125", "error", script_name,
                   "depot %s ends up empty after mappings and "
                   "exclusions" % depot_id,
                   "SteamPipe will not upload an empty depot; check "
                   "LocalPath patterns and FileExclusion rules.")
    dest_keys = set(result.mapped)
    for dest_key, copies in sorted(result.mapped.items()):
        sources = {src for src, _dest in copies}
        if len(sources) > 1:
            report.add("SRD123", "warning", script_name,
                       "depot path %r is written by %d different "
                       "files (%s)"
                       % (copies[0][1], len(sources),
                          ", ".join(sorted(sources))),
                       "Only one of them can win in the depot; "
                       "rename or remap the others.")
        # A file and a folder cannot share a depot path.
        segments = dest_key.split("/")
        for index in range(1, len(segments)):
            if "/".join(segments[:index]) in dest_keys:
                report.add("SRD123", "warning", script_name,
                           "depot path %r is both a file and a "
                           "folder (for %r)"
                           % ("/".join(segments[:index]),
                              copies[0][1]),
                           "Rename one side; a depot path cannot "
                           "be a file and contain other files.")
                break
        for problem in _depot_dest_problems(copies[0][1]):
            report.add("SRD123", "warning", script_name,
                       "depot path %r has a %s"
                       % (copies[0][1], problem),
                       "Depot paths land on Windows filesystems; "
                       "rename the file or folder to a portable "
                       "name.")
    # --- FileProperties ----------------------------------------------
    for props in depot_node.named("FileProperties"):
        if props.conditional:
            # A conditional entry may not apply on this platform, so
            # its Attributes/LocalPath are not unconditional facts.
            _report_conditional(report, props, "FileProperties",
                                script_name)
            continue
        if not props.is_section:
            report.add("SRD135", "error", script_name,
                       "FileProperties at line %d is a value %r, "
                       "expected a section with LocalPath and "
                       "Attributes" % (props.line, props.value),
                       "Write FileProperties as a section, e.g. "
                       "\"FileProperties\" { \"LocalPath\" \"save.dat\" "
                       "\"Attributes\" \"userconfig\" }.")
            continue
        _check_unknown_keys(report, props, FILE_PROPERTIES_KEYS,
                            "FileProperties", script_name)
        for child in props.children:
            if child.conditional:
                _report_conditional(
                    report, child,
                    "FileProperties %s" % child.key, script_name)
        # Duplicate warnings apply to the unconditional values that
        # are actually checked; conditional variants are reported
        # above instead of being treated as plain duplicates.
        unconditional = VDFNode(
            props.key, None,
            [c for c in props.children if not c.conditional],
            props.line)
        _check_duplicate_scalars(report, unconditional,
                                 "FileProperties", script_name)

        def unconditional_node(name):
            return next((c for c in props.named(name)
                         if not c.conditional), None)

        def has_conditional(name):
            return any(c.conditional for c in props.named(name))

        attributes_node = unconditional_node("Attributes")
        if attributes_node is None:
            if not has_conditional("Attributes"):
                report.add("SRD135", "error", script_name,
                           "FileProperties at line %d has no "
                           "Attributes" % props.line,
                           "Set Attributes to userconfig or "
                           "versionedconfig.")
        elif attributes_node.is_section:
            report.add("SRD135", "error", script_name,
                       "FileProperties Attributes at line %d is a "
                       "section, expected userconfig or "
                       "versionedconfig" % attributes_node.line,
                       "Write Attributes as a plain value pair.")
        else:
            attributes = attributes_node.value
            values = [v for v in re.split(r"[,;\s]+",
                                           attributes.strip()) if v]
            bad = [v for v in values
                   if v.lower() not in ("userconfig",
                                        "versionedconfig")]
            if not values or bad:
                report.add("SRD135", "error", script_name,
                           "FileProperties Attributes %r is not "
                           "userconfig or versionedconfig" % attributes,
                           "Those are the only Attributes values "
                           "SteamPipe understands.")

        target_node = unconditional_node("LocalPath")
        if target_node is None:
            if not has_conditional("LocalPath"):
                report.add("SRD136", "error", script_name,
                           "FileProperties at line %d has no "
                           "LocalPath" % props.line,
                           "Name the depot file the Attributes "
                           "apply to.")
        elif target_node.is_section:
            report.add("SRD136", "error", script_name,
                       "FileProperties LocalPath at line %d is a "
                       "section, expected a file path"
                       % target_node.line,
                       "Write LocalPath as a plain value pair.")
        elif not target_node.value.strip():
            report.add("SRD136", "error", script_name,
                       "FileProperties LocalPath at line %d is empty"
                       % target_node.line,
                       "Name the depot file the Attributes apply to.")
        else:
            target = target_node.value
            # Segment-wise matching: 'settings.ini' does not reach
            # config/settings.ini and 'config/*.ini' does not reach
            # config/sub/deep.ini ('**' spans depths explicitly).
            # _pattern_segments also collapses '//' and './'.
            target_segments = [
                unicodedata.normalize("NFC", seg)
                for seg in _pattern_segments(target)]
            candidates = list(result.sources) + list(result.mapped)
            hit = bool(target_segments) \
                and not _is_absolute_vdf_path(target) \
                and any(
                    _segments_match(
                        target_segments,
                        unicodedata.normalize("NFC", candidate)
                        .split("/"))
                    for candidate in candidates)
            if not hit:
                report.add("SRD136", "warning", script_name,
                           "FileProperties LocalPath %r is not in the "
                           "mapped depot files" % target,
                           "The attribute applies to nothing; check "
                           "the path against the FileMapping results.")

    # --- InstallScript -------------------------------------------------
    for install_node in depot_node.named("InstallScript"):
        if install_node.conditional:
            # Whether the script applies depends on the build
            # machine; do not treat a conditional path as a fact
            # (a missing file here may be correct on other
            # platforms), matching conditional mappings/exclusions.
            _report_conditional(report, install_node, "InstallScript",
                                script_name)
            continue
        if install_node.is_section:
            report.add("SRD132", "error", script_name,
                       "InstallScript at line %d is a section, "
                       "expected a file path" % install_node.line,
                       "Write the install script path as a plain "
                       "\"InstallScript\" \"installscript.vdf\" pair.")
            continue
        _check_install_script(report, install_node.value, content_root,
                              content_files, result, script_name)

    # Final-set checks run last so InstallScript processes are
    # known when judging installer traces (SRD088).
    _check_depot_final_set(report, result, depot_id, script_name,
                           content_files, scan_content)
    return result


def _filename_id_mismatch(report, script_path, prefix, expected_id):
    match = re.fullmatch(r"%s_([0-9]+)\.vdf" % prefix,
                         Path(script_path).name, re.IGNORECASE)
    if match and expected_id is not None \
            and int(match.group(1)) != expected_id:
        report.add("SRD138", "warning", Path(script_path).name,
                   "script filename says %s but the ID inside is %s"
                   % (match.group(1), expected_id),
                   "Rename the script or fix the ID; mismatched names "
                   "cause wrong-depot uploads.")


def _report_unmapped(report, depot_results, content_cache):
    """Warn about content-root files no depot maps (per content root)."""
    by_root = {}
    for result in depot_results:
        if result.content_root is None:
            continue
        bucket = by_root.setdefault(
            str(result.content_root),
            {"sources": set(), "excluded": set()})
        bucket["sources"] |= result.sources
        bucket["excluded"] |= result.excluded
    for root_key, bucket in by_root.items():
        content_files = content_cache.get(root_key, {})
        unmapped = sorted(
            rel for rel in content_files
            if rel not in bucket["sources"]
            and rel not in bucket["excluded"])
        if unmapped:
            examples = ", ".join(unmapped[:5])
            report.add("SRD130", "warning", "",
                       "%d file(s) in the content root are not mapped "
                       "into any depot (%s%s)"
                       % (len(unmapped), examples,
                          ", ..." if len(unmapped) > 5 else ""),
                       "They will not ship. Map them, exclude them, "
                       "or move them out of the content root.")


def _check_app_script(report, script_path, count_files, content_cache,
                      scan_content=False):
    script_name = Path(script_path).name
    script_dir = Path(script_path).resolve().parent
    root, error, line = _read_vdf_file(script_path)
    if error is not None:
        report.add("SRD100", "error", script_name,
                   "build script does not parse: %s (line %d)"
                   % (error, line),
                   "Fix the KeyValues syntax; SteamPipe cannot run a "
                   "script it cannot parse.")
        return
    if root.key.lower() != "appbuild" or not root.is_section:
        report.add("SRD101", "error", script_name,
                   "root key is %r, expected 'AppBuild'" % root.key,
                   "An app build script wraps everything in an "
                   "AppBuild section.")
        return
    _check_unknown_keys(report, root, APP_BUILD_KEYS, "AppBuild",
                        script_name)
    _check_duplicate_scalars(report, root, "AppBuild", script_name)

    app_id = _positive_int(root.scalar("AppID"))
    if app_id is None:
        report.add("SRD102", "error", script_name,
                   "AppID is missing or not a positive number (%r)"
                   % root.scalar("AppID"),
                   "Set AppID to the numeric ID from Steamworks.")
    _filename_id_mismatch(report, script_path, "app_build", app_id)

    if not (root.scalar("Desc") or "").strip():
        report.add("SRD111", "warning", script_name,
                   "Desc is missing or empty",
                   "The description labels the build in Steamworks; "
                   "give it a version or date.")
    if str(root.scalar("Preview", "0")).strip() == "1":
        report.add("SRD112", "warning", script_name,
                   "Preview is 1: SteamPipe will upload nothing",
                   "Set Preview to 0 for a real upload.")
    if (root.scalar("Local") or "").strip():
        report.add("SRD113", "warning", script_name,
                   "Local is set (%r): this builds for a Local Content "
                   "Server only" % root.scalar("Local"),
                   "Clear Local for a normal Steam upload.")
    set_live = (root.scalar("SetLive") or "").strip()
    if set_live.lower() == "default":
        report.add("SRD114", "error", script_name,
                   "SetLive cannot be 'default'",
                   "The default branch can only be set live in the "
                   "Steamworks App Admin panel; use a beta branch "
                   "here or leave SetLive empty.")
    elif set_live:
        report.add("SRD115", "info", script_name,
                   "SetLive will automatically set branch %r live"
                   % set_live,
                   "Make sure that branch is meant to receive this "
                   "build immediately.")

    app_content_root = root.scalar("ContentRoot")
    if app_content_root is not None \
            and _is_absolute_vdf_path(app_content_root):
        report.add("SRD109", "warning", script_name,
                   "ContentRoot %r is an absolute path"
                   % app_content_root,
                   "Use a path relative to the build script so the "
                   "scripts work on any machine.")
    build_output = root.scalar("BuildOutput")
    if build_output is not None:
        if _is_absolute_vdf_path(build_output):
            report.add("SRD109", "warning", script_name,
                       "BuildOutput %r is an absolute path"
                       % build_output,
                       "Use a path relative to the build script so "
                       "the scripts work on any machine.")
        if app_content_root is not None:
            out_dir = _resolve_vdf_path(script_dir, build_output)
            root_dir = _resolve_vdf_path(script_dir, app_content_root)
            try:
                out_resolved = out_dir.resolve()
                root_resolved = root_dir.resolve()
                inside = out_resolved == root_resolved or \
                    root_resolved in out_resolved.parents
            except OSError:
                inside = False
            if inside:
                report.add("SRD110", "warning", script_name,
                           "BuildOutput %r is inside the content root"
                           % build_output,
                           "Build logs and manifests would land in the "
                           "content and can be mapped into the depot; "
                           "put BuildOutput outside ContentRoot.")

    depots = root.first("Depots")
    if depots is None or not depots.is_section or not depots.children:
        report.add("SRD103", "error", script_name,
                   "Depots section is missing or empty",
                   "List at least one depot ID with its depot build "
                   "script or inline section.")
        report.add("SRD139", "info", script_name,
                   "depot registration and package inclusion in "
                   "Steamworks App Admin cannot be verified locally",
                   "Confirm each depot exists in App Admin and is in "
                   "a package before uploading.")
        return

    seen_ids = set()
    depot_results = []
    for depot_entry in depots.children:
        depot_id = _positive_int(depot_entry.key)
        if depot_id is None:
            report.add("SRD104", "error", script_name,
                       "depot key %r is not a positive number"
                       % depot_entry.key,
                       "Depot keys are the numeric depot IDs from "
                       "Steamworks.")
            continue
        if depot_id in seen_ids:
            report.add("SRD104", "error", script_name,
                       "depot %d is declared more than once" % depot_id,
                       "Merge the declarations; SteamPipe uses only "
                       "one of them.")
            continue
        seen_ids.add(depot_id)

        if depot_entry.is_section:
            inline_id = depot_entry.scalar("DepotID")
            if inline_id is not None \
                    and _positive_int(inline_id) != depot_id:
                report.add("SRD106", "error", script_name,
                           "inline DepotID %r does not match depot "
                           "key %d" % (inline_id, depot_id),
                           "Make the inline DepotID match the Depots "
                           "key, or remove it.")
            result = _check_depot(
                report, depot_entry, depot_id, script_name, script_dir,
                app_content_root, script_dir, content_cache,
                scan_content=scan_content)
            depot_results.append(result)
            continue

        # Separate depot build script, referenced by filename.
        reference = (depot_entry.value or "").strip()
        depot_path = _resolve_vdf_path(script_dir, reference) \
            if reference else None
        if depot_path is None or not _is_regular_file(depot_path):
            report.add("SRD105", "error", script_name,
                       "depot script %r for depot %d does not exist"
                       % (reference, depot_id),
                       "The reference is resolved from the app "
                       "script's folder; create the file or fix the "
                       "name.")
            continue
        depot_root, depot_error, depot_line = _read_vdf_file(depot_path)
        if depot_error is not None:
            report.add("SRD100", "error", depot_path.name,
                       "depot script does not parse: %s (line %d)"
                       % (depot_error, depot_line),
                       "Fix the KeyValues syntax; SteamPipe cannot "
                       "run a script it cannot parse.")
            continue
        if depot_root.key.lower() != "depotbuild" \
                or not depot_root.is_section:
            report.add("SRD101", "error", depot_path.name,
                       "root key is %r, expected 'DepotBuild'"
                       % depot_root.key,
                       "A depot build script wraps everything in a "
                       "DepotBuild section.")
            continue
        declared = depot_root.scalar("DepotID")
        if declared is None:
            report.add("SRD107", "warning", depot_path.name,
                       "depot script has no DepotID",
                       "Add DepotID %d so the script cannot be wired "
                       "to the wrong depot." % depot_id)
        elif _positive_int(declared) != depot_id:
            report.add("SRD106", "error", depot_path.name,
                       "DepotID %r does not match depot key %d in "
                       "the app script" % (declared, depot_id),
                       "Make the depot script's DepotID match the "
                       "Depots key that references it.")
        _filename_id_mismatch(report, depot_path, "depot_build",
                              _positive_int(declared) or depot_id)
        result = _check_depot(
            report, depot_root, depot_id, depot_path.name,
            depot_path.resolve().parent, app_content_root, script_dir,
            content_cache, scan_content=scan_content)
        depot_results.append(result)

    if build_output is not None and app_content_root is None:
        # No app-level root to compare against earlier; check the
        # depot roots instead.
        out_resolved = _resolve_vdf_path(script_dir,
                                         build_output).resolve()
        for result in depot_results:
            if result.content_root is None:
                continue
            root_resolved = result.content_root.resolve()
            if out_resolved == root_resolved \
                    or root_resolved in out_resolved.parents:
                report.add("SRD110", "warning", script_name,
                           "BuildOutput %r is inside a depot content "
                           "root" % build_output,
                           "Build logs and manifests would land in "
                           "the content and can be mapped into the "
                           "depot; put BuildOutput outside "
                           "ContentRoot.")
                break
    _report_unmapped(report, depot_results, content_cache)
    if count_files:
        for result in depot_results:
            report.files += result.file_count
            report.total_bytes += sum(
                result.sizes.get(src, 0)
                for src in result.sources)
    report.add("SRD139", "info", script_name,
               "depot registration and package inclusion in "
               "Steamworks App Admin cannot be verified locally",
               "Confirm each depot exists in App Admin and is in a "
               "package before uploading.")


def _check_standalone_depot_script(report, script_path, count_files,
                                   content_cache, scan_content=False):
    script_name = Path(script_path).name
    script_dir = Path(script_path).resolve().parent
    root, error, line = _read_vdf_file(script_path)
    if error is not None:
        report.add("SRD100", "error", script_name,
                   "depot script does not parse: %s (line %d)"
                   % (error, line),
                   "Fix the KeyValues syntax; SteamPipe cannot run a "
                   "script it cannot parse.")
        return
    if root.key.lower() != "depotbuild" or not root.is_section:
        report.add("SRD101", "error", script_name,
                   "root key is %r, expected 'DepotBuild'" % root.key,
                   "A depot build script wraps everything in a "
                   "DepotBuild section.")
        return
    declared = _positive_int(root.scalar("DepotID"))
    if root.scalar("DepotID") is None:
        report.add("SRD107", "warning", script_name,
                   "depot script has no DepotID",
                   "Add the numeric DepotID so the script cannot be "
                   "wired to the wrong depot.")
    _filename_id_mismatch(report, script_path, "depot_build", declared)
    result = _check_depot(report, root, declared or "?", script_name,
                          script_dir, None, script_dir, content_cache,
                          scan_content=scan_content)
    _report_unmapped(report, [result], content_cache)
    if count_files:
        report.files += result.file_count
        report.total_bytes += sum(result.sizes.get(src, 0)
                                  for src in result.sources)
    report.add("SRD139", "info", script_name,
               "depot registration and package inclusion in "
               "Steamworks App Admin cannot be verified locally",
               "Confirm the depot exists in App Admin and is in a "
               "package before uploading.")


def resolve_script_paths(path):
    """Return (list_of_script_paths, error_message).

    A file is checked as-is; a folder contributes its app_build*.vdf
    scripts.  Anything else is a usage error (exit code 2).
    """
    target = Path(path)
    if _is_regular_file(target):
        return [target], None
    if target.is_dir():
        scripts = sorted(
            child for child in target.iterdir()
            if _is_regular_file(child)
            and child.name.lower().startswith("app_build")
            and child.name.lower().endswith(".vdf"))
        if not scripts:
            return None, ("no app_build*.vdf scripts in %s" % path)
        return scripts, None
    return None, "scripts path does not exist: %s" % path


def scan_scripts(script_paths, report, count_files=False,
                 scan_content=False):
    content_cache = {}
    for script_path in script_paths:
        root, error, _line = _read_vdf_file(script_path)
        if (error is None and root.key.lower() == "depotbuild"
                and root.is_section) or \
                Path(script_path).name.lower().startswith("depot_build"):
            _check_standalone_depot_script(
                report, script_path, count_files, content_cache,
                scan_content=scan_content)
        else:
            # AppBuild scripts, and anything unparseable or with a
            # wrong root, go through the app path so the parse/root
            # finding is reported exactly once.
            _check_app_script(report, script_path, count_files,
                              content_cache, scan_content=scan_content)


# ---------------------------------------------------------------------------
# Baseline (known-findings suppression)
# ---------------------------------------------------------------------------

class BaselineError(Exception):
    pass


def load_baseline(path):
    """Load and validate a baseline file. Returns [(code, path), ...].

    Raises BaselineError on a missing/unreadable file, invalid JSON, or
    a shape that does not match the documented format.
    """
    if not _is_regular_file(path):
        raise BaselineError(
            "cannot read baseline %s: not a regular file" % path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BaselineError("cannot read baseline %s: %s" % (path, exc))
    try:
        data = json.loads(text)
    except RecursionError:
        # Deeply nested JSON exhausts the decoder's recursion; that
        # is malformed input (exit 2), not a checker crash.
        raise BaselineError(
            "baseline %s is not valid JSON: nested too deeply" % path)
    except ValueError as exc:
        raise BaselineError(
            "baseline %s is not valid JSON: %s" % (path, exc))
    if not isinstance(data, dict):
        raise BaselineError(
            "baseline %s must be a JSON object with a 'findings' list"
            % path)
    if "tool" in data and data["tool"] != TOOL:
        raise BaselineError(
            "baseline %s was written by %r, not %s"
            % (path, data["tool"], TOOL))
    if "version" in data and not isinstance(data["version"], str):
        raise BaselineError(
            "baseline %s: 'version' must be a string" % path)
    entries = data.get("findings")
    if not isinstance(entries, list):
        raise BaselineError(
            "baseline %s: 'findings' must be a list" % path)
    pairs = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) \
                or not isinstance(entry.get("code"), str) \
                or not entry.get("code") \
                or not isinstance(entry.get("path"), str):
            raise BaselineError(
                "baseline %s: findings[%d] must be an object with "
                "string 'code' and 'path'" % (path, i))
        pairs.append((entry["code"], entry["path"]))
    return pairs


def apply_baseline(report, entries):
    """Move findings matched by (code, path) to suppressed_findings.

    Each baseline entry suppresses at most one finding.  Entries that
    match nothing are stale and reported once as SRD140 info, so a
    baseline cannot silently rot.
    """
    report.baseline_applied = True
    remaining = {}
    for pair in entries:
        remaining[pair] = remaining.get(pair, 0) + 1
    kept = []
    for finding in report.findings:
        pair = (finding.code, finding.path)
        if remaining.get(pair):
            remaining[pair] -= 1
            report.suppressed_findings.append(finding)
        else:
            kept.append(finding)
    report.findings = kept
    stale = sum(remaining.values())
    if stale:
        report.add(
            "SRD140", "info", "",
            "%d baseline %s no longer match any finding"
            % (stale, "entry" if stale == 1 else "entries"),
            "Remove stale entries from the baseline file, or "
            "regenerate it with --write-baseline.")


def write_baseline(path, report):
    """Write all current findings (active + suppressed) as a baseline.

    Returns (count, overwrote_existing).  Raises BaselineError if the
    target cannot be written.  The stale-baseline notice (SRD140) is
    never recorded, so it cannot perpetuate itself.
    """
    # Normalized validation: a dangling symlink still occupies
    # the name and must not be followed to create its target,
    # and a trailing separator must not bypass that check,
    # matching --output and init-config.
    target, overwrote, error = _validate_write_target(path)
    if error is not None:
        raise BaselineError(
            "cannot write baseline %s: %s" % (path, error))
    findings = [f for f in report.findings + report.suppressed_findings
                if f.code != "SRD140"]
    findings.sort(key=lambda f: (f.code, f.path))
    payload = {
        "tool": TOOL,
        "version": __version__,
        "findings": [{"code": f.code, "path": f.path}
                     for f in findings],
    }
    try:
        # ensure_ascii keeps the file valid UTF-8 even when a path
        # contains surrogateescape characters (invalid UTF-8
        # filename bytes); json.loads restores the exact strings,
        # so baseline matching still works for those paths.
        _atomic_write_text(target, json.dumps(
            payload, indent=2, ensure_ascii=True) + "\n")
    except OSError as exc:
        raise BaselineError("cannot write baseline %s: %s" % (path, exc))
    return len(findings), overwrote


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

RULE_DESCRIPTIONS = {
    "SRD001": "steam_appid.txt must not ship in the build",
    "SRD002": "No executable found in the build",
    "SRD003": "Expected executable is missing",
    "SRD004": "Steam API library is missing",
    "SRD005": "Architecture mismatch (executable / DLL / Steam API)",
    "SRD006": "Missing non-system DLL dependency",
    "SRD007": "Missing delay-loaded DLL dependency",
    "SRD008": "PE file could not be parsed",
    "SRD009": "Debug symbols in the build",
    "SRD010": "Unity DoNotShip folder in the build",
    "SRD011": "Development residue file in the build",
    "SRD012": "Secret or private file in the build",
    "SRD013": "Secret pattern found in file contents",
    "SRD014": "Single file exceeds the size budget",
    "SRD015": "Whole build exceeds the size budget",
    "SRD016": "Duplicate files waste depot space",
    "SRD017": "Empty file in the build",
    "SRD018": "Zero-byte executable or shared library",
    "SRD019": "Empty directory in the build",
    "SRD020": "Filenames differ only by case",
    "SRD021": "Windows reserved filename",
    "SRD022": "Filename ends with a space or dot",
    "SRD023": "Executable bit is not set",
    "SRD024": "Development-build marker in filename",
    "SRD025": "Required store/library artwork is missing",
    "SRD026": "Artwork size does not match the Steam spec",
    "SRD027": "Library logo must be a transparent PNG",
    "SRD028": "Fewer than five screenshots",
    "SRD029": "Screenshot is too small or not 16:9",
    "SRD030": "Artwork file exceeds 5 MiB",
    "SRD031": "Unrecognised artwork image",
    "SRD032": "Artwork image header could not be parsed",
    "SRD033": "AI disclosure file is missing or unreadable",
    "SRD034": "AI disclosure file is empty",
    "SRD035": "AI disclosure still contains placeholders",
    "SRD036": "AI disclosure declares no category",
    "SRD037": "AI disclosure was required but not given",
    "SRD038": "AI disclosure was not checked",
    "SRD039": "Symbolic link is not followed",
    "SRD040": "File could not be read",
    "SRD041": "DLL is not beside the importing binary",
    "SRD042": "Secret scan covered only part of a large file",
    "SRD043": "Special file (FIFO, socket or device) skipped",
    "SRD044": "No trailer found in the artwork folder",
    "SRD045": "Trailer container is not MP4, MOV or WMV",
    "SRD046": "Trailer metadata could not be parsed",
    "SRD047": "Trailer exceeds 1920x1080",
    "SRD048": "Trailer aspect ratio is not 16:9 or 4:3",
    "SRD049": "Trailer frame rate is not 30/60 fps family",
    "SRD050": "Trailer bitrate is below 5,000 Kbps",
    "SRD051": "Trailer codec is not H.264 video / AAC audio",
    "SRD052": "Trailer audio sample rate is not 44.1/48 kHz",
    "SRD053": "Duplicate screenshot",
    "SRD054": "Description asset format is not accepted by Steam",
    "SRD055": "Description asset is narrower than 1170px",
    "SRD056": "Description asset exceeds 4096px wide",
    "SRD057": "Description image is 5 MB or larger",
    "SRD058": "Description animation exceeds 12 seconds",
    "SRD059": "Screenshots plus description GIFs total 15 MB or more",
    "SRD060": "Description asset metadata could not be parsed",
    "SRD061": "Debug C/C++ runtime DLL (Debug build)",
    "SRD062": "Unity executable / _Data folder pairing is broken",
    "SRD063": "32-bit-only Mach-O binary cannot run on modern macOS",
    "SRD064": "Store copy file is missing, unreadable or empty",
    "SRD065": "Store copy still contains placeholders",
    "SRD066": "Store copy states a price or discount",
    "SRD067": "Store copy states a date or release timing",
    "SRD068": "Store copy link/contact problem",
    "SRD069": "Store tags are missing, too few, too many or duplicated",
    "SRD070": "Short description / about text problem",
    "SRD071": "Store copy name or English copy is missing",
    "SRD072": "Achievement icon pair is incomplete or duplicated",
    "SRD073": "Achievement count exceeds a Steam limit",
    "SRD074": "Identical achievement icon reused",
    "SRD075": "Achievement icon format or size problem",
    "SRD076": "Steam Cloud draft file is missing or malformed",
    "SRD077": "Steam Cloud quota or file-count problem",
    "SRD078": "Steam Cloud root path or subdirectory problem",
    "SRD079": "Steam Cloud file pattern problem",
    "SRD080": "Steam Cloud OS restriction or root override problem",
    "SRD081": "Expected Steam Cloud files exceed quota or limits",
    "SRD082": "EULA / account / DRM / anti-cheat disclosure undecided",
    "SRD083": "EULA draft or legal-lines problem",
    "SRD084": "Third-party account disclosure problem",
    "SRD085": "DRM or anti-cheat disclosure names no service",
    "SRD086": "Redistributable package may need declaring "
              "(VC++ / DirectX / .NET)",
    "SRD087": "Single executable is around or over 2 GB",
    "SRD088": "Possible external installer/downloader trace",
    "SRD089": "Declared platforms do not match shipped executables",
    "SRD090": "System-requirements architecture does not match "
              "shipped executables",
    "SRD091": "Declared languages problem or no matching "
              "localization files",
    "SRD100": "SteamPipe script could not be parsed",
    "SRD101": "SteamPipe script root key is wrong",
    "SRD102": "AppID is missing or invalid",
    "SRD103": "Depots section is missing or empty",
    "SRD104": "Depot key is non-numeric or duplicated",
    "SRD105": "Referenced depot script is missing",
    "SRD106": "DepotID does not match the depot key",
    "SRD107": "Depot script has no DepotID",
    "SRD108": "ContentRoot does not exist",
    "SRD109": "Absolute path in build script",
    "SRD110": "BuildOutput is inside ContentRoot",
    "SRD111": "Build script has no Desc",
    "SRD112": "Preview is on; nothing will upload",
    "SRD113": "Local content server build is configured",
    "SRD114": "SetLive must not be 'default'",
    "SRD115": "Build will be set live on a branch automatically",
    "SRD116": "Depot has no FileMapping",
    "SRD117": "FileMapping is missing LocalPath or DepotPath",
    "SRD118": "LocalPath must be relative to ContentRoot",
    "SRD119": "FileMapping matches no files",
    "SRD120": "Recursive must be 0 or 1",
    "SRD121": "Recursive is off; nested files are unmapped",
    "SRD122": "DepotPath escapes the depot",
    "SRD123": "Mappings collide on the same depot path",
    "SRD124": "FileExclusion matches nothing",
    "SRD125": "Depot would upload no files",
    "SRD126": "steam_appid.txt is mapped into the depot",
    "SRD127": "Debug symbols are mapped into the depot",
    "SRD128": "Secret file is mapped into the depot",
    "SRD129": "DoNotShip folder is mapped into the depot",
    "SRD130": "Files in ContentRoot are not mapped to any depot",
    "SRD131": "InstallScript is missing or not in the depot",
    "SRD132": "InstallScript is malformed",
    "SRD133": "InstallScript process has no silent/quiet flag",
    "SRD134": "Unescaped backslash in InstallScript path",
    "SRD135": "FileProperties Attributes value is invalid",
    "SRD136": "FileProperties target is not in the depot",
    "SRD137": "Unknown key in build script (possible typo)",
    "SRD138": "Script filename does not match its internal ID",
    "SRD139": "Depot registration cannot be verified locally",
    "SRD140": "Baseline entries no longer match any finding",
    "SRD141": "Secret pattern in a file mapped into the depot",
    "SRD142": "Depot content secret scan covered only part of a file",
    "SRD143": "Depot maps no executable",
    "SRD144": "Development residue is mapped into the depot",
    "SRD145": "Debug symbols are mapped into the depot",
    "SRD146": "Mapped Windows binary cannot be parsed as a PE file",
    "SRD147": "Platform conditional in build script cannot be "
              "evaluated locally",
}

def exit_code_for(report, fail_on):
    if fail_on == "never":
        return 0
    if report.count("error"):
        return 1
    if fail_on == "warning" and report.count("warning"):
        return 1
    return 0


def render_text(report, fail_on):
    lines = []
    lines.append("%s %s" % (TOOL, __version__))
    lines.append("%s: %s" % (report.label, report.build_dir))
    files_line = "Files: %d  Total: %.1f MiB" % (
        report.files, report.total_bytes / MIB)
    if report.baseline_applied:
        files_line += "  Suppressed: %d (baseline)" % len(
            report.suppressed_findings)
    lines.append(files_line)
    for severity, title in (("error", "ERRORS"), ("warning", "WARNINGS"),
                            ("info", "INFO")):
        group = [f for f in report.findings if f.severity == severity]
        lines.append("")
        lines.append("%s (%d)" % (title, len(group)))
        for finding in group:
            where = finding.path or "-"
            lines.append("  [%s] %s - %s"
                         % (finding.code, where, finding.message))
            if finding.hint:
                lines.append("      hint: %s" % finding.hint)
    lines.append("")
    verdict = "FAIL" if exit_code_for(report, fail_on) else "PASS"
    result = "Result: %s (errors=%d warnings=%d infos=%d" % (
        verdict, report.count("error"), report.count("warning"),
        report.count("info"))
    if report.baseline_applied:
        result += " suppressed=%d" % len(report.suppressed_findings)
    lines.append(result + ")")
    return _clean_text("\n".join(lines))


def _github_escape(text, property_value=False):
    text = _clean_text(text).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if property_value:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def render_github(report, fail_on):
    lines = []
    level = {"error": "error", "warning": "warning", "info": "notice"}
    for finding in report.findings:
        props = "title=%s" % _github_escape(finding.code, True)
        if finding.path:
            props = "file=%s,%s" % (
                _github_escape(finding.path, True), props)
        message = finding.message
        if finding.hint:
            message = "%s (%s)" % (message, finding.hint)
        lines.append("::%s %s::%s" % (
            level[finding.severity], props, _github_escape(message)))
    verdict = "FAIL" if exit_code_for(report, fail_on) else "PASS"
    summary = ("%s: %s (errors=%d warnings=%d infos=%d"
               % (TOOL, verdict, report.count("error"),
                  report.count("warning"), report.count("info")))
    if report.baseline_applied:
        summary += " suppressed=%d" % len(report.suppressed_findings)
    summary += ", %d files, %.1f MiB)" % (
        report.files, report.total_bytes / MIB)
    lines.append(summary)
    return _clean_text("\n".join(lines))


def _sarif_uri(path):
    if not path:
        return "."
    return quote(_clean_text(path).replace("\\", "/"),
                 safe="/._~!$&'()*+,;=:@-")


def render_sarif(report):
    """SARIF 2.1.0 log.

    Baseline-suppressed findings are included as results carrying a
    SARIF ``suppressions`` entry (kind ``external``, status
    ``accepted``) so consumers such as GitHub code scanning can tell
    exactly what was suppressed; they do not affect the exit code,
    which is computed from the active findings only.
    """
    level = {"error": "error", "warning": "warning", "info": "note"}
    all_findings = [(f, False) for f in report.findings]
    all_findings += [(f, True) for f in report.suppressed_findings]
    rules = []
    rule_index = {}
    for finding, _suppressed in all_findings:
        if finding.code in rule_index:
            continue
        rule_index[finding.code] = len(rules)
        rules.append({
            "id": finding.code,
            "shortDescription": {
                "text": _clean_text(RULE_DESCRIPTIONS.get(
                    finding.code, finding.message)),
            },
            "defaultConfiguration": {"level": level[finding.severity]},
        })
    results = []
    seen = {}
    for finding, suppressed in all_findings:
        message = _clean_text(finding.message)
        if finding.hint:
            message = "%s (%s)" % (message,
                                   _clean_text(finding.hint))
        # Stable identity for code-scanning de-duplication.  Distinct
        # findings can share a code and path, so later occurrences get
        # a suffix to keep every fingerprint unique within the run.
        key = (finding.code, finding.path)
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        fingerprint_source = "%s\0%s" % (_clean_text(key[0]),
                                         _clean_text(key[1]))
        if occurrence:
            fingerprint_source += "\0%d" % occurrence
        fingerprint = hashlib.sha256(
            fingerprint_source.encode("utf-8")).hexdigest()
        result = {
            "ruleId": finding.code,
            "ruleIndex": rule_index[finding.code],
            "level": level[finding.severity],
            "message": {"text": message},
            "partialFingerprints": {
                "steamReleaseDoctor/v1": fingerprint,
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _sarif_uri(finding.path),
                        "uriBaseId": "SRCROOT",
                    },
                    "region": {"startLine": 1, "startColumn": 1},
                },
            }],
        }
        if suppressed:
            result["suppressions"] = [{
                "kind": "external",
                "status": "accepted",
                "justification":
                    "Suppressed by the steam-release-doctor baseline.",
            }]
        results.append(result)
    try:
        root_uri = Path(report.build_dir).resolve().as_uri() + "/"
    except (OSError, ValueError):
        root_uri = "./"
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL,
                    "version": __version__,
                    "rules": rules,
                },
            },
            "originalUriBaseIds": {
                "SRCROOT": {"uri": root_uri},
            },
            "results": results,
            "properties": {
                "summary": report.summary(),
                "suppressed": len(report.suppressed_findings),
            },
        }],
    }
    return _clean_text(json.dumps(payload, indent=2,
                                  ensure_ascii=False))


def _html_findings_table(findings, caption="Findings"):
    rows = []
    for finding in findings:
        rows.append(
            "<tr>"
            '<td class="col-severity"><span class="badge %s">%s</span></td>'
            '<td class="col-code"><code>%s</code></td>'
            '<td class="col-path"><code>%s</code></td>'
            '<td class="col-message">%s</td>'
            '<td class="col-hint">%s</td>'
            "</tr>" % (
                html.escape(finding.severity, quote=True),
                html.escape(finding.severity),
                html.escape(finding.code),
                html.escape(finding.path or "-"),
                html.escape(finding.message),
                html.escape(finding.hint),
            ))
    if not rows:
        rows.append('<tr><td colspan="5">No findings.</td></tr>')
    return (
        '<div class="table-wrap"><table>'
        "<caption>%s</caption>"
        '<thead><tr><th scope="col" class="col-severity">Severity</th>'
        '<th scope="col" class="col-code">Code</th>'
        '<th scope="col" class="col-path">Path</th>'
        '<th scope="col" class="col-message">Message</th>'
        '<th scope="col" class="col-hint">Hint</th></tr></thead>'
        "<tbody>%s</tbody></table></div>"
        % (html.escape(caption), "".join(rows)))



def _asset_preview_data_uri(entry, budget):
    """Return (data_uri, omitted_reason, bytes_used).

    Only PNG/JPG artwork is embedded, decided by the parsed
    format (never the extension), and the file is revalidated as
    a regular non-link file whose magic bytes still match that
    format, so a swapped file cannot smuggle another type in.
    """
    if not entry.get("embed"):
        return None, entry.get("status") or "not embedded", 0
    fmt = entry.get("format")
    if fmt not in ("png", "jpeg"):
        return None, "preview embeds PNG/JPG only", 0
    size = entry.get("size") or 0
    if size > ASSET_PREVIEW_MAX_FILE_BYTES:
        return None, "over the %.0f MiB per-file preview cap" % (
            ASSET_PREVIEW_MAX_FILE_BYTES / MIB), 0
    if size > budget:
        return None, "over the %.0f MiB total preview cap" % (
            ASSET_PREVIEW_MAX_TOTAL_BYTES / MIB), 0
    path = entry.get("path") or ""
    if os.path.islink(path) or not _is_regular_file(path):
        return None, "not a regular file", 0
    try:
        if os.path.getsize(path) != size:
            return None, "file changed since the scan", 0
        with open(path, "rb") as fh:
            data = fh.read(ASSET_PREVIEW_MAX_FILE_BYTES + 1)
    except OSError:
        return None, "cannot read file", 0
    if len(data) != size:
        return None, "file changed since the scan", 0
    magic_ok = (
        (fmt == "png" and data[:8] == b"\x89PNG\r\n\x1a\n")
        or (fmt == "jpeg" and data[:2] == b"\xff\xd8"))
    if not magic_ok:
        return None, "contents do not match the scanned format", 0
    mime = "image/png" if fmt == "png" else "image/jpeg"
    uri = "data:%s;base64,%s" % (
        mime, base64.b64encode(data).decode("ascii"))
    return uri, None, len(data)


def _asset_preview_ratio(slot):
    if slot == "logo":
        want_w, want_h = 1280, 720
    elif slot == "screenshot":
        want_w, want_h = 1920, 1080
    elif slot in ICON_ASSET_SLOTS:
        want_w, want_h = 256, 256
    else:
        want_w, want_h = ALL_ASSET_SPECS[slot]
    return want_w, want_h


def _asset_preview_frame(slot, entry, var, omitted,
                         profile="default"):
    """Contact-sheet frame; var names a CSS variable holding the
    single embedded copy of the image (shared with the mockups)."""
    label = _asset_preview_label(slot, profile)
    rel = entry["rel"] if entry else ""
    alt = "%s preview: %s" % (label, rel) if rel else label
    want_w, want_h = _asset_preview_ratio(slot)
    ratio = "aspect-ratio: %d / %d;" % (want_w, want_h)
    checker = " asset-checkerboard" if slot == "logo" else ""
    if var is None:
        text = omitted or "missing"
        return ('<div class="asset-frame asset-missing%s" style="%s">'
                "<span>%s</span></div>"
                % (checker, ratio, html.escape(text)))
    if slot == "small":
        # One embedded copy, shown at the original size and at
        # Steam's auto-generated 184x69 and 120x45 sizes so logo
        # legibility at list size can be judged.
        return (
            '<div class="asset-small-sizes">'
            '<div class="asset-frame asset-bg" style="%s'
            'background-image:var(%s)" role="img" '
            'aria-label="%s"></div>'
            '<div class="asset-small-row">'
            '<div class="asset-small-184" style="background-image:'
            'var(%s)" role="img" aria-label="%s at 184x69"></div>'
            '<span>184x69</span></div>'
            '<div class="asset-small-row">'
            '<div class="asset-small-120" style="background-image:'
            'var(%s)" role="img" aria-label="%s at 120x45"></div>'
            "<span>120x45</span></div></div>"
            % (ratio, var, html.escape(alt, quote=True), var,
               html.escape(alt, quote=True), var,
               html.escape(alt, quote=True)))
    return ('<div class="asset-frame asset-bg%s" style="%s'
            'background-image:var(%s)" role="img" '
            'aria-label="%s"></div>'
            % (checker, ratio, var, html.escape(alt, quote=True)))


def _mockup_image(slot, rep, extra_class=""):
    """One mockup surface for a slot's representative artwork."""
    label = ASSET_PREVIEW_LABELS[slot]
    want_w, want_h = _asset_preview_ratio(slot)
    ratio = "aspect-ratio: %d / %d;" % (want_w, want_h)
    if rep is None:
        return ('<div class="mockup-img mockup-missing %s" '
                'style="%s"><span>%s: missing</span></div>'
                % (extra_class, ratio, html.escape(label)))
    entry, var, omitted = rep
    if var is None:
        return ('<div class="mockup-img mockup-missing %s" '
                'style="%s"><span>%s: %s</span></div>'
                % (extra_class, ratio, html.escape(label),
                   html.escape(omitted or entry.get("status")
                               or "not embedded")))
    alt = "%s preview: %s" % (label, entry.get("rel") or "")
    checker = " asset-checkerboard" if slot == "logo" else ""
    return ('<div class="mockup-img asset-bg%s %s" style="%s'
            'background-image:var(%s)" role="img" '
            'aria-label="%s"></div>'
            % (checker, extra_class, ratio, var,
               html.escape(alt, quote=True)))


def _mockup_screenshot_picker(screenshots):
    """CSS-only screenshot selector for the store-page mockup.

    Up to five screenshots are stacked in one stage; radio inputs
    and thumbnail labels switch which layer is shown, with no
    JavaScript.  Each layer reuses the single embedded copy held
    in its CSS variable, so selecting adds no image bytes.
    """
    shown = screenshots[:5]
    if not shown:
        return ('<div class="mockup-shot-picker">%s'
                '<div class="mockup-thumbs">%s</div></div>'
                % (_mockup_image("screenshot", None),
                   _mockup_image("screenshot", None,
                                 "mockup-thumb")))
    inputs = []
    layers = []
    thumbs = []
    for index, item in enumerate(shown, 1):
        entry = item[0]
        rel = entry.get("rel") or ""
        label = "Screenshot %d: %s" % (index, rel)
        inputs.append(
            '<input class="mockup-control-input" type="radio" '
            'name="mockup-screenshot" id="srd-shot-%d"%s '
            'aria-label="%s">'
            % (index, " checked" if index == 1 else "",
               html.escape(label, quote=True)))
        layers.append(_mockup_image(
            "screenshot", item,
            "mockup-shot-layer mockup-shot-layer-%d" % index))
        thumbs.append(
            '<label class="mockup-thumb-label '
            'mockup-thumb-label-%d" for="srd-shot-%d" '
            'aria-label="%s">%s</label>'
            % (index, index, html.escape(label, quote=True),
               _mockup_image("screenshot", item, "mockup-thumb")))
    return ('<div class="mockup-shot-picker">%s'
            '<div class="mockup-shot-stage">%s</div>'
            '<div class="mockup-thumbs">%s</div></div>'
            % ("".join(inputs), "".join(layers), "".join(thumbs)))


# Logo positions offered over the hero mockup.  These approximate
# the placements a developer may compare; Steam's exact choices
# and coordinates are not reproduced.
_MOCKUP_LOGO_POSITIONS = (
    ("bottom-left", "Bottom left"),
    ("bottom-center", "Bottom center"),
    ("bottom-right", "Bottom right"),
    ("center", "Center"),
    ("top-left", "Top left"),
)


def _mockup_hero_block(hero, logo):
    """Hero mockup with CSS-only logo-position and safe-area
    controls, or a plain placeholder when no hero is embedded."""
    if hero is None or hero[1] is None:
        return _mockup_image("hero", hero, "mockup-hero")
    if logo is not None and logo[1] is not None:
        logo_overlay = (
            '<div class="mockup-hero-logo asset-bg" '
            'style="background-image:var(%s)" role="img" '
            'aria-label="Library logo over hero: %s"></div>'
            % (logo[1], html.escape(logo[0].get("rel") or "",
                                    quote=True)))
    elif logo is not None:
        logo_overlay = ('<div class="mockup-hero-logo '
                        'mockup-missing"><span>Logo: %s'
                        "</span></div>"
                        % html.escape(logo[2] or "not embedded"))
    else:
        logo_overlay = ('<div class="mockup-hero-logo '
                        'mockup-missing"><span>Logo: missing'
                        "</span></div>")
    inputs = []
    labels = []
    for value, text in _MOCKUP_LOGO_POSITIONS:
        inputs.append(
            '<input class="mockup-control-input" type="radio" '
            'name="mockup-logo-position" '
            'id="srd-logo-%s"%s aria-label="Logo position: %s">'
            % (value,
               " checked" if value == "bottom-left" else "",
               text))
        labels.append(
            '<label class="mockup-control-label" '
            'for="srd-logo-%s">%s</label>' % (value, text))
    inputs.append(
        '<input class="mockup-control-input" type="checkbox" '
        'id="srd-safe-area" checked '
        'aria-label="Show hero safe area">')
    labels.append(
        '<label class="mockup-control-label" '
        'for="srd-safe-area">Safe area</label>')
    return (
        '<div class="mockup-hero-wrap">%s'
        '<div class="mockup-controls" role="group" '
        'aria-label="Logo position and safe area">'
        '<span class="mockup-controls-title">Logo position:</span>'
        "%s</div>"
        '<div class="mockup-hero asset-bg" '
        'style="background-image:var(%s)" role="img" '
        'aria-label="Library hero preview">'
        '<div class="mockup-safe-area"><span>safe area '
        "860x380</span></div>%s</div></div>"
        % ("".join(inputs), "".join(labels), hero[1],
           logo_overlay))


def _html_asset_mockups(representatives, screenshots):
    """Approximate store/library surfaces (2A mockups, 2B controls).

    Layouts are approximations for judging artwork legibility,
    not a copy of Steam's interface; no Steam UI assets are used.
    Screenshot selection, logo position and the safe-area toggle
    are CSS-only radio/checkbox controls (no JavaScript), and the
    optional page background is applied behind the store-page
    mockup when an embeddable copy is present.
    """
    rep = representatives.get
    page_background = rep("page_background")
    if page_background is not None and page_background[1] is not None:
        store_style = (
            ' style="background-image:linear-gradient('
            'rgba(0,0,0,0.45),rgba(0,0,0,0.45)),var(%s)"'
            % page_background[1])
        store_class = "mockup-store-top mockup-store-has-bg"
        background_note = (
            '<p class="mockup-bg-note">Page background applied: '
            "<code>%s</code></p>"
            % html.escape(page_background[0].get("rel") or ""))
    elif page_background is not None:
        store_style = ""
        store_class = "mockup-store-top"
        background_note = (
            '<p class="mockup-bg-note">Page background not '
            "applied: %s</p>"
            % html.escape(page_background[2] or "not embedded"))
    else:
        store_style = ""
        store_class = "mockup-store-top"
        background_note = (
            '<p class="mockup-bg-note">Page background: not '
            "supplied (optional; Steam may auto-generate one "
            "from a screenshot).</p>")
    library_cards = "".join(
        '<div class="mockup-library-card">%s'
        '<div class="mockup-line"></div></div>'
        % _mockup_image("library_capsule", rep("library_capsule"))
        for _ in range(3))
    return (
        '<div class="mockups"><h3>Approximate store and library '
        "mockups</h3>"
        '<p class="asset-note">Approximate preview only: these '
        "surfaces approximate where the artwork appears so "
        "legibility can be judged; they are not a copy of "
        "Steam's interface and exact sizes, cropping and spacing "
        "on Steam may differ.</p>"
        '<div class="mockup-grid">'
        '<article class="mockup"><h4>Store page top</h4>%s'
        '<div class="%s"%s>%s%s</div></article>'
        '<article class="mockup"><h4>Search / list row</h4>'
        '<div class="mockup-list-row">%s<div class="mockup-lines">'
        '<div class="mockup-line mockup-line-wide"></div>'
        '<div class="mockup-line"></div></div></div>'
        '<div class="mockup-list-row">%s<div class="mockup-lines">'
        '<div class="mockup-line mockup-line-wide"></div>'
        '<div class="mockup-line"></div></div></div></article>'
        '<article class="mockup"><h4>Home carousel</h4>%s</article>'
        '<article class="mockup"><h4>Sale card</h4>'
        '<div class="mockup-sale">%s</div></article>'
        '<article class="mockup"><h4>Library grid</h4>'
        '<div class="mockup-library-grid">%s</div></article>'
        '<article class="mockup"><h4>Recently played</h4>%s</article>'
        '<article class="mockup mockup-wide"><h4>Library detail '
        "(hero + logo)</h4>%s</article>"
        "</div></div>"
        % (
            background_note,
            store_class,
            store_style,
            _mockup_image("header", rep("header")),
            _mockup_screenshot_picker(screenshots),
            _mockup_image("small", rep("small"), "mockup-small-184"),
            _mockup_image("small", rep("small"), "mockup-small-120"),
            _mockup_image("main", rep("main")),
            _mockup_image("vertical", rep("vertical")),
            library_cards,
            _mockup_image("library_header", rep("library_header")),
            _mockup_hero_block(rep("hero"), rep("logo")),
        ))


def _html_asset_preview(report):
    """Artwork contact sheet plus mockups, or "" if not scanned."""
    inventory = report.asset_preview
    if inventory is None:
        return ""
    profile = getattr(report, "asset_profile", "default")
    by_slot = {slot: [] for slot in ASSET_PREVIEW_SLOTS}
    for entry in inventory:
        if entry.get("slot") in by_slot:
            by_slot[entry["slot"]].append(entry)
    # Embed each shown candidate once, in slot order, under the
    # existing caps; the contact sheet and every mockup surface
    # then reference that single copy through a CSS variable.
    budget = ASSET_PREVIEW_MAX_TOTAL_BYTES
    embedded = {}  # id(entry) -> (var or None, omitted reason)
    variables = []
    for slot in ASSET_PREVIEW_SLOTS:
        entries = by_slot[slot]
        shown = (entries[:ASSET_PREVIEW_MAX_SCREENSHOTS]
                 if slot == "screenshot" else entries)
        for entry in shown:
            data_uri, omitted, used = _asset_preview_data_uri(
                entry, budget)
            budget -= used
            var = None
            if data_uri is not None:
                var = "--asset-img-%d" % len(variables)
                variables.append('%s:url("%s")' % (var, data_uri))
            embedded[id(entry)] = (var, omitted)

    def representative(slot):
        entries = by_slot[slot]
        if not entries:
            return None
        def rank(entry):
            var = embedded.get(id(entry), (None, None))[0]
            return (0 if entry.get("status") == "OK" and var else
                    1 if var else
                    2 if entry.get("status") == "OK" else 3)
        best = min(entries, key=rank)
        var, omitted = embedded.get(id(best), (None, "not shown"))
        return best, var, omitted

    representatives = {slot: representative(slot)
                       for slot in ASSET_PREVIEW_SLOTS}
    screenshot_reps = []
    for entry in by_slot["screenshot"][:5]:
        var, omitted = embedded.get(id(entry), (None, "not shown"))
        screenshot_reps.append((entry, var, omitted))
    cards = []
    for slot in ASSET_PREVIEW_SLOTS:
        label = _asset_preview_label(slot, profile)
        entries = by_slot[slot]
        if slot == "screenshot":
            shown = entries[:ASSET_PREVIEW_MAX_SCREENSHOTS]
            hidden = len(entries) - len(shown)
        else:
            shown, hidden = entries, 0
        if not shown:
            if (slot in OPTIONAL_ASSET_SPECS
                    or slot in ICON_ASSET_SLOTS) \
                    and not (profile == "release"
                             and slot in
                             RELEASE_REQUIRED_ASSET_SLOTS):
                continue  # optional: no missing card
            cards.append(
                '<article class="asset-card asset-card-missing">'
                "<h3>%s</h3>%s"
                '<p class="asset-status asset-status-bad">Missing</p>'
                '<p class="asset-meta">Required: %s</p></article>'
                % (html.escape(label),
                   _asset_preview_frame(slot, None, None, "missing",
                                    profile),
                   html.escape(_asset_preview_required(slot, profile))))
            continue
        for entry in shown:
            var, omitted = embedded[id(entry)]
            status = entry.get("status") or "OK"
            status_class = ("asset-status-ok" if status == "OK"
                            else "asset-status-bad")
            if entry.get("width") and entry.get("height"):
                actual = "%dx%d" % (entry["width"], entry["height"])
            else:
                actual = "unknown size"
            size_text = ("%.2f MiB" % (entry["size"] / MIB)
                         if entry.get("size") else "unknown size")
            meta = "%s, %s, %s; required: %s" % (
                actual, entry.get("format") or "unknown format",
                size_text, _asset_preview_required(slot, profile))
            omitted_note = ""
            if var is None and omitted:
                omitted_note = (
                    '<p class="asset-omitted">Preview omitted: %s</p>'
                    % html.escape(omitted))
            cards.append(
                '<article class="asset-card"><h3>%s</h3>%s'
                '<p class="asset-file"><code>%s</code></p>'
                '<p class="asset-status %s">%s</p>'
                '<p class="asset-meta">%s</p>%s</article>'
                % (html.escape(label),
                   _asset_preview_frame(slot, entry, var, omitted,
                                       profile),
                   html.escape(entry.get("rel") or "-"),
                   status_class, html.escape(status),
                   html.escape(meta), omitted_note))
        if hidden:
            cards.append(
                '<article class="asset-card"><h3>%s</h3>'
                '<p class="asset-meta">%d more screenshot(s) not '
                "shown in the preview.</p></article>"
                % (html.escape(label), hidden))
    style = (' style="%s"' % html.escape(";".join(variables),
                                         quote=True)
             if variables else "")
    return (
        '<section class="asset-preview"%s><h2>Artwork preview</h2>'
        '<p class="asset-note">Contact sheet of the scanned '
        "artwork at the required aspect ratios. The preview "
        "embeds the original PNG/JPG files (up to %.0f MiB each, "
        "%.0f MiB total), so treat this report like the artwork "
        "itself when sharing it.</p>"
        "%s"
        '<div class="asset-grid">%s</div></section>'
        % (style, ASSET_PREVIEW_MAX_FILE_BYTES / MIB,
           ASSET_PREVIEW_MAX_TOTAL_BYTES / MIB,
           _html_asset_mockups(representatives, screenshot_reps),
           "".join(cards)))

def render_html(report, fail_on):
    """Standalone HTML report; no external resources.

    Every dynamic string is escaped, so a hostile filename (for
    example one containing a script tag) cannot inject markup.
    """
    verdict = "FAIL" if exit_code_for(report, fail_on) else "PASS"
    summary_items = [
        ("Files", "%d" % report.files),
        ("Total", "%.1f MiB (%d bytes)"
         % (report.total_bytes / MIB, report.total_bytes)),
        ("Errors", "%d" % report.count("error")),
        ("Warnings", "%d" % report.count("warning")),
        ("Info", "%d" % report.count("info")),
        ("Suppressed", "%d" % len(report.suppressed_findings)),
        ("Result", verdict),
    ]
    summary = "".join(
        "<div><dt>%s</dt><dd>%s</dd></div>"
        % (html.escape(name), html.escape(value))
        for name, value in summary_items)
    suppressed = ""
    if report.baseline_applied or report.suppressed_findings:
        suppressed = (
            "<details><summary>Suppressed findings (%d)</summary>%s"
            "</details>" % (
                len(report.suppressed_findings),
                _html_findings_table(report.suppressed_findings,
                                     "Suppressed findings")))
    title = "%s %s report" % (TOOL, __version__)
    return _clean_text("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
:root { color-scheme: light dark; }
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
       margin: 2rem auto; max-width: 72rem; padding: 0 1rem;
       background: #ffffff; color: #1a1a1a; line-height: 1.45; }
h1 { font-size: 1.4rem; margin-bottom: 0.25rem; }
.target { color: #555555; overflow-wrap: anywhere; }
dl.summary { display: flex; flex-wrap: wrap; gap: 0.75rem 2rem;
             margin: 1rem 0; }
dl.summary div { min-width: 6rem; }
dl.summary dt { font-size: 0.8rem; text-transform: uppercase;
                color: #555555; }
dl.summary dd { margin: 0; font-size: 1.25rem; font-weight: 600; }
.table-wrap { overflow-x: auto; }
table { border-collapse: collapse; width: 100%%; min-width: 60rem; }
th, td { border: 1px solid #cccccc; padding: 0.4rem 0.6rem;
         text-align: left; vertical-align: top; }
caption { caption-side: top; padding: 0.4rem 0; text-align: left;
           font-weight: 600; }
.col-severity, .col-code {
  white-space: nowrap; width: 1%%; }
.col-path { max-width: 24rem; overflow-wrap: anywhere; }
.col-path code { overflow-wrap: anywhere; }
.col-message, .col-hint {
  min-width: 16rem; overflow-wrap: anywhere; }
th { background: #f0f0f0; }
code { font-family: ui-monospace, Consolas, monospace;
       font-size: 0.9em; }
.badge { border-radius: 0.75rem; padding: 0.1rem 0.55rem;
         font-size: 0.85em; font-weight: 600; white-space: nowrap; }
.badge.error { background: #b3261e; color: #ffffff; }
.badge.warning { background: #f9ab00; color: #1a1a1a; }
.badge.info { background: #0b57d0; color: #ffffff; }
details { margin-top: 1.5rem; }
.asset-preview { margin: 1.5rem 0; }
.asset-note { color: #555555; max-width: 60rem; }
.asset-grid { display: grid; gap: 1rem;
  grid-template-columns: repeat(auto-fill, minmax(16rem, 1fr)); }
.asset-card { border: 1px solid #cccccc; border-radius: 0.5rem;
  padding: 0.75rem; min-width: 0; }
.asset-card h3 { margin: 0 0 0.5rem; font-size: 1rem; }
.asset-frame { border: 1px solid #cccccc; background: #f0f0f0;
  display: flex; align-items: center; justify-content: center;
  overflow: hidden; width: 100%%; }
.asset-frame img { width: 100%%; height: 100%%;
  object-fit: contain; display: block; }
.asset-missing { color: #555555; text-align: center;
  border-style: dashed; padding: 0.5rem; box-sizing: border-box; }
.asset-checkerboard {
  background-color: #ffffff;
  background-image:
    linear-gradient(45deg, #cccccc 25%%, transparent 25%%),
    linear-gradient(-45deg, #cccccc 25%%, transparent 25%%),
    linear-gradient(45deg, transparent 75%%, #cccccc 75%%),
    linear-gradient(-45deg, transparent 75%%, #cccccc 75%%);
  background-size: 16px 16px;
  background-position: 0 0, 0 8px, 8px -8px, -8px 0; }
.asset-bg { background-size: contain; background-repeat: no-repeat;
  background-position: center; }
.asset-small-row { display: flex; align-items: center;
  gap: 0.5rem; margin-top: 0.5rem; color: #555555;
  font-size: 0.85rem; }
.asset-small-184, .asset-small-120 {
  background-size: contain; background-repeat: no-repeat;
  background-position: center; border: 1px solid #cccccc;
  flex: none; }
.asset-small-184 { width: 184px; height: 69px; }
.asset-small-120 { width: 120px; height: 45px; }
.asset-file { overflow-wrap: anywhere; margin: 0.5rem 0 0; }
.asset-status { font-weight: 600; margin: 0.25rem 0; }
.asset-status-ok { color: #146c2e; }
.asset-status-bad { color: #b3261e; }
.asset-meta, .asset-omitted { color: #555555; margin: 0.25rem 0;
  overflow-wrap: anywhere; }
.mockups { margin: 1rem 0 1.5rem; }
.mockup-grid { display: grid; gap: 1rem;
  grid-template-columns: repeat(auto-fill, minmax(18rem, 1fr)); }
.mockup { border: 1px solid #cccccc; border-radius: 0.5rem;
  padding: 0.75rem; min-width: 0; overflow: hidden; }
.mockup h4 { margin: 0 0 0.5rem; font-size: 0.95rem; }
.mockup-wide { grid-column: 1 / -1; }
.mockup-img { border: 1px solid #cccccc; background-color: #f0f0f0;
  width: 100%%; box-sizing: border-box; }
.mockup-missing { display: flex; align-items: center;
  justify-content: center; color: #555555; text-align: center;
  border-style: dashed; padding: 0.5rem; }
.mockup-store-top { display: grid; gap: 0.5rem;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1.6fr); }
.mockup-thumbs { display: grid; gap: 0.25rem; margin-top: 0.25rem;
  grid-template-columns: repeat(5, minmax(0, 1fr)); }
.mockup-list-row { display: flex; align-items: center; gap: 0.75rem;
  padding: 0.35rem 0; border-bottom: 1px solid #cccccc; }
.mockup-small-184 { width: 184px; height: 69px; flex: none; }
.mockup-small-120 { width: 120px; height: 45px; flex: none; }
.mockup-lines { flex: 1; min-width: 0; }
.mockup-line { height: 0.7rem; background: #cccccc;
  border-radius: 0.2rem; margin: 0.35rem 0; width: 55%%; }
.mockup-line-wide { width: 85%%; }
.mockup-sale { max-width: 14rem; }
.mockup-library-grid { display: grid; gap: 0.5rem;
  grid-template-columns: repeat(3, minmax(0, 1fr)); }
.mockup-hero { position: relative; width: 100%%;
  aspect-ratio: 3840 / 1240; border: 1px solid #cccccc;
  background-color: #f0f0f0; background-size: cover;
  background-repeat: no-repeat; background-position: center;
  overflow: hidden; box-sizing: border-box; }
.mockup-safe-area { position: absolute; left: 50%%; top: 50%%;
  width: 22.4%%; height: 30.6%%; transform: translate(-50%%, -50%%);
  border: 2px dashed #f9ab00; color: #f9ab00; font-size: 0.75rem;
  display: flex; align-items: flex-start; justify-content: center;
  box-sizing: border-box; }
.mockup-safe-area span { background: rgba(0,0,0,0.55);
  padding: 0 0.3rem; }
.mockup-hero-logo { position: absolute; left: 4%%; bottom: 8%%;
  width: 33%%; aspect-ratio: 1280 / 720;
  background-size: contain; background-repeat: no-repeat;
  background-position: left bottom; }
.mockup-hero-logo.mockup-missing { border: 1px dashed #cccccc;
  color: #555555; }
.mockup-store-has-bg { background-size: cover;
  background-repeat: no-repeat; background-position: center;
  border-radius: 0.5rem; padding: 0.5rem; box-sizing: border-box; }
.mockup-bg-note { color: #555555; margin: 0 0 0.5rem;
  font-size: 0.85rem; overflow-wrap: anywhere; }
.mockup-control-input { position: absolute; opacity: 0;
  width: 1px; height: 1px; }
.mockup-shot-picker, .mockup-hero-wrap { position: relative;
  min-width: 0; }
.mockup-shot-stage .mockup-shot-layer { display: none; }
#srd-shot-1:checked ~ .mockup-shot-stage .mockup-shot-layer-1,
#srd-shot-2:checked ~ .mockup-shot-stage .mockup-shot-layer-2,
#srd-shot-3:checked ~ .mockup-shot-stage .mockup-shot-layer-3,
#srd-shot-4:checked ~ .mockup-shot-stage .mockup-shot-layer-4,
#srd-shot-5:checked ~ .mockup-shot-stage .mockup-shot-layer-5 {
  display: flex; }
.mockup-thumb-label { display: block; cursor: pointer;
  border-radius: 0.25rem; min-width: 0; }
#srd-shot-1:checked ~ .mockup-thumbs .mockup-thumb-label-1,
#srd-shot-2:checked ~ .mockup-thumbs .mockup-thumb-label-2,
#srd-shot-3:checked ~ .mockup-thumbs .mockup-thumb-label-3,
#srd-shot-4:checked ~ .mockup-thumbs .mockup-thumb-label-4,
#srd-shot-5:checked ~ .mockup-thumbs .mockup-thumb-label-5 {
  outline: 3px solid #1a73e8; outline-offset: 1px; }
#srd-shot-1:focus-visible ~ .mockup-thumbs .mockup-thumb-label-1,
#srd-shot-2:focus-visible ~ .mockup-thumbs .mockup-thumb-label-2,
#srd-shot-3:focus-visible ~ .mockup-thumbs .mockup-thumb-label-3,
#srd-shot-4:focus-visible ~ .mockup-thumbs .mockup-thumb-label-4,
#srd-shot-5:focus-visible ~ .mockup-thumbs .mockup-thumb-label-5 {
  outline: 3px dashed #f9ab00; outline-offset: 2px; }
.mockup-controls { display: flex; flex-wrap: wrap; gap: 0.35rem;
  align-items: center; margin: 0 0 0.5rem; }
.mockup-controls-title { color: #555555; font-size: 0.85rem; }
.mockup-control-label { border: 1px solid #cccccc;
  border-radius: 999px; padding: 0.15rem 0.6rem; cursor: pointer;
  font-size: 0.85rem; }
#srd-logo-bottom-left:checked ~ .mockup-controls
  label[for="srd-logo-bottom-left"],
#srd-logo-bottom-center:checked ~ .mockup-controls
  label[for="srd-logo-bottom-center"],
#srd-logo-bottom-right:checked ~ .mockup-controls
  label[for="srd-logo-bottom-right"],
#srd-logo-center:checked ~ .mockup-controls
  label[for="srd-logo-center"],
#srd-logo-top-left:checked ~ .mockup-controls
  label[for="srd-logo-top-left"],
#srd-safe-area:checked ~ .mockup-controls
  label[for="srd-safe-area"] {
  background: #1a73e8; border-color: #1a73e8; color: #ffffff; }
#srd-logo-bottom-left:focus-visible ~ .mockup-controls
  label[for="srd-logo-bottom-left"],
#srd-logo-bottom-center:focus-visible ~ .mockup-controls
  label[for="srd-logo-bottom-center"],
#srd-logo-bottom-right:focus-visible ~ .mockup-controls
  label[for="srd-logo-bottom-right"],
#srd-logo-center:focus-visible ~ .mockup-controls
  label[for="srd-logo-center"],
#srd-logo-top-left:focus-visible ~ .mockup-controls
  label[for="srd-logo-top-left"],
#srd-safe-area:focus-visible ~ .mockup-controls
  label[for="srd-safe-area"] {
  outline: 3px dashed #f9ab00; outline-offset: 2px; }
#srd-logo-bottom-center:checked ~ .mockup-hero .mockup-hero-logo {
  left: 50%%; right: auto; top: auto; bottom: 8%%;
  transform: translateX(-50%%); background-position: center bottom; }
#srd-logo-bottom-right:checked ~ .mockup-hero .mockup-hero-logo {
  left: auto; right: 4%%; top: auto; bottom: 8%%;
  transform: none; background-position: right bottom; }
#srd-logo-center:checked ~ .mockup-hero .mockup-hero-logo {
  left: 50%%; right: auto; top: 50%%; bottom: auto;
  transform: translate(-50%%, -50%%); background-position: center; }
#srd-logo-top-left:checked ~ .mockup-hero .mockup-hero-logo {
  left: 4%%; right: auto; top: 8%%; bottom: auto;
  transform: none; background-position: left top; }
#srd-safe-area:not(:checked) ~ .mockup-hero .mockup-safe-area {
  display: none; }
@media (max-width: 40rem) {
  .mockup-store-top { grid-template-columns: minmax(0, 1fr); }
  .mockup-small-184 { width: 138px; height: 52px; }
}
summary { cursor: pointer; font-weight: 600; }
@media (prefers-color-scheme: dark) {
  body { background: #121212; color: #e8e8e8; }
  .target, dl.summary dt { color: #aaaaaa; }
  th { background: #2a2a2a; }
  th, td { border-color: #444444; }
  .badge.error { background: #f2b8b5; color: #601410; }
  .badge.warning { background: #fdd663; color: #4a3800; }
  .badge.info { background: #a8c7fa; color: #062e6f; }
  .asset-note, .asset-meta, .asset-omitted, .asset-missing,
  .asset-small-row { color: #aaaaaa; }
  .asset-card, .asset-frame, .asset-small-184,
  .asset-small-120, .mockup, .mockup-img, .mockup-hero,
  .mockup-list-row { border-color: #444444; }
  .asset-frame, .mockup-img, .mockup-hero {
    background-color: #2a2a2a; }
  .mockup-missing { color: #aaaaaa; }
  .mockup-bg-note, .mockup-controls-title { color: #aaaaaa; }
  .mockup-control-label { border-color: #444444; }
  .mockup-line { background: #444444; }
  .asset-checkerboard { background-color: #2a2a2a; }
  .asset-status-ok { color: #7ee2a0; }
  .asset-status-bad { color: #f2b8b5; }
}
</style>
</head>
<body>
<h1>%s</h1>
<p class="target">%s: <code>%s</code></p>
<dl class="summary">%s</dl>
%s
<h2>Findings (%d)</h2>
%s
%s
</body>
</html>""" % (
        html.escape(title),
        html.escape(title),
        html.escape(report.label),
        html.escape(report.build_dir),
        summary,
        _html_asset_preview(report),
        len(report.findings),
        _html_findings_table(report.findings),
        suppressed,
    ))


class OutputError(Exception):
    pass


def _validate_output_target(path):
    """Reject targets that cannot be written as a regular file.

    Checked before any other file is written (for example a
    baseline), so a bad --output target fails without side effects.
    Returns the normalized path.
    """
    normalized, _overwrote, error = _validate_write_target(path)
    if error is not None:
        raise OutputError(
            "cannot write report %s: %s" % (path, error))
    return normalized


def _same_file(first, second):
    """True when two paths name the same file.

    Compares absolute paths first (covers a target that does not
    exist yet), then inode identity via os.path.samefile, which
    also catches hardlink aliases under different names.
    """
    first = os.path.normpath(str(first))
    second = os.path.normpath(str(second))
    if os.path.abspath(first) == os.path.abspath(second):
        return True
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def _path_within(path, directory):
    """True when path is the directory itself or inside it.

    Both sides go through realpath, so a symlinked parent that
    points into the inspected folder is caught as well, and a
    not-yet-existing final component still resolves through its
    existing parents.
    """
    target = os.path.normcase(os.path.realpath(
        os.path.normpath(str(path))))
    base = os.path.normcase(os.path.realpath(str(directory)))
    try:
        return os.path.commonpath([target, base]) == base
    except ValueError:
        return False


def write_output(path, text):
    """Write the rendered report to a file.

    Returns True if an existing file was overwritten.  Raises
    OutputError if the target is a directory, a FIFO or another
    non-regular file, or cannot be written.
    """
    normalized = _validate_output_target(path)
    overwrote = os.path.lexists(normalized)
    text = _clean_text(text)
    if not text.endswith("\n"):
        text += "\n"
    try:
        _atomic_write_text(normalized, text)
    except OSError as exc:
        raise OutputError("cannot write report %s: %s" % (path, exc))
    return overwrote


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_output_arg(parser):
    parser.add_argument("--output", metavar="FILE",
                        help="write the report to this file instead "
                             "of stdout (overwrites an existing "
                             "file, with a note on stderr)")


COMPLETION_COMMANDS = ("check", "check-scripts", "init-config", "completion")
COMPLETION_SHELLS = ("bash", "zsh", "fish")
COMPLETION_OPTIONS = {
    "check": (
        "--assets", "--assets-profile",
        "--ai-disclosure", "--store-copy", "--cloud-config",
        "--require-ai-disclosure",
        "--no-require-ai-disclosure",
        "--config", "--format", "--fail-on", "--max-file-mb",
        "--max-total-mb", "--expect-exe", "--require-steam-api",
        "--no-require-steam-api",
        "--ignore", "--duplicates", "--no-duplicates",
        "--scripts", "--scan-content", "--no-scan-content",
        "--baseline", "--write-baseline", "--output", "--help", "-h",
    ),
    "check-scripts": (
        "--config", "--format", "--fail-on", "--scan-content",
        "--no-scan-content",
        "--baseline", "--write-baseline", "--output", "--help", "-h",
    ),
    "init-config": ("--help", "-h"),
    "completion": ("--help", "-h"),
}
# Options that take a value (everything else above is a plain flag).
COMPLETION_VALUE_OPTIONS = frozenset((
    "--assets", "--assets-profile",
    "--ai-disclosure", "--store-copy", "--cloud-config",
    "--config", "--format", "--fail-on",
    "--max-file-mb", "--max-total-mb", "--expect-exe", "--ignore",
    "--scripts", "--baseline", "--write-baseline", "--output",
))
# Value options whose value is a filesystem path (fish file completion).
COMPLETION_PATH_OPTIONS = frozenset((
    "--assets", "--ai-disclosure", "--store-copy", "--cloud-config",
    "--config", "--scripts",
    "--baseline", "--write-baseline", "--output",
))


def render_completion(shell):
    """Return a shell completion script for bash, zsh or fish."""
    commands = " ".join(COMPLETION_COMMANDS)
    shells = " ".join(COMPLETION_SHELLS)
    if shell == "bash":
        lines = [
            "# bash completion for %s" % TOOL,
            "_steam_release_doctor() {",
            "    local cur prev cmd opts",
            "    COMPREPLY=()",
            "    cur=\"${COMP_WORDS[COMP_CWORD]}\"",
            "    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"",
            "    cmd=\"${COMP_WORDS[1]}\"",
            "    case \"$prev\" in",
            "        --format)",
            "            COMPREPLY=( $(compgen -W "
            "\"text json github sarif html\" -- \"$cur\") )",
            "            return 0 ;;",
            "        --fail-on)",
            "            COMPREPLY=( $(compgen -W "
            "\"error warning never\" -- \"$cur\") )",
            "            return 0 ;;",
            "        --assets-profile)",
            "            COMPREPLY=( $(compgen -W "
            "\"default release\" -- \"$cur\") )",
            "            return 0 ;;",
            "    esac",
            "    if [ \"$COMP_CWORD\" -eq 1 ]; then",
            "        COMPREPLY=( $(compgen -W \"%s --help -h --version\" "
            "-- \"$cur\") )" % commands,
            "        return 0",
            "    fi",
            "    if [ \"$cmd\" = \"completion\" ]; then",
            "        if [ \"$COMP_CWORD\" -eq 2 ]; then",
            "            COMPREPLY=( $(compgen -W \"%s --help -h\" "
            "-- \"$cur\") )" % shells,
            "        fi",
            "        return 0",
            "    fi",
            "    case \"$cur\" in",
            "        -*) ;;",
            "        *) return 0 ;;",
            "    esac",
            "    case \"$cmd\" in",
        ]
        for command in COMPLETION_COMMANDS:
            if command == "completion":
                continue
            lines.append(
                "        %s) opts=\"%s\" ;;"
                % (command, " ".join(COMPLETION_OPTIONS[command])))
        lines += [
            "        *) opts=\"--help -h --version\" ;;",
            "    esac",
            "    COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )",
            "    return 0",
            "}",
            "complete -o default -F _steam_release_doctor %s" % TOOL,
        ]
        return "\n".join(lines) + "\n"
    if shell == "zsh":
        lines = [
            "#compdef %s" % TOOL,
            "# zsh completion for %s" % TOOL,
            "_steam_release_doctor() {",
            "    local -a commands shells formats fail_on assets_profile",
            "    commands=(%s)" % commands,
            "    shells=(%s)" % shells,
            "    formats=(text json github sarif html)",
            "    fail_on=(error warning never)",
            "    assets_profile=(default release)",
            "    if (( CURRENT == 2 )); then",
            "        compadd -- $commands --help -h --version",
            "        return",
            "    fi",
            "    case \"${words[CURRENT-1]}\" in",
            "        --format) compadd -- $formats; return ;;",
            "        --fail-on) compadd -- $fail_on; return ;;",
            "        --assets-profile) compadd -- $assets_profile; return ;;",
            "    esac",
            "    if [[ \"${words[2]}\" == \"completion\" ]]; then",
            "        if (( CURRENT == 3 )); then",
            "            compadd -- $shells --help -h",
            "        fi",
            "        return",
            "    fi",
            "    if [[ \"${words[CURRENT]}\" != -* ]]; then",
            "        _files",
            "        return",
            "    fi",
            "    case \"${words[2]}\" in",
        ]
        for command in COMPLETION_COMMANDS:
            if command == "completion":
                continue
            lines.append(
                "        %s) compadd -- %s ;;"
                % (command, " ".join(COMPLETION_OPTIONS[command])))
        lines += [
            "        *) compadd -- --help -h --version ;;",
            "    esac",
            "}",
            "_steam_release_doctor \"$@\"",
        ]
        return "\n".join(lines) + "\n"
    if shell == "fish":
        lines = [
            "# fish completion for %s" % TOOL,
            "complete -c %s -f" % TOOL,
            "complete -c %s -n '__fish_use_subcommand' -a '%s'"
            % (TOOL, commands),
            "complete -c %s -n '__fish_use_subcommand' -l help" % TOOL,
            "complete -c %s -n '__fish_use_subcommand' -s h" % TOOL,
            "complete -c %s -n '__fish_use_subcommand' -l version" % TOOL,
            "complete -c %s -n '__fish_seen_subcommand_from completion; "
            "and not __fish_seen_subcommand_from %s' -a '%s'"
            % (TOOL, shells, shells),
            "complete -c %s -n '__fish_seen_subcommand_from "
            "check check-scripts init-config' -F" % TOOL,
        ]
        for command in COMPLETION_COMMANDS:
            for option in COMPLETION_OPTIONS[command]:
                if option.startswith("--"):
                    flag = "-l %s" % option[2:]
                else:
                    flag = "-s %s" % option[1:]
                line = (
                    "complete -c %s -n '__fish_seen_subcommand_from %s' "
                    "%s" % (TOOL, command, flag))
                if option in COMPLETION_VALUE_OPTIONS:
                    line += " -r"
                    if option in COMPLETION_PATH_OPTIONS:
                        line += " -F"
                    if option == "--format":
                        line += " -a 'text json github sarif html'"
                    elif option == "--fail-on":
                        line += " -a 'error warning never'"
                    elif option == "--assets-profile":
                        line += " -a 'default release'"
                lines.append(line)
        return "\n".join(lines) + "\n"
    raise ValueError("unknown shell: %r" % (shell,))


def _add_baseline_args(parser):
    parser.add_argument("--baseline", metavar="FILE",
                        help="suppress findings recorded in this "
                             "baseline file (matched by code + path); "
                             "the suppressed count is always reported")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="record the current findings as a "
                             "baseline file (overwrites an existing "
                             "file, with a note on stderr)")


EXIT_CODE_HELP = (
    "exit codes: 0 = pass, 1 = findings meet the --fail-on threshold, "
    "2 = usage or input/output error")


def _add_report_args(parser):
    parser.add_argument(
        "--format", choices=("text", "json", "github", "sarif", "html"),
        default="text", help="report format (default text)")
    parser.add_argument(
        "--fail-on", choices=("error", "warning", "never"), default=None,
        help="minimum finding severity that makes the command fail "
             "(default error; a config file may set it)")


def build_parser():
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description="Pre-flight checks for a Steam release build: "
                    "steam_appid.txt, missing DLLs, debug/secret files, "
                    "capsule sizes, AI disclosure draft, SteamPipe "
                    "build scripts.",
        epilog=EXIT_CODE_HELP,
    )
    parser.add_argument("--version", action="version",
                        version="%s %s" % (TOOL, __version__))
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="check a build directory",
                           epilog=EXIT_CODE_HELP)
    check.add_argument("build_dir", help="directory that will be uploaded "
                                         "as the Steam depot")
    check.add_argument("--assets", metavar="DIR",
                       help="folder of Steam store/library artwork")
    check.add_argument("--assets-profile", choices=ASSETS_PROFILES,
                       default=None,
                       help="artwork completeness profile: default "
                            "checks the Shortcut Icon, App Icon and "
                            "Event Cover only when present; release "
                            "also reports them missing as errors "
                            "(requires --assets)")
    check.add_argument("--ai-disclosure", metavar="FILE",
                       help="draft answers for the Content Survey "
                            "generative-AI section")
    check.add_argument("--store-copy", metavar="FILE",
                       help="draft store-page copy with labelled "
                            "sections (Name / Short description / "
                            "About / Tags / Support); checked for "
                            "prices, dates, links, tags and length")
    check.add_argument("--cloud-config", metavar="FILE",
                       help="draft Steam Cloud settings as JSON "
                            "(byte_quota_per_user, "
                            "max_files_per_user, root_paths, "
                            "root_overrides, expected_files); "
                            "checked for quota, roots, patterns "
                            "and OS overrides")
    check.add_argument("--require-ai-disclosure", action=argparse.BooleanOptionalAction,
                       default=None,
                       help="fail if --ai-disclosure is not given")
    check.add_argument("--config", metavar="FILE",
                       help="JSON config file (CLI flags win)")
    _add_report_args(check)
    check.add_argument("--max-file-mb", type=float, default=None,
                       help="warn on single files larger than this "
                            "(default 500, 0 disables)")
    check.add_argument("--max-total-mb", type=float, default=None,
                       help="warn when the whole build exceeds this "
                            "(default 0 = off)")
    check.add_argument("--expect-exe", action="append", default=None,
                       metavar="NAME",
                       help="executable that must exist (repeatable)")
    check.add_argument("--require-steam-api", action=argparse.BooleanOptionalAction,
                       default=None,
                       help="fail if no Steam API library is shipped")
    check.add_argument("--ignore", action="append", default=None,
                       metavar="GLOB",
                       help="ignore paths matching this glob (repeatable)")
    check.add_argument("--duplicates", action=argparse.BooleanOptionalAction,
                       default=None,
                       help="hash same-size files and report duplicates wasting >= 512 KiB")
    check.add_argument("--scripts", metavar="PATH",
                       help="SteamPipe build script file, or folder "
                            "of app_build*.vdf scripts, to check "
                            "together with the build")
    check.add_argument("--scan-content", action=argparse.BooleanOptionalAction,
                       default=None,
                       help="with --scripts, also scan the contents "
                            "of files mapped into each depot for "
                            "secret patterns (off by default; can be "
                            "slow on a large depot)")
    _add_baseline_args(check)
    _add_output_arg(check)

    scripts = sub.add_parser(
        "check-scripts",
        help="check SteamPipe build scripts (app_build/depot_build VDF)",
        epilog=EXIT_CODE_HELP)
    scripts.add_argument("path",
                         help="build script file, or folder containing "
                              "app_build*.vdf scripts")
    scripts.add_argument("--config", metavar="FILE",
                         help="JSON config file (scan_content and "
                              "fail_on are read; CLI flags win)")
    _add_report_args(scripts)
    scripts.add_argument("--scan-content", action=argparse.BooleanOptionalAction,
                         default=None,
                         help="also scan the contents of files mapped "
                              "into each depot for secret patterns "
                              "(off by default; can be slow on a "
                              "large depot)")
    _add_baseline_args(scripts)
    _add_output_arg(scripts)

    init = sub.add_parser("init-config",
                          help="write a starter config file",
                          epilog=EXIT_CODE_HELP)
    init.add_argument(
        "path", nargs="?", default="steam-release-doctor.json",
        help="config file to write (default steam-release-doctor.json; "
             "an existing file is not overwritten)")

    completion = sub.add_parser(
        "completion", help="print a shell completion script",
        epilog=EXIT_CODE_HELP)
    completion.add_argument("shell", choices=COMPLETION_SHELLS,
                            help="shell to generate completions for")
    return parser


def _merge_config(args):
    """Defaults <- config file <- CLI flags (CLI always wins)."""
    cfg = dict(DEFAULTS)
    if getattr(args, "config", None):
        cfg.update(load_config(args.config))
    for key in ("fail_on", "max_file_mb", "max_total_mb", "expect_exe",
                "ignore", "assets", "assets_profile", "ai_disclosure",
                "scripts", "store_copy", "cloud_config"):
        value = getattr(args, key, None)
        if value is not None:
            cfg[key] = value
    for key in CONFIG_BOOL_KEYS:
        value = getattr(args, key, None)
        if value is not None:
            cfg[key] = value
    for key in ("max_file_mb", "max_total_mb"):
        if not math.isfinite(cfg[key]) or cfg[key] < 0:
            raise ConfigError(
                "size budgets must be finite numbers >= 0 "
                "(%s=%r)" % (key, cfg[key]))
    # CLI --ignore values reach here unvalidated; config values
    # were normalized in load_config (normalizing again is a
    # no-op).  An empty or malformed pattern is a usage error
    # (exit 2), never a silently ineffective exclusion.
    cfg["ignore"] = _normalize_ignore_patterns(cfg["ignore"])
    return cfg


def cmd_check(args):
    build_dir = Path(args.build_dir)
    if not build_dir.exists():
        print("error: build directory does not exist: %s" % args.build_dir,
              file=sys.stderr)
        return 2
    if not build_dir.is_dir():
        print("error: build path is not a directory: %s" % args.build_dir,
              file=sys.stderr)
        return 2
    try:
        cfg = _merge_config(args)
    except ConfigError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if cfg["assets"] is not None and not Path(cfg["assets"]).is_dir():
        print("error: assets directory does not exist: %s" % cfg["assets"],
              file=sys.stderr)
        return 2
    if cfg["assets_profile"] == "release" and cfg["assets"] is None:
        print("error: --assets-profile release requires --assets DIR "
              "(or the config key 'assets')", file=sys.stderr)
        return 2
    script_paths = None
    if cfg["scripts"] is not None:
        script_paths, script_error = resolve_script_paths(cfg["scripts"])
        if script_error is not None:
            print("error: %s" % script_error, file=sys.stderr)
            return 2
    baseline_entries = None
    if args.baseline is not None:
        try:
            baseline_entries = load_baseline(args.baseline)
        except BaselineError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2

    report = Report(build_dir=args.build_dir)
    build_entries = scan_build(args.build_dir, cfg, report)
    if cfg["assets"] is not None:
        scan_assets(cfg["assets"], report,
                    profile=cfg["assets_profile"])
    check_ai_disclosure(cfg["ai_disclosure"],
                        cfg["require_ai_disclosure"], report)
    check_store_copy(cfg["store_copy"], report,
                     [entry.rel for entry in build_entries],
                     build_entries=build_entries)
    check_cloud_config(cfg["cloud_config"], report)
    if script_paths is not None:
        scan_scripts(script_paths, report, count_files=False,
                     scan_content=cfg["scan_content"])
    protected_dirs = [(args.build_dir, "build directory")]
    if cfg["assets"] is not None:
        protected_dirs.append((cfg["assets"], "assets directory"))
    if cfg["scripts"] is not None and Path(cfg["scripts"]).is_dir():
        protected_dirs.append((cfg["scripts"], "scripts directory"))
    protected_files = []
    if args.config is not None:
        protected_files.append((args.config, "--config file"))
    if cfg["ai_disclosure"] is not None:
        protected_files.append(
            (cfg["ai_disclosure"], "--ai-disclosure file"))
    if cfg["store_copy"] is not None:
        protected_files.append(
            (cfg["store_copy"], "--store-copy file"))
    if cfg["cloud_config"] is not None:
        protected_files.append(
            (cfg["cloud_config"], "--cloud-config file"))
    for script_path in script_paths or ():
        protected_files.append((str(script_path), "script file"))
    return _emit_report(report, args.format, cfg["fail_on"],
                        baseline_entries, args.write_baseline,
                        args.output, baseline_path=args.baseline,
                        protected_dirs=protected_dirs,
                        protected_files=protected_files)


def _protected_write_error(path, flag, protected_dirs,
                           protected_files):
    """Reject writing into an inspected folder or over an input.

    A report inside the build would ship with the game (or turn
    into a steam_appid.txt error on the next run), and writing
    over the config, AI disclosure or a script destroys an input
    the check just read.
    """
    for directory, label in protected_dirs:
        if _path_within(path, directory):
            return ("%s must not be inside the %s: %s"
                    % (flag, label, path))
    for other, label in protected_files:
        if _same_file(path, other):
            return ("%s must not overwrite the %s: %s"
                    % (flag, label, path))
    return None


def _emit_report(report, output_format, fail_on, baseline_entries=None,
                 write_baseline_path=None, output_path=None,
                 baseline_path=None, protected_dirs=(),
                 protected_files=()):
    if output_path is not None:
        try:
            _validate_output_target(output_path)
        except OutputError as exc:
            print(_clean_text("error: %s" % exc),
                  file=sys.stderr)
            return 2
        # The report must not overwrite the baseline being written
        # or the baseline input just read.  _same_file also catches
        # hardlink aliases, not only identical path strings.
        # (--baseline + --write-baseline naming one file stays
        # allowed: that is baseline regeneration.)
        for other, flag in ((write_baseline_path, "--write-baseline"),
                            (baseline_path, "--baseline")):
            if other is not None and _same_file(output_path, other):
                print(_clean_text(
                    "error: --output and %s must not "
                    "name the same file: %s" % (flag, output_path)),
                    file=sys.stderr)
                return 2
        error = _protected_write_error(
            output_path, "--output", protected_dirs,
            protected_files)
        if error is not None:
            print(_clean_text("error: %s" % error),
                  file=sys.stderr)
            return 2
    if write_baseline_path is not None:
        # Validate before anything is written, so a bad or
        # protected baseline target also fails without side
        # effects (the report is not written either).
        _normalized, _overwrote, error = _validate_write_target(
            write_baseline_path)
        if error is not None:
            print(_clean_text(
                "error: cannot write baseline %s: %s"
                % (write_baseline_path, error)), file=sys.stderr)
            return 2
        error = _protected_write_error(
            write_baseline_path, "--write-baseline",
            protected_dirs, protected_files)
        if error is not None:
            print(_clean_text("error: %s" % error),
                  file=sys.stderr)
            return 2
    if baseline_entries is not None:
        apply_baseline(report, baseline_entries)
    if write_baseline_path is not None:
        try:
            count, overwrote = write_baseline(write_baseline_path, report)
        except BaselineError as exc:
            print(_clean_text("error: %s" % exc),
                  file=sys.stderr)
            return 2
        print(_clean_text(
            "note: %s baseline %s (%d findings)"
            % ("overwrote existing" if overwrote else "wrote",
               write_baseline_path, count)), file=sys.stderr)
    # Stable ordering: severity, then code, then path.
    order = {name: i for i, name in enumerate(SEVERITIES)}
    report.findings.sort(key=lambda f: (order[f.severity], f.code, f.path))
    report.suppressed_findings.sort(
        key=lambda f: (order[f.severity], f.code, f.path))
    if output_format == "json":
        rendered = json.dumps(report.as_dict(), indent=2,
                              ensure_ascii=False)
    elif output_format == "github":
        rendered = render_github(report, fail_on)
    elif output_format == "sarif":
        rendered = render_sarif(report)
    elif output_format == "html":
        rendered = render_html(report, fail_on)
    else:
        rendered = render_text(report, fail_on)
    rendered = _clean_text(rendered)
    if output_path is not None:
        try:
            overwrote = write_output(output_path, rendered)
        except OutputError as exc:
            print(_clean_text("error: %s" % exc),
                  file=sys.stderr)
            return 2
        print(_clean_text(
            "note: %s report %s"
            % ("overwrote existing" if overwrote else "wrote",
               output_path)), file=sys.stderr)
    else:
        print(rendered)
    return exit_code_for(report, fail_on)


def cmd_check_scripts(args):
    try:
        cfg = _merge_config(args)
    except ConfigError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    script_paths, script_error = resolve_script_paths(args.path)
    if script_error is not None:
        print("error: %s" % script_error, file=sys.stderr)
        return 2
    baseline_entries = None
    if args.baseline is not None:
        try:
            baseline_entries = load_baseline(args.baseline)
        except BaselineError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
    report = Report(build_dir=args.path, label="Scripts")
    scan_scripts(script_paths, report, count_files=True,
                 scan_content=cfg["scan_content"])
    protected_dirs = []
    if Path(args.path).is_dir():
        protected_dirs.append((args.path, "scripts directory"))
    protected_files = [(str(script_path), "script file")
                       for script_path in script_paths]
    if args.config is not None:
        protected_files.append((args.config, "--config file"))
    return _emit_report(report, args.format, cfg["fail_on"],
                        baseline_entries, args.write_baseline,
                        args.output, baseline_path=args.baseline,
                        protected_dirs=protected_dirs,
                        protected_files=protected_files)


def cmd_init_config(args):
    # lexists (not exists): a dangling symlink still occupies the
    # name and must not be followed to create its target.  The
    # exclusive "x" open closes the check/write race the same way.
    if os.path.lexists(args.path):
        print("error: %s already exists; not overwriting" % args.path,
              file=sys.stderr)
        return 2
    try:
        with open(args.path, "x", encoding="utf-8") as fh:
            fh.write(json.dumps(CONFIG_TEMPLATE, indent=2) + "\n")
    except FileExistsError:
        print("error: %s already exists; not overwriting" % args.path,
              file=sys.stderr)
        return 2
    except OSError as exc:
        print("error: cannot write %s: %s" % (args.path, exc),
              file=sys.stderr)
        return 2
    print("wrote %s" % args.path)
    return 0


def cmd_completion(args):
    sys.stdout.write(render_completion(args.shell))
    return 0


# CLI path arguments that must not be empty.  Path("") is ".", so
# without this an empty --assets would silently scan the cwd and
# an empty --config would be ignored instead of reported.
CLI_PATH_ARGS = {
    "check": (
        ("build_dir", "build directory"),
        ("assets", "--assets"),
        ("ai_disclosure", "--ai-disclosure"),
        ("store_copy", "--store-copy"),
        ("cloud_config", "--cloud-config"),
        ("config", "--config"),
        ("scripts", "--scripts"),
        ("baseline", "--baseline"),
        ("write_baseline", "--write-baseline"),
        ("output", "--output"),
    ),
    "check-scripts": (
        ("path", "scripts path"),
        ("config", "--config"),
        ("baseline", "--baseline"),
        ("write_baseline", "--write-baseline"),
        ("output", "--output"),
    ),
    "init-config": (
        ("path", "config path"),
    ),
}


def _empty_cli_path(args):
    """Return the label of the first empty CLI path argument."""
    for attr, label in CLI_PATH_ARGS.get(args.command, ()):
        value = getattr(args, attr, None)
        if value is not None and not str(value).strip():
            return label
    return None


def main(argv=None):
    # Reports and diagnostics are UTF-8.  errors="replace" is a
    # safety net for surrogateescape filename characters reaching
    # an error message; renderers already replace them explicitly.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    empty_path = _empty_cli_path(args)
    if empty_path is not None:
        print("error: %s path must not be empty" % empty_path,
              file=sys.stderr)
        return 2
    if args.command == "check":
        return cmd_check(args)
    if args.command == "check-scripts":
        return cmd_check_scripts(args)
    if args.command == "init-config":
        return cmd_init_config(args)
    if args.command == "completion":
        return cmd_completion(args)
    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
