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
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "1.2.1"
TOOL = "steam-release-doctor"

MIB = 1024 * 1024

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

SEVERITIES = ("error", "warning", "info")


@dataclass
class Finding:
    code: str
    severity: str
    path: str
    message: str
    hint: str = ""

    def as_dict(self):
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
            "hint": self.hint,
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
            "build_dir": self.build_dir,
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
    "ai_disclosure": None,
    "require_ai_disclosure": False,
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
    "ai_disclosure": None,
    "require_ai_disclosure": False,
    "scripts": None,
    "scan_content": False,
    "duplicates": False,
}

CONFIG_PATH_KEYS = ("assets", "ai_disclosure", "scripts")
CONFIG_BOOL_KEYS = (
    "require_steam_api",
    "require_ai_disclosure",
    "scan_content",
    "duplicates",
)


class ConfigError(Exception):
    pass


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_regular_file(path):
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def load_config(path):
    """Load and validate a JSON config file. Raises ConfigError."""
    if not _is_regular_file(path):
        raise ConfigError("cannot read config %s: not a regular file" % path)
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError("cannot read config %s: %s" % (path, exc))
    try:
        data = json.loads(text)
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
        if key in ("ignore", "expect_exe"):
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
    "advapi32.dll", "bcrypt.dll", "cfgmgr32.dll", "combase.dll",
    "comctl32.dll", "comdlg32.dll", "crypt32.dll", "d2d1.dll",
    "d3d9.dll", "d3d10.dll", "d3d10_1.dll", "d3d11.dll", "d3d12.dll",
    "d3dcompiler_47.dll", "dinput8.dll", "dnsapi.dll", "dsound.dll",
    "dwmapi.dll", "dxgi.dll", "gdi32.dll", "glu32.dll", "hid.dll",
    "imm32.dll", "iphlpapi.dll", "kernel32.dll", "kernelbase.dll",
    "mf.dll", "mfplat.dll", "mfreadwrite.dll", "msvcrt.dll",
    "ncrypt.dll", "ntdll.dll", "ole32.dll", "oleaut32.dll",
    "opengl32.dll", "powrprof.dll", "psapi.dll", "rpcrt4.dll",
    "secur32.dll", "setupapi.dll", "shell32.dll", "shlwapi.dll",
    "ucrtbase.dll", "urlmon.dll", "user32.dll", "uxtheme.dll",
    "version.dll", "winhttp.dll", "wininet.dll", "winmm.dll",
    "winspool.drv", "ws2_32.dll", "wsock32.dll", "xinput1_3.dll",
    "xinput1_4.dll", "xinput9_1_0.dll",
}


def is_system_dll(name):
    low = name.lower()
    if low.startswith("api-ms-") or low.startswith("ext-ms-"):
        return True
    if low.startswith("xaudio2_"):
        return True
    return low in SYSTEM_DLLS


class PEInfo:
    def __init__(self):
        self.machine = None
        self.imports = []
        self.delay_imports = []
        self.error = None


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
    info.machine = machine
    opt = coff + 20
    if opt + opt_size > len(data) or opt_size < 2:
        info.error = "truncated optional header"
        return
    (magic,) = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:  # PE32+
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        dirs_off = opt + 112
    elif magic == 0x10B:  # PE32
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
        dirs_off = opt + 96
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
        if off is None or off >= len(data):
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

    # Normal imports: array of 20-byte descriptors, name RVA at +12.
    imp_rva, _ = directory(1)
    if imp_rva:
        off = rva_to_off(imp_rva)
        for _ in range(4096):
            if off is None or off + 20 > len(data):
                break
            fields = struct.unpack_from("<IIIII", data, off)
            if fields == (0, 0, 0, 0, 0):
                break
            name = read_cstr(rva_to_off(fields[3]))
            if name:
                info.imports.append(name)
            off += 20

    # Delay-load imports: array of 32-byte descriptors, name at +4.
    delay_rva, _ = directory(13)
    if delay_rva:
        off = rva_to_off(delay_rva)
        for _ in range(4096):
            if off is None or off + 32 > len(data):
                break
            attrs, name_field = struct.unpack_from("<II", data, off)
            if attrs == 0 and name_field == 0:
                break
            # Attribute bit 0 set: fields are RVAs.  Clear: virtual
            # addresses, so subtract the image base.
            name_rva = name_field if attrs & 1 else name_field - image_base
            name = read_cstr(rva_to_off(name_rva))
            if name:
                info.delay_imports.append(name)
            off += 32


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
    """Return ImageInfo or None if the header cannot be understood."""
    if not _is_regular_file(path):
        return None
    try:
        with open(path, "rb") as fh:
            head = fh.read(64 * 1024)
    except OSError:
        return None
    if len(head) < 10:
        return None
    if head[:8] == b"\x89PNG\r\n\x1a\n":
        return _png_info(head)
    if head[:2] == b"\xff\xd8":
        return _jpeg_info(head)
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return _webp_info(head)
    if head[:6] in (b"GIF87a", b"GIF89a"):
        width, height = struct.unpack_from("<HH", head, 6)
        return ImageInfo("gif", width, height)
    if head[:2] == b"BM" and len(head) >= 26:
        (dib_size,) = struct.unpack_from("<I", head, 14)
        if dib_size >= 40:
            width, height = struct.unpack_from("<ii", head, 18)
            return ImageInfo("bmp", width, abs(height))
        width, height = struct.unpack_from("<HH", head, 18)
        return ImageInfo("bmp", width, height)
    return None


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

DEBUG_SYMBOL_EXTS = {".pdb", ".debug", ".ilk"}
RESIDUE_EXTS = {".log", ".dmp", ".mdmp", ".tmp", ".bak"}
RESIDUE_NAMES = {".ds_store", "thumbs.db", "desktop.ini"}
RESIDUE_DIRS = {".git", ".svn", ".hg", "__pycache__"}
SECRET_EXTS = {".pem", ".key", ".pfx", ".p12"}
STEAM_API_NAMES = {
    "steam_api64.dll", "steam_api.dll",
    "libsteam_api.so", "libsteam_api.dylib",
}
DEV_MARKER_RE = re.compile(
    r"(?<![A-Za-z])(debug|development|dev-build|test-build|testbuild"
    r"|internal-build)(?![A-Za-z])",
    re.IGNORECASE,
)

# Content patterns for leaked secrets.  Only the pattern *kind* is ever
# reported -- never the matched value.
#
# Each pattern also carries lowercase byte substrings that are *necessary*
# for that pattern to match.  They form a cheap prefilter: on a large
# build, decoding every file and running every regex dominates the run
# time, while ``bytes.__contains__`` is a fast C scan.  A pattern's regex
# only runs when one of its substrings is present, so a file with no
# candidate substring is never decoded.  The substrings must stay
# necessary conditions -- broadening one (for example GitHub's ``gh``
# for the whole ``ghp_...`` family) only costs a regex run, but
# narrowing one past what the regex can match would silently drop
# detections.  (GitHub also needs ``github_pat_`` separately: it does
# not contain ``gh``.)
SECRET_PATTERNS = [
    ("private key block",
     re.compile(r"-----BEGIN\s+(?:[A-Z]+\s+)?PRIVATE KEY-----"),
     (b"private key-----",)),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     (b"akia",)),
    ("GitHub token",
     re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
     (b"gh", b"github_pat_")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
     (b"xox",)),
]

ASSIGNMENT_RE = re.compile(
    r"(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token"
    r"|auth[_-]?token)\b\s*[:=]\s*[\"']?([^\s\"',;]{8,})"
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
    kinds = {
        kind
        for kind, _pattern, keywords in SECRET_PATTERNS
        if any(keyword in lowered for keyword in keywords)
    }
    assignment = any(keyword in lowered
                     for keyword in ASSIGNMENT_KEYWORDS)
    return kinds, assignment
PLACEHOLDER_VALUES = {
    "example", "placeholder", "changeme", "your-key-here", "xxxxxxxx",
    "todo", "none", "null", "true", "false",
}


def _looks_like_placeholder(value):
    low = value.lower().strip("\"'<>")
    if low in PLACEHOLDER_VALUES:
        return True
    if low.startswith(("your-", "your_", "<", "${", "{{", "example")):
        return True
    if set(low) <= {"x", "*", ".", "-"}:
        return True
    return False


def _is_secret_filename(name):
    low = name.lower()
    if low.startswith(".env"):
        return low not in (".env.example", ".env.sample", ".env.template")
    if low.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")):
        return not low.endswith(".pub")
    if low.startswith("credentials"):
        return True
    return os.path.splitext(low)[1] in SECRET_EXTS


def _is_donotship_dir(name):
    low = name.lower()
    return (
        low.endswith("_burstdebuginformation_donotship")
        or low.endswith("_backupthisfolder_butdontshipitwithyourgame")
    )


def _ignored(rel_posix, name, patterns):
    for pattern in patterns:
        pat = pattern.replace("\\", "/")
        if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat):
            return True
        if pat.endswith("/*") and (
            rel_posix == pat[:-2] or rel_posix.startswith(pat[:-1])
        ):
            return True
    return False


@dataclass
class FileEntry:
    abspath: Path
    rel: str          # posix-style, relative to the build dir
    name: str
    size: int


def scan_build(build_dir, cfg, report):
    """Walk the build tree, run all build checks, return file entries."""
    root = Path(build_dir)
    entries = []
    executables = []       # (entry, kind, arch)
    pe_files = []          # (entry, PEInfo)
    steam_libs = []        # (entry, kind, arch)
    app_bundles = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dir_path = Path(dirpath)
        rel_dir = dir_path.relative_to(root).as_posix()
        if rel_dir == ".":
            rel_dir = ""

        # --- directory-level checks, pruning where appropriate ---
        kept_dirs = []
        for dirname in sorted(dirnames):
            rel = "%s/%s" % (rel_dir, dirname) if rel_dir else dirname
            full = dir_path / dirname
            if _ignored(rel, dirname, cfg["ignore"]):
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
            if _is_donotship_dir(dirname):
                report.add("SRD010", "error", rel,
                           "Unity 'do not ship' folder in the build",
                           "Move it out of the depot; it contains debug "
                           "information that must not reach players.")
                continue
            if low in RESIDUE_DIRS:
                report.add("SRD011", "warning", rel,
                           "development residue directory %r" % dirname,
                           "Exclude version-control / cache folders from "
                           "the depot.")
                continue
            if low.endswith(".dsym"):
                report.add("SRD009", "warning", rel,
                           "debug symbol bundle (.dSYM) in the build",
                           "Keep symbols for crash reports, but outside "
                           "the shipped depot.")
                continue
            if low.endswith(".app"):
                app_bundles.append(rel)
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        # Case-insensitive collisions within this directory.
        seen = {}
        for name in list(dirnames) + list(filenames):
            key = name.lower()
            if key in seen and seen[key] != name:
                rel = "%s/%s" % (rel_dir, name) if rel_dir else name
                report.add("SRD020", "error", rel,
                           "filename collides with %r on case-insensitive "
                           "filesystems" % seen[key],
                           "Rename one of them; Windows and default macOS "
                           "volumes cannot hold both.")
            else:
                seen[key] = name

        if rel_dir and not dirnames and not filenames:
            report.add("SRD019", "info", rel_dir, "empty directory",
                       "Empty folders usually mean a mapping mistake; "
                       "remove or fill it.")

        # --- file-level checks ---
        for filename in sorted(filenames):
            rel = "%s/%s" % (rel_dir, filename) if rel_dir else filename
            if _ignored(rel, filename, cfg["ignore"]):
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
            entry = FileEntry(full, rel, filename, size)
            entries.append(entry)
            report.files += 1
            report.total_bytes += size
            _check_file(report, cfg, entry, executables, pe_files, steam_libs)

    _check_executables(report, cfg, entries, executables, app_bundles)
    _check_steam_api(report, cfg, executables, steam_libs)
    _check_dll_dependencies(report, entries, pe_files)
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

    if ext in DEBUG_SYMBOL_EXTS:
        report.add("SRD009", "warning", rel,
                   "debug symbol file (%s) in the build" % ext,
                   "Keep symbols for crash reports, but outside the "
                   "shipped depot.")
    elif ext in RESIDUE_EXTS or low in RESIDUE_NAMES:
        report.add("SRD011", "warning", rel,
                   "development residue file in the build",
                   "Exclude logs, dumps and OS junk files from the depot.")

    if _is_secret_filename(name):
        report.add("SRD012", "error", rel,
                   "secret / credential file in the build",
                   "Remove it and rotate the credential if it was ever "
                   "uploaded; players receive everything in the depot.")

    if entry.size == 0:
        if ext in (".exe", ".dll"):
            report.add("SRD018", "error", rel,
                       "zero-byte %s file" % ext,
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

    if DEV_MARKER_RE.search(name):
        report.add("SRD024", "warning", rel,
                   "filename looks like a development/test build",
                   "Ship a release build; if this is intentional, "
                   "rename it or add an ignore pattern.")

    # Executable / library classification.
    if ext in (".exe", ".dll"):
        info = parse_pe(entry.abspath)
        pe_files.append((entry, info))
        if info.error:
            if entry.size > 0:
                report.add("SRD008", "warning", rel,
                           "cannot parse PE file: %s" % info.error,
                           "The binary may be corrupt or not a real "
                           "Windows executable.")
        elif ext == ".exe":
            executables.append((entry, "pe", info.machine))
    elif ext == "" or low.endswith((".x86_64", ".x86")):
        sniffed = sniff_executable(entry.abspath)
        if sniffed is not None:
            kind, arch = sniffed
            executables.append((entry, kind, arch))
            if kind in ("elf", "macho") and os.name != "nt":
                if not os.access(entry.abspath, os.X_OK):
                    report.add("SRD023", "warning", rel,
                               "executable has no execute permission bit",
                               "chmod +x it before uploading, or the "
                               "game will not launch on Linux/macOS.")

    if low in STEAM_API_NAMES:
        sniffed = sniff_executable(entry.abspath)
        if sniffed is not None:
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
                raw = head + b"\n" + tail
            else:
                raw = fh.read()
    except OSError as exc:
        report.add("SRD040", "warning", entry.rel,
                   "cannot read file: %s" % exc)
        return
    if b"\x00" in raw[:8192]:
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
    candidate_kinds, candidate_assignment = _secret_candidates(raw)
    if not candidate_kinds and not candidate_assignment:
        return
    text = raw.decode("utf-8", errors="ignore")
    for kind, pattern, _keywords in SECRET_PATTERNS:
        if kind in candidate_kinds and pattern.search(text):
            report.add(code, "error", entry.rel,
                       "%s appears to contain a %s" % (subject, kind),
                       "%s and rotate the credential; the value is "
                       "not shown here." % removal)
    if not candidate_assignment:
        return
    for match in ASSIGNMENT_RE.finditer(text):
        if not _looks_like_placeholder(match.group(2)):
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


def _check_executables(report, cfg, entries, executables, app_bundles):
    valid_bundles = [b for b in app_bundles
                     if _app_bundle_has_executable(b, entries)]
    if not executables and not valid_bundles:
        report.add("SRD002", "error", "",
                   "no executable found in the build",
                   "Expected a Windows .exe, a macOS .app bundle, or an "
                   "extensionless ELF/Mach-O binary.")
    names = {e.name.lower() for e in entries}
    rels = {e.rel.lower() for e in entries}
    for expected in cfg["expect_exe"]:
        if expected.lower() not in names and expected.lower() not in rels:
            report.add("SRD003", "error", expected,
                       "expected executable %r is missing" % expected,
                       "Check the export output name and the Steam "
                       "launch option that points at it.")


def _check_steam_api(report, cfg, executables, steam_libs):
    if cfg["require_steam_api"] and not steam_libs:
        report.add("SRD004", "error", "",
                   "Steam API library is missing "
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


def _check_dll_dependencies(report, entries, pe_files):
    shipped = {}
    for e in entries:
        shipped.setdefault(e.name.lower(), []).append(e)
    for entry, info in pe_files:
        if info.error:
            continue
        importer_dir = os.path.dirname(entry.rel)
        for dll in info.imports:
            if is_system_dll(dll):
                continue
            copies = shipped.get(dll.lower(), [])
            if not copies:
                report.add("SRD006", "error", entry.rel,
                           "missing DLL dependency: %s" % dll,
                           "Ship %s next to the executable, or declare "
                           "the matching Steam common redistributable."
                           % dll)
            elif not any(os.path.dirname(c.rel) == importer_dir
                         for c in copies):
                report.add("SRD041", "warning", entry.rel,
                           "DLL dependency %s is shipped, but not next "
                           "to %s (found at %s)"
                           % (dll, entry.name,
                              ", ".join(c.rel for c in copies)),
                           "The Windows loader searches the importing "
                           "file's folder first; move %s beside %s or "
                           "make sure the game adds that folder to the "
                           "DLL search path." % (dll, entry.name))
        for dll in info.delay_imports:
            if is_system_dll(dll):
                continue
            copies = shipped.get(dll.lower(), [])
            if not copies:
                report.add("SRD007", "warning", entry.rel,
                           "missing delay-loaded DLL: %s" % dll,
                           "It is only needed when the feature using it "
                           "runs; ship it or guard that code path.")
            elif not any(os.path.dirname(c.rel) == importer_dir
                         for c in copies):
                report.add("SRD041", "warning", entry.rel,
                           "delay-loaded DLL %s is shipped, but not "
                           "next to %s (found at %s)"
                           % (dll, entry.name,
                              ", ".join(c.rel for c in copies)),
                           "Move %s beside %s or make sure the game "
                           "adds that folder to the DLL search path "
                           "before the feature runs."
                           % (dll, entry.name))


def _check_duplicates(report, entries):
    by_size = {}
    for entry in entries:
        if entry.size >= MIB:
            by_size.setdefault(entry.size, []).append(entry)
    for size, group in sorted(by_size.items()):
        if len(group) < 2:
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
            if len(dupes) > 1:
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
TRAILER_EXTS = {".mp4", ".mov", ".wmv"}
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
            raise ValueError("truncated box header")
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
        payload_start = pos + header_len
        payload_len = size - header_len
        containers = {b"moov", b"trak", b"mdia", b"minf", b"stbl",
                      b"edts", b"dinf", b"udta"}
        if box_type in containers:
            if box_type == b"moov":
                state["saw_moov"] = True
            child_track = {} if box_type == b"trak" else track
            if box_type == b"trak":
                state["tracks"].append(child_track)
            _mp4_boxes(fh, payload_start, pos + size, depth + 1,
                       state, child_track, parent=box_type)
        elif box_type == b"meta":
            if payload_len < 4:
                raise ValueError("short meta box")
            _mp4_boxes(fh, payload_start + 4, pos + size, depth + 1,
                       state, track, parent=box_type)
        elif box_type in (b"mvhd", b"tkhd", b"mdhd", b"hdlr",
                          b"stsd", b"stts"):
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
    elif box_type == b"tkhd":
        if len(payload) < 8:
            raise ValueError("short tkhd")
        width, height = struct.unpack_from(">II", payload,
                                           len(payload) - 8)
        if track is not None:
            track["width"] = width >> 16
            track["height"] = height >> 16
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
        # Audio sample entry: sample rate is a 16.16 fixed-point value
        # 24 bytes into the entry body (after size/type/reserved/etc).
        # The layout is shared by audio codecs (mp4a, ac-3, ...), so
        # read it regardless of codec; only the sound track's rate is
        # used, so a video entry's bytes here are harmless.
        if entry_size >= 36:
            (rate,) = struct.unpack_from(">I", payload, 8 + 32)
            track["sample_rate"] = rate >> 16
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
    state = {"tracks": [], "duration": None, "saw_moov": False}
    try:
        with open(path, "rb") as fh:
            _mp4_boxes(fh, 0, size, 0, state, None)
    except (OSError, ValueError, struct.error):
        return None
    if not state["saw_moov"]:
        return None
    info = TrailerInfo(duration=state["duration"])
    for track in state["tracks"]:
        handler = track.get("handler")
        if handler == b"vide" or (handler is None
                                  and track.get("width")):
            if info.width is None and track.get("width"):
                info.width = track["width"]
                info.height = track.get("height")
                info.video_codec = track.get("codec")
                samples = track.get("samples")
                duration = track.get("duration") or info.duration
                if samples and duration:
                    info.fps = samples / duration
        elif handler == b"soun":
            if info.audio_codec is None:
                info.audio_codec = track.get("codec")
                info.audio_object_type = track.get(
                    "audio_object_type")
                info.sample_rate = track.get("sample_rate")
    return info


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
    Stream Properties objects, duration from File Properties (Send
    Duration, which excludes preroll), and fps from a bounded scan
    of data-packet presentation times. Every size field is checked
    against its enclosing object so fuzzed files cannot send the
    walker out of bounds.
    """
    if not _is_regular_file(path) or size < 30:
        return None
    info = TrailerInfo()
    packet_size = None
    total_packets = 0
    video_stream = None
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
                    if send_duration:
                        info.duration = send_duration / 10_000_000
                    elif play_duration:
                        duration = (play_duration / 10_000_000
                                    - preroll / 1000)
                        if duration > 0:
                            info.duration = duration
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
                        if info.width is None:
                            if type_len < 11 + 20:
                                return None
                            width, height = struct.unpack_from(
                                "<II", type_data, 0)
                            (format_size,) = struct.unpack_from(
                                "<H", type_data, 9)
                            if (format_size < 20
                                    or 11 + format_size > type_len):
                                return None
                            bi_width, bi_height = \
                                struct.unpack_from(
                                    "<ii", type_data, 11 + 4)
                            info.width = width or abs(bi_width)
                            info.height = height or abs(bi_height)
                            fourcc = type_data[11 + 16:11 + 20]
                            info.video_codec = fourcc.decode(
                                "ascii", "replace").strip("\x00")
                            video_stream = stream_flags & 0x7F
                    elif stream_type == ASF_AUDIO_MEDIA_GUID:
                        if info.audio_codec is None:
                            if type_len < 14:
                                return None
                            (format_tag, _channels,
                             sample_rate) = struct.unpack_from(
                                "<HHI", type_data, 0)
                            info.audio_codec = ASF_AUDIO_CODECS.get(
                                format_tag,
                                "WAVE format 0x%04x" % format_tag)
                            info.sample_rate = sample_rate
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
                        if not total_packets:
                            total_packets = declared_packets
                        info.fps = _asf_packet_fps(
                            fh, header_size + 50,
                            header_size + data_size,
                            total_packets, packet_size,
                            video_stream)
    except (OSError, ValueError, struct.error):
        return None
    if not info.width or not info.height:
        return None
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
    if info is None or not info.width or not info.height:
        report.add("SRD046", "warning", rel,
                   "cannot parse trailer metadata (corrupt or "
                   "unsupported %s structure)" % structure,
                   "Re-export as .mp4 (H.264 video, AAC audio) and "
                   "check it plays.")
        return
    if info.width > 1920 or info.height > 1080:
        report.add("SRD047", "warning", rel,
                   "trailer is %dx%d, over Steam's 1920x1080 maximum"
                   % (info.width, info.height),
                   "Export at 1920x1080 or smaller.")
    ratio = info.width / info.height
    if abs(ratio - 16 / 9) > 0.02 and abs(ratio - 4 / 3) > 0.02:
        report.add("SRD048", "warning", rel,
                   "trailer aspect ratio %.2f:1 is neither 16:9 "
                   "(preferred) nor 4:3" % ratio,
                   "Export at 16:9, e.g. 1920x1080 or 1280x720.")
    if info.fps is not None and min(abs(info.fps - 30),
                                    abs(info.fps - 60)) > 0.75:
        report.add("SRD049", "warning", rel,
                   "trailer frame rate is about %.2f fps; Steam "
                   "expects 30/29.97 or 60/59.94" % info.fps,
                   "Export at 30 or 60 fps.")
    if info.duration:
        kbps = size * 8 / info.duration / 1000
        if kbps < 5000:
            report.add("SRD050", "warning", rel,
                       "trailer average bitrate is about %.0f Kbps; "
                       "Steam recommends 5,000 Kbps or more" % kbps,
                       "Re-export at a higher bitrate (H.264 around "
                       "20 Mbps works well).")
    if info.video_codec and info.video_codec.lower() not in (
            "avc1", "avc3", "h264"):
        report.add("SRD051", "warning", rel,
                   "trailer video codec is %s; Steam prefers H.264"
                   % info.video_codec,
                   "Export video as H.264.")
    if info.audio_codec and info.audio_codec not in ("mp4a", "AAC"):
        report.add("SRD051", "warning", rel,
                   "trailer audio codec is %s; Steam prefers AAC"
                   % info.audio_codec,
                   "Export audio as AAC.")
    elif (info.audio_codec == "mp4a"
          and info.audio_object_type is not None
          and info.audio_object_type not in AAC_OBJECT_TYPES):
        # MP3 and friends hide inside an mp4a sample entry; the esds
        # object type is what distinguishes them from AAC. No esds
        # box means no evidence either way, so stay silent.
        name = {0x69: "MP3", 0x6B: "MP3"}.get(
            info.audio_object_type,
            "MPEG object type 0x%02x" % info.audio_object_type)
        report.add("SRD051", "warning", rel,
                   "trailer audio codec is %s inside an mp4a entry; "
                   "Steam prefers AAC" % name,
                   "Export audio as AAC.")
    if info.sample_rate and info.sample_rate not in (44000, 44100,
                                                     48000):
        report.add("SRD052", "warning", rel,
                   "trailer audio sample rate is %d Hz; Steam "
                   "expects 44.1 or 48 kHz" % info.sample_rate,
                   "Export audio at 44.1 or 48 kHz stereo.")


def classify_asset(filename):
    """Map an artwork filename to a Steam asset slot, or None."""
    name = filename.lower().replace("-", "_").replace(" ", "_")
    stem = os.path.splitext(name)[0]
    if "screenshot" in stem or "screen_shot" in stem:
        return "screenshot"
    if "library_header" in stem or "libraryheader" in stem:
        return "library_header"
    if "library_capsule" in stem or "librarycapsule" in stem:
        return "library_capsule"
    if "hero" in stem:
        return "hero"
    if "logo" in stem:
        return "logo"
    if "vertical" in stem:
        return "vertical"
    if "small" in stem:
        return "small"
    if "main" in stem:
        return "main"
    if "header" in stem:
        return "header"
    if "capsule" in stem:
        return "library_capsule"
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


def scan_assets(assets_dir, report):
    root = Path(assets_dir)
    found = {slot: [] for slot in list(ASSET_SPECS) + ["logo", "screenshot"]}
    trailers = []
    screenshot_hashes = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        kept_dirs = []
        for dirname in sorted(dirnames):
            full_dir = Path(dirpath) / dirname
            if os.path.islink(full_dir):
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
            # Images named after the trailer (trailer_thumbnail.jpg)
            # are artwork, not trailer containers.
            if ext in TRAILER_EXTS or ("trailer" in stem
                                       and ext not in IMAGE_EXTS):
                trailers.append(rel)
                _check_trailer(report, full, rel, ext,
                               file_stat.st_size)
                continue
            if ext not in IMAGE_EXTS:
                continue
            slot = classify_asset(filename)
            size = file_stat.st_size
            if slot is None:
                report.add("SRD031", "info", rel,
                           "image does not match a known Steam asset slot",
                           "Name artwork after its slot (header, small, "
                           "main, vertical, library_capsule, "
                           "library_header, hero, logo, screenshot) so "
                           "it can be checked.")
                continue
            found[slot].append(rel)
            if slot == "screenshot":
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
                    else:
                        screenshot_hashes[digest] = rel
            if size > 5 * MIB:
                report.add("SRD030", "warning", rel,
                           "asset is %.1f MiB, over Steam's 5 MiB "
                           "artwork limit" % (size / MIB),
                           "Re-export with stronger compression.")
            info = image_info(full)
            if info is None:
                report.add("SRD032", "warning", rel,
                           "cannot read image header (corrupt or "
                           "unsupported format)",
                           "Re-export as PNG or JPEG and check the file "
                           "opens in an image viewer.")
                continue
            _check_asset_size(report, slot, rel, info)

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
    if not trailers:
        report.add("SRD044", "info", "",
                   "no trailer found in the artwork folder; Steam "
                   "requires at least one gameplay trailer",
                   "Add a trailer (.mp4, H.264/AAC, up to "
                   "1920x1080) to the artwork folder to have it "
                   "checked.")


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
    want_w, want_h = ASSET_SPECS[slot]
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
        text = disclosure.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        report.add("SRD033", "error", str(path),
                   "cannot read AI disclosure file: %s" % exc)
        return
    if not text.strip():
        report.add("SRD034", "error", str(path),
                   "AI disclosure file is empty",
                   "Describe pre-generated / live-generated AI content, "
                   "or state that none was used.")
        return
    if re.search(r"(?i)\b(todo|tbd|placeholder|lorem ipsum)\b", text):
        report.add("SRD035", "error", str(path),
                   "AI disclosure still contains TODO/TBD placeholders",
                   "Finish the draft before submitting the Content "
                   "Survey; Valve compares it with the build.")
    low = text.lower()
    declared = (
        "pre-generated" in low or "pre generated" in low
        or "live-generated" in low or "live generated" in low
        or re.search(r"(?i)\b(no|none|not used|no ai|without ai)\b", text)
    )
    if not declared:
        report.add("SRD036", "warning", str(path),
                   "AI disclosure does not state pre-generated, "
                   "live-generated, or none",
                   "Steam's Content Survey asks which of these applies; "
                   "say so explicitly in the draft.")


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

    def skip_conditionals():
        while peek() is not None and peek()[0] == "conditional":
            advance()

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
            skip_conditionals()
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
            skip_conditionals()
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
        or v.startswith("\\\\")
        or re.match(r"^[A-Za-z]:[\\/]", v) is not None
        or re.match(r"^[A-Za-z]:$", v) is not None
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


def _list_content_files(root):
    """All non-directory entries under root: {rel_posix_lower: (rel, size)}.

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
            files[rel.lower()] = (rel, size)
    return files


def _pattern_segments(pattern):
    return [seg for seg in _normalise_vdf_path(pattern).split("/")
            if seg not in ("", ".")]


def _match_mapping(pattern, recursive, content_files):
    """Match a LocalPath pattern against the content tree.

    Returns {source_rel_lower: subpath} where subpath is the part of the
    source path preserved under DepotPath.  With Recursive on, a pattern
    also matches deeper in the tree (a single-segment pattern matches the
    basename at any depth); with it off, only the depth the pattern
    itself reaches is matched.
    """
    segments = _pattern_segments(pattern)
    if not segments:
        return {}
    wildcard_at = None
    for index, seg in enumerate(segments):
        if "*" in seg or "?" in seg:
            wildcard_at = index
            break
    matched = {}

    if wildcard_at is None:
        exact = "/".join(segments).lower()
        if exact in content_files:
            matched[exact] = segments[-1]
            return matched
        prefix = exact + "/"
        for rel_low, (rel, _size) in content_files.items():
            if not rel_low.startswith(prefix):
                continue
            below = rel[len(prefix):]
            if recursive or "/" not in below:
                matched[rel_low] = below
        return matched

    prefix_segments = segments[:wildcard_at]
    rest = segments[wildcard_at:]
    prefix = "/".join(prefix_segments).lower()
    for rel_low, (rel, _size) in content_files.items():
        rel_segments = rel.split("/")
        if prefix:
            if rel_low != prefix and not rel_low.startswith(prefix + "/"):
                continue
            candidate = rel_segments[len(prefix_segments):]
        else:
            candidate = rel_segments
        if not candidate:
            continue
        if not recursive:
            if len(candidate) != len(rest):
                continue
            if all(fnmatch.fnmatchcase(seg.lower(), pat.lower())
                   for seg, pat in zip(candidate, rest)):
                matched[rel_low] = "/".join(candidate)
        else:
            head_matches = (
                len(candidate) >= len(rest)
                and all(fnmatch.fnmatchcase(seg.lower(), pat.lower())
                        for seg, pat in zip(candidate, rest))
            )
            basename_matches = (
                len(rest) == 1
                and fnmatch.fnmatchcase(candidate[-1].lower(),
                                        rest[0].lower())
            )
            if head_matches or basename_matches:
                matched[rel_low] = "/".join(candidate)
    return matched


def _exclusion_matches(pattern, rel):
    pat = _normalise_vdf_path(pattern).lower()
    rel_low = rel.lower()
    name = rel_low.rsplit("/", 1)[-1]
    return (fnmatch.fnmatchcase(rel_low, pat)
            or fnmatch.fnmatchcase(name, pat))


@dataclass
class _DepotResult:
    content_root: object = None
    mapped: dict = field(default_factory=dict)      # dest_low -> [(src, dest)]
    sources: set = field(default_factory=set)        # final source rel_low
    excluded: set = field(default_factory=set)       # excluded source rel_low
    sizes: dict = field(default_factory=dict)        # source rel_low -> size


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
    rel_low = rel.lower()
    if rel_low not in content_files:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r does not exist in the content root"
                   % value,
                   "Create the file or fix the InstallScript path.")
        return
    if rel_low in depot.excluded:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r is removed by a FileExclusion" % value,
                   "The install script must be included in the depot; "
                   "narrow the exclusion pattern.")
    elif rel_low not in depot.sources:
        report.add("SRD131", "error", script_name,
                   "InstallScript %r is not matched by any FileMapping"
                   % value,
                   "Add a FileMapping that includes the install "
                   "script in the depot.")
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
    for run in root.named("Run Process"):
        if not run.is_section or run.scalar("Process 1") is None:
            report.add("SRD132", "error", rel,
                       "'Run Process' has no 'Process 1' entry",
                       "Process 1 is the required key naming the "
                       "installer to run.")
            continue
        values = " ".join(c.value for c in run.children
                          if not c.is_section).lower()
        if not re.search(r"(/|--?)(silent|quiet|verysilent)\b", values) \
                and "/s" not in values.split():
            report.add("SRD133", "warning", rel,
                       "'Run Process' has no silent/quiet argument",
                       "Install scripts run without user interaction; "
                       "pass the installer's silent flag (for example "
                       "/silent or /quiet).")


def _depot_has_executable(result, content_root):
    """Whether the final mapped set contains a launchable binary.

    Destination paths decide the .app bundle shape: a macOS executable
    only counts when it still lands directly in
    ``<name>.app/Contents/MacOS/`` in the depot.  A .exe must really be
    a PE file; extensionless (or .x86/.x86_64) files must sniff as
    ELF or Mach-O, matching the build-folder classification.
    """
    for copies in result.mapped.values():
        for src_rel, dest in copies:
            path = Path(content_root) / src_rel
            segments = dest.split("/")
            for index, segment in enumerate(segments[:-1]):
                if segment.lower().endswith(".app") \
                        and segments[index + 1:index + 3] == [
                            "Contents", "MacOS"] \
                        and index + 3 == len(segments) - 1:
                    sniffed = sniff_executable(path)
                    if sniffed is not None and sniffed[0] == "macho":
                        return True
                    if os.name != "nt" and _is_regular_file(path) \
                            and os.access(path, os.X_OK):
                        return True
            name = segments[-1]
            low = name.lower()
            ext = os.path.splitext(low)[1]
            if ext == ".exe":
                # An MZ signature alone is not a launchable PE: the
                # machine type must actually parse, with no parse
                # error, before the depot counts as shipping a binary.
                info = parse_pe(path)
                if info.machine is not None and info.error is None:
                    return True
            elif ext == "" or low.endswith((".x86_64", ".x86")):
                sniffed = sniff_executable(path)
                if sniffed is not None and sniffed[0] in ("elf", "macho"):
                    return True
    return False


def _check_depot_final_set(report, result, depot_id, script_name,
                           content_files, scan_content):
    """Deeper checks over the files that will actually ship.

    Runs per depot over the unique mapped sources, so a file excluded
    by FileExclusion is never flagged here.  Content scanning is
    opt-in (--scan-content) because reading every mapped file can be
    slow on a large depot.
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
    sources = sorted({content_files[src_low][0]
                      for src_low in result.sources})
    for src_rel in sources:
        name = src_rel.rsplit("/", 1)[-1]
        low = name.lower()
        ext = os.path.splitext(low)[1]
        segments = src_rel.split("/")
        if ext in RESIDUE_EXTS or low in RESIDUE_NAMES or any(
                seg.lower() in RESIDUE_DIRS for seg in segments[:-1]):
            report.add("SRD144", "warning", src_rel,
                       "development residue file is mapped into "
                       "depot %s" % depot_id,
                       "Exclude logs, dumps, OS junk and "
                       "version-control/cache folders from the depot.")
        if ext in (".ilk", ".debug") or any(
                seg.lower().endswith(".dsym") for seg in segments):
            report.add("SRD145", "warning", src_rel,
                       "debug symbol file is mapped into depot %s"
                       % depot_id,
                       "Exclude debug symbols from the depot; keep "
                       "them for crash reports elsewhere.")
        if ext in (".exe", ".dll"):
            info = parse_pe(Path(result.content_root) / src_rel)
            if info.error:
                report.add("SRD146", "warning", src_rel,
                           "mapped %s in depot %s cannot be parsed "
                           "as a PE file: %s"
                           % (ext, depot_id, info.error),
                           "The binary may be corrupt or not a real "
                           "Windows executable; re-export it before "
                           "uploading.")
        if scan_content:
            size = content_files[src_rel.lower()][1]
            entry = FileEntry(Path(result.content_root) / src_rel,
                              src_rel, name, size)
            _scan_secret_content(report, entry, code="SRD141",
                                 partial_code="SRD142",
                                 depot_id=depot_id)


def _check_depot(report, depot_node, depot_id, script_name, script_dir,
                 app_content_root, app_script_dir, content_cache,
                 scan_content=False):
    """Validate one depot (inline section or separate script).

    Returns a _DepotResult with the final mapped file set.
    """
    result = _DepotResult()
    _check_unknown_keys(report, depot_node, DEPOT_BUILD_KEYS,
                        "DepotBuild", script_name)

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
    result.sizes = {rel_low: size
                    for rel_low, (_rel, size) in content_files.items()}

    # --- FileMapping -------------------------------------------------
    mappings = depot_node.named("FileMapping")
    if not mappings:
        report.add("SRD116", "error", script_name,
                   "depot %s has no FileMapping" % depot_id,
                   "Add at least one FileMapping so the depot "
                   "contains files.")
    pre_exclusion = {}   # dest_low -> [(src_rel, dest)]
    pre_sources = set()
    recursive_off = []   # (pattern, would_match_source_lows)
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
        recursive_value = mapping.scalar("Recursive", "0")
        if str(recursive_value).strip() not in ("0", "1"):
            report.add("SRD120", "error", script_name,
                       "Recursive value %r is not 0 or 1"
                       % recursive_value,
                       "Use \"1\" to include subfolders or \"0\" for "
                       "only the depth LocalPath reaches.")
            recursive = False
        else:
            recursive = str(recursive_value).strip() == "1"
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
        matched = _match_mapping(local_path, recursive, content_files)
        if not matched:
            report.add("SRD119", "error", script_name,
                       "LocalPath %r matches no files in the content "
                       "root" % local_path,
                       "Check the pattern and ContentRoot; SteamPipe "
                       "fails the build when a mapping matches "
                       "nothing.")
        if not recursive:
            deeper = _match_mapping(local_path, True, content_files)
            extra = set(deeper) - set(matched)
            if extra:
                recursive_off.append((local_path, extra))
        depot_prefix = "/".join(depot_segments)
        for src_low, subpath in sorted(matched.items()):
            src_rel = content_files[src_low][0]
            dest = ("%s/%s" % (depot_prefix, subpath)
                    if depot_prefix else subpath)
            pre_exclusion.setdefault(dest.lower(), []).append(
                (src_rel, dest))
            pre_sources.add(src_low)

    # --- FileExclusion -----------------------------------------------
    exclusions = []
    for node in depot_node.named("FileExclusion"):
        if node.is_section:
            pattern = node.scalar("LocalPath")
            if pattern is not None:
                exclusions.append(pattern)
        else:
            exclusions.append(node.value)
    for pattern in exclusions:
        if not any(_exclusion_matches(pattern, rel)
                   for rel, _size in content_files.values()):
            report.add("SRD124", "warning", script_name,
                       "FileExclusion %r matches nothing in the "
                       "content root" % pattern,
                       "Check for a typo; an exclusion that matches "
                       "nothing excludes nothing.")

    for dest_low, copies in pre_exclusion.items():
        kept = []
        for src_rel, dest in copies:
            if any(_exclusion_matches(pattern, src_rel)
                   for pattern in exclusions):
                result.excluded.add(src_rel.lower())
            else:
                kept.append((src_rel, dest))
        if kept:
            result.mapped[dest_low] = kept
            for src_rel, _dest in kept:
                result.sources.add(src_rel.lower())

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
    for dest_low, copies in sorted(result.mapped.items()):
        sources = {src for src, _dest in copies}
        if len(sources) > 1:
            report.add("SRD123", "warning", script_name,
                       "depot path %r is written by %d different "
                       "files (%s)"
                       % (copies[0][1], len(sources),
                          ", ".join(sorted(sources))),
                       "Only one of them can win in the depot; "
                       "rename or remap the others.")
        for src_rel, dest in copies:
            name = src_rel.rsplit("/", 1)[-1]
            if name.lower() == "steam_appid.txt":
                report.add("SRD126", "error", src_rel,
                           "steam_appid.txt is mapped into depot %s"
                           % depot_id,
                           "It overrides the App ID Steam provides. "
                           "Exclude it with a FileExclusion.")
            if name.lower().endswith(".pdb"):
                report.add("SRD127", "warning", src_rel,
                           "debug symbol file %r is mapped into "
                           "depot %s" % (name, depot_id),
                           "Exclude *.pdb from the depot; keep symbols "
                           "for crash reports elsewhere.")
            if _is_secret_filename(name):
                report.add("SRD128", "error", src_rel,
                           "secret / credential file is mapped into "
                           "depot %s" % depot_id,
                           "Remove it from the content root and rotate "
                           "the credential; players receive everything "
                           "in the depot.")
            if any(_is_donotship_dir(seg)
                   for seg in src_rel.split("/")[:-1]):
                report.add("SRD129", "error", src_rel,
                           "file inside a Unity 'do not ship' folder "
                           "is mapped into depot %s" % depot_id,
                           "Exclude the DoNotShip folder from the "
                           "depot.")

    _check_depot_final_set(report, result, depot_id, script_name,
                           content_files, scan_content)

    # --- FileProperties ----------------------------------------------
    for props in depot_node.named("FileProperties"):
        if not props.is_section:
            continue
        _check_unknown_keys(report, props, FILE_PROPERTIES_KEYS,
                            "FileProperties", script_name)
        attributes = props.scalar("Attributes")
        values = []
        if attributes is not None:
            values = [v for v in re.split(r"[,;\s]+", attributes.strip())
                      if v]
        bad = [v for v in values
               if v.lower() not in ("userconfig", "versionedconfig")]
        if attributes is None or bad:
            report.add("SRD135", "error", script_name,
                       "FileProperties Attributes %r is not "
                       "userconfig or versionedconfig" % attributes,
                       "Those are the only Attributes values "
                       "SteamPipe understands.")
        target = props.scalar("LocalPath")
        if target is not None:
            target_norm = _normalise_vdf_path(target).lower()
            hit = any(
                fnmatch.fnmatchcase(src_low, target_norm)
                or fnmatch.fnmatchcase(
                    src_low.rsplit("/", 1)[-1], target_norm)
                for src_low in result.sources
            ) or any(fnmatch.fnmatchcase(dest_low, target_norm)
                     for dest_low in result.mapped)
            if not hit:
                report.add("SRD136", "warning", script_name,
                           "FileProperties LocalPath %r is not in the "
                           "mapped depot files" % target,
                           "The attribute applies to nothing; check "
                           "the path against the FileMapping results.")

    # --- InstallScript -------------------------------------------------
    install = depot_node.scalar("InstallScript")
    if install is not None:
        _check_install_script(report, install, content_root,
                              content_files, result, script_name)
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
            rel for rel_low, (rel, _size) in content_files.items()
            if rel_low not in bucket["sources"]
            and rel_low not in bucket["excluded"])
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
            report.files += len(result.mapped)
            report.total_bytes += sum(
                result.sizes.get(src_low, 0)
                for src_low in result.sources)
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
        report.files += len(result.mapped)
        report.total_bytes += sum(result.sizes.get(src_low, 0)
                                  for src_low in result.sources)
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
    target = Path(path)
    overwrote = target.exists()
    if overwrote and not _is_regular_file(path):
        raise BaselineError(
            "cannot write baseline %s: exists and is not a regular "
            "file" % path)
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
        target.write_text(json.dumps(payload, indent=2,
                                     ensure_ascii=False) + "\n",
                          encoding="utf-8")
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
    "SRD005": "Executable / Steam API architecture mismatch",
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
    "SRD016": "Duplicate large files waste depot space",
    "SRD017": "Empty file in the build",
    "SRD018": "Zero-byte executable or DLL",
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
    return "\n".join(lines)


def _github_escape(text, property_value=False):
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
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
    return "\n".join(lines)


def _sarif_uri(path):
    if not path:
        return "."
    uri = path.replace("\\", "/")
    out = []
    for byte in uri.encode("utf-8"):
        char = chr(byte)
        if char.isalnum() or char in "/._~!$&'()*+,;=:@-":
            out.append(char)
        else:
            out.append("%%%02X" % byte)
    return "".join(out)


def render_sarif(report):
    """SARIF 2.1.0 log; suppressed findings are counted, not reported."""
    level = {"error": "error", "warning": "warning", "info": "note"}
    rules = []
    rule_index = {}
    for finding in report.findings:
        if finding.code in rule_index:
            continue
        rule_index[finding.code] = len(rules)
        rules.append({
            "id": finding.code,
            "shortDescription": {
                "text": RULE_DESCRIPTIONS.get(finding.code,
                                              finding.message),
            },
            "defaultConfiguration": {"level": level[finding.severity]},
        })
    results = []
    for finding in report.findings:
        message = finding.message
        if finding.hint:
            message = "%s (%s)" % (message, finding.hint)
        results.append({
            "ruleId": finding.code,
            "ruleIndex": rule_index[finding.code],
            "level": level[finding.severity],
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(finding.path)},
                },
            }],
        })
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
            "results": results,
            "properties": {
                "summary": report.summary(),
                "suppressed": len(report.suppressed_findings),
            },
        }],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _html_findings_table(findings):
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
        '<thead><tr><th class="col-severity">Severity</th>'
        '<th class="col-code">Code</th><th class="col-path">Path</th>'
        '<th class="col-message">Message</th>'
        '<th class="col-hint">Hint</th></tr></thead>'
        "<tbody>%s</tbody></table></div>" % "".join(rows))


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
                _html_findings_table(report.suppressed_findings)))
    title = "%s %s report" % (TOOL, __version__)
    return """<!DOCTYPE html>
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
.col-severity, .col-code, .col-path {
  white-space: nowrap; width: 1%%; }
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
summary { cursor: pointer; font-weight: 600; }
@media (prefers-color-scheme: dark) {
  body { background: #121212; color: #e8e8e8; }
  .target, dl.summary dt { color: #aaaaaa; }
  th { background: #2a2a2a; }
  th, td { border-color: #444444; }
  .badge.error { background: #f2b8b5; color: #601410; }
  .badge.warning { background: #fdd663; color: #4a3800; }
  .badge.info { background: #a8c7fa; color: #062e6f; }
}
</style>
</head>
<body>
<h1>%s</h1>
<p class="target">%s: <code>%s</code></p>
<dl class="summary">%s</dl>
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
        len(report.findings),
        _html_findings_table(report.findings),
        suppressed,
    )


class OutputError(Exception):
    pass


def _validate_output_target(path):
    """Reject targets that cannot be written as a regular file.

    Checked before any other file is written (for example a
    baseline), so a bad --output target fails without side effects.
    """
    if os.path.lexists(path) and not _is_regular_file(path):
        raise OutputError(
            "cannot write report %s: exists and is not a regular "
            "file" % path)
    parent = Path(path).parent
    if str(parent) and not parent.is_dir():
        raise OutputError(
            "cannot write report %s: parent directory does not "
            "exist" % path)


def write_output(path, text):
    """Write the rendered report to a file.

    Returns True if an existing file was overwritten.  Raises
    OutputError if the target is a directory, a FIFO or another
    non-regular file, or cannot be written.
    """
    _validate_output_target(path)
    overwrote = os.path.lexists(path)
    if not text.endswith("\n"):
        text += "\n"
    try:
        Path(path).write_text(text, encoding="utf-8")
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
        "--assets", "--ai-disclosure", "--require-ai-disclosure",
        "--config", "--format", "--fail-on", "--max-file-mb",
        "--max-total-mb", "--expect-exe", "--require-steam-api",
        "--ignore", "--duplicates", "--scripts", "--scan-content",
        "--baseline", "--write-baseline", "--output", "--help",
    ),
    "check-scripts": (
        "--config", "--format", "--fail-on", "--scan-content",
        "--baseline", "--write-baseline", "--output", "--help",
    ),
    "init-config": ("--help",),
    "completion": ("--help",),
}
# Options that take a value (everything else above is a plain flag).
COMPLETION_VALUE_OPTIONS = frozenset((
    "--assets", "--ai-disclosure", "--config", "--format", "--fail-on",
    "--max-file-mb", "--max-total-mb", "--expect-exe", "--ignore",
    "--scripts", "--baseline", "--write-baseline", "--output",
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
            "        completion)",
            "            COMPREPLY=( $(compgen -W \"%s\" -- \"$cur\") )"
            % shells,
            "            return 0 ;;",
            "        --format)",
            "            COMPREPLY=( $(compgen -W "
            "\"text json github sarif html\" -- \"$cur\") )",
            "            return 0 ;;",
            "        --fail-on)",
            "            COMPREPLY=( $(compgen -W "
            "\"error warning never\" -- \"$cur\") )",
            "            return 0 ;;",
            "    esac",
            "    if [ \"$COMP_CWORD\" -eq 1 ]; then",
            "        COMPREPLY=( $(compgen -W \"%s --help --version\" "
            "-- \"$cur\") )" % commands,
            "        return 0",
            "    fi",
            "    case \"$cmd\" in",
        ]
        for command in COMPLETION_COMMANDS:
            lines.append(
                "        %s) opts=\"%s\" ;;"
                % (command, " ".join(COMPLETION_OPTIONS[command])))
        lines += [
            "        *) opts=\"--help --version\" ;;",
            "    esac",
            "    COMPREPLY=( $(compgen -W \"$opts\" -- \"$cur\") )",
            "    return 0",
            "}",
            "complete -F _steam_release_doctor %s" % TOOL,
        ]
        return "\n".join(lines) + "\n"
    if shell == "zsh":
        lines = [
            "#compdef %s" % TOOL,
            "# zsh completion for %s" % TOOL,
            "_steam_release_doctor() {",
            "    local -a commands shells formats fail_on",
            "    commands=(%s)" % commands,
            "    shells=(%s)" % shells,
            "    formats=(text json github sarif html)",
            "    fail_on=(error warning never)",
            "    if (( CURRENT == 2 )); then",
            "        compadd -- $commands --help --version",
            "        return",
            "    fi",
            "    case \"${words[2]}\" in",
            "        completion)",
            "            compadd -- $shells --help ;;",
        ]
        for command in COMPLETION_COMMANDS:
            if command == "completion":
                continue
            lines.append(
                "        %s) compadd -- %s ;;"
                % (command, " ".join(COMPLETION_OPTIONS[command])))
        lines += [
            "        *) compadd -- --help --version ;;",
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
            "complete -c %s -n '__fish_use_subcommand' -l version" % TOOL,
            "complete -c %s -n '__fish_seen_subcommand_from completion' "
            "-a '%s'" % (TOOL, shells),
        ]
        for command in COMPLETION_COMMANDS:
            for option in COMPLETION_OPTIONS[command]:
                line = (
                    "complete -c %s -n '__fish_seen_subcommand_from %s' "
                    "-l %s" % (TOOL, command, option[2:]))
                if option in COMPLETION_VALUE_OPTIONS:
                    line += " -r"
                    if option == "--format":
                        line += " -a 'text json github sarif html'"
                    elif option == "--fail-on":
                        line += " -a 'error warning never'"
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


def build_parser():
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description="Pre-flight checks for a Steam release build: "
                    "steam_appid.txt, missing DLLs, debug/secret files, "
                    "capsule sizes, AI disclosure draft, SteamPipe "
                    "build scripts.",
    )
    parser.add_argument("--version", action="version",
                        version="%s %s" % (TOOL, __version__))
    sub = parser.add_subparsers(dest="command")

    check = sub.add_parser("check", help="check a build directory")
    check.add_argument("build_dir", help="directory that will be uploaded "
                                         "as the Steam depot")
    check.add_argument("--assets", metavar="DIR",
                       help="folder of Steam store/library artwork")
    check.add_argument("--ai-disclosure", metavar="FILE",
                       help="draft answers for the Content Survey "
                            "generative-AI section")
    check.add_argument("--require-ai-disclosure", action="store_true",
                       default=None,
                       help="fail if --ai-disclosure is not given")
    check.add_argument("--config", metavar="FILE",
                       help="JSON config file (CLI flags win)")
    check.add_argument("--format",
                       choices=("text", "json", "github", "sarif", "html"),
                       default="text")
    check.add_argument("--fail-on", choices=("error", "warning", "never"),
                       default=None)
    check.add_argument("--max-file-mb", type=float, default=None,
                       help="warn on single files larger than this "
                            "(default 500, 0 disables)")
    check.add_argument("--max-total-mb", type=float, default=None,
                       help="warn when the whole build exceeds this "
                            "(default 0 = off)")
    check.add_argument("--expect-exe", action="append", default=None,
                       metavar="NAME",
                       help="executable that must exist (repeatable)")
    check.add_argument("--require-steam-api", action="store_true",
                       default=None,
                       help="fail if no Steam API library is shipped")
    check.add_argument("--ignore", action="append", default=None,
                       metavar="GLOB",
                       help="ignore paths matching this glob (repeatable)")
    check.add_argument("--duplicates", action="store_true",
                       default=None,
                       help="hash files >= 1 MiB and report duplicates")
    check.add_argument("--scripts", metavar="PATH",
                       help="SteamPipe build script file, or folder "
                            "of app_build*.vdf scripts, to check "
                            "together with the build")
    check.add_argument("--scan-content", action="store_true",
                       default=None,
                       help="with --scripts, also scan the contents "
                            "of files mapped into each depot for "
                            "secret patterns (off by default; can be "
                            "slow on a large depot)")
    _add_baseline_args(check)
    _add_output_arg(check)

    scripts = sub.add_parser(
        "check-scripts",
        help="check SteamPipe build scripts (app_build/depot_build VDF)")
    scripts.add_argument("path",
                         help="build script file, or folder containing "
                              "app_build*.vdf scripts")
    scripts.add_argument("--config", metavar="FILE",
                         help="JSON config file (scan_content and "
                              "fail_on are read; CLI flags win)")
    scripts.add_argument("--format",
                         choices=("text", "json", "github", "sarif", "html"),
                         default="text")
    scripts.add_argument("--fail-on", choices=("error", "warning", "never"),
                         default=None)
    scripts.add_argument("--scan-content", action="store_true",
                         default=None,
                         help="also scan the contents of files mapped "
                              "into each depot for secret patterns "
                              "(off by default; can be slow on a "
                              "large depot)")
    _add_baseline_args(scripts)
    _add_output_arg(scripts)

    init = sub.add_parser("init-config",
                          help="write a starter config file")
    init.add_argument("path", nargs="?", default="steam-release-doctor.json")

    completion = sub.add_parser(
        "completion", help="print a shell completion script")
    completion.add_argument("shell", choices=COMPLETION_SHELLS,
                            help="shell to generate completions for")
    return parser


def _merge_config(args):
    """Defaults <- config file <- CLI flags (CLI always wins)."""
    cfg = dict(DEFAULTS)
    if getattr(args, "config", None):
        cfg.update(load_config(args.config))
    for key in ("fail_on", "max_file_mb", "max_total_mb", "expect_exe",
                "ignore", "assets", "ai_disclosure", "scripts"):
        value = getattr(args, key, None)
        if value is not None:
            cfg[key] = value
    for key in CONFIG_BOOL_KEYS:
        if getattr(args, key, None):
            cfg[key] = True
    for key in ("max_file_mb", "max_total_mb"):
        if not math.isfinite(cfg[key]) or cfg[key] < 0:
            raise ConfigError(
                "size budgets must be finite numbers >= 0 "
                "(%s=%r)" % (key, cfg[key]))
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
    scan_build(args.build_dir, cfg, report)
    if cfg["assets"] is not None:
        scan_assets(cfg["assets"], report)
    check_ai_disclosure(cfg["ai_disclosure"],
                        cfg["require_ai_disclosure"], report)
    if script_paths is not None:
        scan_scripts(script_paths, report, count_files=False,
                     scan_content=cfg["scan_content"])
    return _emit_report(report, args.format, cfg["fail_on"],
                        baseline_entries, args.write_baseline,
                        args.output)


def _emit_report(report, output_format, fail_on, baseline_entries=None,
                 write_baseline_path=None, output_path=None):
    if output_path is not None:
        try:
            _validate_output_target(output_path)
        except OutputError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        if write_baseline_path is not None and (
                os.path.abspath(output_path)
                == os.path.abspath(write_baseline_path)):
            print("error: --output and --write-baseline must not "
                  "name the same file: %s" % output_path,
                  file=sys.stderr)
            return 2
    if baseline_entries is not None:
        apply_baseline(report, baseline_entries)
    if write_baseline_path is not None:
        try:
            count, overwrote = write_baseline(write_baseline_path, report)
        except BaselineError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        print("note: %s baseline %s (%d findings)"
              % ("overwrote existing" if overwrote else "wrote",
                 write_baseline_path, count), file=sys.stderr)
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
    if output_path is not None:
        try:
            overwrote = write_output(output_path, rendered)
        except OutputError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        print("note: %s report %s"
              % ("overwrote existing" if overwrote else "wrote",
                 output_path), file=sys.stderr)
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
    return _emit_report(report, args.format, cfg["fail_on"],
                        baseline_entries, args.write_baseline,
                        args.output)


def cmd_init_config(args):
    path = Path(args.path)
    if path.exists():
        print("error: %s already exists; not overwriting" % args.path,
              file=sys.stderr)
        return 2
    try:
        path.write_text(json.dumps(CONFIG_TEMPLATE, indent=2) + "\n",
                        encoding="utf-8")
    except OSError as exc:
        print("error: cannot write %s: %s" % (args.path, exc),
              file=sys.stderr)
        return 2
    print("wrote %s" % args.path)
    return 0


def cmd_completion(args):
    sys.stdout.write(render_completion(args.shell))
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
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
