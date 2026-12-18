"""Tests for steam_release_doctor.  All fixtures are built as bytes in
temporary directories; nothing touches the network or real game files."""

import argparse
import io
import json
import os
import re
import struct
import sys
import tempfile
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import steam_release_doctor as srd


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def make_pe(machine=0x8664, imports=(), delay_imports=()):
    """Build a minimal PE32+ binary with an import / delay-import table."""
    section_rva = 0x1000
    section_raw = 512
    section = bytearray(1024)

    names_blob = bytearray()
    name_rvas = {}

    def name_rva(name):
        if name not in name_rvas:
            offset = 512 + len(names_blob)
            name_rvas[name] = section_rva + offset
            names_blob.extend(name.encode("ascii") + b"\x00")
        return name_rvas[name]

    # Normal import descriptors at section offset 0 (20 bytes each).
    for i, dll in enumerate(imports):
        struct.pack_into("<IIIII", section, i * 20,
                         section_rva + 256, 0, 0, name_rva(dll),
                         section_rva + 256)
    import_rva = section_rva if imports else 0

    # Delay-load descriptors at section offset 256 (32 bytes each).
    delay_base = 256
    for i, dll in enumerate(delay_imports):
        struct.pack_into("<IIIIIIII", section, delay_base + i * 32,
                         1, name_rva(dll), 0, 0, 0, 0, 0, 0)
    delay_rva = section_rva + delay_base if delay_imports else 0

    section[512:512 + len(names_blob)] = names_blob

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 64)

    opt_size = 240
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size, 0)
    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B)          # PE32+ magic
    struct.pack_into("<Q", opt, 24, 0x140000000)   # image base
    struct.pack_into("<I", opt, 108, 16)           # number of directories
    struct.pack_into("<II", opt, 112 + 1 * 8, import_rva, 20 * (len(imports) + 1))
    struct.pack_into("<II", opt, 112 + 13 * 8, delay_rva,
                     32 * (len(delay_imports) + 1))

    sec_header = bytearray(40)
    sec_header[0:6] = b".rdata"
    struct.pack_into("<IIII", sec_header, 8,
                     len(section), section_rva, len(section), section_raw)

    blob = bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + bytes(sec_header)
    blob = blob.ljust(section_raw, b"\x00") + bytes(section)
    return blob


def make_elf(elf_class=2, machine=62):
    head = bytearray(64)
    head[0:4] = b"\x7fELF"
    head[4] = elf_class
    head[5] = 1  # little endian
    head[6] = 1  # version
    struct.pack_into("<HH", head, 16, 2, machine)  # ET_EXEC
    return bytes(head)


def make_macho(cpu_type=0x01000007):
    return struct.pack("<IIII", 0xFEEDFACF, cpu_type, 3, 2) + b"\x00" * 16


def _png_chunk(chunk_type, payload):
    chunk = struct.pack(">I", len(payload)) + chunk_type + payload
    chunk += struct.pack(">I", zlib.crc32(chunk_type + payload) & 0xFFFFFFFF)
    return chunk


def make_png(width, height, color_type=2, trns=False):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    out = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
    if trns:
        out += _png_chunk(b"tRNS", b"\x00\x00")
    out += _png_chunk(b"IEND", b"")
    return out


def make_jpeg(width, height):
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00" + b"\x00" * 9
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 17, 8, height, width, 3)
    sof += b"\x01\x22\x00\x02\x11\x01\x03\x11\x01"
    return b"\xff\xd8" + app0 + sof + b"\xff\xd9"


def make_webp_vp8x(width, height, alpha=True):
    payload = bytes([0x10 if alpha else 0x00, 0, 0, 0])
    payload += (width - 1).to_bytes(3, "little")
    payload += (height - 1).to_bytes(3, "little")
    body = b"WEBP" + b"VP8X" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_webp_vp8l(width, height):
    bits = (width - 1) | ((height - 1) << 14) | (1 << 28)
    payload = b"\x2f" + bits.to_bytes(4, "little")
    body = b"WEBP" + b"VP8L" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_webp_vp8(width, height):
    payload = b"\x00\x00\x00" + b"\x9d\x01\x2a"
    payload += struct.pack("<HH", width, height)
    body = b"WEBP" + b"VP8 " + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", len(body)) + body


def _box(box_type, payload):
    return struct.pack(">I4s", 8 + len(payload), box_type) + payload


def make_mp4(width=1920, height=1080, fps=30, duration=10,
             video_codec=b"avc1", audio_codec=b"mp4a",
             sample_rate=48000, pad_bytes=0, data_handler=False,
             audio_object_type=None):
    """Build a minimal MP4 with mvhd/tkhd/mdhd/hdlr/stsd/stts boxes."""
    mvhd = _box(b"mvhd", b"\x00\x00\x00\x00"
                + struct.pack(">IIII", 0, 0, 1000, duration * 1000)
                + b"\x00" * 80)
    tkhd_payload = bytearray(92)
    struct.pack_into(">II", tkhd_payload, 84,
                     width << 16, height << 16)
    tkhd = _box(b"tkhd", bytes(tkhd_payload))

    def track(handler, codec, samples, rate=None):
        mdhd = _box(b"mdhd", b"\x00\x00\x00\x00"
                    + struct.pack(">IIII", 0, 0, 1000,
                                  duration * 1000)
                    + b"\x00" * 4)
        hdlr = _box(b"hdlr", b"\x00\x00\x00\x00" + b"\x00" * 4
                    + handler + b"\x00" * 12)
        entry = bytearray(36)
        if rate is not None:
            struct.pack_into(">I", entry, 32, rate << 16)
            if audio_object_type is not None:
                # esds box: ES_Descriptor wrapping a
                # DecoderConfigDescriptor whose first byte is the
                # objectTypeIndication (0x40 AAC, 0x6B MP3).
                dec_config = bytes([audio_object_type, 0x15]) \
                    + b"\x00" * 11
                es_desc = b"\x00\x02\x00" + b"\x04" \
                    + bytes([len(dec_config)]) + dec_config
                esds = _box(b"esds", b"\x00" * 4 + b"\x03"
                            + bytes([len(es_desc)]) + es_desc)
                entry += esds
        struct.pack_into(">I4s", entry, 0, len(entry), codec)
        stsd = _box(b"stsd", b"\x00\x00\x00\x00"
                    + struct.pack(">I", 1) + bytes(entry))
        stts = _box(b"stts", b"\x00\x00\x00\x00"
                    + struct.pack(">III", 1, samples, 33))
        stbl = _box(b"stbl", stsd + stts)
        if data_handler:
            # QuickTime MOV: minf carries a data handler (dhlr/url )
            # after the mdia media handler (mhlr/vide|soun).
            dhlr = _box(b"hdlr", b"\x00\x00\x00\x00" + b"dhlr"
                        + b"url " + b"\x00" * 12)
            minf = _box(b"minf", dhlr + stbl)
        else:
            minf = _box(b"minf", stbl)
        mdia = _box(b"mdia", mdhd + hdlr + minf)
        return _box(b"trak", tkhd + mdia)

    video = track(b"vide", video_codec, fps * duration)
    audio = track(b"soun", audio_codec, duration * 50,
                  rate=sample_rate)
    moov = _box(b"moov", mvhd + video + audio)
    ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 512)
                + b"isomiso2")
    mdat = _box(b"mdat", b"\x00" * pad_bytes)
    return ftyp + moov + mdat


def _asf_object(guid, payload):
    return guid + struct.pack("<Q", 24 + len(payload)) + payload


def make_wmv(width=1280, height=720, fps=30, duration=1,
             video_codec=b"WMV2", audio_tag=0x0161,
             sample_rate=48000, packet_size=32768,
             frame_times_ms=None):
    """Build a minimal ASF/WMV: header objects + data packets.

    One packet per video frame; each packet carries a single video
    payload whose replicated data holds the presentation time, so
    the fps estimator sees the same shape as a real encoder file.
    frame_times_ms overrides the constant frame rate, for
    variable-frame-rate fixtures.
    """
    if frame_times_ms is None:
        frame_times_ms = [index * 1000 / fps
                          for index in range(int(fps * duration))]
    frames = len(frame_times_ms)
    file_props = _asf_object(
        srd.ASF_FILE_PROPERTIES_GUID,
        b"\x00" * 16
        + struct.pack("<QQQQQQ", 0, 0, frames,
                      int((duration + 3.1) * 10_000_000),
                      int(duration * 10_000_000), 3100)
        + struct.pack("<IIII", 2, packet_size, packet_size, 0))

    def stream_props(stream_type, stream_number, type_data):
        return _asf_object(
            srd.ASF_STREAM_PROPERTIES_GUID,
            stream_type + b"\x00" * 16
            + struct.pack("<QIIHI", 0, len(type_data), 0,
                          stream_number, 0)
            + type_data)

    bitmap = struct.pack("<IiiHH", 40, width, height, 1, 24) \
        + video_codec + b"\x00" * 20
    video_type = struct.pack("<IIBH", width, height, 2,
                             len(bitmap)) + bitmap
    audio_type = struct.pack("<HHIIHHH", audio_tag, 2, sample_rate,
                             16000, 682, 16, 0)
    objects = [file_props,
               stream_props(srd.ASF_VIDEO_MEDIA_GUID, 1, video_type),
               stream_props(srd.ASF_AUDIO_MEDIA_GUID, 2, audio_type)]
    header_body = b"".join(objects)
    header = srd.ASF_HEADER_GUID + struct.pack(
        "<QIBB", 30 + len(header_body), len(objects), 1, 2) \
        + header_body

    packets = b""
    for index, frame_time in enumerate(frame_times_ms):
        pts = 3100 + round(frame_time)
        # EC flags 0, single payload, 1-byte replicated/offset/
        # object-number fields (property flags 0x15).
        packet = bytes([0x00, 0x00, 0x15]) \
            + struct.pack("<IH", 0, round(1000 / fps)) \
            + bytes([0x81, index & 0xFF, 0, 8]) \
            + struct.pack("<II", 1000, pts)
        packet += b"\x00" * (packet_size - len(packet))
        packets += packet
    data = _asf_object(srd.ASF_DATA_GUID,
                       b"\x00" * 16 + struct.pack("<QH", frames, 0x101)
                       + packets)
    return header + data


# ---------------------------------------------------------------------------
# Test harness
# ---------------------------------------------------------------------------

class DoctorTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.build = self.root / "build"
        self.build.mkdir()
        # A clean baseline build: one exe importing only a system DLL.
        self.write("game.exe", make_pe(imports=["KERNEL32.dll"]))
        self.write("data.pak", b"x" * 128)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data, base=None):
        path = (base or self.build) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        return path

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = srd.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def check(self, *extra):
        return self.run_cli("check", str(self.build), *extra)

    def check_json(self, *extra):
        code, out, _ = self.check("--format", "json", *extra)
        return code, json.loads(out)

    def codes(self, payload):
        return [f["code"] for f in payload["findings"]]

    def assert_code(self, payload, code):
        self.assertIn(code, self.codes(payload),
                      "expected %s in %s" % (code, self.codes(payload)))

    def assert_no_code(self, payload, code):
        self.assertNotIn(code, self.codes(payload))


class TestCleanBuild(DoctorTestCase):
    def test_clean_build_passes(self):
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertEqual(payload["summary"]["warnings"], 0)
        self.assertEqual(payload["tool"], "steam-release-doctor")
        self.assertEqual(payload["version"], srd.__version__)
        # Only the "AI disclosure not checked" info remains.
        self.assertEqual(self.codes(payload), ["SRD038"])

    def test_text_output(self):
        code, out, _ = self.check()
        self.assertEqual(code, 0)
        self.assertIn("Result: PASS", out)
        self.assertIn("ERRORS (0)", out)

    def test_github_output(self):
        self.write("steam_appid.txt", "480")
        code, out, _ = self.check("--format", "github")
        self.assertEqual(code, 1)
        self.assertIn("::error file=steam_appid.txt,title=SRD001::", out)

    def test_missing_build_dir_is_usage_error(self):
        code, _, err = self.run_cli("check", str(self.root / "nope"))
        self.assertEqual(code, 2)
        self.assertIn("does not exist", err)

    def test_build_path_is_file_is_usage_error(self):
        code, _, _ = self.run_cli("check", str(self.build / "game.exe"))
        self.assertEqual(code, 2)

    def test_no_command_is_usage_error(self):
        code, _, _ = self.run_cli()
        self.assertEqual(code, 2)


class TestBuildChecks(DoctorTestCase):
    def test_steam_appid_txt(self):
        self.write("steam_appid.txt", "480")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD001")

    def test_no_executable(self):
        (self.build / "game.exe").unlink()
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD002")

    def test_elf_executable_recognised(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_elf())
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD002")

    def test_macho_executable_recognised(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_macho())
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD002")

    def test_app_bundle_recognised(self):
        (self.build / "game.exe").unlink()
        self.write("Game.app/Contents/Info.plist", "<plist/>")
        exe = self.write("Game.app/Contents/MacOS/Game", make_macho())
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD002")

    def test_empty_app_bundle_is_not_an_executable(self):
        (self.build / "game.exe").unlink()
        self.write("Game.app/Contents/Info.plist", "<plist/>")
        (self.build / "Game.app" / "Contents" / "MacOS").mkdir(
            parents=True)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD002")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_app_bundle_execute_bit_launcher_recognised(self):
        (self.build / "game.exe").unlink()
        launcher = self.write("Game.app/Contents/MacOS/Game.sh",
                              "#!/bin/sh\nexec ./game-real\n")
        launcher.chmod(0o755)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD002")

    def test_expect_exe_missing(self):
        code, payload = self.check_json("--expect-exe", "other.exe")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD003")

    def test_expect_exe_present(self):
        code, payload = self.check_json("--expect-exe", "game.exe")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD003")

    def test_require_steam_api_missing(self):
        code, payload = self.check_json("--require-steam-api")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD004")

    def test_steam_api_present_matching_arch(self):
        self.write("steam_api64.dll", make_pe(machine=0x8664))
        code, payload = self.check_json("--require-steam-api")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD004")
        self.assert_no_code(payload, "SRD005")

    def test_steam_api_arch_mismatch(self):
        # 32-bit library next to a 64-bit executable.
        self.write("steam_api.dll", make_pe(machine=0x014C))
        code, payload = self.check_json("--require-steam-api")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD005")

    def test_steam_api64_filename_but_32bit(self):
        self.write("steam_api64.dll", make_pe(machine=0x014C))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD005")

    def test_missing_dll_dependency(self):
        self.write("game.exe", make_pe(imports=["KERNEL32.dll",
                                                "fmod.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD006")
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD006"][0]
        self.assertIn("fmod.dll", finding["message"])

    def test_shipped_dll_dependency_ok(self):
        self.write("game.exe", make_pe(imports=["fmod.dll"]))
        self.write("fmod.dll", make_pe(imports=["KERNEL32.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD041")

    def test_dll_in_other_folder_warns(self):
        self.write("game.exe", make_pe(imports=["fmod.dll"]))
        self.write("libs/fmod.dll", make_pe(imports=["KERNEL32.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning only
        self.assert_no_code(payload, "SRD006")
        self.assert_code(payload, "SRD041")
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD041"][0]
        self.assertIn("libs/fmod.dll", finding["message"])

    def test_delay_dll_in_other_folder_warns(self):
        self.write("game.exe", make_pe(imports=["KERNEL32.dll"],
                                       delay_imports=["nvapi64.dll"]))
        self.write("libs/nvapi64.dll", make_pe())
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD007")
        self.assert_code(payload, "SRD041")

    def test_system_and_apiset_dlls_ignored(self):
        self.write("game.exe", make_pe(imports=[
            "api-ms-win-crt-runtime-l1-1-0.dll", "USER32.dll",
            "d3d11.dll", "WS2_32.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD006")

    def test_missing_delay_loaded_dll_is_warning(self):
        self.write("game.exe", make_pe(imports=["KERNEL32.dll"],
                                       delay_imports=["nvapi64.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning only, default fail-on=error
        self.assert_code(payload, "SRD007")
        code, _ = self.check_json("--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_corrupt_pe_is_warning(self):
        self.write("broken.dll", b"MZ" + b"\x00" * 200)
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")

    def test_debug_symbols_and_donotship(self):
        self.write("game.pdb", b"symbols")
        self.write("Game_BurstDebugInformation_DoNotShip/x.txt", "x")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD009")
        self.assert_code(payload, "SRD010")

    def test_dev_residue(self):
        self.write("output.log", "hello")
        self.write("crash.dmp", b"\x00" * 16)
        self.write(".git/config", "[core]")
        self.write("__pycache__/x.pyc", b"\x00")
        code, payload = self.check_json()
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertGreaterEqual(self.codes(payload).count("SRD011"), 4)

    def test_secret_files(self):
        self.write(".env", "A=1")
        self.write("server.pem", "x")
        self.write("id_rsa", "x")
        self.write("credentials.json", "{}")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertGreaterEqual(self.codes(payload).count("SRD012"), 4)

    def test_env_example_allowed(self):
        self.write(".env.example", "A=example")
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD012")

    def test_secret_content_never_prints_value(self):
        fake_key = "AKIA" + "Z" * 16
        self.write("config.txt", "aws key: " + fake_key)
        code, out, _ = self.check()
        self.assertEqual(code, 1)
        self.assertIn("SRD013", out)
        self.assertNotIn(fake_key, out)

    def test_private_key_and_assignment_content(self):
        header = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
        self.write("notes.txt", header + "\nabc\n")
        assignment = "pass" + "word = 'correct-horse-battery'"
        self.write("settings.ini", assignment)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertGreaterEqual(self.codes(payload).count("SRD013"), 2)

    def test_placeholder_assignment_ok(self):
        self.write("settings.ini", "api" + "_key = your-key-here")
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD013")

    def test_secret_in_dat_file_found(self):
        assignment = "pass" + "word = 'correct-horse-battery'"
        self.write("save.dat", assignment)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD013")

    def test_secret_at_end_of_large_text_file_found(self):
        assignment = "\npass" + "word = 'correct-horse-battery'\n"
        self.write("big.txt", b"a" * (2 * srd.MIB)
                   + assignment.encode("utf-8"))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD013")
        self.assert_no_code(payload, "SRD042")

    def test_secret_scan_partial_over_4mib_is_reported(self):
        assignment = "\npass" + "word = 'correct-horse-battery'\n"
        self.write("huge.txt", b"a" * (5 * srd.MIB)
                   + assignment.encode("utf-8"))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD013")
        self.assert_code(payload, "SRD042")

    def test_binary_file_secret_scan_skipped(self):
        assignment = "pass" + "word = 'correct-horse-battery'"
        self.write("blob.dat", b"\x00\x01\x02" + assignment.encode())
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD013")

    def test_secret_prefilter_keyword_mapping(self):
        # Every pattern kind must be reachable through its prefilter
        # keywords, in every ASCII case variant the regex accepts.
        samples = {
            "private key block":
                "-----BEGIN RSA PRIVATE " + "KEY-----",
            "AWS access key id": "AKIA" + "Z" * 16,
            "GitHub token": "ghp_" + "A" * 20,
            "Slack token": "xoxb-" + "1" * 10,
        }
        for kind, sample in samples.items():
            kinds, _assignment = srd._secret_candidates(
                sample.encode("ascii"))
            self.assertIn(kind, kinds, sample)
        # The other GitHub prefix is covered by the same keyword.
        kinds, _assignment = srd._secret_candidates(
            ("github_pat_" + "A" * 20).encode("ascii"))
        self.assertIn("GitHub token", kinds)
        # Assignment alternatives, mixed case and separator variants.
        for name in ("api" + "key", "Api_Key", "API-KEY", "SECRET",
                     "PaSsWoRd", "passwd", "ACCESS_TOKEN",
                     "access-token", "accesstoken", "auth_token",
                     "Auth-Token", "authtoken"):
            _kinds, assignment = srd._secret_candidates(
                ("%s = 'correct-horse-battery'" % name).encode("ascii"))
            self.assertTrue(assignment, name)
        # Ordinary content selects nothing.
        kinds, assignment = srd._secret_candidates(
            b"lorem ipsum dolor sit amet, level 3 unlocked")
        self.assertEqual(kinds, set())
        self.assertFalse(assignment)

    def test_secret_prefilter_non_ascii_falls_back(self):
        # Decoding with errors="ignore" can join text around invalid
        # bytes into a match, and the assignment regex matches some
        # non-ASCII case-fold letters.  The byte prefilter must not
        # hide either: non-ASCII input selects every pattern.
        kinds, assignment = srd._secret_candidates(b"AK\xffIA" + b"Z" * 16)
        self.assertEqual(
            kinds, {kind for kind, _p, _k in srd.SECRET_PATTERNS})
        self.assertTrue(assignment)
        self.write("joined.txt", b"AK\xffIA" + b"Z" * 16)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD013")

    def test_list_content_files_relative_paths(self):
        self.write("a.txt", "a")
        self.write("sub/deep/b.txt", "bb")
        self.write("sub/C.txt", "ccc")
        for root in (self.build, str(self.build),
                     str(self.build) + os.sep):
            files = srd._list_content_files(root)
            self.assertEqual(files["a.txt"], ("a.txt", 1))
            self.assertEqual(files["sub/deep/b.txt"],
                             ("sub/deep/b.txt", 2))
            self.assertEqual(files["sub/c.txt"], ("sub/C.txt", 3))

    def test_large_file_and_total(self):
        self.write("big.pak", b"\x00" * (2 * srd.MIB))
        code, payload = self.check_json("--max-file-mb", "1")
        self.assert_code(payload, "SRD014")
        code, payload = self.check_json("--max-total-mb", "1")
        self.assert_code(payload, "SRD015")

    def test_duplicates(self):
        blob = b"\x07" * srd.MIB
        self.write("a.pak", blob)
        self.write("sub/b.pak", blob)
        code, payload = self.check_json("--duplicates")
        self.assert_code(payload, "SRD016")
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD016")

    def test_empty_and_zero_byte_binary(self):
        self.write("empty.txt", b"")
        self.write("empty.dll", b"")
        (self.build / "hollow").mkdir()
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD017")
        self.assert_code(payload, "SRD018")
        self.assert_code(payload, "SRD019")

    @unittest.skipIf(os.name == "nt", "case-insensitive filesystem")
    def test_case_collision(self):
        self.write("Data.pak", b"1")
        self.write("data.PAK", b"2")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD020")

    def test_reserved_name_and_trailing_dot(self):
        self.write("CON.txt", "x")
        self.write("notes.", "x")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD021")
        self.assert_code(payload, "SRD022")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_missing_execute_bit(self):
        exe = self.write("linux_game", make_elf())
        exe.chmod(0o644)
        code, payload = self.check_json()
        self.assert_code(payload, "SRD023")

    def test_dev_build_marker(self):
        self.write("game_debug.pak", b"x")
        self.write("latest.pak", b"x")  # contains 'test', must not flag
        code, payload = self.check_json()
        markers = [f for f in payload["findings"] if f["code"] == "SRD024"]
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0]["path"], "game_debug.pak")

    @unittest.skipIf(os.name == "nt", "symlinks")
    def test_symlink_reported_not_followed(self):
        os.symlink(self.build / "data.pak", self.build / "link.pak")
        code, payload = self.check_json()
        self.assert_code(payload, "SRD039")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo")
    def test_fifo_skipped_without_blocking(self):
        os.mkfifo(self.build / "pipe")
        os.mkfifo(self.build / "notes.txt")
        # --duplicates exercises the hashing path too; both must return.
        code, payload = self.check_json("--duplicates")
        self.assertEqual(code, 0)  # warnings only
        self.assertEqual(self.codes(payload).count("SRD043"), 2)

    def test_ignore_glob(self):
        self.write("steam_appid.txt", "480")
        code, payload = self.check_json("--ignore", "steam_appid.txt")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD001")

    def test_fail_on_never(self):
        self.write("steam_appid.txt", "480")
        code, payload = self.check_json("--fail-on", "never")
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD001")


class TestAssets(DoctorTestCase):
    def setUp(self):
        super().setUp()
        self.assets = self.root / "assets"
        self.assets.mkdir()

    def write_asset(self, name, data):
        return self.write(name, data, base=self.assets)

    def write_full_set(self):
        self.write_asset("header_capsule.png", make_png(920, 430))
        self.write_asset("small_capsule.png", make_png(462, 174))
        self.write_asset("main_capsule.jpg", make_jpeg(1232, 706))
        self.write_asset("vertical_capsule.png", make_png(748, 896))
        self.write_asset("library_capsule.png", make_png(600, 900))
        self.write_asset("library_header.png", make_png(920, 430))
        self.write_asset("library_hero.png", make_png(3840, 1240))
        self.write_asset("library_logo.png",
                         make_png(1280, 400, color_type=6))
        for i in range(5):
            self.write_asset("screenshot_%d.png" % i,
                             make_png(1920, 1080) + bytes([i]))

    def check_assets(self, *extra):
        return self.check_json("--assets", str(self.assets), *extra)

    def test_full_asset_set_passes(self):
        self.write_full_set()
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assertEqual(code, 0)

    def test_missing_assets(self):
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        # 7 capsules/hero + logo + screenshots
        self.assertEqual(self.codes(payload).count("SRD025"), 8)
        self.assert_code(payload, "SRD028")

    def test_wrong_and_old_capsule_size(self):
        self.write_full_set()
        self.write_asset("header_capsule.png", make_png(460, 215))
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD026"][0]
        self.assertIn("pre-August-2024", finding["hint"])

    def test_logo_needs_transparency_and_png(self):
        self.write_full_set()
        self.write_asset("library_logo.png",
                         make_png(1280, 400, color_type=2))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD027")
        (self.assets / "library_logo.png").unlink()
        self.write_asset("library_logo.jpg", make_jpeg(1280, 400))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD027")

    def test_logo_trns_transparency_ok(self):
        self.write_full_set()
        self.write_asset("library_logo.png",
                         make_png(640, 720, color_type=3, trns=True))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD027")
        self.assert_no_code(payload, "SRD026")

    def test_screenshot_rules(self):
        self.write_full_set()
        self.write_asset("screenshot_0.png", make_png(1280, 720))
        self.write_asset("screenshot_1.png", make_png(1920, 1200))
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD029"), 2)

    def test_oversized_and_unidentified_asset(self):
        self.write_full_set()
        self.write_asset("header_capsule.png",
                         make_png(920, 430) + b"\x00" * (6 * srd.MIB))
        self.write_asset("mystery.png", make_png(100, 100))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD030")
        self.assert_code(payload, "SRD031")

    def test_corrupt_image(self):
        self.write_full_set()
        self.write_asset("header_capsule.png", b"not an image at all")
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")

    def test_no_trailer_is_info(self):
        self.write_full_set()
        code, payload = self.check_assets()
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD044")

    def test_good_trailer_passes(self):
        self.write_full_set()
        # 10 s at >=5,000 Kbps needs >= 6.25 MB of file.
        self.write_asset("trailer.mp4",
                         make_mp4(pad_bytes=7 * srd.MIB))
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        for code_id in ("SRD044", "SRD045", "SRD046", "SRD047",
                        "SRD048", "SRD049", "SRD050", "SRD051",
                        "SRD052"):
            self.assert_no_code(payload, code_id)

    def test_trailer_spec_warnings(self):
        self.write_full_set()
        self.write_asset("trailer.mp4", make_mp4(
            width=2560, height=1080, fps=24,
            video_codec=b"hvc1", sample_rate=22050))
        code, payload = self.check_assets()
        self.assertEqual(code, 0)  # warnings only, fail-on=error
        for code_id in ("SRD047", "SRD048", "SRD049", "SRD050",
                        "SRD051", "SRD052"):
            self.assert_code(payload, code_id)
        code, payload = self.check_assets("--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_non_aac_audio_sample_rate_checked(self):
        self.write_full_set()
        self.write_asset("trailer.mp4", make_mp4(
            audio_codec=b"ac-3", sample_rate=22050,
            pad_bytes=7 * srd.MIB))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD051")  # audio codec not AAC
        self.assert_code(payload, "SRD052")  # 22,050 Hz still checked

    def test_mov_data_handler_does_not_hide_tracks(self):
        self.write_full_set()
        # Real QuickTime MOV files carry a data handler (dhlr/url )
        # inside minf; it must not overwrite the mdia vide/soun
        # handler and make the trailer look unparseable.
        self.write_asset("trailer.mov", make_mp4(
            pad_bytes=7 * srd.MIB, data_handler=True))
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        for code_id in ("SRD044", "SRD045", "SRD046", "SRD047",
                        "SRD048", "SRD049", "SRD050", "SRD051",
                        "SRD052"):
            self.assert_no_code(payload, code_id)

    def test_mp3_inside_mp4a_warns(self):
        self.write_full_set()
        # MP3 audio hides inside an mp4a sample entry; only the
        # esds object type (0x6B) gives it away.
        self.write_asset("trailer.mp4", make_mp4(
            pad_bytes=7 * srd.MIB, audio_object_type=0x6B))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD051")
        # AAC object type (0x40) in the same entry stays silent.
        self.write_asset("trailer.mp4", make_mp4(
            pad_bytes=7 * srd.MIB, audio_object_type=0x40))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD051")

    def test_trailer_thumbnail_image_is_not_a_trailer(self):
        self.write_full_set()
        self.write_asset("trailer_thumbnail.jpg",
                         make_jpeg(1920, 1080))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD045")
        # The thumbnail does not count as the required trailer.
        self.assert_code(payload, "SRD044")
        # A trailer-named video in an unsupported container still warns.
        self.write_asset("trailer.avi", b"RIFF" + b"\x00" * 100)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD045")

    def test_trailer_unsupported_container_and_corrupt(self):
        self.write_full_set()
        self.write_asset("trailer.avi", b"RIFF" + b"\x00" * 100)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD045")
        (self.assets / "trailer.avi").unlink()
        self.write_asset("trailer.mp4",
                         b"\xff\xff\xff\xffmoov" + b"\x00" * 64)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")
        self.write_asset("gameplay.mov", make_mp4(
            pad_bytes=7 * srd.MIB)[:40])  # truncated boxes
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")

    def test_wmv_trailer_magic(self):
        self.write_full_set()
        self.write_asset("trailer.wmv",
                         srd.ASF_HEADER_GUID + b"\x00" * 64)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")  # header size is invalid
        self.write_asset("trailer.wmv", b"not a wmv file at all")
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")

    def test_wmv_trailer_internal_checks(self):
        self.write_full_set()
        # In-spec WMV: only the codec preference warnings remain,
        # because WMV/WMA are not H.264/AAC.
        self.write_asset("trailer.wmv", make_wmv())
        code, payload = self.check_assets()
        for code_id in ("SRD044", "SRD045", "SRD046", "SRD047",
                        "SRD048", "SRD049", "SRD050", "SRD052"):
            self.assert_no_code(payload, code_id)
        self.assertEqual(self.codes(payload).count("SRD051"), 2)

    def test_wmv_trailer_spec_warnings(self):
        self.write_full_set()
        self.write_asset("trailer.wmv", make_wmv(
            width=2560, height=1080, fps=24, sample_rate=22050,
            packet_size=1024))
        code, payload = self.check_assets()
        for code_id in ("SRD047", "SRD048", "SRD049", "SRD050",
                        "SRD051", "SRD052"):
            self.assert_code(payload, code_id)
        self.assert_no_code(payload, "SRD046")

    def test_wmv_long_vfr_average_fps(self):
        self.write_full_set()
        # 12 s at 15 fps + 12 s at 45 fps averages 30 fps. Stopping
        # the packet scan after the first 10 s used to report the
        # opening rate and raise a false SRD049.
        frame_times = [index * 1000 / 15 for index in range(180)]
        frame_times += [12000 + index * 1000 / 45
                        for index in range(540)]
        self.write_asset("trailer.wmv", make_wmv(
            duration=24, packet_size=1024,
            frame_times_ms=frame_times))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD049")
        # The mirror image (30 fps then 10 fps, average 20) must
        # not slip through on its opening rate either.
        frame_times = [index * 1000 / 30 for index in range(360)]
        frame_times += [12000 + index * 1000 / 10
                        for index in range(120)]
        self.write_asset("trailer.wmv", make_wmv(
            duration=24, packet_size=1024,
            frame_times_ms=frame_times))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD049")

    def test_wmv_fps_sampling_spread_over_whole_file(self):
        # More packets than the scan budget: samples must come from
        # the whole data object, not only its opening. A fake file
        # serves packets on demand so the fixture stays small.
        packet_size = 1024
        total_packets = 40000

        class FakePackets:
            def __init__(self):
                self.pos = 0

            def seek(self, pos):
                self.pos = pos

            def read(self, size):
                index = self.pos // packet_size
                if index < total_packets // 2:
                    pts = 3100 + round(index * 1000 / 15)
                else:
                    pts = 3100 + round(
                        (total_packets // 2) * 1000 / 15
                        + (index - total_packets // 2) * 1000 / 45)
                packet = bytes([0x00, 0x00, 0x15]) \
                    + struct.pack("<IH", 0, 33) \
                    + bytes([0x81, index & 0xFF, 0, 8]) \
                    + struct.pack("<II", 1000, pts)
                return packet + b"\x00" * (packet_size - len(packet))

        fps = srd._asf_packet_fps(
            FakePackets(), 0, total_packets * packet_size,
            total_packets, packet_size, 1)
        # Half the frames at 15 fps and half at 45 fps average
        # 22.5 fps over the whole trailer.
        self.assertIsNotNone(fps)
        self.assertAlmostEqual(fps, 22.5, delta=0.1)

    def test_wmv_trailer_corrupt_sizes(self):
        self.write_full_set()
        # Object size running past the header must not crash or
        # read out of bounds; it is a parse warning.
        broken = bytearray(make_wmv())
        struct.pack_into("<Q", broken, 30 + 16, 10 ** 12)
        self.write_asset("trailer.wmv", bytes(broken))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")
        # Random bytes behind a valid header GUID likewise.
        self.write_asset("trailer.wmv",
                         srd.ASF_HEADER_GUID + bytes(range(256)) * 4)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD046")

    def test_duplicate_screenshot(self):
        self.write_full_set()
        same = make_png(1920, 1080) + b"\x07"
        self.write_asset("screenshot_3.png", same)
        self.write_asset("screenshot_4.png", same)
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD053"), 1)

    def test_corrupt_screenshot(self):
        self.write_full_set()
        self.write_asset("screenshot_0.png", b"broken image bytes")
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")

    def test_missing_assets_dir_is_usage_error(self):
        code, _, _ = self.check("--assets", str(self.root / "nope"))
        self.assertEqual(code, 2)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo")
    def test_fifo_asset_skipped_without_blocking(self):
        self.write_full_set()
        (self.assets / "header_capsule.png").unlink()
        os.mkfifo(self.assets / "header_capsule.png")
        code, payload = self.check_assets()
        self.assertEqual(code, 1)  # header now missing
        self.assert_code(payload, "SRD043")
        self.assert_code(payload, "SRD025")


class TestImageParsers(DoctorTestCase):
    def info(self, name, data):
        path = self.write(name, data, base=self.root)
        return srd.image_info(path)

    def test_png_jpeg_webp_gif_bmp(self):
        self.assertEqual((self.info("a.png", make_png(10, 20)).width), 10)
        jpeg = self.info("a.jpg", make_jpeg(30, 40))
        self.assertEqual((jpeg.format, jpeg.width, jpeg.height),
                         ("jpeg", 30, 40))
        for builder in (make_webp_vp8x, make_webp_vp8l, make_webp_vp8):
            webp = self.info("a.webp", builder(50, 60))
            self.assertEqual((webp.format, webp.width, webp.height),
                             ("webp", 50, 60), builder.__name__)
        gif = self.info("a.gif", b"GIF89a" + struct.pack("<HH", 7, 9)
                        + b"\x00" * 10)
        self.assertEqual((gif.width, gif.height), (7, 9))
        bmp_head = bytearray(54)
        bmp_head[0:2] = b"BM"
        struct.pack_into("<I", bmp_head, 14, 40)
        struct.pack_into("<ii", bmp_head, 18, 11, -13)
        bmp = self.info("a.bmp", bytes(bmp_head))
        self.assertEqual((bmp.width, bmp.height), (11, 13))

    def test_classify_asset(self):
        self.assertEqual(srd.classify_asset("library_header.png"),
                         "library_header")
        self.assertEqual(srd.classify_asset("header.png"), "header")
        self.assertEqual(srd.classify_asset("capsule.png"),
                         "library_capsule")
        self.assertEqual(srd.classify_asset("screenshot-01.jpg"),
                         "screenshot")
        self.assertIsNone(srd.classify_asset("texture.png"))


class TestAiDisclosure(DoctorTestCase):
    def disclosure(self, text):
        path = self.root / "ai.md"
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_good_disclosure(self):
        path = self.disclosure(
            "Pre-generated: some textures were made with AI tools and "
            "edited by hand. Live-generated: none.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD038")

    def test_none_disclosure(self):
        path = self.disclosure("No AI-generated content was used.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assertEqual(code, 0)

    def test_missing_file(self):
        code, payload = self.check_json(
            "--ai-disclosure", str(self.root / "nope.md"))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD033")

    def test_empty_and_placeholder(self):
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure("   \n"))
        self.assert_code(payload, "SRD034")
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure("Pre-generated: TODO"))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD035")

    def test_no_declaration_is_warning(self):
        path = self.disclosure("We used some tools during development.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assert_code(payload, "SRD036")

    def test_required_but_not_given(self):
        code, payload = self.check_json("--require-ai-disclosure")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD037")


class TestConfig(DoctorTestCase):
    def write_config(self, data):
        path = self.root / "cfg.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_config_applies_and_cli_wins(self):
        self.write("steam_appid.txt", "480")
        cfg = self.write_config({"ignore": ["steam_appid.txt"],
                                 "fail_on": "warning"})
        code, payload = self.check_json("--config", cfg)
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD001")
        # CLI ignore replaces the config list, so the error returns.
        code, payload = self.check_json("--config", cfg,
                                        "--ignore", "nothing-here")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD001")

    def test_config_require_steam_api_and_expect_exe(self):
        cfg = self.write_config({"require_steam_api": True,
                                 "expect_exe": ["missing.exe"]})
        code, payload = self.check_json("--config", cfg)
        self.assert_code(payload, "SRD004")
        self.assert_code(payload, "SRD003")

    def test_config_paths_resolve_from_config_folder(self):
        project = self.root / "project"
        (project / "art").mkdir(parents=True)
        (project / "disclosure.md").write_text(
            "Generative AI: none was used.\n", encoding="utf-8")
        cfg = project / "cfg.json"
        cfg.write_text(json.dumps({
            "assets": "art",
            "ai_disclosure": "disclosure.md",
            "require_ai_disclosure": True,
        }), encoding="utf-8")
        code, payload = self.check_json("--config", str(cfg))
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD025")      # empty artwork folder
        self.assert_no_code(payload, "SRD033")   # disclosure was found
        self.assert_no_code(payload, "SRD037")
        self.assert_no_code(payload, "SRD038")

    def test_config_path_cli_wins(self):
        cfg = self.write_config({"assets": "no-such-artwork"})
        empty_art = self.root / "art"
        empty_art.mkdir()
        # Config path alone is a usage error; the CLI path replaces it.
        code, _, _ = self.check("--config", cfg)
        self.assertEqual(code, 2)
        code, payload = self.check_json("--config", cfg,
                                        "--assets", str(empty_art))
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD025")

    def test_config_duplicates(self):
        blob = b"d" * (srd.MIB + 1)
        self.write("copy-a.bin", blob)
        self.write("copy-b.bin", blob)
        cfg = self.write_config({"duplicates": True})
        code, payload = self.check_json("--config", cfg)
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD016")

    def test_bad_config_is_usage_error(self):
        for bad in ({"nope": 1}, {"fail_on": "sometimes"},
                    {"ignore": "x"}, {"max_file_mb": -1},
                    {"require_steam_api": "yes"},
                    {"assets": 3}, {"assets": ""},
                    {"ai_disclosure": []}, {"scripts": {}},
                    {"require_ai_disclosure": "yes"},
                    {"scan_content": "yes"}, {"duplicates": 1}):
            code, _, err = self.check("--config", self.write_config(bad))
            self.assertEqual(code, 2, bad)
            self.assertIn("error:", err)

    def test_missing_config_is_usage_error(self):
        code, _, _ = self.check("--config", str(self.root / "nope.json"))
        self.assertEqual(code, 2)

    def test_non_finite_cli_budgets_are_usage_errors(self):
        for flag in ("--max-file-mb", "--max-total-mb"):
            for value in ("nan", "inf", "-inf"):
                code, _, err = self.check("%s=%s" % (flag, value))
                self.assertEqual(code, 2, (flag, value))
                self.assertIn("finite", err)

    def test_non_finite_config_budgets_are_usage_errors(self):
        for bad in ({"max_file_mb": float("nan")},
                    {"max_total_mb": float("inf")},
                    {"max_file_mb": float("-inf")}):
            code, _, err = self.check("--config", self.write_config(bad))
            self.assertEqual(code, 2, bad)
            self.assertIn("finite", err)

    def test_init_config_and_refuse_overwrite(self):
        target = self.root / "steam-release-doctor.json"
        code, out, _ = self.run_cli("init-config", str(target))
        self.assertEqual(code, 0)
        data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(data["fail_on"], "error")
        self.assertIsNone(data["assets"])
        self.assertIsNone(data["ai_disclosure"])
        self.assertFalse(data["require_ai_disclosure"])
        self.assertIsNone(data["scripts"])
        self.assertFalse(data["scan_content"])
        self.assertFalse(data["duplicates"])
        code, _, err = self.run_cli("init-config", str(target))
        self.assertEqual(code, 2)
        self.assertIn("not overwriting", err)


class TestCompletion(DoctorTestCase):
    def test_completion_scripts_cover_commands_and_options(self):
        for shell in ("bash", "zsh", "fish"):
            code, out, _ = self.run_cli("completion", shell)
            self.assertEqual(code, 0, shell)
            for command in ("check", "check-scripts", "init-config",
                            "completion"):
                self.assertIn(command, out, (shell, command))
            for option in ("config", "scan-content", "baseline",
                           "write-baseline", "output", "format",
                           "fail-on"):
                self.assertIn(option, out, (shell, option))
            self.assertIn("steam-release-doctor", out)

    def test_completion_rejects_unknown_shell(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_cli("completion", "tcsh")
        self.assertEqual(caught.exception.code, 2)


class TestPeParser(DoctorTestCase):
    def test_imports_and_delay_imports(self):
        path = self.write("x.exe", make_pe(
            imports=["a.dll", "b.dll"], delay_imports=["c.dll"]),
            base=self.root)
        info = srd.parse_pe(path)
        self.assertIsNone(info.error)
        self.assertEqual(info.machine, 0x8664)
        self.assertEqual(info.imports, ["a.dll", "b.dll"])
        self.assertEqual(info.delay_imports, ["c.dll"])

    def test_not_a_pe(self):
        path = self.write("x.exe", b"hello world, not a binary",
                          base=self.root)
        info = srd.parse_pe(path)
        self.assertIsNotNone(info.error)


# ---------------------------------------------------------------------------
# SteamPipe build script (VDF) checks
# ---------------------------------------------------------------------------

class ScriptTestCase(DoctorTestCase):
    def setUp(self):
        super().setUp()
        self.scripts = self.root / "scripts"
        self.content = self.root / "content"
        self.scripts.mkdir()
        self.content.mkdir()
        self.write_content("game.exe", make_pe(imports=["KERNEL32.dll"]))
        self.write_content("data.pak", b"x" * 64)

    def write_content(self, rel, data=b"x"):
        return self.write(rel, data, base=self.content)

    def write_script(self, name, text):
        return self.write(name, text, base=self.scripts)

    def app_script(self, app_id='"1000"', desc='"v1"',
                   build_output='"../output"',
                   content_root='"../content"', set_live='""',
                   extra="", depots='"1001" "depot_build_1001.vdf"',
                   name="app_build_1000.vdf"):
        lines = ['"AppBuild"', "{"]
        if app_id is not None:
            lines.append('  "AppID" %s' % app_id)
        if desc is not None:
            lines.append('  "Desc" %s' % desc)
        if build_output is not None:
            lines.append('  "BuildOutput" %s' % build_output)
        if content_root is not None:
            lines.append('  "ContentRoot" %s' % content_root)
        if set_live is not None:
            lines.append('  "SetLive" %s' % set_live)
        if extra:
            lines.append(extra)
        if depots is not None:
            lines.append('  "Depots" { %s }' % depots)
        lines.append("}")
        return self.write_script(name, "\n".join(lines) + "\n")

    def depot_script(self, depot_id='"1001"', content_root=None,
                     mappings=None, exclusions=(), extra="",
                     name="depot_build_1001.vdf"):
        if mappings is None:
            mappings = ['"FileMapping" { "LocalPath" "*" '
                        '"DepotPath" "." "Recursive" "1" }']
        lines = ['"DepotBuild"', "{"]
        if depot_id is not None:
            lines.append('  "DepotID" %s' % depot_id)
        if content_root is not None:
            lines.append('  "ContentRoot" %s' % content_root)
        lines.extend("  " + m for m in mappings)
        lines.extend('  "FileExclusion" "%s"' % e for e in exclusions)
        if extra:
            lines.append(extra)
        lines.append("}")
        return self.write_script(name, "\n".join(lines) + "\n")

    def run_scripts(self, path=None, *extra):
        code, out, err = self.run_cli(
            "check-scripts", str(path or self.scripts),
            "--format", "json", *extra)
        payload = json.loads(out) if out.strip() else None
        return code, payload, err

    def clean_pair(self, **depot_kwargs):
        self.app_script()
        self.depot_script(**depot_kwargs)


class TestVdfParser(unittest.TestCase):
    def test_duplicate_keys_comments_conditionals_escapes(self):
        root = srd.parse_vdf(
            '// leading comment\n'
            '"DepotBuild"\n{\n'
            '  "DepotID" 1001 // unquoted value\n'
            '  "FileExclusion" "*.pdb"\n'
            '  "FileExclusion" "*.log" [$WIN32]\n'
            '  "FileMapping" [$WIN32]\n'
            '  {\n'
            '    "LocalPath" "data\\\\*.pak"\n'
            '    "DepotPath" "say \\"hi\\""\n'
            '    "Recursive" "1"\n'
            '  }\n'
            '}\n')
        self.assertEqual(root.key, "DepotBuild")
        self.assertEqual(root.scalar("depotid"), "1001")
        exclusions = [n.value for n in root.named("fileexclusion")]
        self.assertEqual(exclusions, ["*.pdb", "*.log"])
        mapping = root.first("FileMapping")
        self.assertEqual(mapping.scalar("LocalPath"), "data\\*.pak")
        self.assertEqual(mapping.scalar("DepotPath"), 'say "hi"')
        self.assertFalse(mapping.first("LocalPath").unescaped_backslash)

    def test_unescaped_backslash_flagged(self):
        root = srd.parse_vdf(
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "C:\\Games\\tool.exe" } }')
        node = root.first("Run Process").first("Process 1")
        self.assertEqual(node.value, "C:\\Games\\tool.exe")
        self.assertTrue(node.unescaped_backslash)

    def test_parse_errors_have_lines(self):
        for text in ('"AppBuild" { "AppID" "1000"',
                     '"AppBuild" { "AppID" }',
                     '"unterminated',
                     '',
                     '"A" "1" "B" "2"',
                     '}'):
            with self.assertRaises(srd.VDFError, msg=text):
                srd.parse_vdf(text)

    def test_deep_nesting_is_parse_error_not_recursion_crash(self):
        # Regression (fuzz audit): ~1000 nested sections used to crash
        # the checker with RecursionError and a CLI traceback.
        deep = '"A" {' * 200 + '"x" "1"' + '}' * 200
        with self.assertRaises(srd.VDFError) as ctx:
            srd.parse_vdf(deep)
        self.assertIn("maximum depth", ctx.exception.message)
        # Ordinary nesting well under the cap still parses.
        ok = '"A" {' * 50 + '"x" "1"' + '}' * 50
        self.assertEqual(srd.parse_vdf(ok).key, "A")


class TestCheckScripts(ScriptTestCase):
    def test_deeply_nested_script_is_error_finding_not_crash(self):
        self.write_script(
            "app_build_1000.vdf",
            '"AppBuild" {' * 200 + '"x" "1"' + '}' * 200)
        code, payload, err = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD100")
        self.assertNotIn("Traceback", err)

    def test_clean_script_set_passes(self):
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertEqual(payload["summary"]["warnings"], 0)
        self.assertEqual(payload["summary"]["files"], 2)
        self.assert_code(payload, "SRD139")

    def test_single_file_and_standalone_depot(self):
        self.clean_pair()
        code, payload, _ = self.run_scripts(
            self.scripts / "app_build_1000.vdf")
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["errors"], 0)
        # Standalone depot needs its own ContentRoot.
        self.depot_script(content_root='"../content"')
        code, payload, _ = self.run_scripts(
            self.scripts / "depot_build_1001.vdf")
        self.assertEqual(code, 0)
        self.assertEqual(payload["summary"]["errors"], 0)

    def test_folder_without_app_build_is_usage_error(self):
        self.depot_script()
        code, _payload, err = self.run_scripts()
        self.assertEqual(code, 2)
        self.assertIn("app_build", err)

    def test_missing_path_is_usage_error(self):
        code, _payload, _err = self.run_scripts(self.root / "nope")
        self.assertEqual(code, 2)

    def test_github_format_and_fail_on(self):
        self.app_script(set_live='"beta"')
        self.depot_script()
        code, out, _ = self.run_cli(
            "check-scripts", str(self.scripts), "--format", "github")
        self.assertEqual(code, 0)
        self.assertIn("::notice", out)
        self.app_script(extra='  "Preview" "1"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)  # warning only, default fail-on error
        self.assert_code(payload, "SRD112")
        code, _payload, _ = self.run_scripts(None, "--fail-on", "warning")
        self.assertEqual(code, 1)
        self.app_script(set_live='"default"')
        code, _payload, _ = self.run_scripts(None, "--fail-on", "never")
        self.assertEqual(code, 0)

    def test_config_scan_content_and_fail_on_cli_wins(self):
        secret_value = "correct-horse-battery"
        self.write_content(
            "config.txt", "pass" + "word = '%s'" % secret_value)
        self.clean_pair()
        # One config file shared with `check`: check-only keys are
        # accepted, scan_content/fail_on apply to check-scripts.
        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({
            "assets": "art",
            "scripts": "scripts",
            "scan_content": True,
            "fail_on": "warning",
        }), encoding="utf-8")
        code, payload, _ = self.run_scripts(None, "--config", str(cfg))
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD141")
        self.assertNotIn(secret_value, json.dumps(payload))
        # CLI --fail-on replaces the config value.
        code, payload, _ = self.run_scripts(
            None, "--config", str(cfg), "--fail-on", "never")
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD141")

    def test_case_insensitive_keys_and_windows_separators(self):
        self.write_content("data/a.pak")
        self.write_script(
            "app_build_1000.vdf",
            '"appbuild" { "appid" "1000" "desc" "v1" '
            '"contentroot" "..\\\\content" '
            '"depots" { "1001" "depot_build_1001.vdf" } }')
        self.write_script(
            "depot_build_1001.vdf",
            '"depotbuild" { "depotid" "1001" '
            '"filemapping" { "localpath" "data\\\\*.pak" '
            '"depotpath" "data" "recursive" "1" } '
            '"filemapping" { "localpath" "game.exe" '
            '"depotpath" "." } '
            '"filemapping" { "localpath" "data.pak" '
            '"depotpath" "." } }')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["warnings"], 0)

    def test_inline_depot(self):
        self.app_script(depots=(
            '"1001" { "FileMapping" { "LocalPath" "*" '
            '"DepotPath" "." "Recursive" "1" } }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["errors"], 0)

    def test_depot_content_root_relative_to_app_script(self):
        # Depot script lives in scripts/sub; its ContentRoot is still
        # resolved from the app script's folder.
        self.app_script(depots='"1001" "sub/depot_build_1001.vdf"')
        self.write("sub/depot_build_1001.vdf",
                   '"DepotBuild" { "DepotID" "1001" '
                   '"ContentRoot" "../content" '
                   '"FileMapping" { "LocalPath" "*" "DepotPath" "." '
                   '"Recursive" "1" } }',
                   base=self.scripts)
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["errors"], 0)


class TestAppScriptFindings(ScriptTestCase):
    def test_parse_failure_and_wrong_root(self):
        self.write_script("app_build_1000.vdf",
                          '"AppBuild" { "AppID" "1000"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD100")
        self.write_script("app_build_1000.vdf",
                          '"SomethingElse" { "AppID" "1000" }')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD101")

    def test_app_id_problems(self):
        self.depot_script()
        for app_id in (None, '"abc"', '"0"', '"-5"'):
            with self.subTest(app_id=app_id):
                self.app_script(app_id=app_id)
                code, payload, _ = self.run_scripts()
                self.assertEqual(code, 1)
                self.assert_code(payload, "SRD102")

    def test_depots_missing_and_bad_keys(self):
        self.depot_script()
        self.app_script(depots=None)
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD103")
        self.app_script(depots='"abc" "depot_build_1001.vdf"')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD104")
        self.app_script(
            depots='"1001" "depot_build_1001.vdf" '
                   '"1001" "depot_build_1001.vdf"')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD104")

    def test_depot_script_reference_problems(self):
        self.app_script()
        code, payload, _ = self.run_scripts()  # depot file absent
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD105")
        self.write_script("depot_build_1001.vdf", '"DepotBuild" {')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD100")
        self.write_script("depot_build_1001.vdf",
                          '"AppBuild" { "AppID" "1000" }')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD101")
        self.depot_script(depot_id='"1002"')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD106")
        self.depot_script(depot_id=None)
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD107")

    def test_inline_depot_id_mismatch(self):
        self.app_script(depots=(
            '"1001" { "DepotID" "1002" '
            '"FileMapping" { "LocalPath" "*" "DepotPath" "." '
            '"Recursive" "1" } }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD106")

    def test_content_root_problems(self):
        self.depot_script()
        self.app_script(content_root='"../missing"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD108")
        self.app_script(content_root=None)
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD108")
        self.app_script(content_root='"C:\\\\content"')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD109")
        self.assert_code(payload, "SRD108")

    def test_build_output_and_app_warnings(self):
        self.depot_script()
        self.app_script(build_output='"../content/output"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD110")
        self.app_script(build_output='"C:\\\\output"', desc=None,
                        extra='  "Preview" "1"\n  "Local" "1"\n'
                              '  "BogusKey" "1"')
        code, payload, _ = self.run_scripts()
        for expected in ("SRD109", "SRD111", "SRD112", "SRD113",
                         "SRD137"):
            self.assert_code(payload, expected)

    def test_set_live_rules(self):
        self.depot_script()
        self.app_script(set_live='"default"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD114")
        self.app_script(set_live='"beta"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD115")

    def test_filename_id_mismatch(self):
        self.app_script(name="app_build_2000.vdf")
        self.depot_script(name="depot_build_2001.vdf")
        # Point the app script at the renamed depot script.
        self.app_script(name="app_build_2000.vdf",
                        depots='"1001" "depot_build_2001.vdf"')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        mismatches = [f for f in payload["findings"]
                      if f["code"] == "SRD138"]
        self.assertEqual(len(mismatches), 2)


class TestDepotMappingFindings(ScriptTestCase):
    def test_mapping_structure_problems(self):
        self.app_script()
        self.depot_script(mappings=[])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD116")
        self.depot_script(mappings=[
            '"FileMapping" { "DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD117")
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "C:\\\\game.exe" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD118")
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*.xyz" "DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD119")
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" "DepotPath" "." '
            '"Recursive" "yes" }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD120")
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" "DepotPath" "../evil" '
            '"Recursive" "1" }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD122")

    def test_recursive_off_leaves_deeper_files(self):
        self.write_content("data/sub/b.pak")
        self.write_content("data/a.pak")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "data/*.pak" '
            '"DepotPath" "data" "Recursive" "0" }',
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0)
        self.assert_code(payload, "SRD121")
        self.assert_code(payload, "SRD130")

    def test_collision_exclusion_and_empty_depot(self):
        self.write_content("a/readme.txt")
        self.write_content("b/readme.txt")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "a/readme.txt" '
            '"DepotPath" "docs" }',
            '"FileMapping" { "LocalPath" "b/readme.txt" '
            '"DepotPath" "docs" }',
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'],
            exclusions=["*.xyz"])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD123")
        self.assert_code(payload, "SRD124")
        self.depot_script(exclusions=["*"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD125")

    def test_dangerous_files_in_final_set(self):
        self.write_content("steam_appid.txt", b"1000")
        self.write_content("game.pdb")
        self.write_content(".env", b"SECRET=1")
        self.write_content(
            "Game_BurstDebugInformation_DoNotShip/debug.txt")
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        for expected in ("SRD126", "SRD127", "SRD128", "SRD129"):
            self.assert_code(payload, expected)
        # Excluding them clears the errors.
        self.depot_script(exclusions=[
            "steam_appid.txt", "*.pdb", ".env",
            "Game_BurstDebugInformation_DoNotShip/debug.txt"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["errors"], 0)

    def test_unmapped_files_warning(self):
        self.write_content("leftover.txt")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD130")
        message = [f["message"] for f in payload["findings"]
                   if f["code"] == "SRD130"][0]
        self.assertIn("leftover.txt", message)

    def test_mapping_semantics_unit(self):
        files = {
            "game.exe": ("game.exe", 1),
            "data/a.pak": ("data/a.pak", 1),
            "data/sub/b.pak": ("data/sub/b.pak", 1),
            "data/sub/c.txt": ("data/sub/c.txt", 1),
        }
        match = srd._match_mapping
        self.assertEqual(set(match("*", False, files)), {"game.exe"})
        self.assertEqual(len(match("*", True, files)), 4)
        self.assertEqual(match("*.pak", True, files),
                         {"data/a.pak": "data/a.pak",
                          "data/sub/b.pak": "data/sub/b.pak"})
        self.assertEqual(match("data/*.pak", False, files),
                         {"data/a.pak": "a.pak"})
        self.assertEqual(match("data/*", True, files),
                         {"data/a.pak": "a.pak",
                          "data/sub/b.pak": "sub/b.pak",
                          "data/sub/c.txt": "sub/c.txt"})
        self.assertEqual(match("game.exe", False, files),
                         {"game.exe": "game.exe"})
        self.assertEqual(match("data", True, files),
                         {"data/a.pak": "a.pak",
                          "data/sub/b.pak": "sub/b.pak",
                          "data/sub/c.txt": "sub/c.txt"})


class TestInstallScriptAndProperties(ScriptTestCase):
    def install_pair(self, install_value='"installscript.vdf"',
                     mappings=None, exclusions=()):
        self.app_script()
        self.depot_script(
            mappings=mappings, exclusions=exclusions,
            extra='  "InstallScript" %s' % install_value)

    def test_install_script_missing_outside_unmapped_excluded(self):
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD131")
        self.install_pair(install_value='"../outside.vdf"')
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD131")
        self.write_content("installscript.vdf",
                           '"InstallScript" { }')
        self.install_pair(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD131")
        self.install_pair(exclusions=["installscript.vdf"])
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD131")

    def test_install_script_content_rules(self):
        cases = [
            ('"InstallScript" {', "SRD132"),
            ('"WrongRoot" { }', "SRD132"),
            ('"InstallScript" { "Run Process" '
             '{ "Command 1" "/silent" } }', "SRD132"),
            ('"InstallScript" { "Run Process" '
             '{ "Process 1" "setup.exe" } }', "SRD133"),
            ('"InstallScript" { "Run Process" '
             '{ "Process 1" "C:\\tools\\setup.exe" '
             '"Command 1" "/quiet" } }', "SRD134"),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                self.write_content("installscript.vdf", text)
                self.install_pair()
                code, payload, _ = self.run_scripts()
                self.assert_code(payload, expected)

    def test_good_install_script_passes(self):
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "redist\\\\setup.exe" '
            '"Command 1" "/quiet /norestart" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["warnings"], 0)

    def test_file_properties(self):
        self.app_script()
        self.depot_script(extra=(
            '  "FileProperties" { "LocalPath" "data.pak" '
            '"Attributes" "userconfig" }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.depot_script(extra=(
            '  "FileProperties" { "LocalPath" "data.pak" '
            '"Attributes" "readonly" }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD135")
        self.depot_script(extra=(
            '  "FileProperties" { "LocalPath" "missing.cfg" '
            '"Attributes" "versionedconfig" }'))
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD136")


class TestCheckWithScripts(ScriptTestCase):
    def test_check_scripts_combined(self):
        self.clean_pair()
        code, payload = self.check_json("--scripts", str(self.scripts))
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD139")
        self.app_script(set_live='"default"')
        code, payload = self.check_json("--scripts", str(self.scripts))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD114")

    def test_config_scripts_path_and_scan_content(self):
        self.write_content(
            "config.txt", "pass" + "word = 'correct-horse-battery'")
        self.clean_pair()
        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({
            "scripts": "scripts",   # relative to the config folder
            "scan_content": True,
        }), encoding="utf-8")
        code, payload = self.check_json("--config", str(cfg))
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD141")

    def test_check_scripts_bad_path_is_usage_error(self):
        code, _out, _err = self.check("--scripts", str(self.root / "no"))
        self.assertEqual(code, 2)
        empty = self.root / "empty"
        empty.mkdir()
        code, _out, _err = self.check("--scripts", str(empty))
        self.assertEqual(code, 2)


class TestDepotFinalSetChecks(ScriptTestCase):
    def test_scan_content_is_opt_in_and_skips_excluded_files(self):
        secret_value = "correct-horse-battery"
        assignment = "pass" + "word = '%s'" % secret_value
        self.write_content("config.txt", assignment)
        self.clean_pair()
        # Off by default: the mapped secret is not reported.
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD141")
        # On: error, and the value itself never appears.
        code, payload, _ = self.run_scripts(None, "--scan-content")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD141")
        self.assertNotIn(secret_value, json.dumps(payload))
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD141"][0]
        self.assertEqual(finding["path"], "config.txt")
        self.assertEqual(finding["severity"], "error")
        # Excluded from the depot: not scanned, no finding.
        self.depot_script(exclusions=["config.txt"])
        code, payload, _ = self.run_scripts(None, "--scan-content")
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD141")

    def test_scan_content_partial_large_file_and_binary_skipped(self):
        assignment = "\npass" + "word = 'correct-horse-battery'\n"
        self.write_content("huge.txt", b"a" * (5 * srd.MIB)
                           + assignment.encode("utf-8"))
        self.write_content("blob.dat", b"\x00\x01\x02"
                           + assignment.encode("utf-8"))
        self.clean_pair()
        code, payload, _ = self.run_scripts(None, "--scan-content")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD141")
        self.assert_code(payload, "SRD142")
        scanned = [f["path"] for f in payload["findings"]
                   if f["code"] in ("SRD141", "SRD142")]
        self.assertIn("huge.txt", scanned)
        self.assertNotIn("blob.dat", scanned)
        partial = [f for f in payload["findings"]
                   if f["code"] == "SRD142"][0]
        self.assertEqual(partial["severity"], "info")

    def test_no_executable_warning_is_per_depot(self):
        # Depot 1001 ships the exe; depot 1002 is content-only.
        self.app_script(
            depots='"1001" "depot_build_1001.vdf" '
                   '"1002" "depot_build_1002.vdf"')
        self.depot_script()
        self.depot_script(
            depot_id='"1002"', name="depot_build_1002.vdf",
            mappings=['"FileMapping" { "LocalPath" "data.pak" '
                      '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)  # warning only
        warnings = [f for f in payload["findings"]
                    if f["code"] == "SRD143"]
        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0]["severity"], "warning")
        self.assertEqual(warnings[0]["path"], "depot_build_1002.vdf")
        self.assertIn("1002", warnings[0]["message"])
        code, _payload, _ = self.run_scripts(None, "--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_executable_kinds_satisfy_depot_check(self):
        self.write_content("game_linux", make_elf())
        self.write_content("Game.app/Contents/MacOS/Game", make_macho())
        self.write_content("fake.exe", b"not a real PE binary")
        self.app_script()
        for local in ("game.exe", "game_linux",
                      "Game.app/Contents/MacOS/Game"):
            with self.subTest(local=local):
                self.depot_script(mappings=[
                    '"FileMapping" { "LocalPath" "%s" '
                    '"DepotPath" "%s" }'
                    % (local, local.rsplit("/", 1)[0]
                       if "/" in local else "."),
                    '"FileMapping" { "LocalPath" "data.pak" '
                    '"DepotPath" "." }'])
                _code, payload, _ = self.run_scripts()
                self.assert_no_code(payload, "SRD143")
        # A text file renamed .exe is not an executable.
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "fake.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        _code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD143")

    def test_mz_only_exe_is_not_a_depot_executable(self):
        # Regression: an MZ signature with no PE structure behind it
        # used to satisfy the depot executable check silently.
        self.write_content("broken.exe", b"MZ" + b"\x00" * 200)
        self.write_content("broken.dll", b"MZ" + b"\x00" * 200)
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "broken.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "broken.dll" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)  # warnings only
        self.assert_code(payload, "SRD143")
        broken = [f for f in payload["findings"]
                  if f["code"] == "SRD146"]
        self.assertEqual({f["path"] for f in broken},
                         {"broken.exe", "broken.dll"})
        self.assertTrue(all(f["severity"] == "warning"
                            for f in broken))
        # A real PE executable (and DLL) clears both warnings.
        self.write_content("real.dll",
                           make_pe(imports=["KERNEL32.dll"]))
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "real.dll" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD143")
        self.assert_no_code(payload, "SRD146")

    def test_residue_and_debug_symbols_in_final_set(self):
        for rel in ("output.log", "crash.dmp", ".DS_Store",
                    "Thumbs.db", ".git/config",
                    "__pycache__/x.pyc"):
            self.write_content(rel, b"x")
        for rel in ("game.ilk", "game.debug",
                    "Game.dSYM/Contents/Info.plist"):
            self.write_content(rel, b"x")
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)  # warnings only
        self.assertGreaterEqual(self.codes(payload).count("SRD144"), 6)
        self.assertGreaterEqual(self.codes(payload).count("SRD145"), 3)
        # Excluding them clears both warnings.
        self.depot_script(exclusions=[
            "*.log", "*.dmp", ".DS_Store", "Thumbs.db",
            ".git/config", "__pycache__/x.pyc", "*.ilk", "*.debug",
            "Game.dSYM/Contents/Info.plist"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD144")
        self.assert_no_code(payload, "SRD145")

    def test_check_with_scripts_forwards_scan_content(self):
        assignment = "pass" + "word = 'correct-horse-battery'"
        self.write_content("config.txt", assignment)
        self.clean_pair()
        code, payload = self.check_json("--scripts", str(self.scripts))
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD141")
        code, payload = self.check_json(
            "--scripts", str(self.scripts), "--scan-content")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD141")


class TestSarifAndBaseline(DoctorTestCase):
    def sarif(self, *extra):
        code, out, err = self.check("--format", "sarif", *extra)
        return code, json.loads(out), err

    def test_sarif_structure(self):
        self.write("steam_appid.txt", "480")
        code, payload, _ = self.sarif()
        self.assertEqual(code, 1)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "steam-release-doctor")
        self.assertEqual(driver["version"], srd.__version__)
        rules = {r["id"]: r for r in driver["rules"]}
        self.assertIn("SRD001", rules)
        self.assertTrue(rules["SRD001"]["shortDescription"]["text"])
        results = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(results["SRD001"]["level"], "error")
        self.assertEqual(
            results["SRD001"]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"], "steam_appid.txt")
        # Pathless findings (SRD038 info) use "." consistently.
        self.assertEqual(results["SRD038"]["level"], "note")
        self.assertEqual(
            results["SRD038"]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"], ".")
        for result in run["results"]:
            self.assertEqual(
                driver["rules"][result["ruleIndex"]]["id"],
                result["ruleId"])

    def test_write_baseline_then_suppress(self):
        self.write("steam_appid.txt", "480")
        baseline = self.root / "baseline.json"
        code, _out, err = self.check("--write-baseline", str(baseline))
        self.assertEqual(code, 1)  # findings still fail this run
        self.assertIn("wrote baseline", err)
        data = json.loads(baseline.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "steam-release-doctor")
        self.assertEqual(data["version"], srd.__version__)
        self.assertIn({"code": "SRD001", "path": "steam_appid.txt"},
                      data["findings"])

        code, payload = self.check_json("--baseline", str(baseline))
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD001")
        self.assertEqual(payload["summary"]["suppressed"],
                         len(data["findings"]))
        suppressed = [f["code"] for f in payload["suppressed_findings"]]
        self.assertIn("SRD001", suppressed)

        code, out, _ = self.check("--baseline", str(baseline))
        self.assertEqual(code, 0)
        self.assertIn("Suppressed: %d (baseline)"
                      % len(data["findings"]), out)
        self.assertIn("suppressed=%d" % len(data["findings"]), out)

    def test_write_baseline_overwrite_is_announced(self):
        baseline = self.root / "baseline.json"
        baseline.write_text("{}", encoding="utf-8")
        self.write("game.pdb", b"x")
        code, _out, err = self.check("--write-baseline", str(baseline))
        self.assertEqual(code, 0)  # warning only, default fail-on error
        self.assertIn("overwrote existing baseline", err)
        data = json.loads(baseline.read_text(encoding="utf-8"))
        self.assertIn({"code": "SRD009", "path": "game.pdb"},
                      data["findings"])

    def test_suppressed_warning_does_not_fail(self):
        self.write("game.pdb", b"x")
        baseline = self.root / "baseline.json"
        self.check("--write-baseline", str(baseline))
        code, payload = self.check_json("--baseline", str(baseline),
                                        "--fail-on", "warning")
        self.assertEqual(code, 0, payload)
        self.assertGreaterEqual(payload["summary"]["suppressed"], 1)

    def test_baseline_matches_code_and_path(self):
        self.write("steam_appid.txt", "480")
        baseline = self.root / "baseline.json"
        baseline.write_text(json.dumps({
            "tool": "steam-release-doctor", "version": "0.3.0",
            "findings": [{"code": "SRD001", "path": "other.txt"}],
        }), encoding="utf-8")
        code, payload = self.check_json("--baseline", str(baseline))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD001")
        self.assertEqual(payload["summary"]["suppressed"], 0)
        self.assert_code(payload, "SRD140")  # the entry is stale

    def test_stale_baseline_entries_reported_once(self):
        baseline = self.root / "baseline.json"
        baseline.write_text(json.dumps({
            "findings": [{"code": "SRD001", "path": "steam_appid.txt"},
                         {"code": "SRD009", "path": "gone.pdb"}],
        }), encoding="utf-8")
        code, payload = self.check_json("--baseline", str(baseline))
        self.assertEqual(code, 0, payload)
        stale = [f for f in payload["findings"]
                 if f["code"] == "SRD140"]
        self.assertEqual(len(stale), 1)
        self.assertEqual(stale[0]["severity"], "info")
        self.assertIn("2 baseline entries", stale[0]["message"])
        self.assertEqual(payload["summary"]["suppressed"], 0)

    def test_invalid_baseline_is_usage_error(self):
        cases = {
            "missing.json": None,
            "broken.json": "{not json",
            "list.json": "[]",
            "no-findings.json": "{}",
            "findings-not-list.json": '{"findings": {}}',
            "entry-missing-path.json": '{"findings": [{"code": "SRD001"}]}',
            "entry-bad-code.json":
                '{"findings": [{"code": 1, "path": "x"}]}',
            "wrong-tool.json":
                '{"tool": "other", "findings": []}',
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                path = self.root / name
                if text is not None:
                    path.write_text(text, encoding="utf-8")
                code, _out, err = self.check("--baseline", str(path))
                self.assertEqual(code, 2)
                self.assertIn("baseline", err)

    def test_write_baseline_bad_target_is_usage_error(self):
        code, _out, err = self.check("--write-baseline", str(self.root))
        self.assertEqual(code, 2)
        self.assertIn("baseline", err)
        code, _out, _err = self.check(
            "--write-baseline", str(self.root / "nope" / "base.json"))
        self.assertEqual(code, 2)

    def test_sarif_counts_suppressed_without_reporting_them(self):
        self.write("steam_appid.txt", "480")
        baseline = self.root / "baseline.json"
        self.check("--write-baseline", str(baseline))
        code, payload, _ = self.sarif("--baseline", str(baseline))
        self.assertEqual(code, 0)
        run = payload["runs"][0]
        self.assertEqual(run["results"], [])
        self.assertGreater(run["properties"]["suppressed"], 0)
        self.assertEqual(run["properties"]["summary"]["suppressed"],
                         run["properties"]["suppressed"])


class TestScriptsSarifAndBaseline(ScriptTestCase):
    def test_check_scripts_sarif(self):
        self.app_script(set_live='"default"')
        self.depot_script()
        code, out, _ = self.run_cli(
            "check-scripts", str(self.scripts), "--format", "sarif")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        results = {r["ruleId"]: r for r in run["results"]}
        self.assertEqual(results["SRD114"]["level"], "error")
        self.assertEqual(
            results["SRD114"]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"], "app_build_1000.vdf")
        self.assertIn("SRD114",
                      [r["id"] for r in run["tool"]["driver"]["rules"]])

    def test_check_scripts_baseline_round_trip(self):
        self.app_script(set_live='"default"')
        self.depot_script()
        baseline = self.root / "scripts-baseline.json"
        code, out, err = self.run_cli(
            "check-scripts", str(self.scripts),
            "--write-baseline", str(baseline))
        self.assertEqual(code, 1)
        self.assertIn("wrote baseline", err)
        code, payload, _ = self.run_scripts(
            None, "--baseline", str(baseline))
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD114")
        self.assertGreaterEqual(payload["summary"]["suppressed"], 1)
        suppressed = [f["code"] for f in payload["suppressed_findings"]]
        self.assertIn("SRD114", suppressed)

    def test_check_scripts_invalid_baseline_is_usage_error(self):
        self.clean_pair()
        code, _payload, err = self.run_scripts(
            None, "--baseline", str(self.root / "missing.json"))
        self.assertEqual(code, 2)
        self.assertIn("baseline", err)


class TestHtmlAndOutput(DoctorTestCase):
    def test_html_report_summary_and_structure(self):
        code, out, _ = self.check("--format", "html")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))
        self.assertIn("steam-release-doctor " + srd.__version__, out)
        self.assertIn("prefers-color-scheme: dark", out)
        self.assertIn("<style>", out)
        # No external resources.
        self.assertNotIn("http://", out)
        self.assertNotIn("https://", out)
        self.assertNotIn("<link", out)
        self.assertNotIn("<script", out)
        # Summary: files, size, counts, suppressed, verdict.
        self.assertIn("<dt>Files</dt><dd>2</dd>", out)
        self.assertIn("<dt>Total</dt>", out)
        self.assertIn("MiB", out)
        self.assertIn("<dt>Errors</dt><dd>0</dd>", out)
        self.assertIn("<dt>Warnings</dt><dd>0</dd>", out)
        self.assertIn("<dt>Info</dt><dd>1</dd>", out)
        self.assertIn("<dt>Suppressed</dt><dd>0</dd>", out)
        self.assertIn("<dt>Result</dt><dd>PASS</dd>", out)
        # Findings table with severity/code/path/message/hint columns.
        for cls, header in (("col-severity", "Severity"),
                            ("col-code", "Code"),
                            ("col-path", "Path"),
                            ("col-message", "Message"),
                            ("col-hint", "Hint")):
            self.assertIn('<th class="%s">%s</th>' % (cls, header), out)
            self.assertIn('<td class="%s">' % cls, out)
        self.assertIn("SRD038", out)

    def test_html_table_column_width_css(self):
        code, out, _ = self.check("--format", "html")
        self.assertEqual(code, 0)
        # Severity/code/path never wrap letter by letter; they shrink
        # to their content while message/hint take the remaining width.
        self.assertIn(
            ".col-severity, .col-code, .col-path {\n"
            "  white-space: nowrap; width: 1%; }", out)
        self.assertIn(
            ".col-message, .col-hint {\n"
            "  min-width: 16rem; overflow-wrap: anywhere; }", out)
        # A long path scrolls inside the wrapper instead of pushing
        # the table past the viewport.
        self.assertIn(".table-wrap { overflow-x: auto; }", out)
        self.assertIn("min-width: 60rem", out)

    def test_html_escapes_malicious_filename(self):
        self.write("<script>alert(1).pdb", b"x")
        code, out, _ = self.check("--format", "html")
        self.assertEqual(code, 0)  # debug symbols are a warning
        self.assertIn("&lt;script&gt;alert(1).pdb", out)
        self.assertNotIn("<script>alert(1)", out)
        self.assertNotIn("<script", out)

    def test_html_suppressed_findings_in_details(self):
        self.write("steam_appid.txt", "480")
        baseline = self.root / "baseline.json"
        self.check("--write-baseline", str(baseline))
        code, out, _ = self.check("--format", "html",
                                  "--baseline", str(baseline))
        self.assertEqual(code, 0)
        self.assertIn("<details>", out)
        self.assertRegex(out, r"Suppressed findings \(\d+\)")
        self.assertIn("<dt>Suppressed</dt>", out)
        # The suppressed SRD001 appears inside the folded section.
        details = out[out.index("<details>"):]
        self.assertIn("SRD001", details)
        self.assertIn("steam_appid.txt", details)

    def test_output_writes_same_content_as_stdout(self):
        self.write("steam_appid.txt", "480")
        code, out, _ = self.check()
        self.assertEqual(code, 1)
        target = self.root / "report.txt"
        code2, out2, err = self.check("--output", str(target))
        self.assertEqual(code2, 1)  # verdict exit code is kept
        self.assertEqual(out2, "")
        self.assertIn("wrote report", err)
        self.assertEqual(target.read_text(encoding="utf-8"), out)

    def test_output_overwrite_is_noted(self):
        target = self.root / "report.txt"
        target.write_text("old contents", encoding="utf-8")
        code, out, err = self.check("--output", str(target))
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("overwrote existing report", err)
        self.assertIn("Result: PASS",
                      target.read_text(encoding="utf-8"))

    def test_output_all_formats(self):
        for fmt in ("text", "json", "github", "sarif", "html"):
            with self.subTest(format=fmt):
                target = self.root / ("report." + fmt)
                code, out, _ = self.check("--format", fmt,
                                          "--output", str(target))
                self.assertEqual(code, 0)
                self.assertEqual(out, "")
                text = target.read_text(encoding="utf-8")
                self.assertTrue(text.strip())
                if fmt in ("json", "sarif"):
                    json.loads(text)
                if fmt == "html":
                    self.assertTrue(
                        text.startswith("<!DOCTYPE html>"))

    def test_output_bad_targets_are_usage_errors(self):
        targets = [self.root, self.root / "nope" / "report.txt"]
        for target in targets:
            with self.subTest(target=str(target)):
                code, out, err = self.check("--output", str(target))
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("report", err)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no mkfifo")
    def test_output_fifo_is_usage_error_without_blocking(self):
        fifo = self.root / "report.fifo"
        os.mkfifo(fifo)
        code, _out, err = self.check("--output", str(fifo))
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", err)

    def test_output_broken_symlink_is_usage_error(self):
        link = self.root / "report-link.txt"
        missing = self.root / "missing-target.txt"
        try:
            link.symlink_to(missing)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        code, _out, err = self.check("--output", str(link))
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", err)
        self.assertFalse(missing.exists())

    def test_output_same_file_as_write_baseline_is_usage_error(self):
        target = self.root / "same.json"
        code, _out, err = self.check("--output", str(target),
                                     "--write-baseline", str(target))
        self.assertEqual(code, 2)
        self.assertIn("--output", err)
        self.assertFalse(target.exists())


class TestScriptsHtmlAndOutput(ScriptTestCase):
    def test_check_scripts_html(self):
        self.app_script(set_live='"default"')
        self.depot_script()
        code, out, _ = self.run_cli(
            "check-scripts", str(self.scripts), "--format", "html")
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("<!DOCTYPE html>"))
        self.assertIn("Scripts:", out)
        self.assertIn("SRD114", out)
        self.assertIn("<dt>Result</dt><dd>FAIL</dd>", out)
        self.assertNotIn("https://", out)

    def test_check_scripts_output(self):
        self.clean_pair()
        target = self.root / "scripts-report.html"
        code, out, err = self.run_cli(
            "check-scripts", str(self.scripts), "--format", "html",
            "--output", str(target))
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("wrote report", err)
        text = target.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!DOCTYPE html>"))
        self.assertIn("<dt>Result</dt><dd>PASS</dd>", text)

    def test_check_scripts_output_bad_target_is_usage_error(self):
        self.clean_pair()
        code, _out, err = self.run_cli(
            "check-scripts", str(self.scripts),
            "--output", str(self.root / "nope" / "report.txt"))
        self.assertEqual(code, 2)
        self.assertIn("report", err)


class TestContractStability(DoctorTestCase):
    """1.x contract: version, rule codes, completion, JSON, exit codes."""

    def test_version_is_1_1_0_everywhere(self):
        self.assertEqual(srd.__version__, "1.2.1")
        pyproject = (Path(__file__).resolve().parent.parent
                     / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.2.1"', pyproject)
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(io.StringIO()) as out:
                srd.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(),
                         "steam-release-doctor 1.2.1")

    def test_rule_codes_complete_and_described(self):
        expected = ({"SRD%03d" % n for n in range(1, 54)}
                    | {"SRD%03d" % n for n in range(100, 147)})
        self.assertEqual(set(srd.RULE_DESCRIPTIONS), expected)
        self.assertEqual(len(srd.RULE_DESCRIPTIONS), 100)
        for code, text in srd.RULE_DESCRIPTIONS.items():
            self.assertTrue(text.strip(), code)
        source = (Path(__file__).resolve().parent.parent
                  / "steam_release_doctor.py").read_text(encoding="utf-8")
        emitted = set(re.findall(r"SRD\d{3}", source))
        self.assertEqual(emitted, expected)

    def test_completion_options_match_parser(self):
        parser = srd.build_parser()
        subparsers = None
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                subparsers = action.choices
        self.assertEqual(set(subparsers), set(srd.COMPLETION_COMMANDS))
        for name, sub in subparsers.items():
            parser_opts = {s for act in sub._actions
                           for s in act.option_strings if s != "-h"}
            self.assertEqual(parser_opts,
                             set(srd.COMPLETION_OPTIONS[name]), name)

    def test_json_schema_keys_consistent(self):
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assertEqual(
            set(payload),
            {"tool", "version", "build_dir", "summary", "findings",
             "suppressed_findings"})
        self.assertEqual(
            set(payload["summary"]),
            {"files", "total_bytes", "errors", "warnings", "infos",
             "suppressed"})
        for finding in payload["findings"]:
            self.assertEqual(
                set(finding),
                {"code", "severity", "path", "message", "hint"})

    def test_exit_code_contract_samples(self):
        self.assertEqual(self.check()[0], 0)
        self.write("steam_appid.txt", "480")
        self.assertEqual(self.check()[0], 1)
        self.assertEqual(
            self.check("--fail-on", "never")[0], 0)
        self.assertEqual(
            self.run_cli("check", str(self.root / "nope"))[0], 2)
        self.assertEqual(
            self.run_cli("check-scripts", str(self.root / "nope"))[0], 2)
        self.assertEqual(self.run_cli()[0], 2)
        for argv in (["check", str(self.build), "--format", "xml"],
                     ["completion", "powershell"],
                     ["no-such-command"]):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stderr(io.StringIO()):
                    srd.main(argv)
            self.assertEqual(ctx.exception.code, 2, argv)

    def test_help_for_every_command(self):
        for argv in (["--help"], ["check", "--help"],
                     ["check-scripts", "--help"],
                     ["init-config", "--help"],
                     ["completion", "--help"]):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stdout(io.StringIO()) as out:
                    srd.main(argv)
            self.assertEqual(ctx.exception.code, 0, argv)
            self.assertIn("usage:", out.getvalue(), argv)


if __name__ == "__main__":
    unittest.main()
