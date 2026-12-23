"""Tests for steam_release_doctor.  All fixtures are built as bytes in
temporary directories; nothing touches the network or real game files."""

import argparse
import io
import json
import os
import re
import stat
import struct
import sys
import tempfile
import time
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import steam_release_doctor as srd


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------

def make_pe(machine=0x8664, imports=(), delay_imports=(),
            characteristics=0):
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
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size,
                       characteristics)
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


def make_macho32(cpu_type=7):
    # MH_MAGIC (32-bit), little-endian fields.
    return struct.pack("<IIII", 0xFEEDFACE, cpu_type, 3, 2) + b"\x00" * 16


def make_fat_macho(cpu_types):
    # FAT_MAGIC header (big-endian fields) + one fat_arch per slice.
    out = struct.pack(">II", 0xCAFEBABE, len(cpu_types))
    for cpu_type in cpu_types:
        out += struct.pack(">IIIII", cpu_type, 3, 0, 0, 0)
    return out + b"\x00" * 16


def _png_chunk(chunk_type, payload):
    chunk = struct.pack(">I", len(payload)) + chunk_type + payload
    chunk += struct.pack(">I", zlib.crc32(chunk_type + payload) & 0xFFFFFFFF)
    return chunk


def make_png(width, height, color_type=2, trns=False):
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    out = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", ihdr)
    if trns:
        out += _png_chunk(b"tRNS", b"\x00\x00")
    out += _png_chunk(b"IDAT", zlib.compress(b"\x00" * 8))
    out += _png_chunk(b"IEND", b"")
    return out


def make_ico(entries):
    """entries: [(width, height, payload), ...]; a 512px PNG entry
    is recorded as 256 in the directory, as real tools write it."""
    header = struct.pack("<HHH", 0, 1, len(entries))
    offset = 6 + 16 * len(entries)
    directory = b""
    payloads = b""
    for width, height, payload in entries:
        directory += struct.pack(
            "<BBBBHHII",
            0 if width >= 256 else width,
            0 if height >= 256 else height,
            0, 0, 1, 32, len(payload), offset)
        payloads += payload
        offset += len(payload)
    return header + directory + payloads


def make_ico_dib(width, height):
    # BITMAPINFOHEADER: height covers XOR image + AND mask.
    return struct.pack("<IiiHH", 40, width, height * 2, 1, 32) \
        + b"\x00" * 24 + b"\x00" * 16


def make_icns(elements):
    """elements: [(type_bytes, payload), ...]"""
    body = b""
    for elem_type, payload in elements:
        body += elem_type + struct.pack(">I", len(payload) + 8) \
            + payload
    return b"icns" + struct.pack(">I", len(body) + 8) + body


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


def _riff_chunk(fourcc, payload):
    out = fourcc + struct.pack("<I", len(payload)) + payload
    if len(payload) & 1:
        out += b"\x00"  # RIFF chunks are word-aligned
    return out


def make_webp_anim(width, height, delays_ms=(1000,), animated=True,
                   include_anim=True):
    """Build a minimal animated WEBP (VP8X + ANIM + ANMF frames)."""
    flags = 0x02 if animated else 0x00
    vp8x = bytes([flags, 0, 0, 0]) \
        + (width - 1).to_bytes(3, "little") \
        + (height - 1).to_bytes(3, "little")
    body = b"WEBP" + _riff_chunk(b"VP8X", vp8x)
    if include_anim:
        body += _riff_chunk(b"ANIM", b"\x00" * 6)
    for delay in delays_ms:
        header = (0).to_bytes(3, "little") * 2 \
            + (width - 1).to_bytes(3, "little") \
            + (height - 1).to_bytes(3, "little") \
            + delay.to_bytes(3, "little") + b"\x00"
        body += _riff_chunk(b"ANMF", header + b"\x00" * 4)
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_gif(width, height, delays_cs=(100,)):
    """Build a minimal GIF89a with one frame per delay (centiseconds)."""
    out = b"GIF89a" + struct.pack("<HHBBB", width, height, 0, 0, 0)
    for delay in delays_cs:
        out += b"\x21\xf9\x04\x00" + struct.pack("<H", delay) \
            + b"\x00\x00"
        out += b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height, 0)
        out += b"\x02\x01\x00\x00"  # LZW code size, one sub-block, end
    return out + b"\x3b"


def _box(box_type, payload):
    return struct.pack(">I4s", 8 + len(payload), box_type) + payload


def make_mp4(width=1920, height=1080, fps=30, duration=10,
             video_codec=b"avc1", audio_codec=b"mp4a",
             sample_rate=48000, pad_bytes=0, data_handler=False,
             audio_object_type=None, audio=True, extra_tracks=(),
             free_bytes=0, qt_version2=False):
    """Build a minimal MP4 with mvhd/tkhd/mdhd/hdlr/stsd/stts boxes."""
    mvhd = _box(b"mvhd", b"\x00\x00\x00\x00"
                + struct.pack(">IIII", 0, 0, 1000, duration * 1000)
                + b"\x00" * 80)

    def track(handler, codec, samples, rate=None,
              track_width=None, track_height=None,
              object_type=None, version2=False):
        tkhd_payload = bytearray(92)
        struct.pack_into(
            ">II", tkhd_payload, 84,
            (width if track_width is None else track_width) << 16,
            (height if track_height is None else track_height) << 16)
        tkhd = _box(b"tkhd", bytes(tkhd_payload))
        mdhd = _box(b"mdhd", b"\x00\x00\x00\x00"
                    + struct.pack(">IIII", 0, 0, 1000,
                                  duration * 1000)
                    + b"\x00" * 4)
        hdlr = _box(b"hdlr", b"\x00\x00\x00\x00" + b"\x00" * 4
                    + handler + b"\x00" * 12)
        entry = bytearray(96 if version2 else 36)
        if rate is not None:
            if version2:
                # QuickTime version-2 sound description: placeholder
                # 1.0 at offset 32, real float64 rate at offset 40.
                struct.pack_into(">H", entry, 16, 2)
                struct.pack_into(">I", entry, 32, 1 << 16)
                struct.pack_into(">I", entry, 36, 72)
                struct.pack_into(">d", entry, 40, float(rate))
            else:
                struct.pack_into(">I", entry, 32, rate << 16)
            if object_type is not None:
                # esds box: ES_Descriptor wrapping a
                # DecoderConfigDescriptor whose first byte is the
                # objectTypeIndication (0x40 AAC, 0x6B MP3).
                dec_config = bytes([object_type, 0x15]) \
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

    tracks = [track(b"vide", video_codec, fps * duration)]
    if audio:
        tracks.append(track(
            b"soun", audio_codec, duration * 50, rate=sample_rate,
            object_type=audio_object_type, version2=qt_version2))
    for extra in extra_tracks:
        handler = extra.get("handler", b"vide")
        samples = extra.get(
            "samples",
            extra.get("fps", fps) * duration
            if handler == b"vide" else duration * 50)
        tracks.append(track(
            handler, extra.get("codec", b"avc1"), samples,
            rate=extra.get("sample_rate"),
            track_width=extra.get("width"),
            track_height=extra.get("height"),
            object_type=extra.get("audio_object_type"),
            version2=extra.get("qt_version2", False)))
    moov = _box(b"moov", mvhd + b"".join(tracks))
    ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 512)
                + b"isomiso2")
    free = _box(b"free", b"\x00" * free_bytes) if free_bytes else b""
    mdat = _box(b"mdat", b"\x00" * pad_bytes)
    return ftyp + moov + free + mdat


def make_fragmented_mp4(width=1920, height=1080, fps=24,
                        with_fragments=True):
    """Build an empty-moov fragmented MP4 (OBS style).

    The moov declares zero duration and no samples; the real
    timing lives in two moof fragments with explicit trun sample
    durations. Video timescale is fps*1000, so each frame lasts
    1000 ticks; audio is AAC at 48 kHz, 1024 ticks per frame.
    """
    mvhd = _box(b"mvhd", b"\x00\x00\x00\x00"
                + struct.pack(">IIII", 0, 0, 1000, 0)
                + b"\x00" * 80)

    def track(track_id, handler, codec, timescale, rate=None):
        tkhd_payload = bytearray(92)
        struct.pack_into(">I", tkhd_payload, 12, track_id)
        struct.pack_into(">II", tkhd_payload, 84,
                         width << 16, height << 16)
        tkhd = _box(b"tkhd", bytes(tkhd_payload))
        mdhd = _box(b"mdhd", b"\x00\x00\x00\x00"
                    + struct.pack(">IIII", 0, 0, timescale, 0)
                    + b"\x00" * 4)
        hdlr = _box(b"hdlr", b"\x00\x00\x00\x00" + b"\x00" * 4
                    + handler + b"\x00" * 12)
        entry = bytearray(36)
        if rate is not None:
            struct.pack_into(">I", entry, 32, rate << 16)
        struct.pack_into(">I4s", entry, 0, len(entry), codec)
        stsd = _box(b"stsd", b"\x00\x00\x00\x00"
                    + struct.pack(">I", 1) + bytes(entry))
        stts = _box(b"stts", b"\x00\x00\x00\x00"
                    + struct.pack(">I", 0))
        mdia = _box(b"mdia", mdhd + hdlr
                    + _box(b"minf", _box(b"stbl", stsd + stts)))
        return _box(b"trak", tkhd + mdia)

    def trex(track_id, default_duration):
        return _box(b"trex", b"\x00\x00\x00\x00" + struct.pack(
            ">IIIII", track_id, 1, default_duration, 0, 0))

    moov = _box(b"moov", mvhd
                + track(1, b"vide", b"avc1", fps * 1000)
                + track(2, b"soun", b"mp4a", 48000, rate=48000)
                + _box(b"mvex", trex(1, 1000) + trex(2, 1024)))
    ftyp = _box(b"ftyp", b"isom" + struct.pack(">I", 512)
                + b"isomiso6")

    def traf(track_id, base_time, sample_count, sample_duration):
        tfhd = _box(b"tfhd", b"\x00\x02\x00\x00"
                    + struct.pack(">I", track_id))
        tfdt = _box(b"tfdt", b"\x01\x00\x00\x00"
                    + struct.pack(">Q", base_time))
        samples = b"".join(
            struct.pack(">II", sample_duration, 100)
            for _ in range(sample_count))
        trun = _box(b"trun", b"\x00\x00\x03\x01"
                    + struct.pack(">Ii", sample_count, 0) + samples)
        return _box(b"traf", tfhd + tfdt + trun)

    fragments = b""
    if with_fragments:
        for index in range(2):
            mfhd = _box(b"mfhd", b"\x00\x00\x00\x00"
                        + struct.pack(">I", index + 1))
            fragments += _box(
                b"moof", mfhd
                + traf(1, index * fps * 1000, fps, 1000)
                + traf(2, index * 47 * 1024, 47, 1024))
            fragments += _box(b"mdat", b"\x00" * 4096)
    return ftyp + moov + fragments


def _asf_object(guid, payload):
    return guid + struct.pack("<Q", 24 + len(payload)) + payload


def make_wmv(width=1280, height=720, fps=30, duration=1,
             video_codec=b"WMV2", audio_tag=0x0161,
             sample_rate=48000, packet_size=32768,
             frame_times_ms=None, audio=True, extra_streams=()):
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

    def video_type(stream_width, stream_height, codec):
        bitmap = struct.pack("<IiiHH", 40, stream_width,
                             stream_height, 1, 24) \
            + codec + b"\x00" * 20
        return struct.pack("<IIBH", stream_width, stream_height, 2,
                           len(bitmap)) + bitmap

    def audio_type(tag, rate):
        return struct.pack("<HHIIHHH", tag, 2, rate,
                           16000, 682, 16, 0)

    objects = [file_props,
               stream_props(srd.ASF_VIDEO_MEDIA_GUID, 1,
                            video_type(width, height, video_codec))]
    if audio:
        objects.append(stream_props(
            srd.ASF_AUDIO_MEDIA_GUID, 2,
            audio_type(audio_tag, sample_rate)))
    for extra in extra_streams:
        if extra.get("kind") == "audio":
            objects.append(stream_props(
                srd.ASF_AUDIO_MEDIA_GUID, extra.get("stream", 3),
                audio_type(extra.get("audio_tag", 0x0161),
                           extra.get("sample_rate", 48000))))
        else:
            objects.append(stream_props(
                srd.ASF_VIDEO_MEDIA_GUID, extra.get("stream", 3),
                video_type(extra.get("width", width),
                           extra.get("height", height),
                           extra.get("video_codec", video_codec))))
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


def _ebml_size(length):
    for size_len in range(1, 9):
        if length < (1 << (7 * size_len)) - 1:
            return (length | (1 << (7 * size_len))).to_bytes(
                size_len, "big")
    raise ValueError("EBML element too large for fixture")


def _ebml(element_id, payload, unknown_size=False):
    size = b"\xff" if unknown_size else _ebml_size(len(payload))
    return element_id + size + payload


def _ebml_uint(element_id, value):
    length = max(1, (value.bit_length() + 7) // 8)
    return _ebml(element_id, value.to_bytes(length, "big"))


def make_webm(width=1170, height=658, duration=10,
              timestamp_scale=1000000, doc_type=b"webm",
              include_duration=True, segment_unknown=True,
              cluster_before_metadata=False):
    """Build a minimal WEBM: EBML header + Segment(Info, Tracks).

    With cluster_before_metadata, an unknown-size Cluster precedes
    Info/Tracks in the byte stream and only the SeekHead points at
    them, as in files whose metadata sits behind the media data.
    """
    header = _ebml(b"\x1a\x45\xdf\xa3",
                   _ebml(b"\x42\x82", doc_type)
                   + _ebml_uint(b"\x42\x87", 4)
                   + _ebml_uint(b"\x42\x85", 2))
    info_payload = _ebml_uint(b"\x2a\xd7\xb1", timestamp_scale)
    if include_duration:
        raw_duration = duration * 1_000_000_000 / timestamp_scale
        info_payload += _ebml(b"\x44\x89",
                              struct.pack(">d", raw_duration))
    info = _ebml(b"\x15\x49\xa9\x66", info_payload)
    video = _ebml(b"\xe0", _ebml_uint(b"\xb0", width)
                  + _ebml_uint(b"\xba", height))
    track = _ebml(b"\xae", _ebml_uint(b"\xd7", 1)
                  + _ebml_uint(b"\x83", 1)
                  + _ebml(b"\x86", b"V_VP9") + video)
    tracks = _ebml(b"\x16\x54\xae\x6b", track)
    if cluster_before_metadata:
        cluster = _ebml(b"\x1f\x43\xb6\x75", b"\x00" * 16,
                        unknown_size=True)
        # Seek positions are relative to the Segment body; the
        # SeekHead length depends on the positions themselves, so
        # iterate until the encoded lengths settle.
        seek_head = b""
        for _ in range(4):
            info_pos = len(seek_head) + len(cluster)
            tracks_pos = info_pos + len(info)
            seek_head = _ebml(
                b"\x11\x4d\x9b\x74",
                _ebml(b"\x4d\xbb",
                      _ebml(b"\x53\xab", b"\x15\x49\xa9\x66")
                      + _ebml_uint(b"\x53\xac", info_pos))
                + _ebml(b"\x4d\xbb",
                        _ebml(b"\x53\xab", b"\x16\x54\xae\x6b")
                        + _ebml_uint(b"\x53\xac", tracks_pos)))
        segment_body = seek_head + cluster + info + tracks
    else:
        segment_body = info + tracks
    segment = _ebml(b"\x18\x53\x80\x67", segment_body,
                    unknown_size=segment_unknown)
    return header + segment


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

    def test_bundled_dll_arch_mismatch_is_error(self):
        self.write("game.exe", make_pe(imports=["fmod.dll"],
                                       delay_imports=["nvapi64.dll"]))
        self.write("fmod.dll", make_pe(machine=0x014C))
        self.write("nvapi64.dll", make_pe(machine=0x014C))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD005"), 2)
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD007")

    def test_windows_system_dlls_not_missing(self):
        self.write("game.exe", make_pe(imports=[
            "wintrust.dll", "shcore.dll", "propsys.dll", "userenv.dll",
            "netapi32.dll", "mswsock.dll", "sechost.dll", "win32u.dll",
            "gdi32full.dll", "bcryptprimitives.dll", "dbghelp.dll",
            "avrt.dll", "mmdevapi.dll", "dxva2.dll", "evr.dll",
            "wlanapi.dll", "wtsapi32.dll", "mscoree.dll", "dxcore.dll",
            "d3d8.dll", "ddraw.dll", "dinput.dll", "imagehlp.dll",
            "cryptbase.dll", "msasn1.dll", "sspicli.dll",
            "vulkan-1.dll", "kernel.appcore.dll", "xaudio2_8.dll",
            "xaudio2_9.dll"],
            delay_imports=["wintrust.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD007")

    def test_redistributable_dlls_are_not_system(self):
        # June 2010 DirectX DLLs aggregate into one SRD086 info;
        # d3dcompiler_47 is not in that package and stays a
        # missing-DLL error.
        self.write("game.exe", make_pe(imports=[
            "xaudio2_7.dll", "xinput1_3.dll", "d3dcompiler_47.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD006"), 1)
        self.assertEqual(self.codes(payload).count("SRD086"), 1)
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD006"][0]
        self.assertIn("d3dcompiler_47.dll", finding["message"])

    def test_corrupt_import_structure_warns(self):
        # Import directory RVA pointing outside every section.
        blob = bytearray(make_pe(imports=["fmod.dll"]))
        struct.pack_into("<I", blob, 64 + 4 + 20 + 112 + 8, 0x7FFF0000)
        self.write("game.exe", bytes(blob))
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")
        self.assert_no_code(payload, "SRD002")
        self.assert_no_code(payload, "SRD006")
        # Optional header too small to hold the data directories.
        blob = bytearray(make_pe(imports=["fmod.dll"]))
        struct.pack_into("<H", blob, 64 + 4 + 16, 2)
        self.write("game.exe", bytes(blob))
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")

    def test_import_name_rva_zero_warns_not_mz(self):
        blob = bytearray(make_pe(imports=["fmod.dll"]))
        # First descriptor name RVA (section raw 512, +12) := 0.
        struct.pack_into("<I", blob, 512 + 12, 0)
        self.write("game.exe", bytes(blob))
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")
        self.assert_no_code(payload, "SRD006")

    def test_truncated_import_table_warns(self):
        self.write("game.exe", make_pe(imports=["fmod.dll"])[:600])
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")

    def test_unterminated_import_name_warns(self):
        blob = bytearray(make_pe(imports=["fmod.dll"]))
        # Overwrite the name and everything after it with non-NUL
        # bytes so the string is never terminated.
        blob[512 + 512:] = b"A" * (len(blob) - 1024)
        self.write("game.exe", bytes(blob))
        code, payload = self.check_json()
        self.assert_code(payload, "SRD008")
        self.assert_no_code(payload, "SRD006")

    def test_corrupt_bundled_dll_does_not_satisfy(self):
        self.write("game.exe", make_pe(imports=["fmod.dll"]))
        self.write("fmod.dll", b"this is not a PE file at all")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD006")
        self.assert_code(payload, "SRD008")

    def test_corrupt_steam_api_does_not_satisfy(self):
        self.write("steam_api64.dll", b"garbage, not a PE")
        code, payload = self.check_json("--require-steam-api")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD004")

    def test_helper_beside_executable_no_loader_warning(self):
        self.write("game.exe", make_pe(imports=["KERNEL32.dll"]))
        self.write("plugins/plugin.dll", make_pe(imports=["helper.dll"]))
        self.write("helper.dll", make_pe())
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD041")

    def test_duplicate_import_reported_once(self):
        self.write("game.exe", make_pe(
            imports=["fmod.dll", "fmod.dll", "FMOD.dll"]))
        code, payload = self.check_json()
        self.assertEqual(self.codes(payload).count("SRD006"), 1)

    def test_path_import_matches_shipped_path(self):
        self.write("game.exe", make_pe(imports=["libs\\fmod.dll"]))
        self.write("libs/fmod.dll", make_pe())
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD041")

    def test_dll_flag_exe_is_not_executable(self):
        # setUp's game.exe is replaced by a DLL-flagged binary.
        self.write("game.exe", make_pe(characteristics=0x2000))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD002")
        self.assert_code(payload, "SRD008")

    def test_machine_zero_exe_is_not_executable(self):
        self.write("game.exe", make_pe(machine=0))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD002")
        self.assert_code(payload, "SRD008")

    def test_debug_crt_dll_shipped_warns(self):
        for name in ("msvcp140d.dll", "vcruntime140_1d.dll",
                     "ucrtbased.dll"):
            self.write(name, make_pe())
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning only
        self.assertEqual(self.codes(payload).count("SRD061"), 3)
        code, _ = self.check_json("--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_release_crt_dlls_do_not_warn(self):
        self.write("game.exe", make_pe(imports=[
            "MSVCP140.dll", "VCRUNTIME140.dll", "ucrtbase.dll"]))
        for name in ("msvcp140.dll", "vcruntime140.dll",
                     "ucrtbase.dll"):
            self.write(name, make_pe())
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD061")
        self.assert_no_code(payload, "SRD006")

    def test_debug_crt_import_not_shipped_warns(self):
        self.write("game.exe", make_pe(
            imports=["MSVCP140D.dll", "VCRUNTIME140D.dll"],
            delay_imports=["ucrtbased.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning, not missing-DLL error
        self.assertEqual(self.codes(payload).count("SRD061"), 3)
        self.assert_no_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD007")

    def test_debug_crt_import_and_shipped_reported_once(self):
        self.write("game.exe", make_pe(imports=["MSVCP140D.dll"]))
        self.write("msvcp140d.dll", make_pe())
        code, payload = self.check_json()
        self.assertEqual(self.codes(payload).count("SRD061"), 1)
        self.assert_no_code(payload, "SRD086")

    def test_vcpp_redistributable_aggregated_as_info(self):
        self.write("game.exe", make_pe(imports=[
            "MSVCP140.dll", "VCRUNTIME140_1.dll", "concrt140.dll"]))
        self.write("plugin.dll", make_pe(imports=["msvcp140.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)  # info only
        self.assert_no_code(payload, "SRD006")
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "info")
        self.assertIn("Visual C++ 2015-2022 Redistributable (x64)",
                      findings[0]["message"])
        self.assertIn("msvcp140.dll", findings[0]["message"])
        self.assertIn("vcruntime140_1.dll", findings[0]["message"])
        code, _ = self.check_json("--fail-on", "warning")
        self.assertEqual(code, 0)

    def test_vcpp_generations_and_architectures_separate(self):
        self.write("game.exe", make_pe(imports=["msvcp120.dll"]))
        self.write("helper.dll", make_pe(
            machine=0x014C, imports=["msvcp140.dll", "mfc140u.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        messages = [f["message"] for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(messages), 2)
        self.assertTrue(any("Visual C++ 2013" in m and "(x64)" in m
                            for m in messages))
        self.assertTrue(any("Visual C++ 2015-2022" in m
                            and "(x86)" in m for m in messages))

    def test_bundled_vcpp_copy_is_quiet(self):
        self.write("game.exe", make_pe(imports=[
            "MSVCP140.dll", "VCRUNTIME140.dll", "ucrtbase.dll"]))
        for name in ("msvcp140.dll", "vcruntime140.dll",
                     "ucrtbase.dll"):
            self.write(name, make_pe())
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD086")

    def test_mismatched_bundled_vcpp_stays_error(self):
        self.write("game.exe", make_pe(imports=["msvcp140.dll"]))
        self.write("msvcp140.dll", make_pe(machine=0x014C))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD005")
        self.assert_no_code(payload, "SRD086")

    def test_corrupt_bundled_vcpp_stays_error(self):
        self.write("game.exe", make_pe(imports=["msvcp140.dll"]))
        self.write("msvcp140.dll", b"not a PE file")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD006")
        self.assert_no_code(payload, "SRD086")

    def test_delay_loaded_redistributable_is_info(self):
        self.write("game.exe", make_pe(
            imports=["KERNEL32.dll"], delay_imports=["msvcp140.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD007")
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn("delay-loaded", findings[0]["message"])

    def test_directx_redistributable_aggregated(self):
        self.write("game.exe", make_pe(imports=[
            "d3dx11_43.dll", "xaudio2_7.dll", "xinput1_3.dll",
            "d3d11.dll", "xaudio2_9.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD006")
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn("DirectX End-User Runtimes (June 2010) (x64)",
                      findings[0]["message"])

    def test_dotnet_framework_from_mscoree_and_config(self):
        self.write("game.exe", make_pe(imports=["mscoree.dll"]))
        self.write("game.exe.config",
                   '<configuration><startup>'
                   '<supportedRuntime version="v4.0" '
                   'sku=".NETFramework,Version=v4.7.2"/>'
                   '</startup></configuration>')
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD006")
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn(".NET Framework 4.7.2 (x64)",
                      findings[0]["message"])

    def test_dotnet_framework_version_unknown_without_config(self):
        self.write("game.exe", make_pe(imports=["mscoree.dll"]))
        code, payload = self.check_json()
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn(".NET Framework version unknown",
                      findings[0]["message"])

    def test_modern_dotnet_runtimeconfig_framework(self):
        self.write("game.runtimeconfig.json", json.dumps({
            "runtimeOptions": {"framework": {
                "name": "Microsoft.NETCore.App",
                "version": "8.0.0"}}}))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn(".NET 8.0 runtime (Microsoft.NETCore.App) (x64)",
                      findings[0]["message"])
        self.assertEqual(findings[0]["path"],
                         "game.runtimeconfig.json")

    def test_modern_dotnet_self_contained_is_quiet(self):
        self.write("game.runtimeconfig.json", json.dumps({
            "runtimeOptions": {"includedFrameworks": [{
                "name": "Microsoft.NETCore.App",
                "version": "8.0.0"}]}}))
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD086")
        self.write("game.runtimeconfig.json", json.dumps({
            "runtimeOptions": {"framework": {
                "name": "Microsoft.NETCore.App",
                "version": "8.0.0"}}}))
        self.write("coreclr.dll", make_pe())
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD086")

    def test_hostfxr_import_merges_with_runtimeconfig(self):
        self.write("game.exe", make_pe(imports=["hostfxr.dll"]))
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD006")
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn("version unknown", findings[0]["message"])
        self.write("game.runtimeconfig.json", json.dumps({
            "runtimeOptions": {"framework": {
                "name": "Microsoft.WindowsDesktop.App",
                "version": "6.0.0"}}}))
        code, payload = self.check_json()
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn(".NET 6.0 runtime", findings[0]["message"])
        self.assertIn("hostfxr.dll", findings[0]["message"])

    def test_shipped_installer_annotates_redistributable(self):
        self.write("game.exe", make_pe(imports=["msvcp140.dll"]))
        self.write("redist/vc_redist.x64.exe", make_pe())
        code, payload = self.check_json()
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertIn("installer shipped (redist/vc_redist.x64.exe)",
                      findings[0]["message"])
        # An x86 installer does not cover the x64 need.
        (self.build / "redist" / "vc_redist.x64.exe").unlink()
        self.write("redist/vc_redist.x86.exe", make_pe())
        code, payload = self.check_json()
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD086"]
        self.assertEqual(len(findings), 1)
        self.assertNotIn("installer shipped", findings[0]["message"])

    def test_malformed_runtimeconfig_does_not_crash(self):
        self.write("game.runtimeconfig.json", "{not json")
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD086")

    def test_unity_data_pair_ok(self):
        self.write("UnityPlayer.dll", make_pe())
        self.write("game_Data/level0", b"x")
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD062")

    def test_unity_data_folder_without_matching_exe_warns(self):
        self.write("Other_Data/level0", b"x")
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning only
        self.assertEqual(self.codes(payload).count("SRD062"), 1)
        finding = [f for f in payload["findings"]
                   if f["code"] == "SRD062"][0]
        self.assertEqual(finding["path"], "Other_Data")

    def test_unity_runtime_without_data_folder_warns(self):
        self.write("UnityPlayer.dll", make_pe())
        self.write("GameAssembly.dll", make_pe())
        code, payload = self.check_json()
        self.assertEqual(code, 0)  # warning only
        self.assertEqual(self.codes(payload).count("SRD062"), 1)

    def test_non_unity_exe_without_data_folder_is_quiet(self):
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD062")

    def test_macho32_executable_is_error(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_macho32())
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD063")
        self.assert_no_code(payload, "SRD002")

    def test_macho32_dylib_is_error(self):
        self.write("libfoo.dylib", make_macho32())
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD063")

    def test_fat_macho_with_64bit_slice_is_quiet(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_fat_macho([7, 0x01000007]))
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD063")
        self.assert_no_code(payload, "SRD002")

    def test_fat_macho_32bit_only_is_error(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_fat_macho([7, 12]))
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD063")

    def test_app_bundle_macho32_is_error(self):
        (self.build / "game.exe").unlink()
        exe = self.write("Game.app/Contents/MacOS/Game",
                         make_macho32())
        exe.chmod(0o755)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD063")

    def test_single_huge_executable_warns(self):
        exe = self.build / "game.exe"
        with open(exe, "r+b") as fh:
            fh.truncate(srd.SINGLE_EXECUTABLE_WARN_BYTES)
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)  # warning only
        findings = [f for f in payload["findings"]
                    if f["code"] == "SRD087"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "warning")
        self.assertEqual(findings[0]["path"], "game.exe")
        # Just under the review threshold: no SRD087.
        with open(exe, "r+b") as fh:
            fh.truncate(srd.SINGLE_EXECUTABLE_WARN_BYTES - 1)
        _code, payload = self.check_json()
        self.assert_no_code(payload, "SRD087")

    def test_huge_data_file_and_dll_are_not_single_executable(self):
        for rel, data in (("assets.pak", b"x"),
                          ("engine.dll", make_pe())):
            path = self.write(rel, data)
            with open(path, "r+b") as fh:
                fh.truncate(srd.SINGLE_EXECUTABLE_WARN_BYTES)
        _code, payload = self.check_json()
        self.assert_no_code(payload, "SRD087")

    def test_huge_elf_executable_warns(self):
        (self.build / "game.exe").unlink()
        exe = self.write("game", make_elf())
        exe.chmod(0o755)
        with open(exe, "r+b") as fh:
            fh.truncate(srd.SINGLE_EXECUTABLE_WARN_BYTES)
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)  # warning only
        self.assertEqual(self.codes(payload).count("SRD087"), 1)

    def test_external_installer_traces_warn(self):
        for rel in ("setup.exe", "GameDownloader.exe",
                    "Game_Installer.msi", "unins000.exe",
                    "bootstrap.bat"):
            self.write(rel, make_pe() if rel.endswith(".exe")
                       else b"x")
        code, payload = self.check_json()
        self.assertEqual(code, 0, payload)  # warnings only
        flagged = {f["path"] for f in payload["findings"]
                   if f["code"] == "SRD088"}
        self.assertEqual(flagged, {
            "setup.exe", "GameDownloader.exe",
            "Game_Installer.msi", "unins000.exe", "bootstrap.bat"})
        self.assertTrue(all(
            f["severity"] == "warning" for f in payload["findings"]
            if f["code"] == "SRD088"))

    def test_known_redistributable_installers_are_quiet(self):
        for rel in ("redist/vc_redist.x64.exe", "redist/DXSETUP.exe",
                    "redist/dotnet-runtime-8.0.0-win-x64.exe",
                    "launcher.exe", "setupapi.dll"):
            self.write(rel, make_pe())
        _code, payload = self.check_json()
        self.assert_no_code(payload, "SRD088")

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

    def test_quoted_and_prefixed_secret_keys_found(self):
        value = "correct-horse-battery"
        cases = [
            '{"api_key": "%s"}' % value,
            "'password': %s" % value,
            '"client_secret" = "%s"' % value,
            "DB_PASSWORD=%s" % value,
            "client_secret=%s" % value,
            "aws_secret_access_key=%s" % value,
            "my_secret=%s" % value,
            "secret_key=%s" % value,
            "private_token=%s" % value,
            "clientSecret=%s" % value,
        ]
        for i, text in enumerate(cases):
            self.write("case%02d.txt" % i, text)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD013"), len(cases))
        self.assertNotIn(value, json.dumps(payload))

    def test_descriptor_secret_keys_ok(self):
        value = "correct-horse-battery"
        self.write("a.txt", "access_token_count=%s" % value)
        self.write("b.txt", "api_key_label=%s" % value)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD013")

    def test_utf16_secret_content_found(self):
        assignment = "pass" + "word = 'correct-horse-battery'\n"
        self.write("le_bom.ini",
                   b"\xff\xfe" + assignment.encode("utf-16-le"))
        self.write("be_bom.ini",
                   b"\xfe\xff" + assignment.encode("utf-16-be"))
        self.write("le.ini", assignment.encode("utf-16-le"))
        self.write("be.ini", assignment.encode("utf-16-be"))
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD013"), 4)

    def test_new_secret_token_formats_found(self):
        cases = [
            "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
            "AIza" + "A" * 35,
            "sk_live_" + "A" * 24,
            "sk-proj-" + "A" * 32,
            "Authorization: Bearer AbCdEfGhIjKlMnOpQrStUvWx",
            "https://user:correct-horse@example.invalid/path",
            "ASIA" + "Z" * 16,
        ]
        for i, text in enumerate(cases):
            self.write("token%02d.txt" % i, text)
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD013"), len(cases))

    def test_placeholder_and_nonliteral_assignments_ok(self):
        cases = [
            "api_key = TODO_replace_me",
            "api_key = test-value-1234",
            "api_key = dummy-value-1234",
            "api_key = get_api_key()",
            "api_key = config_value",
            "password = settings.password",
            "token = authToken",
            "Authorization: Bearer your-token-here-1234",
            "https://user:your-password@example.invalid/path",
        ]
        for i, text in enumerate(cases):
            self.write("ok%02d.txt" % i, text)
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD013")

    def test_large_binary_partial_scan_info(self):
        assignment = "\npass" + "word = 'correct-horse-battery'\n"
        self.write("huge.dat", b"\x00" + b"a" * (5 * srd.MIB)
                   + assignment.encode("utf-8"))
        code, payload = self.check_json()
        self.assert_no_code(payload, "SRD013")
        self.assert_code(payload, "SRD042")

    def test_secret_prefilter_keyword_mapping(self):
        # Every pattern kind must be reachable through its prefilter
        # keywords, in every ASCII case variant the regex accepts.
        samples = {
            "private key block":
                "-----BEGIN RSA PRIVATE " + "KEY-----",
            "AWS access key id": "ASIA" + "Z" * 16,
            "GitHub token": "ghp_" + "A" * 20,
            "Slack token": "xoxb-" + "1" * 10,
            "JWT": "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
            "Google API key": "AIza" + "A" * 35,
            "Stripe live key": "sk_live_" + "A" * 24,
            "OpenAI API key": "sk-proj-" + "A" * 32,
            "Bearer token": "Authorization: Bearer " + "A" * 24,
            "URL basic-auth password":
                "https://user:correct-horse@example.invalid/path",
        }
        for kind, sample in samples.items():
            kinds, _assignment = srd._secret_candidates(
                sample.encode("ascii"))
            self.assertIn(kind, kinds, sample)
        # The other GitHub prefixes are covered too.
        for prefix in ("gho_", "ghu_", "ghs_", "ghr_", "github_pat_"):
            kinds, _assignment = srd._secret_candidates(
                (prefix + "A" * 20).encode("ascii"))
            self.assertIn("GitHub token", kinds, prefix)
        # Ordinary words containing "gh" must not select the GitHub
        # regex: that false candidate used to decode and scan
        # nearly every text file on a large build.
        kinds, _assignment = srd._secret_candidates(
            b"through the night the light was bright enough")
        self.assertNotIn("GitHub token", kinds)
        # The restricted Stripe prefix shares the same keyword.
        kinds, _assignment = srd._secret_candidates(
            ("rk_live_" + "A" * 24).encode("ascii"))
        self.assertIn("Stripe live key", kinds)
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
            # Keys keep exact case so case-only duplicates survive.
            self.assertEqual(files["sub/C.txt"], ("sub/C.txt", 3))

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

    def test_flagged_dir_contents_still_counted_and_scanned(self):
        # Residue / .dSYM / DoNotShip folders are flagged once, but
        # their contents still count toward totals and pass through
        # the size, duplicate and secret checks.
        blob = b"\x07" * (3 * srd.MIB)
        self.write(".git/big.bin", blob)
        self.write("__pycache__/copy.bin", blob)
        self.write("Game.dSYM/Contents/big.bin", blob)
        assignment = "pass" + "word = 'correct-horse-battery'"
        self.write("__pycache__/settings.ini", assignment)
        code, payload = self.check_json(
            "--max-file-mb", "1", "--max-total-mb", "2",
            "--duplicates")
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD011"), 2)
        self.assertEqual(self.codes(payload).count("SRD009"), 1)
        self.assertGreaterEqual(self.codes(payload).count("SRD014"), 3)
        self.assert_code(payload, "SRD015")
        self.assert_code(payload, "SRD016")
        self.assert_code(payload, "SRD013")
        self.assertGreaterEqual(payload["summary"]["total_bytes"],
                                9 * srd.MIB)

    def test_flagged_dir_binary_is_not_the_executable(self):
        (self.build / "game.exe").unlink()
        self.write(".git/game.exe", make_pe())
        code, payload = self.check_json("--expect-exe", "game.exe")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD002")
        self.assert_code(payload, "SRD003")

    def test_source_archive_and_editor_residue_warns(self):
        for rel in ("main.cs", "engine.cpp", "game.h", "tool.py",
                    "game.sln", "game.csproj", "art.psd", "scene.blend",
                    "level.unity", "asset.uasset", "backup.zip",
                    "data.7z", "data.rar", "disc.iso", "notes.orig",
                    "patch.rej", ".main.swp", "save.old", "dl.part",
                    ".vs/state.bin", ".idea/state.bin",
                    ".vscode/state.bin", "node_modules/pkg/index.js",
                    "Library/state.bin", "Temp/state.bin",
                    "Logs/state.bin", "obj/state.bin",
                    "DerivedData/state.bin", ".gradle/state.bin"):
            self.write(rel, b"x")
        code, payload = self.check_json()
        self.assertEqual(payload["summary"]["errors"], 0)
        self.assertGreaterEqual(self.codes(payload).count("SRD011"), 27)

    def test_debug_symbol_variants(self):
        for rel in ("a.dSYM", "a.sym", "a.map", "a.dwp",
                    "a.pdb.gz", "a.ilk.txt", "x.debug.so"):
            self.write(rel, b"x")
        code, payload = self.check_json()
        self.assertEqual(self.codes(payload).count("SRD009"), 7)

    def test_donotship_variants(self):
        for rel in ("Game_BurstDebugInformation_DoNotShipIt/x.txt",
                    "BurstDebugInformation_DoNotShip/x.txt",
                    "Game_DoNotShip/x.txt",
                    "Game_BackUpThisFolder_ButDontShipItWithYourGame1"
                    "/x.txt",
                    "Other_DoNotShip"):
            self.write(rel, b"x")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD010"), 5)
        # The "ship" fast gate and the segment cache must not
        # change verdicts for ordinary or near-miss names.
        for name in ("data", "textures", "level1", "game.exe",
                     "readme.txt", "shipping", "shipyard",
                     "Game_DoNotShipAssets", "dontshipper"):
            self.assertFalse(srd._is_donotship_name(name), name)
        for name in ("Game_DoNotShip", "Game_DontShipIt2",
                     "BurstDebugInformation_DoNotShip",
                     "Game_BackUpThisFolder_ButDontShipItWithYourGame"):
            self.assertTrue(srd._is_donotship_name(name), name)

    def test_empty_dir_judged_by_physical_children(self):
        # A parent holding only a flagged or ignored child is not
        # empty, and neither is one holding only an ignored file.
        self.write("parent/.git/config", "[core]")
        self.write("ignored_dir/skip.log", "x")
        self.write("ignored_file/skip.log", "x")
        (self.build / "hollow").mkdir()
        code, payload = self.check_json("--ignore", "*.log")
        empty = [f["path"] for f in payload["findings"]
                 if f["code"] == "SRD019"]
        self.assertEqual(empty, ["hollow"])

    def test_duplicates_by_total_waste(self):
        blob = b"\x07" * (900 * 1024)
        for i in range(20):
            self.write("copy%02d.pak" % i, blob)
        code, payload = self.check_json("--duplicates")
        self.assert_code(payload, "SRD016")

    def test_duplicate_pair_just_under_1mib(self):
        blob = b"\x07" * (srd.MIB - 1)
        self.write("a.pak", blob)
        self.write("b.pak", blob)
        code, payload = self.check_json("--duplicates")
        self.assert_code(payload, "SRD016")

    def test_hardlinks_are_not_duplicates(self):
        blob = b"\x07" * srd.MIB
        first = self.write("a.pak", blob)
        try:
            os.link(first, self.build / "b.pak")
        except (OSError, NotImplementedError):
            self.skipTest("hardlinks not supported here")
        code, payload = self.check_json("--duplicates")
        self.assert_no_code(payload, "SRD016")

    def test_zero_byte_shared_library_is_error(self):
        self.write("libgame.so", b"")
        self.write("libgame.dylib", b"")
        self.write("libgame.so.1", b"")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD018"), 3)
        self.assert_no_code(payload, "SRD017")

    @unittest.skipIf(os.name == "nt", "case-insensitive filesystem")
    def test_case_collision(self):
        self.write("Data.pak", b"1")
        self.write("data.PAK", b"2")
        code, payload = self.check_json()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD020")

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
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

    @unittest.skipIf(os.name == "nt", "case-insensitive filesystem")
    def test_ignored_files_do_not_collide(self):
        # Regression: ignoring both spellings (or one of them)
        # still raised SRD020, so the finding could not be
        # resolved with --ignore at all.
        self.write("A.txt", b"1")
        self.write("a.txt", b"2")
        for patterns in (("A.txt", "a.txt"), ("A.txt",), ("*.txt",)):
            args = []
            for pattern in patterns:
                args += ["--ignore", pattern]
            code, payload = self.check_json(*args)
            self.assertEqual(code, 0, patterns)
            self.assert_no_code(payload, "SRD020")

    def test_ignore_matching_is_case_insensitive(self):
        # fnmatch applies os.path.normcase, so the same pattern
        # used to match on Windows but not on Linux.  Matching is
        # case-folded everywhere now, including non-ASCII names.
        self.write("steam_appid.txt", "480")
        self.write("notes.log", "x")
        self.write("café.log", "x")
        code, payload = self.check_json(
            "--ignore", "STEAM_APPID.TXT",
            "--ignore", "*.LOG",
            "--ignore", "CAFÉ.LOG")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD001")
        self.assert_no_code(payload, "SRD011")
        self.assertEqual(payload["summary"]["files"], 2)

    def test_ignore_pattern_spellings_are_normalized(self):
        # Each of these spellings used to match nothing, silently.
        self.write("cache/blob.bin", b"x")
        self.write("steam_appid.txt", "480")
        self.write("traces/debug.log", "x")
        self.write("data/one.pak", b"x")
        code, payload = self.check_json(
            "--ignore", "cache/",
            "--ignore", "./steam_appid.txt",
            "--ignore", "/traces//debug.log",
            "--ignore", " data//one.pak ")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD001")
        self.assert_no_code(payload, "SRD011")
        self.assertEqual(payload["summary"]["files"], 2)

    def test_invalid_ignore_patterns_are_usage_errors(self):
        for pattern in ("", "   ", ".", "./", "/", "[",
                        "[]", "[z-a].txt", "a[!]", "!keep.log",
                        "../outside.txt", "data/../x.txt"):
            code, _, err = self.check("--ignore", pattern)
            self.assertEqual(code, 2, pattern)
            self.assertIn("ignore pattern", err)
            self.assertNotIn("Traceback", err)
        # Valid character classes still work, including a literal
        # ']' member and negated classes.
        self.write("a.log", "x")
        self.write("].log", "x")
        code, payload = self.check_json(
            "--ignore", "[a].log", "--ignore", "[]].log")
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD011")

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
        # Corrupt artwork does not satisfy the required slot.
        self.assert_code(payload, "SRD025")
        self.assertEqual(code, 1)

    def test_corrupt_screenshots_do_not_count(self):
        self.write_full_set()
        for i in range(5):
            self.write_asset("screenshot_%d.png" % i, b"broken bytes")
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD028")
        self.assertEqual(code, 1)

    def test_truncated_png_does_not_pass(self):
        self.write_full_set()
        # IHDR only: no IDAT, no IEND.
        self.write_asset("header_capsule.png", make_png(920, 430)[:33])
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_code(payload, "SRD025")
        self.assertEqual(code, 1)

    def test_keyword_substring_false_positives(self):
        self.write_full_set()
        for name in ("domain.png", "superhero.png", "smalltown.png",
                     "headerless.png", "verticality.png",
                     "logotype.png"):
            self.write_asset(name, make_png(100, 100))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assert_no_code(payload, "SRD026")
        self.assertEqual(
            self.codes(payload).count("SRD031"), 6, payload)

    def test_folder_named_assets_recognised(self):
        self.write_asset("header/image.png", make_png(920, 430))
        self.write_asset("small/image.png", make_png(462, 174))
        self.write_asset("main/image.jpg", make_jpeg(1232, 706))
        self.write_asset("vertical/image.png", make_png(748, 896))
        self.write_asset("library_capsule/image.png",
                         make_png(600, 900))
        self.write_asset("library_header/image.png",
                         make_png(920, 430))
        self.write_asset("hero/image.png", make_png(3840, 1240))
        self.write_asset("logo/image.png",
                         make_png(1280, 400, color_type=6))
        for i in range(5):
            self.write_asset("screenshots/%d.png" % i,
                             make_png(1920, 1080) + bytes([i]))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assertEqual(code, 0)

    def test_optional_assets_checked_only_when_present(self):
        self.write_full_set()
        # Absent optional artwork is not an error.
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD025")
        # Correct optional artwork passes too.
        self.write_asset("page_background.png", make_png(1438, 810))
        self.write_asset("bundle_header.png", make_png(707, 232))
        self.write_asset("app_icon.jpg", make_jpeg(184, 184))
        self.write_asset("event_cover.png", make_png(800, 450))
        self.write_asset("event_header.png", make_png(1920, 622))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assertEqual(code, 0)

    def write_release_set(self):
        self.write_full_set()
        self.write_asset("shortcut_icon.png", make_png(256, 256))
        self.write_asset("app_icon.jpg", make_jpeg(184, 184))
        self.write_asset("event_cover.png", make_png(800, 450))

    def test_assets_profile_release_missing_required(self):
        self.write_full_set()
        # Default profile: the three slots stay present-only.
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        code, payload = self.check_assets(
            "--assets-profile", "default")
        self.assertEqual(code, 0, payload)
        # Release profile: each missing slot is an SRD025 error.
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(code, 1)
        missing = [f for f in payload["findings"]
                   if f["code"] == "SRD025"]
        self.assertEqual(len(missing), 3, payload)
        messages = " ".join(f["message"] for f in missing)
        for slot in ("shortcut icon", "app icon", "event cover"):
            self.assertIn(slot, messages)
        self.assertTrue(all(f["severity"] == "error"
                            for f in missing))

    def test_assets_profile_release_complete_set_passes(self):
        self.write_release_set()
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assertEqual(code, 0)
        # Page background / bundle header / event header / Mac
        # icon stay optional even in the release profile.
        self.assert_no_code(payload, "SRD025")

    def test_assets_profile_release_empty_folder(self):
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(code, 1)
        # 7 capsules/hero + logo + shortcut/app/event cover.
        self.assertEqual(self.codes(payload).count("SRD025"), 11)
        self.assert_code(payload, "SRD028")

    def test_assets_profile_release_corrupt_app_icon_missing(self):
        self.write_release_set()
        self.write_asset("app_icon.jpg", b"not an image at all")
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD032")
        missing = [f for f in payload["findings"]
                   if f["code"] == "SRD025"]
        self.assertEqual(len(missing), 1, payload)
        self.assertIn("app icon", missing[0]["message"])

    def test_assets_profile_release_bad_shortcut_icon_missing(self):
        # A corrupt or wrong-format shortcut icon must not satisfy
        # the release profile's required slot with only a warning:
        # it is missing required artwork (SRD025) as well.
        self.write_release_set()
        cases = [
            ("shortcut_icon.png", b"not an image at all"),
            ("shortcut_icon.png", make_png(256, 256)[:33]),
            ("shortcut_icon.ico", b"not an icon at all"),
            ("shortcut_icon.gif", make_gif(256, 256)),
            ("shortcut_icon.jpg", make_jpeg(256, 256)),
            # JPEG bytes under a .png name.
            ("shortcut_icon.png", make_jpeg(256, 256)),
            # ICO whose only entry disagrees with its record, so
            # no readable entry remains.
            ("shortcut_icon.ico", make_ico([
                (256, 256, make_png(128, 128))])),
        ]
        for name, data in cases:
            with self.subTest(name=name, data=data[:8]):
                for old in self.assets.glob("shortcut_icon.*"):
                    old.unlink()
                self.write_asset(name, data)
                code, payload = self.check_assets(
                    "--assets-profile", "release")
                self.assertEqual(code, 1, payload)
                self.assert_code(payload, "SRD032")
                missing = [f for f in payload["findings"]
                           if f["code"] == "SRD025"]
                self.assertEqual(len(missing), 1, payload)
                self.assertIn("shortcut icon",
                              missing[0]["message"])
        # The default profile stays present-only: the same corrupt
        # icon is a warning there, never a missing-artwork error.
        for old in self.assets.glob("shortcut_icon.*"):
            old.unlink()
        self.write_asset("shortcut_icon.png", b"not an image")
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD032")
        self.assert_no_code(payload, "SRD025")
        # A readable icon of the wrong size is present but wrong
        # (SRD026), not missing, as with the other slots.
        self.write_asset("shortcut_icon.png", make_png(128, 128))
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD026")
        self.assert_no_code(payload, "SRD025")
        # A valid ICO satisfies the slot, and a corrupt extra file
        # alongside it does not make the slot missing again.
        (self.assets / "shortcut_icon.png").unlink()
        self.write_asset("game.ico", make_ico([
            (256, 256, make_png(256, 256))]))
        self.write_asset("shortcut_icon.png", b"not an image")
        code, payload = self.check_assets(
            "--assets-profile", "release")
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD032")
        self.assert_no_code(payload, "SRD025")

    def test_assets_profile_from_config_and_cli_override(self):
        self.write_full_set()
        config = self.write("doctor.json", json.dumps({
            "assets": str(self.assets),
            "assets_profile": "release",
        }), base=self.root)
        code, payload = self.check_json("--config", str(config))
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD025"), 3)
        # CLI wins over the config file.
        code, payload = self.check_json(
            "--config", str(config),
            "--assets-profile", "default")
        self.assertEqual(code, 0, payload)

    def test_assets_profile_invalid_config_value(self):
        config = self.write("doctor.json", json.dumps({
            "assets_profile": "strict",
        }), base=self.root)
        code, _, err = self.check("--config", str(config))
        self.assertEqual(code, 2)
        self.assertIn("assets_profile", err)

    def test_assets_profile_release_requires_assets(self):
        code, _, err = self.check("--assets-profile", "release")
        self.assertEqual(code, 2)
        self.assertIn("--assets", err)
        # The default profile without --assets is fine.
        code, payload = self.check_json(
            "--assets-profile", "default")
        self.assertEqual(code, 0, payload)

    def test_assets_profile_release_html_labels(self):
        self.write_full_set()
        code, out, _ = self.check(
            "--format", "html", "--assets", str(self.assets),
            "--assets-profile", "release")
        self.assertEqual(code, 1)
        for label in ("Shortcut icon", "App icon", "Event cover"):
            self.assertIn("<h3>%s</h3>" % label, out)
            self.assertNotIn("%s (optional)" % label, out)
        self.assertIn("Required: 184x184, JPG", out)
        # Still-optional slots keep their label and no card.
        self.assertNotIn("<h3>Page background", out)
        code, out, _ = self.check(
            "--format", "html", "--assets", str(self.assets))
        self.assertEqual(code, 0)
        self.assertNotIn("<h3>Shortcut icon", out)

    def test_assets_profile_completion(self):
        for shell in ("bash", "zsh", "fish"):
            code, out, _ = self.run_cli("completion", shell)
            self.assertEqual(code, 0)
            self.assertTrue("--assets-profile" in out
                            or "-l assets-profile" in out, out)
            self.assertIn("default release", out)

    def test_optional_asset_wrong_size_and_app_icon_format(self):
        self.write_full_set()
        self.write_asset("page_background.png", make_png(1438, 809))
        self.write_asset("bundle_header.png", make_png(706, 232))
        # Right size but PNG: the app icon must be JPG.
        self.write_asset("app_icon.png", make_png(184, 184))
        self.write_asset("event_cover.png", make_png(801, 450))
        self.write_asset("event_header.png", make_png(1920, 621))
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        # Four wrong sizes; the app icon size is right.
        self.assertEqual(self.codes(payload).count("SRD026"), 4,
                         payload)
        warnings = [f for f in payload["findings"]
                    if f["code"] == "SRD032"]
        self.assertEqual(len(warnings), 1, payload)
        self.assertIn("app icon", warnings[0]["message"])

    def test_shortcut_icon_png_sizes(self):
        self.write_full_set()
        # Absent icons are not reported (present-only checks).
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        for size in (256, 512):
            self.write_asset("shortcut_icon.png",
                             make_png(size, size))
            code, payload = self.check_assets()
            self.assertEqual(payload["summary"]["errors"], 0,
                             payload)
            self.assert_no_code(payload, "SRD032")
        self.write_asset("shortcut_icon.png", make_png(128, 128))
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD026"), 1,
                         payload)
        # Right size, wrong format: shortcut icons are ICO/PNG.
        (self.assets / "shortcut_icon.png").unlink()
        self.write_asset("shortcut_icon.jpg",
                         make_jpeg(256, 256))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD026")
        warnings = [f for f in payload["findings"]
                    if f["code"] == "SRD032"]
        self.assertEqual(len(warnings), 1, payload)
        self.assertIn("shortcut icon", warnings[0]["message"])

    def test_shortcut_icon_ico_entries(self):
        self.write_full_set()
        # A generic .ico name still names the slot; smaller
        # entries may sit alongside the 256 entry.
        self.write_asset("game.ico", make_ico([
            (32, 32, make_ico_dib(32, 32)),
            (256, 256, make_png(256, 256)),
        ]))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assert_no_code(payload, "SRD032")
        # A 512 PNG entry (directory records 256) also passes.
        self.write_asset("game.ico", make_ico([
            (512, 512, make_png(512, 512)),
        ]))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        # Only small entries: size error, no format warning.
        self.write_asset("game.ico", make_ico([
            (128, 128, make_png(128, 128)),
        ]))
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD026"), 1,
                         payload)
        self.assert_no_code(payload, "SRD032")
        # Not an ICO container at all.
        self.write_asset("game.ico", make_png(256, 256))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_no_code(payload, "SRD026")
        # Entry record disagrees with the embedded PNG.
        self.write_asset("game.ico", make_ico([
            (256, 256, make_png(128, 128)),
        ]))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_code(payload, "SRD026")

    def test_mac_icon_icns_entries(self):
        self.write_full_set()
        self.write_asset("game.icns", make_icns([
            (b"ic07", make_png(128, 128)),
            (b"ic08", make_png(256, 256)),
            (b"TOC ", b"\x00" * 8),
        ]))
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        self.assert_no_code(payload, "SRD032")
        # ic14 stores 512px (@2x of the 256 slot) and passes.
        self.write_asset("mac_icon.icns", make_icns([
            (b"ic14", make_png(512, 512)),
        ]))
        (self.assets / "game.icns").unlink()
        code, payload = self.check_assets()
        self.assertEqual(payload["summary"]["errors"], 0, payload)
        # Only a 128 entry: size error.
        self.write_asset("mac_icon.icns", make_icns([
            (b"ic07", make_png(128, 128)),
        ]))
        code, payload = self.check_assets()
        self.assertEqual(code, 1)
        self.assertEqual(self.codes(payload).count("SRD026"), 1,
                         payload)
        # Element type disagrees with the embedded PNG.
        self.write_asset("mac_icon.icns", make_icns([
            (b"ic08", make_png(128, 128)),
        ]))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_code(payload, "SRD026")
        # Truncated container.
        self.write_asset("mac_icon.icns",
                         make_icns([(b"ic08",
                                     make_png(256, 256))])[:20])
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_no_code(payload, "SRD026")
        # A PNG named as the Mac icon is the wrong format.
        (self.assets / "mac_icon.icns").unlink()
        self.write_asset("mac_icon.png", make_png(256, 256))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD032")
        self.assert_no_code(payload, "SRD026")

    def test_icon_classification_and_preview(self):
        self.assertEqual(srd.classify_asset("shortcut_icon.png"),
                         "shortcut_icon")
        self.assertEqual(srd.classify_asset("mac_icon.icns"),
                         "mac_icon")
        self.assertEqual(srd.classify_asset("app_icon.jpg"),
                         "app_icon")
        self.write_full_set()
        self.write_asset("game.ico", make_ico([
            (256, 256, make_png(256, 256))]))
        self.write_asset("game.icns", make_icns([
            (b"ic09", make_png(512, 512))]))
        code, out, _ = self.check(
            "--assets", str(self.assets), "--format", "html")
        self.assertEqual(code, 0)
        self.assertIn("Shortcut icon (optional)", out)
        self.assertIn("Mac icon (optional)", out)
        self.assertIn("256x256 or 512x512 ICO/PNG", out)
        self.assertIn("256x256 or 512x512 ICNS", out)

    def test_achievement_icon_pairs_and_count(self):
        self.write_full_set()
        # Absent achievement icons are not reported.
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        for code_name in ("SRD072", "SRD073", "SRD074", "SRD075"):
            self.assert_no_code(payload, code_name)
        # A complete 256x256 pair in achievements/ passes; the
        # count summary is the only achievement finding.
        self.write_asset("achievements/FIRST_WIN_ACHIEVED.png",
                         make_png(256, 256))
        self.write_asset("achievements/FIRST_WIN_UNACHIEVED.png",
                         make_png(256, 256) + b"\x00")
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["warnings"], 0, payload)
        self.assertEqual(self.codes(payload).count("SRD073"), 1)
        # Achieved only (suffix naming outside the folder): info,
        # because Steam can grey it out automatically.
        self.write_asset("SECOND_WIN_ACHIEVED.jpg",
                         make_jpeg(256, 256))
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        pair = [f for f in payload["findings"]
                if f["code"] == "SRD072"]
        self.assertEqual(len(pair), 1, payload)
        self.assertEqual(pair[0]["severity"], "info")

    def test_achievement_icon_pair_problems(self):
        self.write_full_set()
        # Unachieved without achieved, a duplicated state, and an
        # unnamed icon in the folder all warn as SRD072.
        self.write_asset("achievements/LONELY_UNACHIEVED.png",
                         make_png(256, 256))
        self.write_asset("achievements/TWICE_ACHIEVED.png",
                         make_png(256, 256) + b"\x01")
        self.write_asset("achievements/TWICE_ACHIEVED.jpg",
                         make_jpeg(256, 256))
        self.write_asset("achievements/TWICE_UNACHIEVED.png",
                         make_png(256, 256) + b"\x02")
        self.write_asset("achievements/mystery.png",
                         make_png(256, 256) + b"\x03")
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        pair = [f for f in payload["findings"]
                if f["code"] == "SRD072"
                and f["severity"] == "warning"]
        self.assertEqual(len(pair), 3, payload)

    def test_achievement_icon_duplicates(self):
        self.write_full_set()
        same = make_png(256, 256)
        self.write_asset("achievements/ONE_ACHIEVED.png", same)
        self.write_asset("achievements/ONE_UNACHIEVED.png",
                         make_png(256, 256) + b"\x01")
        # Byte-identical achieved icon for another achievement.
        self.write_asset("achievements/TWO_ACHIEVED.png", same)
        self.write_asset("achievements/TWO_UNACHIEVED.png",
                         make_png(256, 256) + b"\x02")
        # Achieved identical to its own unachieved icon.
        self.write_asset("achievements/THREE_ACHIEVED.png",
                         make_png(256, 256) + b"\x03")
        self.write_asset("achievements/THREE_UNACHIEVED.png",
                         make_png(256, 256) + b"\x03")
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD074"), 2,
                         payload)

    def test_achievement_icon_spec(self):
        self.write_full_set()
        self.write_asset("achievements/SMALL_ACHIEVED.png",
                         make_png(32, 32))
        self.write_asset("achievements/SMALL_UNACHIEVED.png",
                         make_png(128, 128))
        self.write_asset("achievements/WIDE_ACHIEVED.png",
                         make_png(256, 128))
        self.write_asset("achievements/WIDE_UNACHIEVED.png",
                         make_png(512, 512))
        self.write_asset("achievements/WEBP_ACHIEVED.webp",
                         make_webp_vp8x(256, 256))
        self.write_asset("achievements/WEBP_UNACHIEVED.png",
                         b"not an image")
        code, payload = self.check_assets()
        spec = [f for f in payload["findings"]
                if f["code"] == "SRD075"]
        # 32px and non-square warn; 128px and 512px are info;
        # WebP warns. The corrupt PNG is SRD032 instead.
        self.assertEqual(
            sorted(f["severity"] for f in spec),
            ["info", "info", "warning", "warning", "warning"],
            payload)
        self.assertEqual(self.codes(payload).count("SRD032"), 1,
                         payload)

    def test_achievement_icon_count_limits(self):
        self.write_full_set()
        for i in range(101):
            self.write_asset(
                "achievements/ACH_%03d_ACHIEVED.png" % i,
                make_png(256, 256) + bytes([i % 251, i // 251]))
            self.write_asset(
                "achievements/ACH_%03d_UNACHIEVED.png" % i,
                make_png(256, 256) + bytes([i % 251, i // 251, 9]))
        code, payload = self.check_assets()
        count = [f for f in payload["findings"]
                 if f["code"] == "SRD073"]
        self.assertEqual(len(count), 1, payload)
        self.assertEqual(count[0]["severity"], "warning")
        self.assertIn("101", count[0]["message"])
        # The 5,000 hard limit, exercised on synthetic records.
        report = srd.Report("assets")
        records = [{"api": "ACH_%d" % i, "state": "achieved",
                    "rel": "achievements/%d.png" % i,
                    "digest": None} for i in range(5001)]
        srd._finish_achievement_icons(report, records)
        hard = [f for f in report.findings if f.code == "SRD073"]
        self.assertEqual(len(hard), 1)
        self.assertEqual(hard[0].severity, "error")

    def test_artwork_format_and_extension_mismatch(self):
        self.write_full_set()
        # WebP capsule: right size, wrong format.
        self.write_asset("header_capsule.webp",
                         make_webp_vp8x(920, 430))
        (self.assets / "header_capsule.png").unlink()
        # PNG contents under a .jpg name.
        self.write_asset("main_capsule.jpg", make_png(1232, 706))
        code, payload = self.check_assets()
        warnings = [f for f in payload["findings"]
                    if f["code"] == "SRD032"]
        self.assertEqual(len(warnings), 2, payload)
        self.assertEqual(payload["summary"]["errors"], 0, payload)

    def test_unsupported_extension_info(self):
        self.write_full_set()
        (self.assets / "header_capsule.png").unlink()
        self.write_asset("header_capsule.tiff", b"II*\x00" + b"\x00" * 32)
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD031")
        self.assert_code(payload, "SRD025")
        self.assertEqual(code, 1)

    @unittest.skipUnless(hasattr(os, "symlink"), "symlink")
    def test_symlink_asset_info(self):
        self.write_full_set()
        target = self.write("real_header.png", make_png(920, 430),
                            base=self.root)
        (self.assets / "header_capsule.png").unlink()
        try:
            os.symlink(target, self.assets / "header_capsule.png")
        except OSError:
            self.skipTest("symlink not permitted")
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD031")
        self.assert_code(payload, "SRD025")
        self.assertEqual(code, 1)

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

    def test_fragmented_mp4_trailer_is_checked(self):
        self.write_full_set()
        # Empty-moov fragmented MP4 at 24 fps and a tiny bitrate:
        # timing comes from the moof fragments, so both warnings
        # must fire instead of a silent clean pass.
        self.write_asset("trailer.mp4", make_fragmented_mp4())
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD046")
        self.assert_code(payload, "SRD049")
        self.assert_code(payload, "SRD050")
        # Fragmented with no readable fragments at all: fps and
        # bitrate are unverifiable and must say so.
        self.write_asset("trailer.mp4",
                         make_fragmented_mp4(with_fragments=False))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD049")
        self.assert_code(payload, "SRD050")

    def test_trailer_documents_are_not_trailers(self):
        self.write_full_set()
        self.write_asset("trailer_notes.txt", b"notes")
        self.write_asset("trailer_script.docx", b"PK\x03\x04")
        self.write_asset("notatrailer.txt", b"notes")
        self.write_asset("notatrailer.avi", b"RIFF" + b"\x00" * 100)
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD045")
        # None of them counts as the required trailer either.
        self.assert_code(payload, "SRD044")

    def test_trailer_second_tracks_are_checked(self):
        self.write_full_set()
        self.write_asset("trailer.mp4", make_mp4(
            pad_bytes=7 * srd.MIB,
            extra_tracks=(
                {"handler": b"vide", "codec": b"hvc1",
                 "width": 2560, "height": 1080, "fps": 24},
                {"handler": b"soun", "codec": b"ac-3",
                 "sample_rate": 32000},
            )))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD047")  # second video oversized
        self.assert_code(payload, "SRD049")  # second video 24 fps
        # Second video codec plus second audio codec.
        self.assertEqual(self.codes(payload).count("SRD051"), 2)
        self.assert_code(payload, "SRD052")  # second audio 32 kHz
        # WMV streams get the same all-tracks treatment.
        self.write_asset("trailer.mp4", make_mp4(
            pad_bytes=7 * srd.MIB))
        self.write_asset("trailer.wmv", make_wmv(extra_streams=(
            {"kind": "video", "stream": 3, "width": 2560,
             "height": 1080, "video_codec": b"H264"},
            {"kind": "audio", "stream": 4, "audio_tag": 0x00FF,
             "sample_rate": 32000},
        )))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD047")
        self.assert_code(payload, "SRD052")

    def test_trailer_padding_does_not_inflate_bitrate(self):
        self.write_full_set()
        # 10 s trailer whose bulk is a free box: real media is
        # far below 5,000 Kbps.
        self.write_asset("trailer.mp4",
                         make_mp4(free_bytes=7 * srd.MIB))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD050")
        # Trailing zero padding likewise.
        self.write_asset("trailer.mp4",
                         make_mp4() + b"\x00" * (7 * srd.MIB))
        code, payload = self.check_assets()
        self.assert_no_code(payload, "SRD046")
        self.assert_code(payload, "SRD050")
        # WMV: bytes past the Data Object are padding.
        wmv = make_wmv(packet_size=1024)
        path = self.write_asset("trailer.wmv",
                                wmv + b"\x00" * (2 * srd.MIB))
        info = srd.asf_trailer_info(path, len(wmv) + 2 * srd.MIB)
        self.assertEqual(info.media_bytes, len(wmv))

    def test_lpcm_sample_rate_is_read_correctly(self):
        self.write_full_set()
        self.write_asset("trailer.mov", make_mp4(
            pad_bytes=7 * srd.MIB, audio_codec=b"lpcm",
            sample_rate=96000, qt_version2=True))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD051")  # not AAC
        messages = [f["message"] for f in payload["findings"]
                    if f["code"] == "SRD052"]
        self.assertEqual(len(messages), 1, payload)
        self.assertIn("96000 Hz", messages[0])

    def test_trailer_minimum_resolution_and_no_audio(self):
        self.write_full_set()
        self.write_asset("trailer.mp4", make_mp4(
            width=320, height=180, pad_bytes=7 * srd.MIB))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD047")  # below 1280x720
        self.assert_no_code(payload, "SRD048")  # still 16:9
        self.write_asset("trailer.mp4", make_mp4(
            pad_bytes=7 * srd.MIB, audio=False))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD051")  # no audio track
        self.write_asset("trailer.wmv", make_wmv(audio=False))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD051")

    def test_duplicate_screenshot(self):
        self.write_full_set()
        same = make_png(1920, 1080) + b"\x07"
        self.write_asset("screenshot_3.png", same)
        self.write_asset("screenshot_4.png", same)
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD053"), 1)

    def test_good_description_assets_pass(self):
        self.write_full_set()
        self.write_asset("description_feature.png", make_png(1170, 400))
        # Exactly 12 seconds of GIF is still allowed.
        self.write_asset("description_anim.gif",
                         make_gif(1170, 400, delays_cs=(600, 600)))
        self.write_asset("description/clip.webm",
                         make_webm(width=1170, duration=12))
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        for code_id in ("SRD054", "SRD055", "SRD056", "SRD057",
                        "SRD058", "SRD059", "SRD060"):
            self.assert_no_code(payload, code_id)

    def test_description_asset_warnings(self):
        self.write_full_set()
        self.write_asset("description_small.png", make_png(800, 400))
        self.write_asset("description_huge.png",
                         make_png(5000, 400) + b"\x00" * (5 * srd.MIB))
        self.write_asset("description_photo.bmp", b"BM" + b"\x00" * 100)
        self.write_asset("description_broken.png", b"not an image")
        code, payload = self.check_assets()
        self.assertEqual(code, 0)  # warnings only, fail-on=error
        for code_id in ("SRD054", "SRD055", "SRD056", "SRD057",
                        "SRD060"):
            self.assert_code(payload, code_id)

    def test_description_animation_too_long(self):
        self.write_full_set()
        self.write_asset("description_anim.gif",
                         make_gif(1170, 400, delays_cs=(700, 700)))
        self.write_asset("description_clip.mp4",
                         make_mp4(width=1170, height=658, duration=13))
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD058"), 2)

    def test_description_webp_animation_within_limit(self):
        self.write_full_set()
        # Exactly 12 seconds of animated WEBP is still allowed,
        # and a static WEBP has no duration to check.
        self.write_asset("description_anim.webp",
                         make_webp_anim(1170, 400,
                                        delays_ms=(6000, 6000)))
        self.write_asset("description_still.webp",
                         make_webp_vp8l(1170, 400))
        code, payload = self.check_assets()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD058")
        self.assert_no_code(payload, "SRD060")

    def test_description_webp_animation_too_long(self):
        self.write_full_set()
        self.write_asset("description_anim.webp",
                         make_webp_anim(1170, 400,
                                        delays_ms=(7000, 6000)))
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD058"), 1)
        self.assert_no_code(payload, "SRD060")

    def test_description_webp_animation_corrupt(self):
        self.write_full_set()
        # Animation flag set but no ANIM chunk.
        self.write_asset("description_noanim.webp",
                         make_webp_anim(1170, 400, include_anim=False))
        # ANMF frames present but the animation flag is clear.
        self.write_asset("description_noflag.webp",
                         make_webp_anim(1170, 400, animated=False))
        # ANMF chunk shorter than its 16-byte frame header.
        broken = bytearray(make_webp_anim(1170, 400))
        anmf_at = broken.find(b"ANMF")
        struct.pack_into("<I", broken, anmf_at + 4, 8)
        self.write_asset("description_short.webp", bytes(broken))
        code, payload = self.check_assets()
        self.assertEqual(self.codes(payload).count("SRD060"), 3)
        self.assert_no_code(payload, "SRD058")

    def test_description_webm_warnings(self):
        self.write_full_set()
        self.write_asset("description_small.webm",
                         make_webm(width=800, duration=10))
        self.write_asset("description_huge.webm",
                         make_webm(width=5000, duration=10))
        # A non-default TimestampScale still yields real seconds.
        self.write_asset("description_long.webm",
                         make_webm(width=1170, duration=13,
                                   timestamp_scale=1000))
        self.write_asset("description_broken.webm",
                         b"\x1a\x45\xdf\xa3" + b"\x00" * 100)
        self.write_asset("description_matroska.webm",
                         make_webm(doc_type=b"matroska"))
        code, payload = self.check_assets()
        self.assertEqual(code, 0)  # warnings only, fail-on=error
        self.assertEqual(self.codes(payload).count("SRD055"), 1)
        self.assertEqual(self.codes(payload).count("SRD056"), 1)
        self.assertEqual(self.codes(payload).count("SRD058"), 1)
        self.assertEqual(self.codes(payload).count("SRD060"), 2)

    def test_description_webm_without_duration(self):
        self.write_full_set()
        # No Duration element: length stays unknown (no SRD058)
        # and the file is not corrupt (no SRD060), but the width
        # is still checked.
        self.write_asset("description/clip.webm",
                         make_webm(width=800, include_duration=False))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD055")
        self.assert_no_code(payload, "SRD058")
        self.assert_no_code(payload, "SRD060")

    def test_description_webm_metadata_behind_cluster(self):
        self.write_full_set()
        self.write_asset(
            "description/clip.webm",
            make_webm(width=800, duration=13,
                      cluster_before_metadata=True))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD055")
        self.assert_code(payload, "SRD058")
        self.assert_no_code(payload, "SRD060")

    def test_description_webm_corrupt_sizes(self):
        self.write_full_set()
        # An element size running past its parent must warn, not
        # crash or read out of bounds.
        broken = bytearray(make_webm())
        segment_at = broken.find(b"\x18\x53\x80\x67")
        info_at = broken.find(b"\x15\x49\xa9\x66", segment_at)
        broken[info_at + 4] = 0xFE  # Info size: 0x7E, overruns file
        self.write_asset("description/clip.webm", bytes(broken))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD060")

    def test_description_gif_screenshot_total(self):
        self.write_full_set()
        for i in range(5):
            self.write_asset(
                "screenshot_%d.png" % i,
                make_png(1920, 1080) + b"\x00" * (3 * srd.MIB)
                + bytes([i]))
        self.write_asset("description_anim.gif",
                         make_gif(1170, 400, delays_cs=(100,)))
        code, payload = self.check_assets()
        self.assert_code(payload, "SRD059")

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
                        + b"\x00" * 10 + b"\x3b")
        self.assertEqual((gif.width, gif.height), (7, 9))
        bmp_head = bytearray(54)
        bmp_head[0:2] = b"BM"
        struct.pack_into("<I", bmp_head, 2, 54)
        struct.pack_into("<I", bmp_head, 14, 40)
        struct.pack_into("<ii", bmp_head, 18, 11, -13)
        bmp = self.info("a.bmp", bytes(bmp_head))
        self.assertEqual((bmp.width, bmp.height), (11, 13))

    def test_truncated_images_rejected(self):
        self.assertIsNone(self.info("a.png", make_png(10, 20)[:33]))
        self.assertIsNone(self.info("a.jpg", make_jpeg(10, 20)[:-2]))
        self.assertIsNone(self.info(
            "a.gif", b"GIF89a" + struct.pack("<HH", 7, 9)
            + b"\x00" * 10))

    def test_jpeg_sof_behind_large_comments(self):
        comment = b"\xff\xfe" + struct.pack(">H", 60000) \
            + b"\x00" * 59998
        data = b"\xff\xd8" + comment + comment \
            + make_jpeg(30, 40)[2:]
        jpeg = self.info("a.jpg", data)
        self.assertEqual((jpeg.format, jpeg.width, jpeg.height),
                         ("jpeg", 30, 40))

    def test_classify_asset(self):
        self.assertEqual(srd.classify_asset("library_header.png"),
                         "library_header")
        self.assertEqual(srd.classify_asset("header.png"), "header")
        self.assertEqual(srd.classify_asset("capsule.png"),
                         "library_capsule")
        self.assertEqual(srd.classify_asset("screenshot-01.jpg"),
                         "screenshot")
        self.assertIsNone(srd.classify_asset("texture.png"))
        # Whole-word matching: substrings must not classify.
        for name in ("domain.png", "superhero.png", "smalltown.png",
                     "headerless.png", "verticality.png",
                     "logotype.png"):
            self.assertIsNone(srd.classify_asset(name), name)
        self.assertEqual(
            srd.classify_asset("1.png", ("screenshots",)),
            "screenshot")
        self.assertEqual(
            srd.classify_asset("image.png", ("header",)), "header")
        # Optional slots, including names containing "header".
        self.assertEqual(srd.classify_asset("page_background.png"),
                         "page_background")
        self.assertEqual(srd.classify_asset("bundle_header.png"),
                         "bundle_header")
        self.assertEqual(srd.classify_asset("app_icon.jpg"),
                         "app_icon")
        self.assertEqual(srd.classify_asset("event_cover.png"),
                         "event_cover")
        self.assertEqual(srd.classify_asset("event_header.png"),
                         "event_header")
        self.assertEqual(
            srd.classify_asset("image.png", ("event_header",)),
            "event_header")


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

    def test_bare_no_is_not_a_declaration(self):
        for text in ("There is no multiplayer. AI art is included.",
                     "No decision has been made yet.",
                     "The old engine was not used. AI art is included.",
                     "Not pre-generated; content is made at runtime."):
            with self.subTest(text=text):
                code, payload = self.check_json(
                    "--ai-disclosure", self.disclosure(text))
                self.assert_code(payload, "SRD036")

    def test_contradictory_declaration_warns(self):
        path = self.disclosure(
            "Pre-generated AI textures are shipped with the game. "
            "No AI was used at all.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assert_code(payload, "SRD036")

    def test_brief_declaration_warns(self):
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure("Pre-generated."))
        self.assert_code(payload, "SRD036")

    def test_live_generated_needs_guardrails(self):
        path = self.disclosure(
            "Live-generated dialogue is produced while the game runs "
            "from player prompts.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assert_code(payload, "SRD036")
        path = self.disclosure(
            "Live-generated dialogue is produced while the game runs; "
            "a filter blocks illegal output before display.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD036")

    def test_efficiency_tools_only_is_none(self):
        for text in ("AI was used only as a coding assistant during "
                     "development; no AI content ships with the game.",
                     "코딩 보조 도구만 사용했고 게임 콘텐츠는 직접 "
                     "만들었습니다."):
            with self.subTest(text=text):
                code, payload = self.check_json(
                    "--ai-disclosure", self.disclosure(text))
                self.assertEqual(code, 0)
                self.assert_no_code(payload, "SRD036")

    def test_affirmed_needs_content_kind(self):
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure(
                "Pre-generated material was produced with a tool "
                "and checked by the team before shipping."))
        self.assert_code(payload, "SRD036")

    def test_live_external_cost_and_adult_warnings(self):
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure(
                "Live-generated dialogue comes from an external API "
                "service; a filter blocks illegal output."))
        self.assert_code(payload, "SRD036")
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure(
                "Live-generated dialogue comes from an external API "
                "service charged through Steam payment; a filter "
                "blocks illegal output."))
        self.assert_no_code(payload, "SRD036")
        code, payload = self.check_json(
            "--ai-disclosure", self.disclosure(
                "Live-generated adult-only sexual content is "
                "produced at runtime; a filter blocks illegal "
                "output."))
        self.assert_code(payload, "SRD036")

    def test_korean_and_variant_declarations(self):
        for text in ("사전 생성 AI 아트를 사용했고 사람이 검수했습니다.",
                     "생성형 AI를 사용하지 않았습니다.",
                     "Pregenerated textures were painted over by hand "
                     "before shipping.",
                     "Pre–generated textures were painted over by hand "
                     "before shipping."):
            with self.subTest(text=text):
                code, payload = self.check_json(
                    "--ai-disclosure", self.disclosure(text))
                self.assertEqual(code, 0)
                self.assert_no_code(payload, "SRD036")

    def test_more_placeholders_and_html_comments(self):
        for text in ("Pre-generated art: TODOS", "XXX",
                     "<insert description>", "____", "사전 생성: 미정"):
            with self.subTest(text=text):
                code, payload = self.check_json(
                    "--ai-disclosure", self.disclosure(text))
                self.assert_code(payload, "SRD035")
        path = self.disclosure(
            "<!-- TODO remove -->\n"
            "Pre-generated textures were painted over by hand.")
        code, payload = self.check_json("--ai-disclosure", path)
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD035")

    def test_bom_only_and_utf16_disclosure(self):
        path = self.root / "ai.md"
        path.write_bytes(b"\xef\xbb\xbf")
        code, payload = self.check_json("--ai-disclosure", str(path))
        self.assert_code(payload, "SRD034")
        text = "No AI-generated content was used in this game."
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                path.write_bytes(text.encode(encoding))
                code, payload = self.check_json(
                    "--ai-disclosure", str(path))
                self.assertEqual(code, 0)
                self.assert_no_code(payload, "SRD036")


class TestStoreCopy(DoctorTestCase):
    GOOD = (
        "Name: Parcel Game\n"
        "Short description: Collect parcels and grow your route.\n"
        "About: A relaxing management game about collecting "
        "parcels across the city.\n"
        "Tags: Simulation, Management, Indie, Casual, Relaxing\n"
        "Support: support@example.com\n"
        "EULA: none\n"
        "Third-party account: none\n"
        "DRM: none\n"
        "Anti-cheat: none\n")

    def copy(self, text, name="copy.md"):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_good_copy_passes(self):
        code, payload = self.check_json(
            "--store-copy", self.copy(self.GOOD))
        self.assertEqual(code, 0)
        for n in range(64, 86):
            self.assert_no_code(payload, "SRD%03d" % n)

    def test_korean_labels_and_headings(self):
        text = (
            "## 이름\nParcel Game\n"
            "짧은 설명: 택배를 모아 배송 경로를 키우는 게임입니다.\n"
            "게임 소개: 도시 곳곳의 택배를 집하하는 경영 게임.\n"
            "태그: 시뮬레이션, 경영, 인디, 캐주얼, 힐링\n"
            "문의: support@example.com\n"
            "사용권 계약: 없음\n"
            "제3자 계정: 없음\n"
            "DRM: 없음\n"
            "안티치트: 없음\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(code, 0)
        for n in range(64, 86):
            self.assert_no_code(payload, "SRD%03d" % n)

    def test_missing_and_empty_file(self):
        code, payload = self.check_json(
            "--store-copy", str(self.root / "nope.md"))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD064")
        code, payload = self.check_json(
            "--store-copy", self.copy("   \n"))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD064")

    def test_price_date_link_placeholder_warn(self):
        text = (
            "Short description: TODO coming soon for only $19.99!\n"
            "About: Launching on March 4th, 2027. See "
            "https://example.com or mail help@example.com. "
            "50% off at launch.\n"
            "Tags: Indie, Indie\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(code, 0)  # warnings only, default fail-on
        for expected in ("SRD065", "SRD066", "SRD067", "SRD068",
                         "SRD069", "SRD071"):
            self.assert_code(payload, expected)
        code, payload = self.check_json(
            "--store-copy", self.copy(text), "--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_korean_price_and_date_warn(self):
        text = self.GOOD.replace(
            "Collect parcels and grow your route.",
            "곧 출시 예정, 단돈 19,900원!")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_code(payload, "SRD066")
        self.assert_code(payload, "SRD067")

    def test_tags_too_many_and_support_without_contact(self):
        tags = ", ".join("Tag%d" % i for i in range(21))
        text = self.GOOD.replace(
            "Simulation, Management, Indie, Casual, Relaxing", tags)
        text = text.replace("support@example.com", "in-game menu")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_code(payload, "SRD069")
        self.assert_code(payload, "SRD068")

    def test_short_description_length_and_markup(self):
        text = self.GOOD.replace(
            "Collect parcels and grow your route.",
            "[b]" + "word " * 80 + "[/b]")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(self.codes(payload).count("SRD070"), 2)

    def test_unlabelled_description_still_checked(self):
        code, payload = self.check_json(
            "--store-copy",
            self.copy("A great game. Now available for 9.99 USD!"))
        self.assert_code(payload, "SRD066")
        self.assert_code(payload, "SRD067")
        self.assert_code(payload, "SRD069")  # no tags
        self.assert_code(payload, "SRD070")  # no short description
        self.assert_code(payload, "SRD071")  # no name

    def test_no_english_copy_warns(self):
        text = (
            "이름: 택배 게임\n"
            "짧은 설명: 택배를 모아 배송 경로를 키우는 게임입니다.\n"
            "게임 소개: 도시 곳곳의 택배를 집하하는 경영 게임.\n"
            "태그: 시뮬레이션, 경영, 인디, 캐주얼, 힐링\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_code(payload, "SRD071")

    def test_disclosure_all_missing_is_info(self):
        text = self.GOOD.split("EULA:")[0]
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(code, 0)
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD082"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "info")

    def test_disclosure_partial_missing_warns(self):
        text = self.GOOD.replace("DRM: none\n", "")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_code(payload, "SRD082")
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD082"]
        self.assertEqual(hits[0]["severity"], "warning")
        self.assertIn("DRM", hits[0]["message"])

    def test_eula_link_stub_and_legal_lines_warn(self):
        text = self.GOOD.replace(
            "EULA: none",
            "EULA: https://example.com/eula\n"
            "Legal lines: See the EULA for terms.")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(self.codes(payload).count("SRD083"), 2)
        text = self.GOOD.replace("EULA: none",
                                 "EULA: Be nice. No refunds.")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(self.codes(payload).count("SRD083"), 1)
        text = self.GOOD.replace(
            "EULA: none", "EULA: " + "License terms apply. " * 20)
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_no_code(payload, "SRD083")

    def test_third_party_generic_and_scope(self):
        text = self.GOOD.replace(
            "Third-party account: none",
            "Third-party account: A third-party account is required.")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD084"]
        self.assertEqual([h["severity"] for h in hits],
                         ["warning", "info"])
        text = self.GOOD.replace(
            "Third-party account: none",
            "Third-party account: An EA App account is required "
            "for all players.")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_no_code(payload, "SRD084")

    def test_drm_anti_cheat_generic_warns(self):
        text = self.GOOD.replace("DRM: none", "DRM: Other")
        text = text.replace("Anti-cheat: none",
                            "Anti-cheat: anti-cheat")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assertEqual(self.codes(payload).count("SRD085"), 2)
        text = self.GOOD.replace("DRM: none", "DRM: Denuvo")
        text = text.replace("Anti-cheat: none",
                            "Anti-cheat: Easy Anti-Cheat")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_no_code(payload, "SRD085")

    def test_disclosure_none_contradicted_by_build(self):
        self.write("EasyAntiCheat_x64.dll", b"x" * 64)
        self.write("EULA.txt", b"terms")
        code, payload = self.check_json(
            "--store-copy", self.copy(self.GOOD))
        self.assert_code(payload, "SRD085")
        self.assert_code(payload, "SRD083")

    def test_declared_platform_without_executable_warns(self):
        text = self.GOOD + "Platforms: Windows, macOS, Linux\n"
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD089"]
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(h["severity"] == "warning"
                            for h in hits))
        self.assertTrue(any("macOS" in h["message"]
                            for h in hits))
        self.assertTrue(any("Linux" in h["message"]
                            for h in hits))

    def test_undeclared_platform_executable_is_info(self):
        self.write("game_linux", make_elf())
        text = self.GOOD + "Platforms: Windows\n"
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD089"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "info")
        self.assertIn("Linux", hits[0]["message"])

    def test_all_declared_platforms_present_passes(self):
        self.write("game_linux", make_elf())
        self.write("Game.app/Contents/MacOS/Game",
                   make_fat_macho([0x01000007, 0x0100000C]))
        text = (self.GOOD + "Platforms: Windows, macOS, Linux\n"
                "System requirements: 64-bit processor, "
                "Apple Silicon or Intel Mac\n"
                "Languages: English, Korean\n")
        self.write("localization/ko.json", "{}")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        for expected in ("SRD089", "SRD090", "SRD091"):
            self.assert_no_code(payload, expected)

    def test_platforms_section_unrecognised_warns(self):
        text = self.GOOD + "Platforms: PlayStation, Xbox\n"
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD089"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "warning")

    def test_sysreq_64bit_but_32bit_executable_warns(self):
        (self.build / "game.exe").write_bytes(
            make_pe(machine=0x014C, imports=["KERNEL32.dll"]))
        text = (self.GOOD + "Platforms: Windows\n"
                "System requirements: Windows 10 64-bit\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD090"]
        self.assertEqual(len(hits), 1)
        self.assertIn("Windows", hits[0]["message"])

    def test_sysreq_apple_silicon_without_arm64_warns(self):
        self.write("Game.app/Contents/MacOS/Game", make_macho())
        text = (self.GOOD + "Platforms: Windows, macOS\n"
                "System requirements: Apple Silicon\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD090"]
        self.assertEqual(len(hits), 1)
        self.assertIn("arm64", hits[0]["message"])

    def test_sysreq_arm64_without_arm64_executable_warns(self):
        text = (self.GOOD
                + "System requirements: ARM64 processor\n")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        self.assert_code(payload, "SRD090")

    def test_languages_unknown_duplicate_no_english(self):
        text = (self.GOOD
                + "Languages: Korean, Korean, Klingon\n")
        self.write("localization/korean.json", "{}")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD091"]
        self.assertEqual(len(hits), 3)
        self.assertTrue(all(h["severity"] == "warning"
                            for h in hits))

    def test_declared_language_without_files_is_info(self):
        text = (self.GOOD
                + "Languages: English (interface), "
                  "Japanese (full audio), "
                  "Simplified Chinese (subtitles)\n")
        self.write("localization/ja.json", "{}")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD091"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "info")
        self.assertIn("Simplified Chinese", hits[0]["message"])

    def test_korean_platform_language_labels(self):
        text = (self.GOOD + "플랫폼: 윈도우, 리눅스\n"
                "언어: 영어, 한국어\n"
                "시스템 요구사항: 64비트 프로세서\n")
        self.write("localization/ko.json", "{}")
        code, payload = self.check_json(
            "--store-copy", self.copy(text))
        # Linux is declared but no ELF ships; the rest matches.
        hits = [f for f in payload["findings"]
                if f["code"] == "SRD089"]
        self.assertEqual(len(hits), 1)
        self.assertIn("Linux", hits[0]["message"])
        self.assert_no_code(payload, "SRD090")
        self.assert_no_code(payload, "SRD091")

    def test_config_store_copy_and_cli_wins(self):
        good = self.copy(self.GOOD)
        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({"store_copy": "copy.md"}),
                       encoding="utf-8")
        code, payload = self.check_json("--config", str(cfg))
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD064")
        code, payload = self.check_json(
            "--config", str(cfg),
            "--store-copy", str(self.root / "nope.md"))
        self.assert_code(payload, "SRD064")
        self.assertTrue(good)

    def test_empty_path_and_output_protection(self):
        code, _, err = self.check("--store-copy", "")
        self.assertEqual(code, 2)
        self.assertIn("must not be empty", err)
        path = self.copy(self.GOOD)
        code, _, err = self.check("--store-copy", path,
                                  "--output", path)
        self.assertEqual(code, 2)
        self.assertIn("--store-copy file", err)
        self.assertEqual(Path(path).read_text(encoding="utf-8"),
                         self.GOOD)



class TestCloudConfig(DoctorTestCase):
    GOOD = {
        "byte_quota_per_user": 209715200,
        "max_files_per_user": 100,
        "root_paths": [
            {"root": "WinAppDataLocalLow",
             "subdirectory": "MyGame/{64BitSteamID}",
             "pattern": "*.sav", "os": "All", "recursive": False},
        ],
        "root_overrides": [
            {"original_root": "WinAppDataLocalLow", "os": "Mac",
             "new_root": "MacAppSupport",
             "add_replace_path": "MyGame"},
            {"original_root": "WinAppDataLocalLow", "os": "Linux",
             "new_root": "LinuxXdgDataHome",
             "add_replace_path": "MyGame"},
        ],
        "expected_files": [
            {"name": "save1.sav", "max_bytes": 1048576},
            {"name": "save2.sav", "max_bytes": 1048576},
        ],
    }

    def cloud(self, data, name="cloud.json"):
        path = self.root / name
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def variant(self, **changes):
        data = json.loads(json.dumps(self.GOOD))
        data.update(changes)
        return data

    def test_good_cloud_draft_passes(self):
        code, payload = self.check_json(
            "--cloud-config", self.cloud(self.GOOD))
        self.assertEqual(code, 0)
        for n in range(76, 82):
            self.assert_no_code(payload, "SRD%03d" % n)

    def test_missing_empty_and_malformed_file(self):
        code, payload = self.check_json(
            "--cloud-config", str(self.root / "nope.json"))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD076")
        for text in ("   \n", "{not json", "[1, 2]"):
            code, payload = self.check_json(
                "--cloud-config", self.cloud(text))
            self.assertEqual(code, 1, text)
            self.assert_code(payload, "SRD076")

    def test_unknown_keys_and_placeholder_warn(self):
        data = self.variant(byte_quota=123, note="TODO")
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(self.codes(payload).count("SRD076"), 2)

    def test_quota_and_file_count_must_be_positive_ints(self):
        for changes in ({"byte_quota_per_user": 0},
                        {"byte_quota_per_user": -5},
                        {"byte_quota_per_user": "100MB"},
                        {"byte_quota_per_user": True},
                        {"max_files_per_user": None}):
            code, payload = self.check_json(
                "--cloud-config", self.cloud(self.variant(**changes)))
            self.assertEqual(code, 1, changes)
            self.assert_code(payload, "SRD077")

    def test_root_and_subdirectory_problems(self):
        data = self.variant(root_paths=[
            {"root": "C:/Users/me/Saves", "pattern": "*.sav"},
            {"root": "WinSavedGames",
             "subdirectory": "../escape/{UserName}",
             "pattern": "*.sav", "os": "Linux"},
        ], root_overrides=[])
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(code, 1)
        # Unknown root, absolute/.. subdirectory, unknown variable
        # and root/OS mismatch are all SRD078.
        self.assertGreaterEqual(
            self.codes(payload).count("SRD078"), 4)

    def test_no_root_paths_is_error(self):
        code, payload = self.check_json(
            "--cloud-config",
            self.cloud(self.variant(root_paths=[])))
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD078")

    def test_pattern_problems(self):
        data = self.variant(root_paths=[
            {"root": "SteamCloudDocuments",
             "subdirectory": "MyGame/{Steam3AccountID}",
             "pattern": "saves/*.sav"},
            {"root": "SteamCloudDocuments",
             "subdirectory": "MyGame/{Steam3AccountID}",
             "pattern": "*", "recursive": True},
            {"root": "SteamCloudDocuments",
             "subdirectory": "MyGame/{Steam3AccountID}",
             "pattern": "*.ini"},
            {"root": "SteamCloudDocuments",
             "subdirectory": "MyGame/{Steam3AccountID}",
             "pattern": "*.ini"},
            {"root": "SteamCloudDocuments",
             "subdirectory": "MyGame/{Steam3AccountID}"},
        ], root_overrides=[])
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(code, 1)
        # Separator, whole-tree, machine-local x2, duplicate and
        # missing pattern.
        self.assertGreaterEqual(
            self.codes(payload).count("SRD079"), 5)

    def test_os_restriction_and_override_problems(self):
        data = self.variant(
            root_paths=[
                {"root": "WinAppDataLocalLow",
                 "subdirectory": "MyGame/{64BitSteamID}",
                 "pattern": "*.sav", "os": "Windows"},
            ],
            root_overrides=[
                {"original_root": "WinAppDataLocalLow",
                 "os": "Mac", "new_root": "MacAppSupport"},
                {"original_root": "LinuxHome", "os": "Mac",
                 "new_root": "MacHome"},
                {"original_root": "WinAppDataLocalLow",
                 "os": "Mac", "new_root": "MacAppSupport"},
                {"original_root": "WinAppDataLocalLow",
                 "os": "All", "new_root": "MacAppSupport"},
            ],
            app_id=1234560, shared_cloud_app_id=1234560)
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(code, 1)
        # Restricted root with override (error), undeclared root,
        # duplicate override, All override, shared == own and the
        # restriction warning itself.
        self.assertGreaterEqual(
            self.codes(payload).count("SRD080"), 5)

    def test_single_platform_root_without_override_warns(self):
        data = self.variant(root_overrides=[])
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(code, 0)  # warning only
        self.assert_code(payload, "SRD080")
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data),
            "--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_expected_files_over_quota_and_limits(self):
        data = self.variant(
            byte_quota_per_user=3000000,
            max_files_per_user=2,
            expected_files=[
                {"name": "a.sav", "max_bytes": 2000000},
                {"name": "b.sav", "max_bytes": 2000000},
                {"name": "huge.sav",
                 "max_bytes": 300 * 1024 * 1024},
                {"name": "bad.sav", "max_bytes": "big"},
            ])
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assertEqual(code, 1)
        # Count over cap, total over quota, huge file, bad size.
        self.assertGreaterEqual(
            self.codes(payload).count("SRD081"), 4)

    def test_expected_files_headroom_warns(self):
        data = self.variant(
            byte_quota_per_user=10000000,
            max_files_per_user=100,
            expected_files=[
                {"name": "a.sav", "max_bytes": 9000000}])
        code, payload = self.check_json(
            "--cloud-config", self.cloud(data))
        self.assert_code(payload, "SRD077")

    def test_config_cloud_config_and_cli_wins(self):
        self.cloud(self.GOOD)
        cfg = self.root / "cfg.json"
        cfg.write_text(json.dumps({"cloud_config": "cloud.json"}),
                       encoding="utf-8")
        code, payload = self.check_json("--config", str(cfg))
        self.assertEqual(code, 0)
        self.assert_no_code(payload, "SRD076")
        code, payload = self.check_json(
            "--config", str(cfg),
            "--cloud-config", str(self.root / "nope.json"))
        self.assert_code(payload, "SRD076")

    def test_empty_path_and_output_protection(self):
        code, _, err = self.check("--cloud-config", "")
        self.assertEqual(code, 2)
        self.assertIn("must not be empty", err)
        path = self.cloud(self.GOOD)
        before = Path(path).read_text(encoding="utf-8")
        code, _, err = self.check("--cloud-config", path,
                                  "--output", path)
        self.assertEqual(code, 2)
        self.assertIn("--cloud-config file", err)
        self.assertEqual(Path(path).read_text(encoding="utf-8"),
                         before)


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
                    {"ignore": "x"}, {"ignore": [""]},
                    {"ignore": ["[z-a].txt"]},
                    {"ignore": ["../outside.txt"]},
                    {"max_file_mb": -1},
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

    def test_invalid_utf8_config_is_usage_error(self):
        cfg = self.root / "bad.json"
        cfg.write_bytes(b'{"fail_on": "error", "x": "\xff"}')
        code, _, err = self.check("--config", str(cfg))
        self.assertEqual(code, 2)
        self.assertIn("not valid UTF-8", err)
        self.assertNotIn("Traceback", err)

    def test_deeply_nested_config_is_usage_error(self):
        # Regression: 10,000 nested arrays crashed json.loads with
        # RecursionError (traceback, exit 1) instead of exit 2.
        cfg = self.root / "deep.json"
        cfg.write_text('{"ignore": ' + "[" * 10000 + "]" * 10000 + "}",
                       encoding="utf-8")
        code, _, err = self.check("--config", str(cfg))
        self.assertEqual(code, 2)
        self.assertIn("nested too deeply", err)
        self.assertNotIn("Traceback", err)

    def test_empty_cli_paths_are_usage_errors(self):
        for flag in ("--config", "--assets", "--ai-disclosure",
                     "--scripts", "--baseline", "--write-baseline",
                     "--output"):
            code, _, err = self.check(flag, "")
            self.assertEqual(code, 2, flag)
            self.assertIn("must not be empty", err)
            self.assertIn(flag, err)
        code, _, err = self.run_cli("check", "")
        self.assertEqual(code, 2)
        self.assertIn("must not be empty", err)
        for flag in ("--config", "--baseline", "--write-baseline",
                     "--output"):
            code, _, err = self.run_cli(
                "check-scripts", str(self.root), flag, "")
            self.assertEqual(code, 2, flag)
            self.assertIn(flag, err)
        code, _, err = self.run_cli("check-scripts", "")
        self.assertEqual(code, 2)
        code, _, err = self.run_cli("init-config", "")
        self.assertEqual(code, 2)
        self.assertIn("must not be empty", err)

    def test_init_config_refuses_dangling_symlink(self):
        target = self.root / "cfg.json"
        missing = self.root / "no-such-target.json"
        try:
            target.symlink_to(missing)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not available")
        code, _, err = self.run_cli("init-config", str(target))
        self.assertEqual(code, 2)
        self.assertIn("not overwriting", err)
        self.assertFalse(missing.exists())

    def test_no_flags_override_config_booleans(self):
        blob = b"d" * (srd.MIB + 1)
        self.write("copy-a.bin", blob)
        self.write("copy-b.bin", blob)
        cfg = self.write_config({
            "duplicates": True,
            "require_steam_api": True,
            "require_ai_disclosure": True,
        })
        code, payload = self.check_json("--config", cfg)
        self.assert_code(payload, "SRD016")
        self.assert_code(payload, "SRD004")
        self.assert_code(payload, "SRD037")
        code, payload = self.check_json(
            "--config", cfg, "--no-duplicates",
            "--no-require-steam-api", "--no-require-ai-disclosure")
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD016")
        self.assert_no_code(payload, "SRD004")
        self.assert_no_code(payload, "SRD037")
        # The positive form still wins over a false config value.
        cfg = self.write_config({"require_steam_api": False})
        code, payload = self.check_json(
            "--config", cfg, "--require-steam-api")
        self.assert_code(payload, "SRD004")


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

    def test_completion_value_and_path_candidates(self):
        bash = srd.render_completion("bash")
        self.assertIn("complete -o default", bash)
        self.assertIn("--help -h --version", bash)
        self.assertIn('[ "$cmd" = "completion" ]', bash)
        self.assertIn('[ "$COMP_CWORD" -eq 2 ]', bash)
        zsh = srd.render_completion("zsh")
        self.assertIn("compadd -- $formats", zsh)
        self.assertIn("compadd -- $fail_on", zsh)
        self.assertIn("_files", zsh)
        self.assertIn("--help -h --version", zsh)
        self.assertIn("(( CURRENT == 3 ))", zsh)
        fish = srd.render_completion("fish")
        self.assertIn("-s h", fish)
        self.assertIn("-F", fish)
        self.assertIn("not __fish_seen_subcommand_from bash zsh fish",
                      fish)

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
        # --no-scan-content turns the config value back off.
        code, payload, _ = self.run_scripts(
            None, "--config", str(cfg), "--no-scan-content")
        self.assert_no_code(payload, "SRD141")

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


class TestDepotAuditFixes(ScriptTestCase):
    """Regressions from the VDF/SteamPipe audit (D1-D8)."""

    def test_conditional_exclusion_does_not_hide_steam_appid(self):
        self.write_content("steam_appid.txt", b"1000")
        self.app_script()
        self.depot_script(extra=(
            '  "FileExclusion" "steam_appid.txt" [$LINUX]'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1, payload)
        self.assert_code(payload, "SRD126")
        self.assert_code(payload, "SRD147")

    def test_conditional_mapping_missing_is_warning_not_error(self):
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" "DepotPath" "." '
            '"Recursive" "1" }',
            '"FileMapping" [$OSX] { "LocalPath" "mac-only.bin" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD147")
        missing = [f for f in payload["findings"]
                   if f["code"] == "SRD119"]
        self.assertEqual([f["severity"] for f in missing], ["warning"])

    def test_case_only_duplicates_both_counted_and_collide(self):
        self.write_content("A.txt")
        self.write_content("a.txt")
        if len(list(self.content.glob("?.txt"))) < 2:
            self.skipTest("case-insensitive filesystem")
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(payload["summary"]["files"], 4, payload)
        self.assert_code(payload, "SRD123")

    def test_rooted_and_drive_relative_paths_rejected(self):
        self.app_script()
        cases = [
            ('"FileMapping" { "LocalPath" "\\\\game.exe" '
             '"DepotPath" "." }', "SRD118"),
            ('"FileMapping" { "LocalPath" "C:game.exe" '
             '"DepotPath" "." }', "SRD118"),
            ('"FileMapping" { "LocalPath" "game.exe" '
             '"DepotPath" "\\\\evil" }', "SRD122"),
            ('"FileMapping" { "LocalPath" "game.exe" '
             '"DepotPath" "C:evil" }', "SRD122"),
        ]
        for mapping, expected in cases:
            with self.subTest(mapping=mapping):
                self.depot_script(mappings=[mapping])
                code, payload, _ = self.run_scripts()
                self.assertEqual(code, 1, payload)
                self.assert_code(payload, expected)

    def test_folder_exclusion_and_excluded_unmapped(self):
        self.write_content("data/sub/b.pak")
        self.write_content("leftover.log")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'],
            exclusions=["data/sub", "leftover.log"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD124")
        self.assert_no_code(payload, "SRD130")
        # Segment semantics: data/*.pdb does not reach subfolders.
        self.assertTrue(srd._exclusion_matches("data/*.pdb",
                                               "data/a.pdb"))
        self.assertFalse(srd._exclusion_matches("data/*.pdb",
                                                "data/sub/b.pdb"))
        self.assertTrue(srd._exclusion_matches("data/**/*.pdb",
                                                "data/sub/b.pdb"))
        self.assertTrue(srd._exclusion_matches("*.pdb",
                                                "data/sub/b.pdb"))

    def test_duplicate_scalar_keys_warned(self):
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" '
            '"LocalPath" "missing.bin" "DepotPath" "." '
            '"DepotPath" "other" "Recursive" "1" '
            '"Recursive" "0" }'])
        code, payload, _ = self.run_scripts()
        duplicates = [f for f in payload["findings"]
                      if f["code"] == "SRD137"
                      and "declared" in f["message"]]
        self.assertEqual(len(duplicates), 3, payload)

    def test_conditional_recursive_variants_are_info(self):
        self.write_content("data/sub/b.pak")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" "DepotPath" "." '
            '"Recursive" "1" [$WIN32] '
            '"Recursive" "0" [!$WIN32] }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD147")
        self.assert_no_code(payload, "SRD137")
        self.assert_no_code(payload, "SRD130")

    def test_depot_dest_validity_and_file_folder_conflict(self):
        self.write_content("docs")
        self.write_content("readme.txt")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "con" }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "bad:name" }',
            '"FileMapping" { "LocalPath" "docs" "DepotPath" "." }',
            '"FileMapping" { "LocalPath" "readme.txt" '
            '"DepotPath" "docs" }'])
        code, payload, _ = self.run_scripts()
        messages = [f["message"] for f in payload["findings"]
                    if f["code"] == "SRD123"]
        self.assertTrue(any("reserved" in m for m in messages),
                        messages)
        self.assertTrue(any("forbidden" in m for m in messages),
                        messages)
        self.assertTrue(any("both a file and a folder" in m
                            for m in messages), messages)
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "*" "DepotPath" "folder." '
            '"Recursive" "1" }'])
        code, payload, _ = self.run_scripts()
        self.assertTrue(any("trailing" in f["message"]
                            for f in payload["findings"]
                            if f["code"] == "SRD123"), payload)

    def test_malformed_file_exclusion_section_warned(self):
        self.app_script()
        self.depot_script(extra=(
            '  "FileExclusion" { "BogusKey" "*.pdb" }'))
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD124")
        self.assert_code(payload, "SRD137")

    def test_character_class_and_globstar_patterns(self):
        self.write_content("x1.txt")
        self.write_content("x2.txt")
        self.write_content("data/sub/deep.pak")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "x[12].txt" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "**/*.pak" '
            '"DepotPath" "." "Recursive" "1" }',
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD119")
        self.assert_no_code(payload, "SRD130")

    def test_parser_preserves_conditionals(self):
        root = srd.parse_vdf(
            '"DepotBuild" { "FileExclusion" "*.log" [$WIN32] '
            '"FileMapping" [$OSX] { "LocalPath" "*" } }')
        self.assertEqual(root.first("FileExclusion").conditional,
                         "[$WIN32]")
        self.assertEqual(root.first("FileMapping").conditional,
                         "[$OSX]")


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
        self.write_content("redist/setup.exe", make_pe())
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "redist\\\\setup.exe" '
            '"Command 1" "/quiet /norestart" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assertEqual(payload["summary"]["warnings"], 0)
        # The silent InstallScript installer is not an SRD088 trace.
        self.assert_no_code(payload, "SRD088")

    def test_install_process_must_ship_in_depot(self):
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "%INSTALLDIR%\\\\redist\\\\nope.exe" '
            '"Command 1" "/quiet" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD131")
        # Present in the content root but excluded from the depot.
        self.write_content("redist/nope.exe", b"x")
        self.install_pair(exclusions=["redist/nope.exe"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD131")
        # Shipped at the named path passes.
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD131")

    def test_install_process_empty_and_per_process_silent(self):
        self.write_content("setup.exe", b"x")
        self.write_content("other.exe", b"x")
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "" "Command 1" "/quiet" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1)
        self.assert_code(payload, "SRD132")
        # Process 2 needs its own silent flag.
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "setup.exe" "Command 1" "/quiet" '
            '"Process 2" "other.exe" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD133")
        # MSI /qn and /passive count as silent.
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "setup.exe" "Command 1" "/qn" '
            '"Process 2" "other.exe" "Command 2" "/passive" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD133")

    def test_install_script_typo_and_empty_warn(self):
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Proces" '
            '{ "Process 1" "setup.exe" } }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD137")
        self.write_content("installscript.vdf", '"InstallScript" { }')
        self.install_pair()
        code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD132")
        self.assertEqual(payload["summary"]["errors"], 0)

    def test_install_script_conditional_is_info(self):
        self.install_pair(
            install_value='"missing.vdf" [$WIN32]')
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD147")
        self.assert_no_code(payload, "SRD131")

    def test_install_script_relocated_mapping_warns(self):
        self.write_content(
            "installscript.vdf",
            '"InstallScript" { "Run Process" '
            '{ "Process 1" "game.exe" "Command 1" "/quiet" } }')
        self.install_pair(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "installscript.vdf" '
            '"DepotPath" "scripts" }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD131")
        self.assertGreaterEqual(payload["summary"]["warnings"], 1)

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

    def test_file_properties_malformed_entries(self):
        self.app_script()
        cases = [
            # Empty / whitespace-only Attributes (D1).
            ('"FileProperties" { "LocalPath" "data.pak" '
             '"Attributes" "" }', "SRD135"),
            ('"FileProperties" { "LocalPath" "data.pak" '
             '"Attributes" "   " }', "SRD135"),
            # Missing / section / empty LocalPath (D2).
            ('"FileProperties" { "Attributes" "userconfig" }',
             "SRD136"),
            ('"FileProperties" { "LocalPath" { "x" "y" } '
             '"Attributes" "userconfig" }', "SRD136"),
            ('"FileProperties" { "LocalPath" "" '
             '"Attributes" "userconfig" }', "SRD136"),
            # Scalar instead of a section (D3).
            ('"FileProperties" "data.pak"', "SRD135"),
        ]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                self.depot_script(extra="  " + extra)
                code, payload, _ = self.run_scripts()
                self.assertEqual(code, 1, payload)
                errors = [f for f in payload["findings"]
                          if f["code"] == expected]
                self.assertTrue(errors, payload)
                self.assertTrue(
                    all(f["severity"] == "error" for f in errors),
                    payload)

    def test_file_properties_conditional_is_info(self):
        self.app_script()
        # Conditional section: bad Attributes and a missing target
        # must not become unconditional errors (D4).
        self.depot_script(extra=(
            '  "FileProperties" [$WIN32] { '
            '"LocalPath" "missing.cfg" "Attributes" "readonly" }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD147")
        self.assert_no_code(payload, "SRD135")
        self.assert_no_code(payload, "SRD136")
        # Conditional duplicate Attributes variant likewise.
        self.depot_script(extra=(
            '  "FileProperties" { "LocalPath" "data.pak" '
            '"Attributes" "userconfig" '
            '"Attributes" "readonly" [!$WIN32] }'))
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_code(payload, "SRD147")
        self.assert_no_code(payload, "SRD135")
        self.assert_no_code(payload, "SRD137")

    def test_file_properties_target_segment_matching(self):
        self.app_script()
        self.write_content("config/settings.ini")
        self.write_content("deep/sub/deep.ini")
        cases = [
            # Filename alone no longer reaches into a subfolder.
            ("settings.ini", True),
            # '*' stays within one segment.
            ("deep/*.ini", True),
            # '**' spans depths explicitly.
            ("deep/**/*.ini", False),
            ("config/*.ini", False),
            # Double slashes are normalised away.
            ("config//settings.ini", False),
            ("./config/settings.ini", False),
            # Absolute paths still match nothing.
            ("/data.pak", True),
        ]
        for target, expect_warning in cases:
            with self.subTest(target=target):
                self.depot_script(extra=(
                    '  "FileProperties" { "LocalPath" "%s" '
                    '"Attributes" "userconfig" }' % target))
                code, payload, _ = self.run_scripts()
                self.assertEqual(code, 0, payload)
                if expect_warning:
                    self.assert_code(payload, "SRD136")
                else:
                    self.assert_no_code(payload, "SRD136")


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

    def test_debug_crt_and_macho32_in_final_set(self):
        self.write_content("msvcp140d.dll", make_pe())
        self.write_content("game_mac", make_macho32())
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1, payload)  # SRD063 is an error
        self.assertEqual(self.codes(payload).count("SRD061"), 1)
        self.assertEqual(self.codes(payload).count("SRD063"), 1)
        # The 32-bit binary does not satisfy the executable check,
        # but game.exe from the clean pair does.
        self.assert_no_code(payload, "SRD143")
        # Excluding both clears the findings.
        self.depot_script(exclusions=["msvcp140d.dll", "game_mac"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD061")
        self.assert_no_code(payload, "SRD063")

    def test_huge_executable_and_installer_trace_in_final_set(self):
        exe = self.content / "game.exe"
        with open(exe, "r+b") as fh:
            fh.truncate(srd.SINGLE_EXECUTABLE_WARN_BYTES)
        self.write_content("setup.exe", make_pe())
        self.write_content("redist/vc_redist.x64.exe", make_pe())
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)  # warnings only
        self.assertEqual(self.codes(payload).count("SRD087"), 1)
        flagged = {f["path"] for f in payload["findings"]
                   if f["code"] == "SRD088"}
        self.assertEqual(flagged, {"setup.exe"})
        # Excluding both clears the findings.
        self.depot_script(exclusions=["game.exe", "setup.exe"])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD087")
        self.assert_no_code(payload, "SRD088")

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

    def test_final_set_judged_by_destination_path(self):
        for rel in ("a.txt", "b.txt", "c.txt", "d.txt",
                    "Logs/readme.txt"):
            self.write_content(rel, b"x")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "a.txt" '
            '"DepotPath" ".git" }',
            '"FileMapping" { "LocalPath" "b.txt" '
            '"DepotPath" "Game_DoNotShip" }',
            '"FileMapping" { "LocalPath" "c.txt" '
            '"DepotPath" "x.pdb" }',
            '"FileMapping" { "LocalPath" "d.txt" '
            '"DepotPath" ".env" }',
            '"FileMapping" { "LocalPath" "Logs/readme.txt" '
            '"DepotPath" "docs" }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1, payload)
        by_code = {}
        for finding in payload["findings"]:
            by_code.setdefault(finding["code"], set()).add(
                finding["path"])
        self.assertIn("a.txt", by_code.get("SRD144", set()))
        self.assertIn("b.txt", by_code.get("SRD129", set()))
        self.assertIn("c.txt", by_code.get("SRD127", set()))
        self.assertIn("d.txt", by_code.get("SRD128", set()))
        # Relocated to a clean destination: no residue warning.
        self.assertNotIn("Logs/readme.txt",
                         by_code.get("SRD144", set()))
        # A backslash in a Linux filename is a depot separator.
        if os.name != "nt":
            self.write_content("sub\\steam_appid.txt", b"1000")
            self.depot_script(
                mappings=['"FileMapping" { "LocalPath" "*" '
                          '"DepotPath" "." "Recursive" "1" }'],
                exclusions=["a.txt", "b.txt", "c.txt", "d.txt",
                            "Logs/readme.txt"])
            code, payload, _ = self.run_scripts()
            self.assertEqual(code, 1, payload)
            self.assert_code(payload, "SRD126")

    def test_special_and_symlink_mapped_warn_by_default(self):
        made = []
        if hasattr(os, "mkfifo"):
            os.mkfifo(self.content / "pipe")
            made.append("pipe")
        try:
            os.symlink(self.content / "data.pak",
                       self.content / "link.txt")
            made.append("link.txt")
        except (OSError, NotImplementedError):
            pass
        if not made:
            self.skipTest("no FIFO/symlink support")
        self.app_script()
        mappings = [
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }']
        mappings += [
            '"FileMapping" { "LocalPath" "%s" "DepotPath" "." }'
            % name for name in made]
        self.depot_script(mappings=mappings)
        for extra in ((), ("--scan-content",)):
            code, payload, _ = self.run_scripts(None, *extra)
            self.assertEqual(code, 0, payload)  # warnings only
            warned = [f["path"] for f in payload["findings"]
                      if f["code"] == "SRD043"]
            self.assertEqual(sorted(warned), sorted(made), payload)

    def test_secret_filename_variants_in_final_set(self):
        names = ("app.keystore", "app.jks", "key.ppk", "key.asc",
                 "key.gpg", ".npmrc", ".pypirc", ".netrc",
                 "auth.json", "token.txt", "secret.txt",
                 "wallet.dat", "mycredentials.json")
        for name in names:
            self.write_content(name, b"x")
        self.clean_pair()
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1, payload)
        flagged = {f["path"] for f in payload["findings"]
                   if f["code"] == "SRD128"}
        self.assertTrue(set(names) <= flagged, flagged)

    def test_flagged_folder_exe_empty_and_app_launcher(self):
        self.write_content(".git/game.exe",
                           make_pe(imports=["KERNEL32.dll"]))
        self.write_content("empty.dat", b"")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" ".git/game.exe" '
            '"DepotPath" ".git" }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "empty.dat" '
            '"DepotPath" "." }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 0, payload)  # warnings only
        self.assert_code(payload, "SRD143")
        self.assert_code(payload, "SRD144")
        self.assert_code(payload, "SRD017")
        # Plain text with only the execute bit is not a launcher;
        # a shebang script in the bundle is.
        if os.name == "nt":
            self.skipTest("execute bit semantics differ on Windows")
        launcher = self.write_content(
            "Game.app/Contents/MacOS/Game", b"just text\n")
        launcher.chmod(0o755)
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" '
            '"Game.app/Contents/MacOS/Game" '
            '"DepotPath" "Game.app/Contents/MacOS" }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }'])
        _code, payload, _ = self.run_scripts()
        self.assert_code(payload, "SRD143")
        launcher.write_bytes(b"#!/bin/sh\nexec ./game\n")
        launcher.chmod(0o755)
        _code, payload, _ = self.run_scripts()
        self.assert_no_code(payload, "SRD143")

    def test_duplicate_copies_reported_once_per_source(self):
        self.write_content("steam_appid.txt", b"1000")
        self.write_content("output.log", b"x")
        self.app_script()
        self.depot_script(mappings=[
            '"FileMapping" { "LocalPath" "game.exe" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "data.pak" '
            '"DepotPath" "." }',
            '"FileMapping" { "LocalPath" "steam_appid.txt" '
            '"DepotPath" "a" }',
            '"FileMapping" { "LocalPath" "steam_appid.txt" '
            '"DepotPath" "b" }',
            '"FileMapping" { "LocalPath" "output.log" '
            '"DepotPath" "a" }',
            '"FileMapping" { "LocalPath" "output.log" '
            '"DepotPath" "b" }'])
        code, payload, _ = self.run_scripts()
        self.assertEqual(code, 1, payload)
        self.assertEqual(self.codes(payload).count("SRD126"), 1)
        self.assertEqual(self.codes(payload).count("SRD144"), 1)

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
            location = result["locations"][0]["physicalLocation"]
            self.assertEqual(
                location["artifactLocation"]["uriBaseId"], "SRCROOT")
            self.assertEqual(location["region"],
                             {"startLine": 1, "startColumn": 1})
            self.assertTrue(
                result["partialFingerprints"]["steamReleaseDoctor/v1"])
        self.assertTrue(
            run["originalUriBaseIds"]["SRCROOT"]["uri"].endswith("/"))

    def test_sarif_non_ascii_path_uri_encoding(self):
        self.write("한글 파일.log", "x")
        code, payload, _ = self.sarif()
        uris = [r["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"] for r in payload["runs"][0]
                ["results"]]
        self.assertIn(
            "%ED%95%9C%EA%B8%80%20%ED%8C%8C%EC%9D%BC.log", uris)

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
            # Regression: deeply nested JSON crashed json.loads
            # with RecursionError instead of a usage error.
            "deep.json":
                '{"findings": ' + "[" * 10000 + "]" * 10000 + "}",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                path = self.root / name
                if text is not None:
                    path.write_text(text, encoding="utf-8")
                code, _out, err = self.check("--baseline", str(path))
                self.assertEqual(code, 2)
                self.assertIn("baseline", err)
                self.assertNotIn("Traceback", err)

    def test_write_baseline_bad_target_is_usage_error(self):
        code, _out, err = self.check("--write-baseline", str(self.root))
        self.assertEqual(code, 2)
        self.assertIn("baseline", err)
        code, _out, _err = self.check(
            "--write-baseline", str(self.root / "nope" / "base.json"))
        self.assertEqual(code, 2)

    def test_write_baseline_broken_symlink_is_usage_error(self):
        link = self.root / "baseline-link.json"
        missing = self.root / "missing-target.json"
        try:
            link.symlink_to(missing)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        code, _out, err = self.check("--write-baseline", str(link))
        self.assertEqual(code, 2)
        self.assertIn("not a regular file", err)
        self.assertFalse(missing.exists())

    def test_sarif_reports_suppressed_with_suppressions(self):
        self.write("steam_appid.txt", "480")
        baseline = self.root / "baseline.json"
        self.check("--write-baseline", str(baseline))
        code, payload, _ = self.sarif("--baseline", str(baseline))
        self.assertEqual(code, 0)
        run = payload["runs"][0]
        self.assertGreater(run["properties"]["suppressed"], 0)
        self.assertEqual(run["properties"]["summary"]["suppressed"],
                         run["properties"]["suppressed"])
        # Every suppressed finding is present as a result carrying a
        # SARIF suppressions entry, and its rule is included.
        self.assertEqual(len(run["results"]),
                         run["properties"]["suppressed"])
        rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertEqual(result["suppressions"][0]["kind"],
                             "external")
            self.assertEqual(result["suppressions"][0]["status"],
                             "accepted")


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
            self.assertIn(
                '<th scope="col" class="%s">%s</th>' % (cls, header), out)
            self.assertIn('<td class="%s">' % cls, out)
        self.assertIn("<caption>Findings</caption>", out)
        self.assertIn("SRD038", out)

    def test_html_table_column_width_css(self):
        code, out, _ = self.check("--format", "html")
        self.assertEqual(code, 0)
        # Severity/code never wrap letter by letter; they shrink to
        # their content while message/hint take the remaining width.
        # Path wraps within a bounded column so a very long path does
        # not push message/hint far off-screen on mobile.
        self.assertIn(
            ".col-severity, .col-code {\n"
            "  white-space: nowrap; width: 1%; }", out)
        self.assertIn(
            ".col-path { max-width: 24rem; "
            "overflow-wrap: anywhere; }", out)
        self.assertIn(
            ".col-path code { overflow-wrap: anywhere; }", out)
        self.assertNotIn(".col-code, .col-path", out)
        self.assertIn(
            ".col-message, .col-hint {\n"
            "  min-width: 16rem; overflow-wrap: anywhere; }", out)
        # A long path scrolls inside the wrapper instead of pushing
        # the table past the viewport.
        self.assertIn(".table-wrap { overflow-x: auto; }", out)
        self.assertIn("min-width: 60rem", out)

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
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
        self.assertIn("<caption>Suppressed findings</caption>", details)
        self.assertIn("SRD001", details)
        self.assertIn("steam_appid.txt", details)

    def _assets_dir(self):
        assets = self.root / "assets"
        assets.mkdir(exist_ok=True)
        return assets

    def test_html_asset_preview_contact_sheet(self):
        assets = self._assets_dir()
        self.write("header_capsule.png", make_png(920, 430),
                   base=assets)
        self.write("small_capsule.png", make_png(462, 174),
                   base=assets)
        self.write("main_capsule.jpg", make_jpeg(1232, 706),
                   base=assets)
        self.write("library_logo.png",
                   make_png(1280, 400, color_type=6), base=assets)
        for i in range(5):
            self.write("screenshot_%d.png" % i,
                       make_png(1920, 1080) + bytes([i]),
                       base=assets)
        code, out, _ = self.check("--format", "html",
                                  "--assets", str(assets))
        self.assertIn("Artwork preview", out)
        self.assertIn("data:image/png;base64,", out)
        self.assertIn("data:image/jpeg;base64,", out)
        for label in ("Header capsule", "Small capsule",
                      "Main capsule", "Vertical capsule",
                      "Library capsule", "Library header",
                      "Library hero", "Library logo", "Screenshot"):
            self.assertIn("<h3>%s</h3>" % label, out)
        self.assertIn("header_capsule.png", out)
        self.assertIn("920x430", out)
        self.assertIn("required: 920x430", out)
        # Small capsule at Steam's auto-generated sizes, one embed.
        self.assertIn("asset-small-184", out)
        self.assertIn("184x69", out)
        self.assertIn("120x45", out)
        # Each embedded image appears once as a CSS variable and
        # is reused by the contact sheet and the mockups.
        self.assertEqual(out.count("data:image/"), 9)
        self.assertIn("Approximate store and library mockups", out)
        self.assertIn("Approximate preview only", out)
        for heading in ("Store page top", "Search / list row",
                        "Home carousel", "Sale card", "Library grid",
                        "Recently played", "Library detail"):
            self.assertIn(heading, out)
        self.assertIn("Library hero: missing", out)
        # Logo over a checkerboard; missing slots are placeholders.
        self.assertIn("asset-checkerboard", out)
        self.assertIn("asset-card-missing", out)
        self.assertIn(">Missing</p>", out)
        self.assertNotIn("<script", out)

    def test_html_mockup_prefers_ok_representative(self):
        assets = self._assets_dir()
        self.write("header_capsule.png", make_png(100, 100),
                   base=assets)
        self.write("header_capsule_2.png", make_png(920, 430),
                   base=assets)
        self.write("library_hero.png", make_png(3840, 1240),
                   base=assets)
        self.write("library_logo.png",
                   make_png(1280, 400, color_type=6), base=assets)
        code, out, _ = self.check("--format", "html",
                                  "--assets", str(assets))
        mockups = out[out.index("Approximate store"):out.index(
            'class="asset-grid"')]
        self.assertIn("header_capsule_2.png", mockups)
        self.assertNotIn("header_capsule.png", mockups)
        self.assertIn("mockup-safe-area", mockups)
        self.assertIn("safe area 860x380", mockups)
        self.assertIn("mockup-hero-logo", mockups)
        self.assertNotIn("<script", out)

    def test_html_mockup_2b_controls_and_page_background(self):
        assets = self._assets_dir()
        self.write("page_background.png", make_png(1438, 810),
                   base=assets)
        self.write("library_hero.png", make_png(3840, 1240),
                   base=assets)
        self.write("library_logo.png",
                   make_png(1280, 400, color_type=6), base=assets)
        for i in range(3):
            self.write("screenshot_%d.png" % i,
                       make_png(1920, 1080) + bytes([i]),
                       base=assets)
        code, out, _ = self.check("--format", "html",
                                  "--assets", str(assets))
        mockups = out[out.index("Approximate store"):out.index(
            'class="asset-grid"')]
        # Page background applied behind the store mockup, reusing
        # the single embedded copy (6 images embedded in total).
        self.assertIn("mockup-store-has-bg", mockups)
        self.assertIn("Page background applied:", mockups)
        self.assertIn("page_background.png", mockups)
        self.assertEqual(out.count("data:image/"), 6)
        # Screenshot picker: one radio per screenshot, first
        # checked, thumbnail labels bound to the radios.
        self.assertEqual(mockups.count('name="mockup-screenshot"'), 3)
        self.assertIn('id="srd-shot-1" checked', mockups)
        self.assertIn('for="srd-shot-3"', mockups)
        self.assertIn("mockup-shot-layer-3", mockups)
        self.assertIn("#srd-shot-3:checked", out)
        # Logo position radios plus safe-area toggle, CSS only.
        self.assertEqual(
            mockups.count('name="mockup-logo-position"'), 5)
        self.assertIn('id="srd-logo-bottom-left" checked', mockups)
        self.assertIn('for="srd-logo-center"', mockups)
        self.assertIn('id="srd-safe-area" checked', mockups)
        self.assertIn("#srd-logo-center:checked", out)
        self.assertIn("#srd-safe-area:not(:checked)", out)
        self.assertNotIn("<script", out)

    def test_html_mockup_page_background_absent_note(self):
        assets = self._assets_dir()
        self.write("header_capsule.png", make_png(920, 430),
                   base=assets)
        code, out, _ = self.check("--format", "html",
                                  "--assets", str(assets))
        mockups = out[out.index("Approximate store"):out.index(
            'class="asset-grid"')]
        self.assertIn("Page background: not supplied", mockups)
        self.assertNotIn("mockup-store-has-bg", mockups)
        # No screenshots: missing placeholder, no picker radios.
        self.assertNotIn('name="mockup-screenshot"', mockups)
        self.assertIn("Screenshot: missing", mockups)
        # No hero: no logo-position controls.
        self.assertNotIn('name="mockup-logo-position"', mockups)

    def test_html_no_asset_preview_without_assets(self):
        code, out, _ = self.check("--format", "html")
        self.assertEqual(code, 0)
        self.assertNotIn("Artwork preview", out)
        self.assertNotIn("data:image/", out)

    @unittest.skipIf(os.name == "nt", "Windows cannot create these names")
    def test_html_asset_preview_omissions_and_escaping(self):
        assets = self._assets_dir()
        # Wrong size but embeddable, hostile filename.
        self.write("<script>_header.png", make_png(100, 100),
                   base=assets)
        # Valid WEBP: checked, but never embedded.
        self.write("small_capsule.webp", make_webp_vp8(462, 174),
                   base=assets)
        # Over the per-file preview cap.
        self.write("main_capsule.png",
                   make_png(1232, 706) + b"\x00" * (6 * srd.MIB),
                   base=assets)
        # Corrupt asset: shown as a damaged card, not embedded.
        self.write("vertical_capsule.png", b"not an image at all",
                   base=assets)
        code, out, _ = self.check("--format", "html",
                                  "--assets", str(assets))
        self.assertIn("&lt;script&gt;_header.png", out)
        self.assertNotIn("<script", out)
        self.assertIn("wrong size", out)
        self.assertIn("format webp", out)
        self.assertIn("preview embeds PNG/JPG only", out)
        self.assertNotIn("data:image/webp", out)
        self.assertIn("over the 5 MiB per-file preview cap", out)
        self.assertIn("corrupt or unreadable", out)
        # Only the header PNG was embedded.
        self.assertEqual(out.count("data:image/png;base64,"), 1)

    def test_html_asset_preview_total_cap_and_screenshot_limit(self):
        assets = self._assets_dir()
        for i in range(12):
            self.write("screenshot_%02d.png" % i,
                       make_png(1920, 1080) + bytes([i]) * 64,
                       base=assets)
        old_total = srd.ASSET_PREVIEW_MAX_TOTAL_BYTES
        srd.ASSET_PREVIEW_MAX_TOTAL_BYTES = 200
        try:
            code, out, _ = self.check("--format", "html",
                                      "--assets", str(assets))
        finally:
            srd.ASSET_PREVIEW_MAX_TOTAL_BYTES = old_total
        self.assertIn("total preview cap", out)
        self.assertIn("2 more screenshot(s) not shown", out)
        self.assertLessEqual(out.count("data:image/png;base64,"), 2)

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

    def test_output_hardlink_alias_is_usage_error(self):
        # Regression: path-string comparison missed hardlink
        # aliases, so the report overwrote the baseline.
        original = self.root / "baseline.json"
        original.write_text('{"findings": []}', encoding="utf-8")
        alias = self.root / "alias.json"
        try:
            os.link(original, alias)
        except (OSError, NotImplementedError):
            self.skipTest("hardlinks unavailable")
        for extra in (("--write-baseline", str(original),
                       "--output", str(alias)),
                      ("--baseline", str(original),
                       "--output", str(alias)),
                      ("--baseline", str(original),
                       "--output", str(original))):
            with self.subTest(extra=extra):
                code, _out, err = self.check(*extra)
                self.assertEqual(code, 2)
                self.assertIn("--output", err)
                self.assertIn("same file", err)
                self.assertEqual(
                    original.read_text(encoding="utf-8"),
                    '{"findings": []}')
        # Regenerating a baseline in place stays allowed.
        code, _out, _err = self.check("--baseline", str(original),
                                      "--write-baseline", str(original))
        self.assertEqual(code, 0)
        data = json.loads(original.read_text(encoding="utf-8"))
        self.assertEqual(data["tool"], "steam-release-doctor")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no mkfifo")
    def test_output_trailing_slash_does_not_bypass_protection(self):
        # Regression: lexists("fifo/") is False while open()
        # normalizes, so --output <fifo>/ blocked forever and
        # --output <link>/ followed the symlink.
        fifo = self.root / "report.fifo"
        os.mkfifo(fifo)
        for suffix in ("/", "/."):
            with self.subTest(suffix=suffix):
                code, _out, err = self.check(
                    "--output", str(fifo) + suffix)
                self.assertEqual(code, 2)
                self.assertIn("not a regular file", err)
                code, _out, err = self.check(
                    "--write-baseline", str(fifo) + suffix)
                self.assertEqual(code, 2)
                self.assertIn("not a regular file", err)

    def test_output_trailing_slash_symlinks_are_usage_errors(self):
        target = self.root / "target.txt"
        target.write_text("keep", encoding="utf-8")
        link = self.root / "link.txt"
        broken = self.root / "broken.txt"
        missing = self.root / "missing.txt"
        try:
            link.symlink_to(target)
            broken.symlink_to(missing)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        for path in (link, broken):
            with self.subTest(path=str(path)):
                code, _out, err = self.check(
                    "--output", str(path) + "/")
                self.assertEqual(code, 2)
                self.assertIn("not a regular file", err)
                code, _out, err = self.check(
                    "--write-baseline", str(path) + "/")
                self.assertEqual(code, 2)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        self.assertFalse(missing.exists())

    def test_output_trailing_slash_regular_file_overwrite_noted(self):
        target = self.root / "report.txt"
        target.write_text("old", encoding="utf-8")
        code, _out, err = self.check("--output", str(target) + "/")
        self.assertEqual(code, 0)
        self.assertIn("overwrote existing report", err)
        self.assertIn("Result: PASS",
                      target.read_text(encoding="utf-8"))

    def test_output_inside_build_is_usage_error(self):
        # A report inside the build would ship with the game; a
        # new steam_appid.txt would fail the next run.
        for name in ("report.txt", "steam_appid.txt", "game.exe"):
            with self.subTest(name=name):
                target = self.build / name
                before = (target.read_bytes()
                          if target.exists() else None)
                code, _out, err = self.check(
                    "--output", str(target))
                self.assertEqual(code, 2)
                self.assertIn("inside the build directory", err)
                after = (target.read_bytes()
                         if target.exists() else None)
                self.assertEqual(after, before)
        nested = self.build / "sub" / "report.txt"
        code, _out, err = self.check("--output", str(nested))
        self.assertEqual(code, 2)
        self.assertFalse(nested.exists())
        # The baseline must not land in the build either, and a
        # rejected output writes no baseline as a side effect.
        baseline = self.root / "baseline.json"
        code, _out, err = self.check(
            "--output", str(self.build / "report.txt"),
            "--write-baseline", str(baseline))
        self.assertEqual(code, 2)
        self.assertFalse(baseline.exists())
        code, _out, err = self.check(
            "--write-baseline", str(self.build / "baseline.json"))
        self.assertEqual(code, 2)
        self.assertFalse((self.build / "baseline.json").exists())

    def test_output_over_input_files_is_usage_error(self):
        config = self.root / "doctor.json"
        config.write_text("{}", encoding="utf-8")
        disclosure = self.root / "ai.md"
        disclosure.write_text("Pre-Generated: none",
                              encoding="utf-8")
        assets = self.root / "assets"
        assets.mkdir()
        cases = [
            (config, ("--config", str(config))),
            (disclosure, ("--ai-disclosure", str(disclosure))),
            (assets / "report.txt", ("--assets", str(assets))),
        ]
        for target, extra in cases:
            with self.subTest(target=str(target)):
                before = (target.read_bytes()
                          if target.exists() else None)
                code, _out, err = self.check(
                    *extra, "--output", str(target))
                self.assertEqual(code, 2)
                self.assertIn("--output", err)
                after = (target.read_bytes()
                         if target.exists() else None)
                self.assertEqual(after, before)

    def test_output_preserves_permissions_and_leaves_no_temp(self):
        target = self.root / "report.txt"
        target.write_text("old", encoding="utf-8")
        os.chmod(target, 0o640)
        code, _out, _err = self.check("--output", str(target))
        self.assertEqual(code, 0)
        if os.name != "nt":  # Windows only has a read-only bit
            self.assertEqual(
                stat.S_IMODE(target.stat().st_mode), 0o640)
        leftovers = [p.name for p in self.root.iterdir()
                     if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


@unittest.skipIf(os.name == "nt", "Windows cannot create these names")
class TestInvalidUtf8Filename(DoctorTestCase):
    """Invalid UTF-8 filename bytes must not break any output."""

    def setUp(self):
        super().setUp()
        # 0xff 0xfe is not valid UTF-8; on POSIX it reaches Python
        # as surrogateescape characters.
        self.bad_name = os.fsdecode(b"\xff\xfe.pdb")
        try:
            self.write(self.bad_name, b"x")
        except (OSError, UnicodeEncodeError):
            self.skipTest("filesystem rejects invalid UTF-8 names")
        if "\udcff" not in self.bad_name:
            self.skipTest("filename encoding is not surrogateescape")

    def test_all_formats_emit_valid_utf8(self):
        for fmt in ("text", "json", "github", "sarif", "html"):
            with self.subTest(format=fmt):
                code, out, err = self.check("--format", fmt)
                self.assertEqual(code, 0)  # .pdb is a warning
                # Must encode as UTF-8 without lone surrogates.
                out.encode("utf-8")
                err.encode("utf-8")
                self.assertNotIn("\udcff", out)
                if fmt in ("json", "sarif"):
                    json.loads(out)
                if fmt == "sarif":
                    # Replacement character, percent-encoded.
                    self.assertIn("%EF%BF%BD%EF%BF%BD.pdb", out)
                else:
                    self.assertIn("\ufffd\ufffd.pdb", out)

    def test_output_file_all_formats_valid_utf8(self):
        for fmt in ("text", "json", "github", "sarif", "html"):
            with self.subTest(format=fmt):
                target = self.root / ("invalid-report." + fmt)
                code, out, err = self.check("--format", fmt,
                                            "--output", str(target))
                self.assertEqual(code, 0)
                self.assertEqual(out, "")
                err.encode("utf-8")
                text = target.read_bytes().decode("utf-8")
                self.assertTrue(text.strip())
                if fmt in ("json", "sarif"):
                    json.loads(text)

    def test_baseline_round_trip_with_invalid_utf8_name(self):
        baseline = self.root / "invalid-baseline.json"
        code, _out, err = self.check("--write-baseline",
                                     str(baseline))
        self.assertEqual(code, 0)
        err.encode("utf-8")
        # The baseline file itself is valid UTF-8 and still matches
        # the original (surrogateescape) path on re-read.
        baseline.read_bytes().decode("utf-8")
        code, payload = self.check_json("--baseline", str(baseline),
                                        "--fail-on", "warning")
        self.assertEqual(code, 0, payload)
        self.assert_no_code(payload, "SRD009")
        self.assertGreaterEqual(payload["summary"]["suppressed"], 1)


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

    def test_check_scripts_output_inside_scripts_is_usage_error(self):
        # A new app_build*.vdf in the scripts folder would break
        # the next run; overwriting a script destroys the input.
        self.clean_pair()
        for name in ("app_build_999.vdf", "report.txt"):
            with self.subTest(name=name):
                target = self.scripts / name
                code, _out, err = self.run_cli(
                    "check-scripts", str(self.scripts),
                    "--output", str(target))
                self.assertEqual(code, 2)
                self.assertIn("inside the scripts directory", err)
                self.assertFalse(target.exists())


class TestContractStability(DoctorTestCase):
    """1.x contract: version, rule codes, completion, JSON, exit codes."""

    def test_version_is_1_1_0_everywhere(self):
        self.assertEqual(srd.__version__, "1.7.0")
        pyproject = (Path(__file__).resolve().parent.parent
                     / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.7.0"', pyproject)
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stdout(io.StringIO()) as out:
                srd.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(out.getvalue().strip(),
                         "steam-release-doctor 1.7.0")

    def test_rule_codes_complete_and_described(self):
        expected = ({"SRD%03d" % n for n in range(1, 92)}
                    | {"SRD%03d" % n for n in range(100, 148)})
        self.assertEqual(set(srd.RULE_DESCRIPTIONS), expected)
        self.assertEqual(len(srd.RULE_DESCRIPTIONS), 139)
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
                           for s in act.option_strings}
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
        outputs = {}
        for argv in (["--help"], ["check", "--help"],
                     ["check-scripts", "--help"],
                     ["init-config", "--help"],
                     ["completion", "--help"]):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stdout(io.StringIO()) as out:
                    srd.main(argv)
            self.assertEqual(ctx.exception.code, 0, argv)
            self.assertIn("usage:", out.getvalue(), argv)
            outputs[argv[0]] = " ".join(out.getvalue().split())
            self.assertIn(
                "exit codes: 0 = pass, 1 = findings meet the "
                "--fail-on threshold, 2 = usage or input/output error",
                outputs[argv[0]], argv)
        for command in ("check", "check-scripts"):
            self.assertIn("report format (default text)",
                          outputs[command], command)
            self.assertIn(
                "minimum finding severity that makes the command fail "
                "(default error; a config file may set it)",
                outputs[command], command)
        self.assertIn(
            "config file to write (default steam-release-doctor.json; "
            "an existing file is not overwritten)",
            outputs["init-config"])


class TestLinearTimeScanning(unittest.TestCase):
    """Input that made a regex rescan the rest of the text from every
    position; each case used to take minutes or more."""

    SIZE = 300000

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_json(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        start = time.monotonic()
        with redirect_stdout(out), redirect_stderr(err):
            srd.main(["check", str(self.root / "build"),
                      "--format", "json", *argv])
        self.assertLess(time.monotonic() - start, 30, argv)
        return [f["code"] for f in json.loads(out.getvalue())["findings"]]

    def build(self, files):
        build = self.root / "build"
        build.mkdir(exist_ok=True)
        (build / "game.exe").write_bytes(make_pe())
        for name, text in files.items():
            (build / name).write_text(text, encoding="utf-8")

    def test_secret_scan(self):
        self.build({
            "jwt.txt": "-eyJ" * (self.SIZE // 4),
            "url.txt": "a-" * (self.SIZE // 2) + "://",
            "assign.txt": "token" * (self.SIZE // 5) + " " * 1000,
        })
        self.assertNotIn("SRD013", self.run_json())

    def test_secrets_are_still_found(self):
        segment = "Ab1_" * 40
        for text in (
                "session-eyJ%s.%s.%s" % (segment * 20, segment, segment),
                "see my-app-https://bob:hunter2hunter2@db.internal/x",
                "x" * 5000 + " git+ssh://bob:hunter2hunter2@db.internal"):
            with self.subTest(text=text[:20]):
                self.build({"config.txt": text})
                self.assertIn("SRD013", self.run_json())

    def test_store_copy_and_disclosure_drafts(self):
        self.build({})
        for text in ("1" * self.SIZE, "1," * (self.SIZE // 2),
                     "a-" * (self.SIZE // 2), "a" * self.SIZE,
                     "<!--" * (self.SIZE // 4),
                     "<insert" * (self.SIZE // 7),
                     "# a" + " " * self.SIZE + "b",
                     "Languages: " + "(" * self.SIZE,
                     "System requirements: " + "mac" * (self.SIZE // 3)):
            with self.subTest(text=text[:24]):
                draft = self.root / "draft.txt"
                draft.write_text(text, encoding="utf-8")
                self.run_json("--store-copy", str(draft))
                self.run_json("--ai-disclosure", str(draft))

    def test_heading_labels_with_colons_and_spaces(self):
        sections = srd._parse_store_copy(
            "##   Tags  :  \nrpg\n# not a label:\n#:\n### Languages\nen\n")
        self.assertEqual(sections["tags"], "rpg\n# not a label:\n#:")
        self.assertEqual(sections["languages"], "en")

    def test_html_comments_dropped(self):
        self.assertEqual(
            srd._drop_html_comments("a<!-- x\n -->b<!-- open"),
            "a b<!-- open")
        self.assertEqual(srd._drop_html_comments("plain"), "plain")


if __name__ == "__main__":
    unittest.main()
