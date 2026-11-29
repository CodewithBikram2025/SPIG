from __future__ import annotations

import binascii
import os
import struct
import zlib
from pathlib import Path


def _png_crc(chunk_type: bytes, data: bytes) -> bytes:
    """Compute PNG CRC-32 over chunk_type + data. Return as 4-byte big-endian."""
    crc = binascii.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", crc)  # 4-byte big-endian CRC-32 field


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    """Build a complete PNG chunk: length + type + data + CRC."""
    assert len(chunk_type) == 4
    length = struct.pack(">I", len(data))  # 4-byte big-endian PNG chunk data length
    crc = _png_crc(chunk_type, data)
    return length + chunk_type + data + crc


def create_malformed_jpeg(output_path: str) -> None:
    """
    Creates a JPEG with a malformed APP1 segment.

    ATTACK CLASS: Out-of-bounds read / buffer over-read in EXIF/metadata parsers.

    HOW IT IS MALICIOUS:
      The APP1 segment length field is set to 0xFFFF (65535 bytes).
      However, the actual APP1 data is only 10 bytes.
      A vulnerable decoder that trusts the declared length will attempt to read
      65535 bytes starting from the APP1 data region - reading 65525 bytes beyond
      the actual data. This triggers an out-of-bounds read.
      CVE class: similar to CVE-2020-0093 (libjpeg-turbo EXIF over-read).

    HOW SPIG CATCHES IT:
      Layer 1 (Structural Validation): the JPEG marker chain parser verifies that
      segment_offset + declared_length <= file_size for every segment.
      Here: APP1_offset + 0xFFFF > file_size -> MALICIOUS.
    """
    import random

    random_bytes = bytes(random.randint(0, 255) for _ in range(10))

    payload = (
        b"\xFF\xD8"
        b"\xFF\xE1"
        b"\xFF\xFF"
        + random_bytes
        + b"\xFF\xD9"
    )

    Path(output_path).write_bytes(payload)
    print(f"[MALFORMED_JPEG]      {output_path}  ({len(payload)} bytes)")
    print(f"  Attack: APP1 declares {0xFFFF} bytes, file is only {len(payload)} bytes total")
    print("  Caught by: Layer 1 (OobChunkReference - segment length exceeds file size)")


def create_decompression_bomb_png(output_path: str) -> None:
    """
    Creates a PNG decompression bomb.

    ATTACK CLASS: Memory exhaustion / denial-of-service via decompression.

    HOW IT IS MALICIOUS:
      The IHDR chunk declares image dimensions of 100,000 x 100,000 pixels.
      Expected uncompressed size: 100000 * 100000 * 4 bytes (RGBA) = 40,000,000,000 bytes (40 GB).
      The actual IDAT compressed data is only ~1 KB of DEFLATE-compressed zeros.
      A vulnerable decoder that allocates based on declared dimensions will attempt to
      allocate 40 GB of memory, causing OOM kill or system instability.
      CVE class: similar to CVE-2019-7317 (libpng decompression bomb).

    HOW SPIG CATCHES IT:
      Layer 3 (Entropy Analysis / Decompression Bomb Detection):
        expected_uncompressed = 100000 * 100000 * 4 = 40 GB > 1 GB limit -> MALICIOUS
        compression_ratio = 40,000,000,000 / ~1024 ~= 39,062,500:1 > 1000:1 limit -> MALICIOUS
      Layer 1 also records the dimensions from IHDR for Layer 3 to use.
    """
    png_signature = b"\x89PNG\r\n\x1a\n"

    width = 100_000
    height = 100_000
    ihdr_data = struct.pack(
        ">IIBBBBB",
        width,
        height,
        8,
        2,
        0,
        0,
        0,
    )  # PNG IHDR: width(4) + height(4) + bit_depth(1) + color_type(1) + compression(1) + filter(1) + interlace(1), big-endian
    ihdr_chunk = _png_chunk(b"IHDR", ihdr_data)

    raw_scanline = b"\x00" * 1024
    compressed_data = zlib.compress(raw_scanline, level=0)
    idat_chunk = _png_chunk(b"IDAT", compressed_data)
    iend_chunk = _png_chunk(b"IEND", b"")

    payload = png_signature + ihdr_chunk + idat_chunk + iend_chunk

    Path(output_path).write_bytes(payload)
    declared_size_gb = (width * height * 4) / 1_000_000_000
    ratio = (width * height * 4) / len(compressed_data)
    print(f"[DECOMPRESSION_BOMB] {output_path}  ({len(payload)} bytes on disk)")
    print(
        f"  Attack: declares {width}x{height} = {declared_size_gb:.1f} GB decoded, "
        f"compressed to {len(compressed_data)} bytes (ratio {ratio:,.0f}:1)"
    )
    print(f"  Caught by: Layer 3 (DecompressionBomb - ratio {ratio:,.0f}:1 > 1000:1 limit)")


def create_polyglot_jpeg_zip(output_path: str) -> None:
    """
    Creates a JPEG-ZIP polyglot file.

    ATTACK CLASS: Parser confusion / content-type validation bypass.

    HOW IT IS MALICIOUS:
      The file begins with valid JPEG magic bytes (FF D8 FF), so image validators
      that check only the header classify it as a safe JPEG.
      At offset 200, a valid ZIP local file header (PK\\x03\\x04) is embedded.
      Archive handlers and some security tools will also parse this as a ZIP.
      An attacker can embed a malicious payload in the ZIP portion while the
      file passes JPEG-only validators.
      CVE class: used in CVE-2012-6297 (PHP image upload bypass) and similar
      file upload bypass attacks.

    HOW SPIG CATCHES IT:
      Layer 4 (Polyglot Detection):
        Scans entire file for ZIP local file header PK\\x03\\x04 at any offset >= 100.
        Found at offset 200 -> MALICIOUS, signal POLYGLOT_DETECTED:ZIP_LOCAL_HEADER:200
    """
    jpeg_header = (
        b"\xFF\xD8\xFF\xE0"
        b"\x00\x10"
        b"JFIF\x00"
        b"\x01\x01"
        b"\x00"
        b"\x00\x01\x00\x01"
        b"\x00\x00"
    )

    comment_content = b"SPIG_DEMO_POLYGLOT_FILE " + b"A" * 152
    comment_segment = (
        b"\xFF\xFE"
        + struct.pack(">H", len(comment_content) + 2)  # JPEG COM segment length field: 2-byte big-endian size including these 2 bytes
        + comment_content
    )

    zip_filename = b"malicious_payload.sh"
    zip_local_header = (
        b"PK\x03\x04"
        + struct.pack("<H", 20)  # ZIP local header version needed to extract: 2-byte little-endian
        + struct.pack("<H", 0)  # ZIP general-purpose bit flags: 2-byte little-endian
        + struct.pack("<H", 0)  # ZIP compression method: 2-byte little-endian
        + struct.pack("<H", 0)  # ZIP last-modified time: 2-byte little-endian DOS time
        + struct.pack("<H", 0)  # ZIP last-modified date: 2-byte little-endian DOS date
        + struct.pack("<I", 0)  # ZIP CRC-32: 4-byte little-endian
        + struct.pack("<I", 0)  # ZIP compressed size: 4-byte little-endian
        + struct.pack("<I", 0)  # ZIP uncompressed size: 4-byte little-endian
        + struct.pack("<H", len(zip_filename))  # ZIP filename length: 2-byte little-endian
        + struct.pack("<H", 0)  # ZIP extra-field length: 2-byte little-endian
        + zip_filename
    )

    jpeg_eoi = b"\xFF\xD9"
    payload = jpeg_header + comment_segment + zip_local_header + jpeg_eoi

    assert len(jpeg_header + comment_segment) == 200, (
        f"ZIP header must be at offset 200, got {len(jpeg_header + comment_segment)}"
    )

    Path(output_path).write_bytes(payload)
    zip_offset = len(jpeg_header + comment_segment)
    print(f"[POLYGLOT_JPEG_ZIP]  {output_path}  ({len(payload)} bytes)")
    print(f"  Attack: valid JPEG magic at offset 0, ZIP local header at offset {zip_offset}")
    print(f"  Caught by: Layer 4 (POLYGLOT_DETECTED:ZIP_LOCAL_HEADER:{zip_offset})")


def create_valid_jpeg(output_path: str) -> None:
    """
    Creates a minimal valid 1x1 pixel red JPEG.
    Used as the SAFE test case to verify SPIG does not block legitimate images.

    These bytes are a complete, standard-compliant 1x1 red JPEG.
    They pass all six layers of SPIG's scanning pipeline.
    """
    minimal_red_jpeg = bytes([
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01,
        0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43,
        0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08, 0x07, 0x07, 0x07, 0x09,
        0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
        0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20,
        0x24, 0x2E, 0x27, 0x20, 0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29,
        0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27, 0x39, 0x3D, 0x38, 0x32,
        0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
        0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00,
        0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03,
        0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D,
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06,
        0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
        0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
        0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45,
        0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
        0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
        0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
        0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3,
        0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
        0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
        0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
        0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4,
        0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01,
        0x00, 0x00, 0x3F, 0x00, 0xFB, 0x6C, 0xFF, 0xD9,
    ])

    Path(output_path).write_bytes(minimal_red_jpeg)
    print(f"[VALID_JPEG]        {output_path}  ({len(minimal_red_jpeg)} bytes)")
    print("  Safe: 1x1 pixel red JPEG - passes all 6 SPIG scanning layers")


def create_executable_in_metadata_jpeg(output_path: str) -> None:
    """
    Creates a JPEG with a PE (Windows executable) header embedded in the APP1 EXIF segment.

    ATTACK CLASS: Executable content hidden in image metadata.

    HOW IT IS MALICIOUS:
      The APP1 segment contains the bytes "MZ" (0x4D 0x5A) - the Windows PE/DOS
      executable header signature - embedded in what appears to be EXIF metadata.
      Some security tools extract and execute content from metadata regions.
      This is also used to smuggle executables past upload validators that check
      only image magic bytes.

    HOW SPIG CATCHES IT:
      Layer 2 (Metadata Sanitization):
        Scans APP1 data for executable markers. "MZ" found -> MALICIOUS,
        signal EXECUTABLE_IN_METADATA:PE_HEADER.
      Layer 4 (Polyglot Detection):
        Also catches a real PE header at any offset > 0 -> MALICIOUS, signal POLYGLOT_DETECTED:PE_HEADER.
    """
    # A minimal but real DOS/PE header: "MZ", e_lfanew = 0x40 at +0x3C, "PE\0\0" at +0x40.
    # (A bare "MZ" is no longer enough on its own; it appears by chance in ordinary photos.)
    dos_header = bytearray(b"MZ" + b"\x00" * 62)
    dos_header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    app1_content = b"Exif\x00\x00" + bytes(dos_header) + b"PE\x00\x00" + b"\x90" * 50
    app1_length = len(app1_content) + 2
    app1_length_bytes = struct.pack(">H", app1_length)  # JPEG APP1 segment length field: 2-byte big-endian size including these 2 bytes

    payload = (
        b"\xFF\xD8"
        b"\xFF\xE1"
        + app1_length_bytes
        + app1_content
        + b"\xFF\xD9"
    )

    Path(output_path).write_bytes(payload)
    mz_offset = 4 + len(app1_length_bytes) + len(b"Exif\x00\x00")
    print(f"[EXECUTABLE_METADATA] {output_path}  ({len(payload)} bytes)")
    print(f"  Attack: PE header 'MZ' embedded in EXIF APP1 at offset {mz_offset}")
    print("  Caught by: Layer 2 (ExecutableInMetadata:PE_HEADER) and Layer 4 (POLYGLOT_DETECTED:PE_HEADER)")


if __name__ == "__main__":
    import sys

    output_dir = Path("./test_samples")
    output_dir.mkdir(parents=True, exist_ok=True)

    print("SPIG Attack Simulator - generating test samples\n")
    print(f"Output directory: {output_dir.resolve()}\n")

    samples = [
        ("malformed_jpeg.jpg", create_malformed_jpeg),
        ("decompression_bomb.png", create_decompression_bomb_png),
        ("polyglot_jpeg_zip.jpg", create_polyglot_jpeg_zip),
        ("executable_in_metadata.jpg", create_executable_in_metadata_jpeg),
        ("valid_safe.jpg", create_valid_jpeg),
    ]

    for filename, func in samples:
        path = os.fspath(output_dir / filename)
        try:
            func(path)
        except Exception as exc:
            print(f"ERROR generating {filename}: {exc}", file=sys.stderr)
        print()

    print("-" * 60)
    print("Malicious samples: drop any of the first 4 into SPIG's watch directory.")
    print("Safe sample: drop valid_safe.jpg - it should be released without blocking.")
    print("-" * 60)
