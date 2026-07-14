"""
signatures.py
Magic-byte signature table and low level content sniffing.
No third-party dependencies - pure stdlib, so this runs anywhere Python 3.8+ runs.
"""

from __future__ import annotations
from typing import Optional

# (type_name, extensions, magic_bytes, offset)
# extensions are what a file of this real type is expected/allowed to carry
SIGNATURES = [
    ("PNG",   {".png"},                 b"\x89PNG\r\n\x1a\n", 0),
    ("JPEG",  {".jpg", ".jpeg"},        b"\xff\xd8\xff", 0),
    ("GIF",   {".gif"},                 b"GIF8", 0),
    ("BMP",   {".bmp"},                 b"BM", 0),
    ("WEBP",  {".webp"},                b"WEBP", 8),
    ("PDF",   {".pdf"},                 b"%PDF-", 0),
    ("ZIP",   {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"}, b"PK\x03\x04", 0),
    ("ZIP_EMPTY", {".zip"},             b"PK\x05\x06", 0),
    ("GZIP",  {".gz", ".tgz"},          b"\x1f\x8b", 0),
    ("RAR",   {".rar"},                 b"Rar!\x1a\x07", 0),
    ("7Z",    {".7z"},                  b"7z\xbc\xaf\x27\x1c", 0),
    ("ELF",   set(),                    b"\x7fELF", 0),          # never a valid upload type
    ("PE_EXE",set(),                    b"MZ", 0),                # never a valid upload type
    ("MACH_O",set(),                    b"\xfe\xed\xfa\xce", 0),  # never a valid upload type
    ("MACH_O64",set(),                  b"\xfe\xed\xfa\xcf", 0),
]

# Executable / script signatures that should NEVER appear inside an "image" or "document" upload
DANGEROUS_TYPES = {"ELF", "PE_EXE", "MACH_O", "MACH_O64"}

SCRIPT_SHEBANGS = (b"#!/bin/sh", b"#!/bin/bash", b"#!/usr/bin/env", b"#!/bin/python", b"#!/usr/bin/python")

# Text patterns that indicate active content hidden inside an "image" (SVG/HTML polyglot attacks)
ACTIVE_CONTENT_PATTERNS = [
    b"<script", b"javascript:", b"onerror=", b"onload=", b"<iframe",
    b"<?php", b"<%", b"eval(", b"document.cookie", b"<embed", b"<object",
]


def sniff_type(data: bytes) -> Optional[str]:
    """Return the detected type name based on magic bytes, or None if unrecognized."""
    for name, _exts, magic, offset in SIGNATURES:
        if data[offset:offset + len(magic)] == magic:
            return name
    return None


def has_shebang(data: bytes) -> bool:
    head = data[:64]
    return any(head.startswith(s) for s in SCRIPT_SHEBANGS)


def find_active_content(data: bytes) -> list[str]:
    """Scan (a prefix of) the file for embedded script/active-content markers."""
    hits = []
    lower = data.lower()
    for pattern in ACTIVE_CONTENT_PATTERNS:
        if pattern in lower:
            hits.append(pattern.decode(errors="ignore"))
    return hits


def allowed_extensions_for(type_name: str) -> set[str]:
    for name, exts, _magic, _offset in SIGNATURES:
        if name == type_name:
            return exts
    return set()
