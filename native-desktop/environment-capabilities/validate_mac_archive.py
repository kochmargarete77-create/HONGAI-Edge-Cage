#!/usr/bin/env python3
"""Bounded, read-only ZIP preflight before ditto; never extracts or executes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import struct
import sys
import unicodedata
import zipfile
import zlib

MAX_ARCHIVE = 1_200_000_000
MAX_ENTRIES = 100000
MAX_EXPANDED = 3_000_000_000
MAX_DIRECTORY = 16 * 1024 * 1024
MAX_LINK = 4096
MAX_NAME = 1024
MAX_EXTRA = 16384
MAX_LINK_EXPANSIONS = 64


class ArchiveError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def fail(code):
    raise ArchiveError(code)


def canonical(component):
    # Default Mac volumes fold case and canonically equivalent Unicode names.
    return unicodedata.normalize("NFD", component).casefold()


def entry_parts(name):
    if (not name or len(name.encode("utf-8")) > MAX_NAME or name.startswith("/") or
            "\\" in name or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        fail("ZIP_PATH_NOT_ALLOWED")
    parts = name[:-1].split("/") if name.endswith("/") else name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("ZIP_PATH_NOT_ALLOWED")
    return tuple(canonical(part) for part in parts)


def link_parts(target):
    if (not target or len(target.encode("utf-8")) > MAX_LINK or target.startswith("/") or
            "\\" in target or any(ord(char) < 32 or ord(char) == 127 for char in target)):
        fail("ZIP_LINK_NOT_ALLOWED")
    return tuple(part if part in ("", ".", "..") else canonical(part) for part in target.split("/"))


def resolve_entry(parts, entries):
    # Resolve one component at a time, before processing subsequent '..'.
    # normpath(target) alone is unsafe when an intermediate component is a link.
    pending, resolved, expansions = list(parts), [], 0
    seen = set()
    while pending:
        state = (tuple(resolved), tuple(pending))
        if state in seen:
            fail("ZIP_LINK_CYCLE")
        seen.add(state)
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                fail("ZIP_LINK_ESCAPES_ROOT")
            resolved.pop()
            continue
        key = tuple(resolved + [part])
        entry = entries.get(key)
        if entry is not None and entry["kind"] == "link":
            expansions += 1
            if expansions > MAX_LINK_EXPANSIONS:
                fail("ZIP_LINK_EXPANSION_LIMIT")
            pending = list(entry["target"]) + pending
        else:
            if entry is not None and entry["kind"] == "file" and pending:
                fail("ZIP_FILE_USED_AS_PARENT")
            resolved.append(part)
    return tuple(resolved)


def directory_bounds(file, size):
    # Check the central-directory allocation before ZipFile loads it in memory.
    file.seek(max(0, size - 65557))
    tail = file.read(min(size, 65557))
    position = tail.rfind(b"PK\x05\x06")
    if position < 0 or len(tail) - position < 22:
        fail("ZIP_END_RECORD_INVALID")
    _, disk, start_disk, disk_count, count, length, offset, comment = struct.unpack_from("<4s4H2IH", tail, position)
    eocd = size - len(tail) + position
    if position + 22 + comment != len(tail) or disk or start_disk or disk_count != count:
        fail("ZIP_MULTIDISK_OR_END_RECORD_INVALID")
    boundary = eocd
    if count == 0xFFFF or length == 0xFFFFFFFF or offset == 0xFFFFFFFF:
        if eocd < 20:
            fail("ZIP64_END_RECORD_INVALID")
        file.seek(eocd - 20)
        locator = file.read(20)
        magic, start_disk, zip64_offset, disks = struct.unpack("<4sIQI", locator)
        if magic != b"PK\x06\x07" or start_disk or disks != 1 or zip64_offset + 56 > eocd - 20:
            fail("ZIP64_END_RECORD_INVALID")
        file.seek(zip64_offset)
        record = file.read(56)
        magic, record_length, _, _, disk, start_disk, disk_count, count, length, offset = struct.unpack("<4sQ2H2I4Q", record)
        if (magic != b"PK\x06\x06" or not 44 <= record_length <= 4096 or
                zip64_offset + 12 + record_length != eocd - 20 or disk or start_disk or disk_count != count):
            fail("ZIP64_END_RECORD_INVALID")
        boundary = zip64_offset
    if not 0 < count <= MAX_ENTRIES or length > MAX_DIRECTORY or offset + length != boundary:
        fail("ZIP_DIRECTORY_LIMIT_OR_RANGE_INVALID")
    return count, offset


def check_extra(extra, name, raw_name=None):
    if len(extra) > MAX_EXTRA:
        fail("ZIP_EXTRA_METADATA_LIMIT")
    index = 0
    while index < len(extra):
        if len(extra) - index < 4:
            fail("ZIP_EXTRA_METADATA_INVALID")
        kind, length = struct.unpack_from("<HH", extra, index)
        index += 4
        value = extra[index:index + length]
        if len(value) != length:
            fail("ZIP_EXTRA_METADATA_INVALID")
        index += length
        if kind == 0x7075:  # Alternate Unicode extraction name must agree.
            if len(value) < 5 or value[0] != 1:
                fail("ZIP_ALTERNATE_PATH_NOT_ALLOWED")
            try:
                alternate = value[5:].decode("utf-8", errors="strict")
            except UnicodeError:
                fail("ZIP_ALTERNATE_PATH_NOT_ALLOWED")
            if alternate != name or (raw_name is not None and struct.unpack_from("<I", value, 1)[0] != zlib.crc32(raw_name)):
                fail("ZIP_ALTERNATE_PATH_NOT_ALLOWED")
        # PKWARE Unix may carry a second link name outside normal symlink data.
        if kind == 0x000D or kind == 0x5855 and len(value) > 12:
            fail("ZIP_SECONDARY_LINK_METADATA_NOT_ALLOWED")


def local_range(file, item, directory_start):
    if item.header_offset < 0 or item.header_offset + 30 > directory_start:
        fail("ZIP_LOCAL_HEADER_INVALID")
    file.seek(item.header_offset)
    raw = file.read(30)
    if len(raw) != 30:
        fail("ZIP_LOCAL_HEADER_INVALID")
    magic, _, flags, compression, _, _, _, _, _, name_length, extra_length = struct.unpack("<4s5H3I2H", raw)
    if magic != b"PK\x03\x04" or flags != item.flag_bits or compression != item.compress_type or name_length > MAX_NAME or extra_length > MAX_EXTRA:
        fail("ZIP_LOCAL_HEADER_INVALID")
    raw_name, extra = file.read(name_length), file.read(extra_length)
    if len(raw_name) != name_length or len(extra) != extra_length:
        fail("ZIP_LOCAL_HEADER_INVALID")
    try:
        name = raw_name.decode("utf-8" if flags & 0x800 else "cp437", errors="strict")
    except UnicodeError:
        fail("ZIP_LOCAL_NAME_MISMATCH")
    if name != item.orig_filename:
        fail("ZIP_LOCAL_NAME_MISMATCH")
    check_extra(extra, name, raw_name)
    end = item.header_offset + 30 + name_length + extra_length + item.compress_size
    if end > directory_start:
        fail("ZIP_COMPRESSED_RANGE_INVALID")
    return item.header_offset, end


def validate_archive(raw_path):
    try:
        path = Path(raw_path)
        if not path.is_absolute() or path.is_symlink():
            fail("ABSOLUTE_REGULAR_ZIP_REQUIRED")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or not 22 <= info.st_size <= MAX_ARCHIVE:
            fail("ZIP_ARCHIVE_SIZE_OR_TYPE_NOT_ALLOWED")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as file:
            opened = os.fstat(file.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size) != (info.st_dev, info.st_ino, info.st_size):
                fail("ZIP_CHANGED_DURING_PREFLIGHT")
            count, directory_start = directory_bounds(file, info.st_size)
            with zipfile.ZipFile(file) as archive:
                items = archive.infolist()
                if len(items) != count:
                    fail("ZIP_ENTRY_COUNT_MISMATCH")
                total, entries, ranges = 0, {}, []
                for item in items:
                    if item.filename != item.orig_filename:
                        fail("ZIP_PATH_NOT_ALLOWED")
                    parts = entry_parts(item.filename)
                    if parts in entries:
                        fail("ZIP_DUPLICATE_OR_MAC_ALIAS_NAME")
                    if item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                        fail("ZIP_ENCRYPTION_OR_COMPRESSION_NOT_ALLOWED")
                    total += item.file_size
                    if item.file_size < 0 or item.compress_size < 0 or total > MAX_EXPANDED:
                        fail("ZIP_EXPANDED_SIZE_LIMIT")
                    mode = stat.S_IFMT(item.external_attr >> 16)
                    if mode not in (0, stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK):
                        fail("ZIP_SPECIAL_FILE_NOT_ALLOWED")
                    kind = "link" if mode == stat.S_IFLNK else "directory" if item.is_dir() or mode == stat.S_IFDIR else "file"
                    if kind == "link" and item.is_dir() or kind == "directory" and item.file_size != 0:
                        fail("ZIP_ENTRY_TYPE_CONFLICT")
                    check_extra(item.extra, item.orig_filename)
                    ranges.append(local_range(file, item, directory_start))
                    entry = {"kind": kind}
                    if kind == "link":
                        if not 0 < item.file_size <= MAX_LINK:
                            fail("ZIP_LINK_SIZE_LIMIT")
                        with archive.open(item) as stream:
                            data = stream.read(MAX_LINK + 1)
                        if len(data) != item.file_size:
                            fail("ZIP_LINK_SIZE_LIMIT")
                        try:
                            entry["target"] = link_parts(data.decode("utf-8", errors="strict"))
                        except UnicodeError:
                            fail("ZIP_LINK_NOT_ALLOWED")
                    entries[parts] = entry
                previous_end = 0
                for start, end in sorted(ranges):
                    if start < previous_end:
                        fail("ZIP_LOCAL_RECORD_OVERLAP")
                    previous_end = end
                destinations = set()
                for parts, entry in entries.items():
                    resolved = resolve_entry(parts, entries)
                    if entry["kind"] != "link":
                        if resolved in destinations:
                            fail("ZIP_ALIASED_EXTRACTION_DESTINATION")
                        destinations.add(resolved)
                after = os.fstat(file.fileno())
                current = path.stat()
                signature = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
                if signature(info) != signature(after) or signature(info) != signature(current):
                    fail("ZIP_CHANGED_DURING_PREFLIGHT")
                return {"schema": "hongai.mac-archive-preflight.v1", "status": "ZIP_PREFLIGHT_PASSED",
                        "entries": count, "expandedBytes": total,
                        "symlinks": sum(entry["kind"] == "link" for entry in entries.values()),
                        "extracted": False, "executed": False, "signatureVerified": False}
    except ArchiveError:
        raise
    except Exception:
        fail("ZIP_PREFLIGHT_UNAVAILABLE")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) != 1:
            fail("ONE_ABSOLUTE_ZIP_PATH_REQUIRED")
        print(json.dumps(validate_archive(args[0]), separators=(",", ":")))
        return 0
    except ArchiveError as error:
        print(json.dumps({"schema": "hongai.mac-archive-preflight.v1", "status": "BLOCKED", "code": error.code,
                          "extracted": False, "executed": False}, separators=(",", ":")))
        return 2


if __name__ == "__main__":
    sys.exit(main())
