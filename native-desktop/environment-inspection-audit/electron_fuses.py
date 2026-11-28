"""Bounded read-only Electron V1 fuse observations, separately per Mach-O slice.

The wire layout and indices follow electron/fuses src/{index,config,constants}.ts.
No binary writing, subprocesses, client execution, or runtime behavior inference.
"""
from __future__ import annotations

import hashlib
import struct
import time

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
CHUNK_BYTES = 1024 * 1024
MAX_FRAMEWORK_BYTES = 2 * 1024 * 1024 * 1024
FUSES = (
    "runAsNode", "cookieEncryption", "nodeOptions", "nodeCliInspect",
    "embeddedAsarIntegrityValidation", "onlyLoadAppFromAsar",
    "loadBrowserProcessSpecificV8Snapshot", "grantFileProtocolExtraPrivileges",
    "wasmTrapHandlers",
)
STATES = {0x30: ("DISABLED", False), 0x31: ("ENABLED", True),
          0x72: ("REMOVED", None)}


class FuseAuditError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def fail(code):
    raise FuseAuditError(code)


def check_deadline(deadline):
    if time.monotonic() >= deadline:
        fail("FUSE_AUDIT_TIME_LIMIT")


def unobserved(code, wire_schema="UNKNOWN"):
    return {"status": "NOT_OBSERVED", "code": code, "wireSchema": wire_schema,
            "fuses": {name: {"status": "NOT_OBSERVED", "state": "UNKNOWN", "enabled": None}
                      for name in FUSES}}


def parse_wire(data):
    """Parse only an already bounded sentinel+header+wire fixture/read buffer."""
    if type(data) is not bytes or len(data) > len(SENTINEL) + 2 + 255:
        return unobserved("FUSE_WIRE_BUFFER_INVALID")
    if not data.startswith(SENTINEL) or len(data) < len(SENTINEL) + 2:
        return unobserved("FUSE_WIRE_HEADER_TRUNCATED")
    version, length = data[len(SENTINEL):len(SENTINEL) + 2]
    if version != 1:  # Raw byte 0x01, not ASCII '1'.
        return unobserved("FUSE_WIRE_VERSION_UNSUPPORTED", "UNSUPPORTED")
    if length == 0 or length > len(FUSES):
        return unobserved("FUSE_WIRE_LENGTH_UNSUPPORTED", "V1")
    wire = data[len(SENTINEL) + 2:]
    if len(wire) != length:
        return unobserved("FUSE_WIRE_TRUNCATED_OR_TRAILING", "V1")
    result = unobserved("FUSE_FIELDS_NOT_ALL_OBSERVED", "V1")
    for index, name in enumerate(FUSES):
        if index < length and wire[index] in STATES:
            state, enabled = STATES[wire[index]]
            result["fuses"][name] = {"status": "OBSERVED", "state": state, "enabled": enabled}
    if all(row["status"] == "OBSERVED" for row in result["fuses"].values()):
        result.update(status="OBSERVED", code="V1_RECOGNIZED_STATIC_FUSE_STATES")
    return result


def slice_layout(file, total, capability):
    """Reuse the established architecture decoder; recheck ranges on this fd."""
    if type(total) is not int or not 32 <= total <= MAX_FRAMEWORK_BYTES:
        fail("FRAMEWORK_SIZE_OUTSIDE_LIMIT")
    file.seek(0)
    header = file.read(32)
    if header[:4] in capability._THIN:
        return [(capability._thin_header(header)[2], 0, total)]
    if header[:4] not in capability._FAT or len(header) < 8:
        fail("FRAMEWORK_MACHO_HEADER_INVALID")
    endian, entry_size = capability._FAT[header[:4]]
    count = struct.unpack_from(endian + "I", header, 4)[0]
    if not 1 <= count <= 32:
        fail("FRAMEWORK_FAT_COUNT_OUTSIDE_LIMIT")
    file.seek(8)
    table = file.read(count * entry_size)
    if len(table) != count * entry_size:
        fail("FRAMEWORK_FAT_TABLE_INVALID")
    result, seen, ranges = [], set(), []
    for index in range(count):
        cpu, subtype = struct.unpack_from(endian + "II", table, index * entry_size)
        fmt = "II" if entry_size == 20 else "QQ"
        offset, size = struct.unpack_from(endian + fmt, table, index * entry_size + 8)
        if offset < 8 + len(table) or size < 32 or offset + size > total:
            fail("FRAMEWORK_FAT_SLICE_RANGE_INVALID")
        if any(offset < end and start < offset + size for start, end in ranges):
            fail("FRAMEWORK_FAT_SLICE_OVERLAP")
        file.seek(offset)
        actual_cpu, actual_subtype, name = capability._thin_header(file.read(32))
        if (actual_cpu, actual_subtype) != (cpu, subtype) or name in seen:
            fail("FRAMEWORK_FAT_SLICE_IDENTITY_INVALID")
        seen.add(name)
        ranges.append((offset, offset + size))
        result.append((name, offset, size))
    return result


def scan_slice(file, offset, size, deadline):
    file.seek(offset)
    remaining, consumed, previous = size, 0, b""
    positions, digest = [], hashlib.sha256()
    while remaining:
        check_deadline(deadline)
        block = file.read(min(CHUNK_BYTES, remaining))
        if not block:
            fail("FRAMEWORK_CHANGED_OR_TRUNCATED")
        digest.update(block)
        haystack = previous + block
        cursor = 0
        while True:
            found = haystack.find(SENTINEL, cursor)
            if found < 0:
                break
            if len(positions) < 2:
                positions.append(consumed - len(previous) + found)
            cursor = found + 1
        consumed += len(block)
        remaining -= len(block)
        previous = haystack[-(len(SENTINEL) - 1):]
    if not positions:
        result = unobserved("FUSE_SENTINEL_NOT_FOUND")
    elif len(positions) != 1:
        result = unobserved("FUSE_SENTINEL_DUPLICATED_WITHIN_SLICE")
    else:
        position = positions[0]
        available = size - position
        file.seek(offset + position)
        prefix = file.read(min(available, len(SENTINEL) + 2))
        if len(prefix) < len(SENTINEL) + 2:
            result = unobserved("FUSE_WIRE_HEADER_TRUNCATED")
        else:
            length = prefix[-1]
            desired = len(SENTINEL) + 2 + length
            file.seek(offset + position)
            result = parse_wire(file.read(min(available, desired)))
    return {**result, "sliceSha256": digest.hexdigest()}


def inspect_file(file, total, capability, deadline):
    layout = slice_layout(file, total, capability)
    slices = [{"architecture": name, **scan_slice(file, offset, size, deadline)}
              for name, offset, size in layout]
    file.seek(0)
    digest, remaining = hashlib.sha256(), total
    while remaining:
        check_deadline(deadline)
        block = file.read(min(CHUNK_BYTES, remaining))
        if not block:
            fail("FRAMEWORK_CHANGED_OR_TRUNCATED")
        digest.update(block)
        remaining -= len(block)
    return {"status": "OBSERVED" if all(row["status"] == "OBSERVED" for row in slices) else "NOT_OBSERVED",
            "frameworkSha256": digest.hexdigest(), "slices": slices}
