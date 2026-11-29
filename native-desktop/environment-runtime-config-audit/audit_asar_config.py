"""Read factory ASAR config literals; never execute, extract or patch vendor JS.

The official-app entry is disposable Mac CI only. The bounded archive decoder
is independently testable with synthetic bytes on Windows and macOS.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time

MAX_ARCHIVE = 1_200_000_000
MAX_HEADER = 16 * 1024 * 1024
MAX_ENTRY = 64 * 1024 * 1024
MAX_SCANNED = 256 * 1024 * 1024
CHUNK = 256 * 1024
CONTEXT = 768
PRIMARY = (b"allowDevTools", b"developer_settings.json", b"claude_desktop_config.json", b"openDevTools", b"toggleDevTools")
LABELS = ("userData", "appData", "home", "Claude", "Claude-Data", "developer_settings.json", "claude_desktop_config.json", "production", "development")
METHODS = ("getPath", "setPath", "openDevTools", "toggleDevTools", "join", "isPackaged")
ENVIRONMENT_KEY = re.compile(rb"process\.env(?:\.([A-Z][A-Z0-9_]{0,63})|\[['\"]([A-Z][A-Z0-9_]{0,63})['\"]\])")


class AuditError(ValueError):
    pass


def fail(code):
    raise AuditError(code)


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail("ASAR_DUPLICATE_HEADER_MEMBER")
        result[key] = value
    return result


def same_file(a, b):
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_mode) == (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_mode)


def read_index(stream, total):
    head = stream.read(16)
    if len(head) != 16 or not 16 <= total <= MAX_ARCHIVE:
        fail("ASAR_SIZE_OR_HEADER_INVALID")
    payload, header_size, string_payload, length = struct.unpack("<IIII", head)
    if (payload != 4 or header_size < 8 or header_size > MAX_HEADER or header_size % 4
            or string_payload != header_size - 4 or length < 2 or length > header_size - 8
            or 8 + header_size > total or (length + 3) // 4 * 4 != header_size - 8):
        fail("ASAR_PICKLE_LAYOUT_NOT_RECOGNIZED")
    raw = stream.read(length)
    padding = stream.read(header_size - 8 - length)
    if len(raw) != length or len(padding) != header_size - 8 - length or any(padding):
        fail("ASAR_HEADER_TRUNCATED_OR_PADDING_UNKNOWN")
    try:
        tree = json.loads(raw.decode("utf-8"), object_pairs_hook=strict_object)
    except AuditError:
        raise
    except (UnicodeError, ValueError, RecursionError):
        fail("ASAR_HEADER_JSON_INVALID")
    if type(tree) is not dict or type(tree.get("files")) is not dict:
        fail("ASAR_HEADER_TREE_INVALID")
    pending = [((), tree["files"])]
    entries, skipped, count = [], 0, 0
    while pending:
        parent, children = pending.pop()
        if len(parent) > 40:
            fail("ASAR_INDEX_DEPTH_LIMIT")
        for name, node in children.items():
            count += 1
            if count > 100000:
                fail("ASAR_INDEX_ENTRY_LIMIT")
            if (type(name) is not str or not 1 <= len(name) <= 255 or name in (".", "..")
                    or any(ord(c) < 32 or ord(c) == 127 or c in "/\\:" for c in name)
                    or type(node) is not dict):
                fail("ASAR_INDEX_PATH_INVALID")
            path = parent + (name,)
            if len("/".join(path)) > 1024:
                fail("ASAR_INDEX_PATH_LIMIT")
            if "link" in node or node.get("unpacked") is True:
                skipped += 1
                continue  # Never follow archive links or external unpacked files.
            if "files" in node:
                if type(node["files"]) is not dict:
                    fail("ASAR_INDEX_TREE_INVALID")
                pending.append((path, node["files"]))
                continue
            size, offset = node.get("size"), node.get("offset")
            if (type(size) is not int or size < 0 or type(offset) is not str
                    or re.fullmatch(r"0|[1-9][0-9]{0,18}", offset) is None):
                fail("ASAR_FILE_RANGE_INVALID")
            offset = int(offset)
            if offset > total - 8 - header_size or size > total - 8 - header_size - offset:
                fail("ASAR_FILE_RANGE_INVALID")
            entries.append(("/".join(path), 8 + header_size + offset, size))
    return entries, skipped, hashlib.sha256(raw).hexdigest()


def scan_file(stream, offset, size, deadline):
    stream.seek(offset)
    consumed, tail, hits = 0, b"", {}
    counts = {label.decode(): 0 for label in PRIMARY}
    while consumed < size:
        if time.monotonic() > deadline:
            fail("ASAR_SCAN_TIME_LIMIT")
        data = stream.read(min(CHUNK, size - consumed))
        if not data:
            fail("ASAR_FILE_TRUNCATED")
        block = tail + data
        base = consumed - len(tail)
        for marker in PRIMARY:
            start = 0
            while (at := block.find(marker, start)) >= 0:
                position = base + at
                key = (marker, position)
                if key not in hits:
                    counts[marker.decode()] += 1
                    if len(hits) >= 128:
                        fail("ASAR_LITERAL_HIT_LIMIT")
                near = block[max(0, at - CONTEXT):at + len(marker) + CONTEXT]
                old = hits.get(key, {"labels": set(), "methods": set(), "environmentKeys": set()})
                old["labels"].update(x for x in LABELS if (b'"' + x.encode() + b'"') in near or (b"'" + x.encode() + b"'") in near)
                old["methods"].update(x for x in METHODS if x.encode() in near)
                old["environmentKeys"].update((m[0] or m[1]).decode("ascii") for m in ENVIRONMENT_KEY.findall(near))
                hits[key] = old
                start = at + len(marker)
        consumed += len(data)
        tail = block[-(CONTEXT * 2 + max(map(len, PRIMARY))):]
    rows = [{"marker": marker.decode(), "byteOffset": at,
             "nearbyKnownLiterals": sorted(info["labels"]), "nearbyKnownMethods": sorted(info["methods"]),
             "nearbyEnvironmentKeyNames": sorted(info["environmentKeys"])}
            for (marker, at), info in sorted(hits.items(), key=lambda item: item[0][1])]
    return counts, rows


def inspect_archive(path):
    path = Path(path)
    before = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(before.st_mode) or not 16 <= before.st_size <= MAX_ARCHIVE:
        fail("ASAR_REGULAR_BOUNDED_FILE_REQUIRED")
    deadline = time.monotonic() + 90
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        if not same_file(before, os.fstat(stream.fileno())):
            fail("ASAR_FILE_IDENTITY_CHANGED")
        entries, skipped, header_hash = read_index(stream, before.st_size)
        scanned, oversized, results, counts = 0, 0, [], {m.decode(): 0 for m in PRIMARY}
        for name, offset, size in sorted(entries):
            if not name.endswith((".js", ".cjs", ".mjs", ".json")):
                continue
            if size > MAX_ENTRY or scanned + size > MAX_SCANNED:
                oversized += 1
                continue
            scanned += size
            observed, rows = scan_file(stream, offset, size, deadline)
            for marker, count in observed.items():
                counts[marker] += count
            if rows:
                if len(results) >= 64:
                    fail("ASAR_MATCHED_FILE_LIMIT")
                results.append({"archiveEntry": name, "entryBytes": size, "literalLocations": rows})
                if sum(len(item["literalLocations"]) for item in results) > 256:
                    fail("ASAR_TOTAL_LITERAL_HIT_LIMIT")
        stream.seek(0)
        digest = hashlib.sha256()
        while data := stream.read(CHUNK):
            if time.monotonic() > deadline:
                fail("ASAR_SCAN_TIME_LIMIT")
            digest.update(data)
        if not same_file(before, os.fstat(stream.fileno())) or not same_file(before, path.lstat()):
            fail("ASAR_FILE_CHANGED_DURING_INSPECTION")
    return {"schema": "hongai.official-asar-config-literals.v1", "status": "STATIC_LITERAL_LOCATIONS_OBSERVED",
            "evidenceLevel": "STATIC_LITERAL_PROXIMITY_NOT_CALL_GRAPH_OR_RUNTIME_CONFIG_USE",
            "asarBytes": before.st_size, "asarSHA256": digest.hexdigest(), "headerSHA256": header_hash,
            "indexedFiles": len(entries), "scannedBytes": scanned, "unpackedOrLinkedEntriesNotRead": skipped,
            "oversizedOrBudgetExcludedFiles": oversized, "literalCounts": counts, "matchedFiles": results,
            "vendorJavaScriptExportedOrExecuted": False, "officialClientLaunched": False,
            "officialCodeModified": False, "profileOrAccountRead": False,
            "configurationPathConfirmedByExecution": False, "nativeModelConsumed": False, "fullEnvironmentAccepted": False}


def official_mac_audit(raw):
    if (sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("DISPOSABLE_MAC_CI_ONLY")
    bundle = Path(raw)
    if not bundle.is_absolute() or bundle.is_symlink() or bundle.suffix != ".app":
        fail("ABSOLUTE_FRESH_CI_APP_REQUIRED")
    bundle = bundle.resolve(strict=True)
    bundle.relative_to(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True))
    parent = Path(__file__).resolve().parent.parent
    candidates = [parent / name / "audit_macos_app.py" for name in ("native-capability-audit", "environment-capabilities")]
    source = next((p for p in candidates if p.is_file() and not p.is_symlink()), None)
    if source is None:
        fail("APP_SIGNATURE_AUDITOR_UNAVAILABLE")
    spec = importlib.util.spec_from_file_location("_hongai_config_signature", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    def verify():
        result = module.audit_app(str(bundle))
        if result["status"] != "OBSERVED" or result["signature"]["requirementVerified"] is not True:
            fail("ORIGINAL_VENDOR_SIGNATURE_NOT_OBSERVED")
        return result["app"]
    first = verify()
    archive = bundle / "Contents/Resources/app.asar"
    if archive.resolve(strict=True) != archive:
        fail("FACTORY_ASAR_PATH_LINK_REJECTED")
    result = inspect_archive(archive)
    if verify() != first:
        fail("ORIGINAL_APP_IDENTITY_CHANGED")
    return {**result, "source": "SIGNED_FACTORY_MAC_APP_NO_LAUNCH", "app": first,
            "signatureVerifiedBefore": True, "signatureVerifiedAfter": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", required=True)
    args = parser.parse_args()
    try:
        result = official_mac_audit(args.app)
    except Exception as error:
        result = {"schema": "hongai.official-asar-config-literals.v1", "status": "NOT_OBSERVED",
                  "code": str(error) if isinstance(error, AuditError) else "STATIC_CONFIG_AUDIT_NOT_AVAILABLE",
                  "officialClientLaunched": False, "officialCodeModified": False,
                  "profileOrAccountRead": False, "nativeModelConsumed": False, "fullEnvironmentAccepted": False}
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=True))
    return 0 if result["status"] == "STATIC_LITERAL_LOCATIONS_OBSERVED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
