#!/usr/bin/env python3
"""Bounded, read-only signed Windows main-executable Electron fuse audit.

The target executable is never run. Real inspection is restricted to disposable
GitHub-hosted Windows CI; local tests use explicitly synthetic files/runners.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import struct
import subprocess
import sys
import threading
import time

from electron_fuses import (CHUNK_BYTES, FuseAuditError, check_deadline, fail,
                            scan_slice, unobserved)

SCHEMA = "hongai.windows-electron-fuse-audit.v1"
MAX_EXE_BYTES = 512 * 1024 * 1024
MAX_HEADER_BYTES = 1024 * 1024
MAX_COMMAND_BYTES = 16 * 1024
AUDIT_SECONDS = 180
COMMAND_SECONDS = 30
REPARSE_POINT = 0x400
ARCHITECTURES = {0x8664: "x64", 0xAA64: "arm64"}
SIGNATURE_SCRIPT = r"""$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false);$env:PSModulePath=(Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules')+';'+(Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules');Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -Force -ErrorAction Stop|Out-Null;$s=Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:HONGAI_STATIC_FUSE_TARGET -ErrorAction Stop;$ok=$false;if($s.Status -eq 'Valid' -and $s.SignerCertificate){$n=$s.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false);$ok=$n -cin @('Anthropic, PBC','Anthropic PBC')};@{signatureVerified=$ok;publisherVerified=$ok}|ConvertTo-Json -Compress;if(-not $ok){exit 2}"""


def safe_failure(code, synthetic=False):
    return {
        "schema": SCHEMA,
        "source": "SYNTHETIC_FIXED_FIXTURE" if synthetic else "STATIC_SIGNED_OFFICIAL_WINDOWS_EXECUTABLE",
        "status": "NOT_OBSERVED", "code": code, "platform": "win32",
        "scope": "EXPLICIT_PE_MAIN_EXECUTABLE_STATIC_ONLY",
        "peArchitecture": "UNKNOWN", "signatureVerified": False,
        "signatureBeforeVerified": False, "signatureAfterVerified": False,
        "sha256Unchanged": False, "fileIdentityUnchanged": False,
        "fuses": unobserved(code)["fuses"], "officialClientLaunched": False,
        "officialCodeModified": False, "profileOrAccountRead": False,
        "activeNetworkProbes": False, "runtimeInspectorVerified": False,
        "vendorMetadataProviderEstablished": False,
        "nativeHardwareReadsCovered": False, "helperProcessesCovered": False,
        "customerReady": False,
    }


def same_file(a, b):
    # Windows Python 3.13 lstat/fstat disagree about deprecated st_ctime
    # (creation versus change time). st_birthtime_ns is explicit and stable;
    # file ID, size, mtime and independent before/after hashes still must match.
    birth_a, birth_b = getattr(a, "st_birthtime_ns", None), getattr(b, "st_birthtime_ns", None)
    clock_equal = birth_a == birth_b if birth_a is not None and birth_b is not None else a.st_ctime_ns == b.st_ctime_ns
    return ((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) ==
            (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns) and clock_equal and
            not (getattr(b, "st_file_attributes", 0) & REPARSE_POINT))


def checked_target(raw):
    if (type(raw) is not str or not raw or len(raw) > 4096 or raw.startswith(("\\\\", "//")) or
            any(ord(c) < 32 or ord(c) == 127 for c in raw)):
        fail("ABSOLUTE_OFFICIAL_MAIN_EXE_REQUIRED")
    path = Path(raw)
    if not path.is_absolute() or path.name.lower() != "claude.exe" or ".." in path.parts:
        fail("ABSOLUTE_OFFICIAL_MAIN_EXE_REQUIRED")
    # Check every component, not just the leaf: a junction parent must not turn
    # a selected local file into a different target at another location.
    for component in reversed((path, *path.parents)):
        info = component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE_POINT:
            fail("MAIN_EXE_LINK_OR_REPARSE_NOT_ALLOWED")
        if component != path and not stat.S_ISDIR(info.st_mode):
            fail("MAIN_EXE_PARENT_NOT_DIRECTORY")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 512 <= info.st_size <= MAX_EXE_BYTES:
        fail("MAIN_EXE_SIZE_OR_TYPE_OUTSIDE_LIMIT")
    return path, info


def inspect_pe(file, total):
    if type(total) is not int or not 512 <= total <= MAX_EXE_BYTES:
        fail("MAIN_EXE_SIZE_OR_TYPE_OUTSIDE_LIMIT")
    file.seek(0)
    dos = file.read(64)
    if len(dos) != 64 or dos[:2] != b"MZ":
        fail("PE_DOS_HEADER_INVALID")
    offset = struct.unpack_from("<I", dos, 0x3C)[0]
    if not 64 <= offset <= min(MAX_HEADER_BYTES - 24, total - 24):
        fail("PE_HEADER_OFFSET_OUTSIDE_LIMIT")
    file.seek(offset)
    header = file.read(24)
    if len(header) != 24 or header[:4] != b"PE\0\0":
        fail("PE_SIGNATURE_INVALID")
    machine, sections, _, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", header, 4)
    if machine not in ARCHITECTURES:
        fail("PE_ARCHITECTURE_UNSUPPORTED")
    if not 1 <= sections <= 96 or not 112 <= optional_size <= 4096:
        fail("PE_HEADER_COUNTS_OUTSIDE_LIMIT")
    if not flags & 0x0002 or flags & 0x2000:
        fail("PE_MAIN_EXECUTABLE_REQUIRED")
    table_end = offset + 24 + optional_size + sections * 40
    if table_end > min(total, MAX_HEADER_BYTES):
        fail("PE_SECTION_TABLE_OUTSIDE_LIMIT")
    optional = file.read(optional_size)
    if len(optional) != optional_size or struct.unpack_from("<H", optional)[0] != 0x20B:
        fail("PE64_OPTIONAL_HEADER_REQUIRED")
    headers_size = struct.unpack_from("<I", optional, 60)[0]
    if not table_end <= headers_size <= total:
        fail("PE_HEADERS_RANGE_INVALID")
    table = file.read(sections * 40)
    if len(table) != sections * 40:
        fail("PE_SECTION_TABLE_TRUNCATED")
    ranges = []
    for index in range(sections):
        size, start = struct.unpack_from("<II", table, index * 40 + 16)
        if size == 0:
            if start > total:
                fail("PE_SECTION_RANGE_INVALID")
            continue
        if start < headers_size or start + size > total:
            fail("PE_SECTION_RANGE_INVALID")
        if any(start < end and other < start + size for other, end in ranges):
            fail("PE_SECTION_RANGE_OVERLAP")
        ranges.append((start, start + size))
    return ARCHITECTURES[machine]


def stream_hash(file, total, deadline):
    file.seek(0)
    digest, remaining = hashlib.sha256(), total
    while remaining:
        check_deadline(deadline)
        data = file.read(min(CHUNK_BYTES, remaining))
        if not data:
            fail("MAIN_EXE_CHANGED_OR_TRUNCATED")
        remaining -= len(data)
        digest.update(data)
    return digest.hexdigest()


def system_powershell(synthetic=False):
    if synthetic:
        directory = "C:/Windows"
    else:
        buffer = ctypes.create_unicode_buffer(32768)
        lookup = ctypes.windll.kernel32.GetWindowsDirectoryW
        lookup.argtypes = (ctypes.c_wchar_p, ctypes.c_uint)
        lookup.restype = ctypes.c_uint
        size = lookup(buffer, len(buffer))
        if not 0 < size < len(buffer):
            fail("SYSTEM_WINDOWS_DIRECTORY_UNAVAILABLE")
        directory = buffer.value
    return str(PureWindowsPath(directory) / "System32/WindowsPowerShell/v1.0/powershell.exe")


def run_bounded(arguments, timeout, environment):
    process = subprocess.Popen(arguments, env=environment, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    buffers, count, lock, overflow = [bytearray(), bytearray()], [0], threading.Lock(), threading.Event()

    def read(pipe, index):
        try:
            while True:
                chunk = pipe.read(4096)
                if not chunk:
                    return
                with lock:
                    count[0] += len(chunk)
                    if count[0] > MAX_COMMAND_BYTES:
                        overflow.set()
                        process.kill()
                        return
                    buffers[index].extend(chunk)
        except (OSError, ValueError):
            return

    readers = [threading.Thread(target=read, args=(pipe, index), daemon=True)
               for index, pipe in enumerate((process.stdout, process.stderr))]
    for thread in readers:
        thread.start()
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        fail("SIGNATURE_COMMAND_TIME_LIMIT")
    finally:
        for thread in readers:
            thread.join(timeout=2)
        process.stdout.close()
        process.stderr.close()
    if overflow.is_set():
        fail("SIGNATURE_COMMAND_OUTPUT_LIMIT")
    if any(thread.is_alive() for thread in readers):
        fail("SIGNATURE_COMMAND_IO_UNAVAILABLE")
    return process.returncode, bytes(buffers[0]), bytes(buffers[1])


def verify_signature(path, deadline, runner, synthetic):
    check_deadline(deadline)
    tool = system_powershell(synthetic)
    arguments = (tool, "-NoProfile", "-NonInteractive", "-Command", SIGNATURE_SCRIPT)
    environment = os.environ.copy()
    environment["HONGAI_STATIC_FUSE_TARGET"] = str(path)
    response = (runner or run_bounded)(arguments, min(COMMAND_SECONDS, deadline - time.monotonic()), environment)
    if (type(response) is not tuple or len(response) != 3 or type(response[0]) is not int or
            type(response[1]) is not bytes or type(response[2]) is not bytes or
            len(response[1]) + len(response[2]) > MAX_COMMAND_BYTES):
        fail("SIGNATURE_COMMAND_RESPONSE_INVALID")
    if response[0] != 0 or response[2]:
        return False
    try:
        pairs = json.loads(response[1].decode("utf-8-sig"), object_pairs_hook=lambda values: values)
        if type(pairs) is not list or len(pairs) != 2 or len({key for key, _ in pairs}) != 2:
            return False
        result = dict(pairs)
        return set(result) == {"signatureVerified", "publisherVerified"} and all(type(value) is bool and value for value in result.values())
    except (UnicodeError, ValueError, TypeError):
        return False


def audit_executable(raw, *, runner=None, _test_platform=None, _test_ci=None):
    synthetic = runner is not None
    platform = _test_platform if synthetic else sys.platform
    ci = _test_ci if synthetic else (os.environ.get("GITHUB_ACTIONS"), os.environ.get("RUNNER_ENVIRONMENT"), os.environ.get("RUNNER_OS"))
    if platform != "win32":
        fail("NATIVE_WINDOWS_HOST_REQUIRED")
    if ci != ("true", "github-hosted", "Windows"):
        fail("DISPOSABLE_GITHUB_WINDOWS_CI_REQUIRED")
    deadline = time.monotonic() + AUDIT_SECONDS
    try:
        path, before = checked_target(raw)
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as file:
            if not same_file(before, os.fstat(file.fileno())):
                fail("MAIN_EXE_CHANGED_BEFORE_OPEN")
            first_hash = stream_hash(file, before.st_size, deadline)
            if not verify_signature(path, deadline, runner, synthetic):
                fail("OFFICIAL_MAIN_EXE_SIGNATURE_NOT_VERIFIED")
            architecture = inspect_pe(file, before.st_size)
            result = scan_slice(file, 0, before.st_size, deadline)
            if result["sliceSha256"] != first_hash or not same_file(before, os.fstat(file.fileno())):
                fail("MAIN_EXE_CHANGED_DURING_SCAN")
            if not verify_signature(path, deadline, runner, synthetic):
                fail("OFFICIAL_MAIN_EXE_SIGNATURE_CHANGED")
            after_path, after = checked_target(raw)
            final_hash = stream_hash(file, before.st_size, deadline)
            if after_path != path or not same_file(before, after) or not same_file(before, os.fstat(file.fileno())) or final_hash != first_hash:
                fail("MAIN_EXE_CHANGED_AFTER_SIGNATURE")
        return {**safe_failure(result["code"], synthetic), **result,
                "peArchitecture": architecture, "executableSha256": first_hash,
                "signatureVerified": True, "signatureBeforeVerified": True,
                "signatureAfterVerified": True, "sha256Unchanged": True,
                "fileIdentityUnchanged": True,
                "runtimeInterpretation": "STATIC_FUSES_NOT_RUNTIME_INSPECTOR_OR_VENDOR_PROVIDER"}
    except FuseAuditError:
        raise
    except Exception:
        fail("WINDOWS_STATIC_FUSE_AUDIT_UNAVAILABLE")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    try:
        if len(args) != 1:
            fail("USAGE_ONE_ABSOLUTE_OFFICIAL_MAIN_EXE_REQUIRED")
        report = audit_executable(args[0])
    except FuseAuditError as error:
        report = safe_failure(error.code)
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0 if report["status"] == "OBSERVED" else 2


if __name__ == "__main__":
    sys.exit(main())
