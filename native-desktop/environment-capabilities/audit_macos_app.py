#!/usr/bin/env python3
"""Read-only, static capability inspection of the signed official Claude app.

CLI: python3 audit_macos_app.py /absolute/path/Claude.app
No client launch, injection, signing changes, profile access, or network probes.
"""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import plistlib
import re
import selectors
import stat
import struct
import subprocess
import sys
import time

SCHEMA = "hongai.native-capability-audit.v1"
BUNDLE_ID = "com.anthropic.claudefordesktop"
TEAM_ID = "Q6L2SF6YDW"
REQUIREMENT = ('anchor apple generic and identifier "' + BUNDLE_ID +
               '" and certificate leaf[subject.OU] = "' + TEAM_ID + '"')
TOOL = "/usr/bin/codesign"
COMMAND_OUTPUT_LIMIT = 128 * 1024
PLIST_LIMIT = 256 * 1024
COMMAND_TIMEOUT_SECONDS = 30
AUDIT_TIMEOUT_SECONDS = 150
MAX_EXECUTABLE_BYTES = 4 * 1024 * 1024 * 1024
ENTITLEMENTS = (
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.allow-jit",
    "com.apple.security.cs.allow-unsigned-executable-memory",
    "com.apple.security.cs.disable-executable-page-protection",
    "com.apple.security.cs.debugger",
    "com.apple.security.app-sandbox",
    "com.apple.security.inherit",
)


class AuditError(Exception):
    """Only fixed symbolic codes may reach the public output."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _fail(code):
    raise AuditError(code)


def _run_bounded(arguments, timeout):
    """macOS-only selector loop: both streams share one strict byte budget."""
    if (not arguments or arguments[0] != TOOL or not 0 < timeout <= COMMAND_TIMEOUT_SECONDS):
        _fail("AUDIT_COMMAND_NOT_ALLOWED")
    process = None
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        process = subprocess.Popen(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "LANG": "C"},
        )
        deadline = time.monotonic() + timeout
        total = 0
        with selectors.DefaultSelector() as selector:
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    _fail("AUDIT_COMMAND_TIMED_OUT")
                for key, _ in selector.select(min(0.2, remaining)):
                    try:
                        chunk = os.read(key.fd, 4096)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > COMMAND_OUTPUT_LIMIT:
                        _fail("AUDIT_COMMAND_OUTPUT_LIMIT")
                    streams[key.data].extend(chunk)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _fail("AUDIT_COMMAND_TIMED_OUT")
            result = process.wait(timeout=remaining)
        return result, bytes(streams["stdout"]), bytes(streams["stderr"])
    except AuditError:
        raise
    except subprocess.TimeoutExpired:
        _fail("AUDIT_COMMAND_TIMED_OUT")
    except (OSError, ValueError, TypeError):
        _fail("AUDIT_COMMAND_UNAVAILABLE")
    finally:
        if process is not None:
            if process.poll() is None:
                # Only this inspection command is terminated, never Claude.
                process.kill()
                try:
                    process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    pass
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()


def _same_file(before, after):
    # Real collection is macOS-only, where ctime is an additional change guard.
    # Windows pure fixtures omit ctime: supported Python releases expose
    # different birth/change-time semantics through stat versus fstat there.
    return (stat.S_ISREG(before.st_mode) and stat.S_ISREG(after.st_mode)
            and (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                 before.st_mode) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
             after.st_mode)
            and (os.name == "nt" or before.st_ctime_ns == after.st_ctime_ns))


def _inside_file(bundle, relative, maximum):
    path = bundle / relative
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(bundle)
        info = path.lstat()
        if (path != resolved or not stat.S_ISREG(info.st_mode) or
                not 0 < info.st_size <= maximum):
            _fail("APP_METADATA_FILE_REQUIRES_REVIEW")
        return path, info
    except AuditError:
        raise
    except (OSError, ValueError, RuntimeError):
        _fail("APP_METADATA_FILE_REQUIRES_REVIEW")


def _open_regular(path, expected):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                     getattr(os, "O_NONBLOCK", 0))
        file = os.fdopen(fd, "rb")
        if not _same_file(expected, os.fstat(file.fileno())):
            file.close()
            _fail("APP_CHANGED_DURING_AUDIT")
        return file
    except AuditError:
        raise
    except (OSError, ValueError):
        _fail("APP_METADATA_FILE_UNREADABLE")


_THIN = {b"\xfe\xed\xfa\xce": (">", 28), b"\xce\xfa\xed\xfe": ("<", 28),
         b"\xfe\xed\xfa\xcf": (">", 32), b"\xcf\xfa\xed\xfe": ("<", 32)}
_FAT = {b"\xca\xfe\xba\xbe": (">", 20), b"\xbe\xba\xfe\xca": ("<", 20),
        b"\xca\xfe\xba\xbf": (">", 32), b"\xbf\xba\xfe\xca": ("<", 32)}


def _architecture(cpu, subtype):
    names = {(0x01000007, 3): "x86_64", (0x01000007, 8): "x86_64h",
             (0x0100000C, 0): "arm64", (0x0100000C, 1): "arm64",
             (0x0100000C, 2): "arm64e"}
    name = names.get((cpu, subtype & 0x00FFFFFF))
    if name is None:
        _fail("APP_EXECUTABLE_ARCHITECTURE_NOT_SUPPORTED")
    return name


def _thin_header(header):
    if header[:4] not in _THIN:
        _fail("APP_MACHO_HEADER_INVALID")
    endian, minimum = _THIN[header[:4]]
    if len(header) < minimum:
        _fail("APP_MACHO_HEADER_INVALID")
    cpu, subtype = struct.unpack_from(endian + "II", header, 4)
    return cpu, subtype, _architecture(cpu, subtype)


def inspect_architectures(path, expected):
    with _open_regular(path, expected) as file:
        header = file.read(32)
        if header[:4] in _THIN:
            result = [_thin_header(header)[2]]
        elif header[:4] in _FAT:
            if len(header) < 8:
                _fail("APP_MACHO_HEADER_INVALID")
            endian, entry_size = _FAT[header[:4]]
            count = struct.unpack_from(endian + "I", header, 4)[0]
            if not 1 <= count <= 32:
                _fail("APP_FAT_ARCHITECTURE_COUNT_OUTSIDE_LIMIT")
            file.seek(8)
            table = file.read(count * entry_size)
            if len(table) != count * entry_size:
                _fail("APP_FAT_ARCHITECTURE_TABLE_INVALID")
            ranges, result = [], []
            for index in range(count):
                cpu, subtype = struct.unpack_from(endian + "II", table, index * entry_size)
                fmt = "II" if entry_size == 20 else "QQ"
                offset, size = struct.unpack_from(endian + fmt, table, index * entry_size + 8)
                if offset < 8 + len(table) or size < 32 or offset + size > expected.st_size:
                    _fail("APP_FAT_SLICE_RANGE_INVALID")
                if any(offset < end and start < offset + size for start, end in ranges):
                    _fail("APP_FAT_SLICE_OVERLAP")
                ranges.append((offset, offset + size))
                file.seek(offset)
                actual_cpu, actual_subtype, name = _thin_header(file.read(32))
                if cpu != actual_cpu or subtype != actual_subtype or name in result:
                    _fail("APP_FAT_SLICE_IDENTITY_INVALID")
                result.append(name)
        else:
            _fail("APP_MACHO_HEADER_INVALID")
        if not _same_file(expected, os.fstat(file.fileno())):
            _fail("APP_CHANGED_DURING_AUDIT")
    return sorted(result)


def parse_signature_metadata(stdout, stderr):
    if len(stdout) + len(stderr) > COMMAND_OUTPUT_LIMIT:
        _fail("AUDIT_COMMAND_OUTPUT_LIMIT")
    try:
        text = (stdout + b"\n" + stderr).decode("utf-8", errors="strict")
    except UnicodeError:
        _fail("SIGNATURE_METADATA_NOT_OBSERVED")
    identifiers = re.findall(r"^Identifier=([^\r\n]+)$", text, re.MULTILINE)
    teams = re.findall(r"^TeamIdentifier=([^\r\n]+)$", text, re.MULTILINE)
    flags = re.findall(r"^CodeDirectory [^\r\n]*\bflags=0x([A-Fa-f0-9]{1,8})(?:\([^\r\n)]*\))?(?: |$)", text, re.MULTILINE)
    if identifiers != [BUNDLE_ID] or teams != [TEAM_ID] or len(flags) != 1:
        _fail("SIGNATURE_METADATA_NOT_OBSERVED")
    value = int(flags[0], 16)
    return {"codeDirectoryFlags": "0x" + format(value, "x"),
            "hardenedRuntime": bool(value & 0x10000)}


def parse_entitlements(output):
    if len(output) > COMMAND_OUTPUT_LIMIT:
        _fail("AUDIT_COMMAND_OUTPUT_LIMIT")
    if not output.strip():
        return {"status": "NOT_OBSERVED", "code": "ENTITLEMENTS_OUTPUT_EMPTY",
                "values": [{"key": key, "present": None, "value": None} for key in ENTITLEMENTS]}
    try:
        values = plistlib.loads(output)
        if type(values) is not dict:
            _fail("ENTITLEMENTS_PLIST_INVALID")
    except AuditError:
        raise
    except Exception:
        _fail("ENTITLEMENTS_PLIST_INVALID")
    result, partial = [], False
    for key in ENTITLEMENTS:
        if key not in values:
            result.append({"key": key, "present": False, "value": False})
        elif type(values[key]) is bool:
            result.append({"key": key, "present": True, "value": values[key]})
        else:
            partial = True
            result.append({"key": key, "present": True, "value": None})
    return {"status": "PARTIAL" if partial else "OBSERVED",
            "code": "ENTITLEMENT_VALUE_REQUIRES_REVIEW" if partial else "WHITELIST_ONLY",
            "values": result}


def _safe_version(value):
    if type(value) is str and re.fullmatch(r"[0-9][0-9A-Za-z._+-]{0,63}", value):
        return value
    return "UNKNOWN"


def audit_app(raw_path, *, runner=None, _test_platform=None):
    synthetic = runner is not None
    if (_test_platform if synthetic else sys.platform) != "darwin":
        _fail("MACOS_NATIVE_HOST_REQUIRED")
    runner = _run_bounded if runner is None else runner
    deadline = time.monotonic() + AUDIT_TIMEOUT_SECONDS
    try:
        if type(raw_path) is not str or not raw_path or any(ord(char) < 32 or ord(char) == 127 for char in raw_path):
            _fail("ABSOLUTE_APP_PATH_REQUIRED")
        original = Path(raw_path)
        if not original.is_absolute() or original.suffix.lower() != ".app":
            _fail("ABSOLUTE_APP_PATH_REQUIRED")
        if not stat.S_ISDIR(original.lstat().st_mode):
            _fail("APP_ROOT_MUST_BE_REAL_DIRECTORY")
        bundle = original.resolve(strict=True)
        bundle_stat = bundle.stat()
        info_path, info_stat = _inside_file(bundle, "Contents/Info.plist", PLIST_LIMIT)
        with _open_regular(info_path, info_stat) as file:
            info_bytes = file.read(PLIST_LIMIT + 1)
        if len(info_bytes) > PLIST_LIMIT:
            _fail("APP_INFO_PLIST_OUTSIDE_LIMIT")
        try:
            info = plistlib.loads(info_bytes)
        except Exception:
            _fail("APP_INFO_PLIST_INVALID")
        if type(info) is not dict or info.get("CFBundleIdentifier") != BUNDLE_ID:
            _fail("OFFICIAL_CLAUDE_BUNDLE_ID_REQUIRED")
        name = info.get("CFBundleExecutable")
        if (type(name) is not str or not 1 <= len(name) <= 255 or name in (".", "..") or
                any(ord(char) < 32 or ord(char) == 127 or char in "/\\" for char in name)):
            _fail("APP_EXECUTABLE_NAME_INVALID")

        def command(arguments):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _fail("AUDIT_TOTAL_TIME_LIMIT")
            result = runner(tuple(arguments), min(COMMAND_TIMEOUT_SECONDS, remaining))
            if (type(result) is not tuple or len(result) != 3 or type(result[0]) is not int or
                    type(result[1]) is not bytes or type(result[2]) is not bytes or
                    len(result[1]) + len(result[2]) > COMMAND_OUTPUT_LIMIT):
                _fail("AUDIT_COMMAND_RESPONSE_INVALID")
            return result

        code, _, _ = command([TOOL, "--verify", "--deep", "--strict", "-R=" + REQUIREMENT, str(bundle)])
        if code != 0:
            _fail("OFFICIAL_SIGNATURE_VERIFICATION_FAILED")
        executable, executable_stat = _inside_file(bundle, "Contents/MacOS/" + name, MAX_EXECUTABLE_BYTES)
        architectures = inspect_architectures(executable, executable_stat)
        slices, issues = [], []
        for architecture in architectures:
            record = {"architecture": architecture, "codeDirectoryFlags": None,
                      "hardenedRuntime": None, "signatureMetadataStatus": "NOT_OBSERVED"}
            code, stdout, stderr = command([TOOL, "--display", "--verbose=4", "--architecture", architecture, str(bundle)])
            if code == 0:
                try:
                    record.update(parse_signature_metadata(stdout, stderr))
                    record["signatureMetadataStatus"] = "OBSERVED"
                except AuditError as error:
                    issues.append(error.code)
            else:
                issues.append("SIGNATURE_METADATA_NOT_OBSERVED")
            code, stdout, _ = command([TOOL, "--display", "--architecture", architecture, "--entitlements", ":-", str(bundle)])
            try:
                record["entitlements"] = parse_entitlements(stdout if code == 0 else b"")
            except AuditError as error:
                issues.append(error.code)
                record["entitlements"] = parse_entitlements(b"")
            if record["entitlements"]["status"] != "OBSERVED":
                issues.append(record["entitlements"]["code"])
            slices.append(record)
        # Detect source replacement while commands inspected the bundle. This
        # is a bounded observation, not a lock against a malicious root user.
        if ((bundle.stat().st_dev, bundle.stat().st_ino) != (bundle_stat.st_dev, bundle_stat.st_ino) or
                not _same_file(info_stat, info_path.lstat()) or
                not _same_file(executable_stat, executable.lstat()) or
                original.resolve(strict=True) != bundle):
            _fail("APP_CHANGED_DURING_AUDIT")
        return {
            "schema": SCHEMA, "generatedUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "source": "SYNTHETIC_FIXED_FIXTURE" if synthetic else "STATIC_OFFICIAL_APP_INSPECTION",
            "status": "PARTIAL" if issues else "OBSERVED", "issues": sorted(set(issues)),
            "app": {"bundleIdentifier": BUNDLE_ID, "shortVersion": _safe_version(info.get("CFBundleShortVersionString")),
                    "buildVersion": _safe_version(info.get("CFBundleVersion")), "architectures": architectures},
            "signature": {"requirementVerified": True, "expectedTeam": TEAM_ID,
                          "verificationScope": "CODESIGN_DEEP_STRICT_EXPECTED_VENDOR_IDENTITY",
                          "notarizationChecked": False},
            "scope": "MAIN_EXECUTABLE_RECOGNIZED_SLICES_STATIC_DECLARATIONS_ONLY", "slices": slices,
            "helperEntitlementsCovered": False, "runtimeBehaviorValidated": False,
            "vendorMetadataProviderEstablished": False, "officialProcessAdapterConnected": False,
            "entitlementInterpretation": "DECLARATIONS_DO_NOT_ESTABLISH_A_VENDOR_PROVIDER_INTERFACE",
            "officialClientLaunched": False, "accountOrProfileRead": False, "hostNetworkModified": False,
            "officialCodeModified": False, "activeNetworkProbes": False,
            "osTrustServiceNetworkBehavior": "OS_CONTROLLED_NOT_INTERCEPTED",
            "customerReady": False,
        }
    except AuditError:
        raise
    except Exception:
        _fail("APP_STATIC_AUDIT_UNAVAILABLE")


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        code = "USAGE_ONE_ABSOLUTE_APP_PATH_REQUIRED"
    else:
        try:
            print(json.dumps(audit_app(args[0]), ensure_ascii=True, separators=(",", ":")))
            return 0
        except AuditError as error:
            code = error.code
    print(json.dumps({"schema": SCHEMA, "status": "NOT_OBSERVED", "code": code,
                      "officialClientLaunched": False, "vendorMetadataProviderEstablished": False,
                      "customerReady": False}, separators=(",", ":")))
    return 2


if __name__ == "__main__":
    sys.exit(main())
