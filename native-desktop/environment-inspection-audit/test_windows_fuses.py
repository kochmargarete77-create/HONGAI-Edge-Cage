"""Synthetic PE/signature fixtures only; no official executable or native command.

These tests cannot establish Authenticode trust or any running-client behavior.
"""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import time
import types
import unittest
from unittest import mock

import audit_windows_fuses as audit
import electron_fuses


def wire(states=b"000000000", version=1):
    return electron_fuses.SENTINEL + bytes((version, len(states))) + states


def pe(payload=None, machine=0x8664, sections=1):
    """Small structurally valid PE32+ fixture, not runnable application code."""
    payload = wire() if payload is None else payload
    size = max(1024, 512 + len(payload))
    image = bytearray(size)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3c, 0x80)
    image[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", image, 0x84, machine, sections, 0, 0, 0, 240, 0x22)
    struct.pack_into("<H", image, 0x98, 0x20b)
    struct.pack_into("<I", image, 0x98 + 60, 512)
    struct.pack_into("<II", image, 0x188 + 16, size - 512, 512)
    image[512:512 + len(payload)] = payload
    return bytes(image)


class WindowsPurePEFixtures(unittest.TestCase):
    def inspect(self, image):
        return audit.inspect_pe(io.BytesIO(image), len(image))

    def error(self, code, operation):
        with self.assertRaises(electron_fuses.FuseAuditError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_known_pe64_architectures_are_read_from_headers(self):
        self.assertEqual(self.inspect(pe()), "x64")
        self.assertEqual(self.inspect(pe(machine=0xaa64)), "arm64")

    def test_unsupported_machine_is_not_assumed_native(self):
        self.error("PE_ARCHITECTURE_UNSUPPORTED", lambda: self.inspect(pe(machine=0x14c)))

    def test_invalid_mz_and_bounded_pe_offset(self):
        image = bytearray(pe())
        image[:2] = b"xx"
        self.error("PE_DOS_HEADER_INVALID", lambda: self.inspect(image))
        image = bytearray(pe())
        struct.pack_into("<I", image, 0x3c, 2**32 - 1)
        self.error("PE_HEADER_OFFSET_OUTSIDE_LIMIT", lambda: self.inspect(image))

    def test_non_pe_and_dll_are_not_the_selected_main_executable(self):
        image = bytearray(pe())
        image[0x80:0x84] = b"nope"
        self.error("PE_SIGNATURE_INVALID", lambda: self.inspect(image))
        image = bytearray(pe())
        struct.pack_into("<H", image, 0x96, 0x2022)
        self.error("PE_MAIN_EXECUTABLE_REQUIRED", lambda: self.inspect(image))

    def test_non_pe64_optional_header_and_excessive_section_count(self):
        image = bytearray(pe())
        struct.pack_into("<H", image, 0x98, 0x10b)
        self.error("PE64_OPTIONAL_HEADER_REQUIRED", lambda: self.inspect(image))
        self.error("PE_HEADER_COUNTS_OUTSIDE_LIMIT", lambda: self.inspect(pe(sections=97)))

    def test_sections_cannot_escape_or_overlap_headers(self):
        image = bytearray(pe())
        struct.pack_into("<II", image, 0x188 + 16, 512, 900)
        self.error("PE_SECTION_RANGE_INVALID", lambda: self.inspect(image))
        struct.pack_into("<II", image, 0x188 + 16, 512, 256)
        self.error("PE_SECTION_RANGE_INVALID", lambda: self.inspect(image))

    def test_overlapping_sections_are_rejected(self):
        image = bytearray(pe(sections=2))
        struct.pack_into("<II", image, 0x188 + 40 + 16, 100, 600)
        self.error("PE_SECTION_RANGE_OVERLAP", lambda: self.inspect(image))

    def test_headers_and_total_size_have_hard_limits(self):
        image = bytearray(pe())
        struct.pack_into("<I", image, 0x98 + 60, 1025)
        self.error("PE_HEADERS_RANGE_INVALID", lambda: self.inspect(image))
        self.error("MAIN_EXE_SIZE_OR_TYPE_OUTSIDE_LIMIT", lambda: audit.inspect_pe(io.BytesIO(), audit.MAX_EXE_BYTES + 1))


class WindowsAuditFixtures(unittest.TestCase):
    def setUp(self):
        base = Path(__file__).resolve().parent / "tmp"
        base.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="windows-fuses-", dir=base)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve() / "HONG AI 工具测试"
        self.root.mkdir()
        self.target = self.root / "Claude.exe"
        self.target.write_bytes(pe())
        self.calls = []

    def runner(self, args, timeout, environment):
        self.calls.append((args, timeout, environment))
        return 0, b'{"signatureVerified":true,"publisherVerified":true}', b""

    def inspect(self, runner=None, path=None):
        return audit.audit_executable(str(path or self.target), runner=runner or self.runner,
                                      _test_platform="win32", _test_ci=("true", "github-hosted", "Windows"))

    def error(self, code, operation):
        with self.assertRaises(electron_fuses.FuseAuditError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_complete_static_observation_is_synthetic_not_runtime_acceptance(self):
        result = self.inspect()
        self.assertEqual(result["schema"], audit.SCHEMA)
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["source"], "SYNTHETIC_FIXED_FIXTURE")
        self.assertEqual(result["peArchitecture"], "x64")
        self.assertEqual(result["executableSha256"], hashlib.sha256(self.target.read_bytes()).hexdigest())
        self.assertTrue(result["signatureVerified"] and result["sha256Unchanged"] and result["fileIdentityUnchanged"])
        for name in ("officialClientLaunched", "officialCodeModified", "profileOrAccountRead", "activeNetworkProbes",
                     "runtimeInspectorVerified", "vendorMetadataProviderEstablished", "nativeHardwareReadsCovered",
                     "helperProcessesCovered", "customerReady"):
            self.assertIs(result[name], False)
        self.assertFalse(any(row["enabled"] for row in result["fuses"].values()))
        self.assertEqual(len(self.calls), 2)
        self.assertNotIn(str(self.target), json.dumps(result))

    def test_fixed_system_ps5_security_module_and_environment_only_target(self):
        self.inspect()
        for args, timeout, environment in self.calls:
            self.assertEqual(args[0], r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            self.assertEqual(args[1:4], ("-NoProfile", "-NonInteractive", "-Command"))
            self.assertEqual(args[4], audit.SIGNATURE_SCRIPT)
            self.assertIn(r"Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1", args[4])
            self.assertIn(r"Microsoft.PowerShell.Security\Get-AuthenticodeSignature", args[4])
            self.assertIn("$env:PSModulePath=", args[4])
            self.assertNotIn(str(self.target), args[4])
            self.assertEqual(environment["HONGAI_STATIC_FUSE_TARGET"], str(self.target))
            self.assertLessEqual(timeout, audit.COMMAND_SECONDS)

    def test_platform_and_disposable_ci_are_checked_before_any_file_or_subprocess(self):
        with mock.patch.object(audit, "checked_target") as read, mock.patch.object(audit, "run_bounded") as run:
            with mock.patch.object(audit.sys, "platform", "win32"), mock.patch.dict(os.environ, {}, clear=True):
                self.error("DISPOSABLE_GITHUB_WINDOWS_CI_REQUIRED", lambda: audit.audit_executable(str(self.target)))
            with mock.patch.object(audit.sys, "platform", "darwin"):
                self.error("NATIVE_WINDOWS_HOST_REQUIRED", lambda: audit.audit_executable(str(self.target)))
            read.assert_not_called()
            run.assert_not_called()

    def test_real_mode_cannot_enable_test_ci_overrides_without_synthetic_runner(self):
        with mock.patch.object(audit.sys, "platform", "win32"), mock.patch.dict(os.environ, {}, clear=True):
            self.error("DISPOSABLE_GITHUB_WINDOWS_CI_REQUIRED", lambda: audit.audit_executable(str(self.target),
                       _test_platform="win32", _test_ci=("true", "github-hosted", "Windows")))

    def test_signature_failure_prevents_scanning_and_never_exports_tool_output(self):
        with mock.patch.object(audit, "scan_slice") as scan:
            self.error("OFFICIAL_MAIN_EXE_SIGNATURE_NOT_VERIFIED", lambda: self.inspect(
                       runner=lambda *_: (2, b"private original path or exception", b"untrusted diagnostic")))
            scan.assert_not_called()
        report = audit.safe_failure("OFFICIAL_MAIN_EXE_SIGNATURE_NOT_VERIFIED")
        self.assertNotIn("private", json.dumps(report))

    def test_signature_is_revalidated_after_scan(self):
        calls = []
        def runner(*args):
            calls.append(args)
            return (self.runner(*args) if len(calls) == 1 else
                    (0, b'{"signatureVerified":false,"publisherVerified":false}', b""))
        self.error("OFFICIAL_MAIN_EXE_SIGNATURE_CHANGED", lambda: self.inspect(runner=runner))
        self.assertEqual(len(calls), 2)

    def test_malformed_or_unbounded_signature_responses_are_rejected(self):
        for response in ((0, "text", b""), (True, b"", b""), (0, b"x" * (audit.MAX_COMMAND_BYTES + 1), b""), [0, b"", b""]):
            with self.subTest(response_type=type(response).__name__):
                self.error("SIGNATURE_COMMAND_RESPONSE_INVALID", lambda: self.inspect(runner=lambda *_: response))

    def test_duplicate_extra_nonboolean_and_stderr_signature_responses_are_not_trusted(self):
        for response in ((0, b'{"signatureVerified":true,"signatureVerified":true}', b""),
                         (0, b'{"signatureVerified":true,"publisherVerified":true,"path":"secret"}', b""),
                         (0, b'{"signatureVerified":1,"publisherVerified":true}', b""),
                         (0, b'{"signatureVerified":true,"publisherVerified":true}', b"warning"),
                         (0, b'[]', b""), (0, b'null', b"")):
            with self.subTest(response=response):
                self.error("OFFICIAL_MAIN_EXE_SIGNATURE_NOT_VERIFIED", lambda: self.inspect(runner=lambda *_: response))

    def test_malformed_or_non_absolute_selection_is_rejected(self):
        for path in ("Claude.exe", str(self.root / "Other.exe"), str(self.root / ".." / "Claude.exe"), str(self.target) + "\n",
                     r"\\server\share\Claude.exe", r"\\?\C:\Claude.exe", "//server/share/Claude.exe"):
            self.error("ABSOLUTE_OFFICIAL_MAIN_EXE_REQUIRED", lambda: self.inspect(path=path))

    def test_parent_and_leaf_reparse_or_symbolic_link_are_rejected_without_following(self):
        original = Path.lstat
        for selected, mode, attributes in ((self.root, stat.S_IFDIR, audit.REPARSE_POINT),
                                           (self.target, stat.S_IFLNK, 0)):
            def lstat(path, *args, **kwargs):
                if path == selected:
                    return types.SimpleNamespace(st_mode=mode, st_file_attributes=attributes)
                return original(path, *args, **kwargs)
            with self.subTest(selected=selected.name), mock.patch.object(Path, "lstat", lstat):
                self.error("MAIN_EXE_LINK_OR_REPARSE_NOT_ALLOWED", self.inspect)
        self.assertEqual(self.calls, [])

    def test_missing_and_duplicate_fuses_remain_unknown_not_disabled(self):
        for payload, code in ((b"not a wire", "FUSE_SENTINEL_NOT_FOUND"),
                              (wire() + b"padding" + wire(), "FUSE_SENTINEL_DUPLICATED_WITHIN_SLICE")):
            self.target.write_bytes(pe(payload))
            result = self.inspect()
            self.assertEqual(result["code"], code)
            self.assertEqual(result["status"], "NOT_OBSERVED")
            self.assertTrue(result["signatureVerified"])
            self.assertTrue(all(row["enabled"] is None for row in result["fuses"].values()))

    def test_removed_and_unrecognized_fuses_do_not_fabricate_boolean_states(self):
        self.target.write_bytes(pe(wire(b"000r00000")))
        result = self.inspect()
        self.assertEqual(result["fuses"]["nodeCliInspect"]["state"], "REMOVED")
        self.assertIsNone(result["fuses"]["nodeCliInspect"]["enabled"])
        self.target.write_bytes(pe(wire(b"000?00000")))
        result = self.inspect()
        self.assertEqual(result["status"], "NOT_OBSERVED")
        self.assertIsNone(result["fuses"]["nodeCliInspect"]["enabled"])

    def test_mutation_during_scan_is_detected(self):
        original = audit.scan_slice
        def scan(*args):
            result = original(*args)
            image = bytearray(self.target.read_bytes())
            image[-1] ^= 1
            self.target.write_bytes(image)
            return result
        with mock.patch.object(audit, "scan_slice", scan):
            # Windows can retain an fd's metadata after a separate writer has
            # closed. The final independent hash must still reject the change;
            # only these two explicit tamper rejection stages are acceptable.
            with self.assertRaises(electron_fuses.FuseAuditError) as caught:
                self.inspect()
            self.assertIn(caught.exception.code,
                          {"MAIN_EXE_CHANGED_DURING_SCAN", "MAIN_EXE_CHANGED_AFTER_SIGNATURE"})

    def test_mutation_during_second_signature_is_detected(self):
        def runner(*args):
            result = self.runner(*args)
            if len(self.calls) == 2:
                image = bytearray(self.target.read_bytes())
                image[-1] ^= 1
                self.target.write_bytes(image)
            return result
        self.error("MAIN_EXE_CHANGED_AFTER_SIGNATURE", lambda: self.inspect(runner=runner))

    def test_cli_rejects_without_leaking_user_supplied_path(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = audit.main(["private target", "extra"])
        report = json.loads(output.getvalue())
        self.assertEqual(code, 2)
        self.assertEqual(report["code"], "USAGE_ONE_ABSOLUTE_OFFICIAL_MAIN_EXE_REQUIRED")
        self.assertNotIn("private target", output.getvalue())


if __name__ == "__main__":
    unittest.main()
