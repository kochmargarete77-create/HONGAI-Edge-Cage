"""Synthetic static fixtures only: no Claude, codesign, user profile or network."""
import contextlib
import io
import json
import os
from pathlib import Path
import plistlib
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

import audit_macos_app as audit


def thin(cpu=0x0100000C, subtype=0, endian="<"):
    return struct.pack(endian + "8I", 0xFEEDFACF, cpu, subtype, 2, 0, 0, 0, 0)


def fat(is64=False, overlap=False, duplicate=False, mismatch=False):
    entries = [(0x01000007, 3, 4096, thin(0x01000007, 3)),
               (0x0100000C, 0, 4112 if overlap else 8192, thin())]
    if duplicate:
        entries[1] = (0x01000007, 3, 8192, thin(0x01000007, 3))
    if mismatch:
        entries[1] = (0x0100000C, 0, 8192, thin(0x01000007, 3))
    result = bytearray(struct.pack(">II", 0xCAFEBABF if is64 else 0xCAFEBABE, len(entries)))
    for cpu, subtype, offset, data in entries:
        result.extend(struct.pack(">IIQQII" if is64 else ">IIIII", cpu, subtype, offset, len(data), 12, *([0] if is64 else [])))
    result.extend(b"\0" * (max(entry[2] + len(entry[3]) for entry in entries) - len(result)))
    for _, _, offset, data in entries:
        result[offset:offset + len(data)] = data
    return bytes(result)


def metadata(flags="10000", team=audit.TEAM_ID):
    return ("Executable=/SYNTHETIC/private-user/Claude.app/Contents/MacOS/Claude\n"
            "Identifier=" + audit.BUNDLE_ID + "\n"
            "CodeDirectory v=20500 size=123 flags=0x" + flags + "(runtime) hashes=2+0\n"
            "TeamIdentifier=" + team + "\n").encode()


class Runner:
    def __init__(self, verify=0, display=0, entitlement_bytes=None, mutate=None):
        self.verify, self.display = verify, display
        self.entitlement_bytes = (plistlib.dumps({audit.ENTITLEMENTS[0]: True,
                                                "application-identifier": "SYNTHETIC_SECRET_DO_NOT_EXPORT"})
                                  if entitlement_bytes is None else entitlement_bytes)
        self.commands, self.mutate = [], mutate

    def __call__(self, arguments, timeout):
        if arguments[0] != audit.TOOL or not 0 < timeout <= audit.COMMAND_TIMEOUT_SECONDS:
            raise AssertionError("unexpected command or timeout")
        if any(item in arguments for item in ("--sign", "--remove-signature", "--force")):
            raise AssertionError("audit must not change code signatures")
        self.commands.append(arguments)
        if "--verify" in arguments:
            return self.verify, b"", b"SYNTHETIC verification detail" if self.verify else b""
        if "--entitlements" in arguments:
            if self.mutate:
                self.mutate()
            return 0, self.entitlement_bytes, b"SYNTHETIC command diagnostics are never exported"
        architecture = arguments[arguments.index("--architecture") + 1]
        return self.display, b"", metadata("10000" if architecture != "x86_64" else "0")


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent = (Path(__file__).resolve().parent / "tmp").resolve()
        cls.parent.mkdir(exist_ok=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="synthetic-app-", dir=self.parent)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "Claude.app"
        (self.bundle / "Contents/MacOS").mkdir(parents=True)
        self.executable = self.bundle / "Contents/MacOS/Claude"
        self.executable.write_bytes(fat())
        self.info = self.bundle / "Contents/Info.plist"
        self.values = {"CFBundleIdentifier": audit.BUNDLE_ID, "CFBundleExecutable": "Claude",
                       "CFBundleShortVersionString": "1.2.3", "CFBundleVersion": "123"}
        self.info.write_bytes(plistlib.dumps(self.values))

    def inspect(self, runner=None):
        return audit.audit_app(str(self.bundle), runner=runner or Runner(), _test_platform="darwin")

    def error(self, code, operation):
        with self.assertRaises(audit.AuditError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_thin_architectures_and_endian(self):
        for cpu, subtype, endian, expected in [(0x01000007, 3, "<", "x86_64"),
                                               (0x0100000C, 0, "<", "arm64"),
                                               (0x0100000C, 2, ">", "arm64e")]:
            self.executable.write_bytes(thin(cpu, subtype, endian))
            self.assertEqual(audit.inspect_architectures(self.executable, self.executable.stat()), [expected])

    def test_fat32_and_fat64_read_all_recognized_slices(self):
        for is64 in (False, True):
            self.executable.write_bytes(fat(is64))
            self.assertEqual(audit.inspect_architectures(self.executable, self.executable.stat()), ["arm64", "x86_64"])

    def test_fat_overlapping_ranges_fail(self):
        self.executable.write_bytes(fat(overlap=True))
        self.error("APP_FAT_SLICE_OVERLAP", lambda: audit.inspect_architectures(self.executable, self.executable.stat()))

    def test_fat_duplicate_architectures_fail(self):
        self.executable.write_bytes(fat(duplicate=True))
        self.error("APP_FAT_SLICE_IDENTITY_INVALID", lambda: audit.inspect_architectures(self.executable, self.executable.stat()))

    def test_fat_table_inner_identity_mismatch_fails(self):
        self.executable.write_bytes(fat(mismatch=True))
        self.error("APP_FAT_SLICE_IDENTITY_INVALID", lambda: audit.inspect_architectures(self.executable, self.executable.stat()))

    def test_fat_large_count_and_outside_range_fail(self):
        self.executable.write_bytes(struct.pack(">II", 0xCAFEBABE, 33))
        self.error("APP_FAT_ARCHITECTURE_COUNT_OUTSIDE_LIMIT", lambda: audit.inspect_architectures(self.executable, self.executable.stat()))
        data = bytearray(fat())
        struct.pack_into(">I", data, 8 + 8, 0xFFFFFFFF)
        self.executable.write_bytes(data)
        self.error("APP_FAT_SLICE_RANGE_INVALID", lambda: audit.inspect_architectures(self.executable, self.executable.stat()))

    def test_unknown_macho_architecture_fails_closed(self):
        self.executable.write_bytes(thin(7, 3))
        self.error("APP_EXECUTABLE_ARCHITECTURE_NOT_SUPPORTED", lambda: self.inspect())

    def test_truncated_macho_does_not_escape_raw_exception(self):
        self.executable.write_bytes(b"\xca\xfe\xba\xbe")
        self.error("APP_MACHO_HEADER_INVALID", lambda: self.inspect())

    def test_signature_flags_are_observed_per_slice(self):
        self.assertTrue(audit.parse_signature_metadata(b"", metadata())["hardenedRuntime"])
        self.assertFalse(audit.parse_signature_metadata(b"", metadata("0"))["hardenedRuntime"])

    def test_signature_missing_ambiguous_or_wrong_vendor_is_unobserved(self):
        for data in (b"", metadata(team="OTHERTEAM00"), metadata() + b"TeamIdentifier=" + audit.TEAM_ID.encode() + b"\n"):
            self.error("SIGNATURE_METADATA_NOT_OBSERVED", lambda data=data: audit.parse_signature_metadata(b"", data))

    def test_only_entitlement_whitelist_is_exported(self):
        result = audit.parse_entitlements(plistlib.dumps({audit.ENTITLEMENTS[0]: True,
                                                        "keychain-access-groups": ["SYNTHETIC_SECRET"]}))
        self.assertEqual(result["status"], "OBSERVED")
        self.assertNotIn("SYNTHETIC_SECRET", json.dumps(result))
        self.assertEqual(result["values"][0], {"key": audit.ENTITLEMENTS[0], "present": True, "value": True})

    def test_absent_key_is_default_false_only_for_observed_plist(self):
        result = audit.parse_entitlements(plistlib.dumps({}))
        self.assertEqual(result["status"], "OBSERVED")
        self.assertTrue(all(item["present"] is False and item["value"] is False for item in result["values"]))

    def test_integer_or_string_is_not_truthy_entitlement(self):
        for value in (1, "true", [True]):
            result = audit.parse_entitlements(plistlib.dumps({audit.ENTITLEMENTS[0]: value}))
            self.assertEqual(result["status"], "PARTIAL")
            self.assertIsNone(result["values"][0]["value"])

    def test_empty_entitlements_remain_unknown(self):
        result = audit.parse_entitlements(b"")
        self.assertEqual(result["status"], "NOT_OBSERVED")
        self.assertTrue(all(item["value"] is None for item in result["values"]))

    def test_malformed_entitlements_are_not_absent(self):
        for data in (b"not a plist", plistlib.dumps([True])):
            self.error("ENTITLEMENTS_PLIST_INVALID", lambda data=data: audit.parse_entitlements(data))

    def test_entitlement_output_is_bounded(self):
        self.error("AUDIT_COMMAND_OUTPUT_LIMIT", lambda: audit.parse_entitlements(b"x" * (audit.COMMAND_OUTPUT_LIMIT + 1)))

    def test_end_to_end_fixture_does_not_claim_provider_or_actual_capture(self):
        runner = Runner()
        report = self.inspect(runner)
        self.assertEqual(report["source"], "SYNTHETIC_FIXED_FIXTURE")
        self.assertEqual(report["status"], "OBSERVED")
        self.assertFalse(report["vendorMetadataProviderEstablished"])
        self.assertFalse(report["officialProcessAdapterConnected"])
        self.assertFalse(report["officialClientLaunched"])
        self.assertFalse(report["helperEntitlementsCovered"])
        self.assertFalse(report["customerReady"])
        self.assertEqual(len(runner.commands), 5)
        output = json.dumps(report)
        for forbidden in (str(self.root), "private-user", "SYNTHETIC_SECRET_DO_NOT_EXPORT", "keychain-access-groups"):
            self.assertNotIn(forbidden, output)
        self.assertEqual([item["hardenedRuntime"] for item in report["slices"]], [True, False])

    def test_verification_failure_is_not_promoted_to_observation(self):
        runner = Runner(verify=1)
        self.error("OFFICIAL_SIGNATURE_VERIFICATION_FAILED", lambda: self.inspect(runner))
        self.assertEqual(len(runner.commands), 1)

    def test_metadata_failure_is_partial_not_disabled_security(self):
        report = self.inspect(Runner(display=1))
        self.assertEqual(report["status"], "PARTIAL")
        self.assertTrue(all(item["hardenedRuntime"] is None for item in report["slices"]))

    def test_missing_entitlements_are_partial_not_known_false(self):
        report = self.inspect(Runner(entitlement_bytes=b""))
        self.assertEqual(report["status"], "PARTIAL")

    def test_wrong_bundle_id_is_rejected_before_commands(self):
        self.values["CFBundleIdentifier"] = "com.example.SYNTHETIC"
        self.info.write_bytes(plistlib.dumps(self.values))
        runner = Runner()
        self.error("OFFICIAL_CLAUDE_BUNDLE_ID_REQUIRED", lambda: self.inspect(runner))
        self.assertFalse(runner.commands)

    def test_executable_traversal_is_rejected_before_commands(self):
        self.values["CFBundleExecutable"] = "../not-allowed"
        self.info.write_bytes(plistlib.dumps(self.values))
        self.error("APP_EXECUTABLE_NAME_INVALID", lambda: self.inspect())

    def test_oversized_info_plist_is_rejected(self):
        self.info.write_bytes(b"x" * (audit.PLIST_LIMIT + 1))
        self.error("APP_METADATA_FILE_REQUIRES_REVIEW", lambda: self.inspect())

    def test_source_executable_change_is_detected(self):
        def change():
            with self.executable.open("ab") as file:
                file.write(b"SYNTHETIC_CHANGE")
        self.error("APP_CHANGED_DURING_AUDIT", lambda: self.inspect(Runner(mutate=change)))

    def test_non_native_host_cannot_claim_actual_mac_inspection(self):
        with mock.patch.object(sys, "platform", "win32"):
            self.error("MACOS_NATIVE_HOST_REQUIRED", lambda: audit.audit_app(str(self.bundle)))

    def test_command_runner_cannot_receive_other_tools(self):
        self.error("AUDIT_COMMAND_NOT_ALLOWED", lambda: audit._run_bounded(("/bin/sh", "-c", "must-not-run"), 1))

    def test_command_result_output_budget_is_validated(self):
        def large(arguments, timeout):
            return 0, b"x" * (audit.COMMAND_OUTPUT_LIMIT + 1), b""
        self.error("AUDIT_COMMAND_RESPONSE_INVALID", lambda: self.inspect(large))

    def test_relative_control_character_or_non_app_input_is_rejected(self):
        for value in ("Claude.app", str(self.bundle) + "\nSYNTHETIC", str(self.root)):
            self.error("ABSOLUTE_APP_PATH_REQUIRED", lambda value=value: audit.audit_app(value, runner=Runner(), _test_platform="darwin"))

    def test_unvalidated_version_is_not_exported(self):
        self.values["CFBundleVersion"] = "/SYNTHETIC/private/path"
        self.info.write_bytes(plistlib.dumps(self.values))
        self.assertEqual(self.inspect()["app"]["buildVersion"], "UNKNOWN")

    def test_cli_accepts_only_one_path_and_emits_fixed_errors(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            result = audit.main(["one.app", "extra"])
        self.assertEqual(result, 2)
        self.assertEqual(json.loads(stream.getvalue())["code"], "USAGE_ONE_ABSOLUTE_APP_PATH_REQUIRED")

    def test_symlink_app_and_escaping_info_are_rejected(self):
        if os.name == "nt":
            # Pure predicate fixtures on Windows; actual symlink behavior is
            # exercised below on native macOS without requiring Windows admin.
            with mock.patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK)):
                self.error("APP_ROOT_MUST_BE_REAL_DIRECTORY", lambda: self.inspect())
            with mock.patch.object(Path, "resolve", return_value=self.root / "outside.plist"):
                self.error("APP_METADATA_FILE_REQUIRES_REVIEW", lambda: audit._inside_file(self.bundle, "Contents/Info.plist", audit.PLIST_LIMIT))
            return
        linked = self.root / "Linked.app"
        linked.symlink_to(self.bundle, target_is_directory=True)
        self.error("APP_ROOT_MUST_BE_REAL_DIRECTORY", lambda: audit.audit_app(str(linked), runner=Runner(), _test_platform="darwin"))
        outside = self.root / "outside.plist"
        outside.write_bytes(self.info.read_bytes())
        self.info.unlink()
        self.info.symlink_to(outside)
        self.error("APP_METADATA_FILE_REQUIRES_REVIEW", lambda: self.inspect())


if __name__ == "__main__":
    unittest.main()
