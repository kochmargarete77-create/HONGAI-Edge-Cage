"""SYNTHETIC_FIXED_FIXTURE only; never launches a client or a native command."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import struct
import tempfile
import time
import unittest
from unittest import mock

import audit_macos_fuses as audit
import electron_fuses as subject


def wire(states=b"101010101", version=1):
    return subject.SENTINEL + bytes((version, len(states))) + states


def thin(payload, architecture="arm64"):
    cpu, subtype = (0x0100000C, 0) if architecture == "arm64" else (0x01000007, 3)
    return b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", cpu, subtype, 6, 0, 0, 0, 0) + payload


def fat(first, second):
    offset1, offset2 = 4096, 4096 + len(first)
    table = struct.pack(">II", 0xCAFEBABE, 2)
    table += struct.pack(">IIIII", 0x0100000C, 0, offset1, len(first), 0)
    table += struct.pack(">IIIII", 0x01000007, 3, offset2, len(second), 0)
    return table + b"\0" * (offset1 - len(table)) + first + second


class PureFuseTests(unittest.TestCase):
    def inspect(self, data):
        return subject.inspect_file(io.BytesIO(data), len(data), audit.CAPABILITY, time.monotonic() + 10)

    def error(self, code, operation):
        with self.assertRaises(subject.FuseAuditError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_v1_wire_has_pinned_official_indices_and_boolean_values(self):
        result = subject.parse_wire(wire(b"101010101"))
        self.assertEqual(result["status"], "OBSERVED")
        for name, value in (("runAsNode", True), ("cookieEncryption", False),
                            ("nodeOptions", True), ("nodeCliInspect", False),
                            ("wasmTrapHandlers", True)):
            self.assertIs(result["fuses"][name]["enabled"], value)

    def test_removed_is_observed_state_without_a_fabricated_boolean(self):
        result = subject.parse_wire(wire(b"111r11111"))
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["fuses"]["nodeCliInspect"], {"status": "OBSERVED", "state": "REMOVED", "enabled": None})

    def test_unsupported_version_is_not_assumed_v1_or_disabled(self):
        for version in (0, 2, ord("1"), 255):
            result = subject.parse_wire(wire(version=version))
            self.assertEqual(result["status"], "NOT_OBSERVED")
            self.assertTrue(all(row["enabled"] is None for row in result["fuses"].values()))

    def test_short_older_wire_preserves_missing_fields_as_not_observed(self):
        result = subject.parse_wire(wire(b"101"))
        self.assertEqual(result["status"], "NOT_OBSERVED")
        self.assertEqual(result["fuses"]["nodeCliInspect"]["status"], "NOT_OBSERVED")
        self.assertIs(result["fuses"]["nodeOptions"]["enabled"], True)

    def test_unrecognized_future_length_or_empty_wire_is_not_truncated_to_known_schema(self):
        for states in (b"", b"1" * 10, b"1" * 255):
            result = subject.parse_wire(wire(states))
            self.assertEqual(result["code"], "FUSE_WIRE_LENGTH_UNSUPPORTED")

    def test_configuration_inherit_or_arbitrary_bytes_are_not_actual_boolean_states(self):
        for state in (b"\x90", b"?", b"\0", b"2"):
            result = subject.parse_wire(wire(b"111" + state + b"11111"))
            self.assertEqual(result["status"], "NOT_OBSERVED")
            self.assertIsNone(result["fuses"]["nodeCliInspect"]["enabled"])

    def test_truncated_and_trailing_bytes_are_not_a_complete_wire(self):
        for data in (subject.SENTINEL, subject.SENTINEL + b"\1", wire()[:-1], wire() + b"extra"):
            self.assertEqual(subject.parse_wire(data)["status"], "NOT_OBSERVED")

    def test_wire_input_budget_and_type(self):
        for data in ("arbitrary text", b"x" * 300, bytearray(wire())):
            self.assertEqual(subject.parse_wire(data)["code"], "FUSE_WIRE_BUFFER_INVALID")

    def test_thin_slice_hash_and_state_are_actual_fixture_bytes(self):
        data = thin(b"prefix" + wire() + b"suffix")
        result = self.inspect(data)
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["frameworkSha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(result["slices"][0]["sliceSha256"], hashlib.sha256(data).hexdigest())

    def test_universal_slices_are_observed_independently_not_first_sentinel_only(self):
        result = self.inspect(fat(thin(wire(b"000000000")), thin(wire(b"111111111"), "x86_64")))
        values = {row["architecture"]: row["fuses"]["nodeCliInspect"]["enabled"] for row in result["slices"]}
        self.assertEqual(values, {"arm64": False, "x86_64": True})
        self.assertEqual(result["status"], "OBSERVED")

    def test_fat64_little_endian_and_big_endian_layouts(self):
        first, second = thin(wire()), thin(wire(b"000000000"), "x86_64")
        for endian, magic in (("<", 0xCAFEBABF), (">", 0xCAFEBABF)):
            start = 4096
            table = struct.pack(endian + "II", magic, 2)
            table += struct.pack(endian + "IIQQII", 0x0100000C, 0, start, len(first), 0, 0)
            table += struct.pack(endian + "IIQQII", 0x01000007, 3, start + len(first), len(second), 0, 0)
            result = self.inspect(table + b"\0" * (start - len(table)) + first + second)
            self.assertEqual(result["status"], "OBSERVED")
            self.assertEqual([row["architecture"] for row in result["slices"]], ["arm64", "x86_64"])

    def test_a_sentinel_in_another_slice_does_not_cover_missing_slice(self):
        result = self.inspect(fat(thin(b"no fuse"), thin(wire(), "x86_64")))
        self.assertEqual(result["status"], "NOT_OBSERVED")
        self.assertEqual(result["slices"][0]["code"], "FUSE_SENTINEL_NOT_FOUND")

    def test_duplicate_within_one_slice_is_not_resolved_by_choosing_first(self):
        result = self.inspect(thin(wire() + b"separation" + wire(b"000000000")))
        self.assertEqual(result["slices"][0]["code"], "FUSE_SENTINEL_DUPLICATED_WITHIN_SLICE")

    def test_sentinel_crossing_scan_chunk_boundary_is_found_once(self):
        data = thin(b"prefix" + wire() + b"suffix")
        with mock.patch.object(subject, "CHUNK_BYTES", 47):
            self.assertEqual(self.inspect(data)["status"], "OBSERVED")

    def test_wire_cannot_read_bytes_from_neighbor_slice(self):
        first = thin(subject.SENTINEL + b"\1\x09" + b"1")
        result = self.inspect(fat(first, thin(wire(), "x86_64")))
        self.assertEqual(result["slices"][0]["status"], "NOT_OBSERVED")
        self.assertEqual(result["slices"][1]["status"], "OBSERVED")

    def test_invalid_fat_range_and_overlap_are_rejected(self):
        data = bytearray(fat(thin(wire()), thin(wire(), "x86_64")))
        struct.pack_into(">I", data, 16, len(data) + 1)
        self.error("FRAMEWORK_FAT_SLICE_RANGE_INVALID", lambda: self.inspect(bytes(data)))
        data = bytearray(fat(thin(wire()), thin(wire(), "x86_64")))
        struct.pack_into(">I", data, 36, 4096)
        self.error("FRAMEWORK_FAT_SLICE_OVERLAP", lambda: self.inspect(bytes(data)))

    def test_fat_count_and_truncation_are_bounded(self):
        self.error("FRAMEWORK_FAT_COUNT_OUTSIDE_LIMIT", lambda: self.inspect(struct.pack(">II", 0xCAFEBABE, 33) + b"\0" * 24))
        self.error("FRAMEWORK_FAT_TABLE_INVALID", lambda: self.inspect(struct.pack(">II", 0xCAFEBABE, 2) + b"\0" * 24))

    def test_scan_expired_deadline_and_oversized_framework_are_bounded(self):
        data = thin(wire())
        self.error("FUSE_AUDIT_TIME_LIMIT", lambda: subject.inspect_file(io.BytesIO(data), len(data), audit.CAPABILITY, 0))
        self.error("FRAMEWORK_SIZE_OUTSIDE_LIMIT", lambda: subject.slice_layout(io.BytesIO(data), subject.MAX_FRAMEWORK_BYTES + 1, audit.CAPABILITY))


class SignedAppFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent = Path(__file__).resolve().parent / "tmp"
        cls.parent.mkdir(exist_ok=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=self.parent, prefix="synthetic-fuse-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.app = self.root / "Claude.app"
        (self.app / "Contents").mkdir(parents=True)
        (self.app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": audit.CAPABILITY.BUNDLE_ID}))
        self.framework = self.app / audit.CANDIDATES[1]
        self.framework.parent.mkdir(parents=True)
        self.framework.write_bytes(fat(thin(wire()), thin(wire(b"000000000"), "x86_64")))
        self.commands = []

    def runner(self, arguments, timeout):
        self.commands.append(arguments)
        self.assertEqual(arguments[0], "/usr/bin/codesign")
        self.assertIn("--verify", arguments)
        self.assertTrue(0 < timeout <= 30)
        self.assertNotIn("--sign", arguments)
        return 0, b"", b""

    def observe(self):
        return audit.audit_app(str(self.app), runner=self.runner, _test_platform="darwin")

    def error(self, code, operation):
        with self.assertRaises(subject.FuseAuditError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_signed_fixture_explicitly_synthetic_and_never_runtime_ready(self):
        result = self.observe()
        self.assertEqual(result["status"], "OBSERVED")
        self.assertEqual(result["source"], "SYNTHETIC_FIXED_FIXTURE")
        for key in ("officialClientLaunched", "officialCodeModified", "profileOrAccountRead", "activeNetworkProbes",
                    "runtimeInspectorVerified", "vendorMetadataProviderEstablished", "nativeHardwareReadsCovered", "customerReady"):
            self.assertIs(result[key], False)
        self.assertEqual(len(self.commands), 3)
        self.assertIn("--deep", self.commands[0])

    def test_output_does_not_contain_input_path_or_binary_payload(self):
        text = json.dumps(self.observe())
        self.assertNotIn(str(self.root), text)
        self.assertNotIn(subject.SENTINEL.decode(), text)
        self.assertNotIn("Contents/", text)

    def test_signature_failure_cannot_produce_static_success(self):
        with mock.patch.object(audit, "inspect_file", side_effect=AssertionError("must not scan")):
            self.error("OFFICIAL_APP_SIGNATURE_NOT_VERIFIED", lambda: audit.audit_app(str(self.app), runner=lambda *_: (1, b"", b"PRIVATE ERROR"), _test_platform="darwin"))

    def test_framework_must_independently_verify_and_reverify(self):
        for statuses, expected in (((0, 1), "OFFICIAL_FRAMEWORK_SIGNATURE_NOT_VERIFIED"),
                                   ((0, 0, 1), "OFFICIAL_FRAMEWORK_SIGNATURE_CHANGED")):
            iterator = iter(statuses)
            self.error(expected, lambda: audit.audit_app(str(self.app), runner=lambda *_: (next(iterator), b"", b""), _test_platform="darwin"))

    def test_non_macos_cannot_execute_codesign(self):
        with mock.patch.object(audit.sys, "platform", "win32"), mock.patch.object(audit.CAPABILITY, "_run_bounded", side_effect=AssertionError("must not execute")):
            self.error("NATIVE_MACOS_HOST_REQUIRED", lambda: audit.audit_app(str(self.app), _test_platform="darwin"))

    def test_missing_framework_does_not_fallback_to_main_executable(self):
        self.framework.unlink()
        self.error("KNOWN_ELECTRON_FRAMEWORK_NOT_FOUND", self.observe)

    def test_multiple_distinct_candidates_are_rejected(self):
        candidate = self.app / audit.CANDIDATES[0]
        candidate.write_bytes(thin(wire()))
        self.error("MULTIPLE_DISTINCT_ELECTRON_FRAMEWORKS", self.observe)

    def test_non_regular_framework_and_oversize_are_rejected(self):
        self.framework.unlink()
        self.framework.mkdir()
        self.error("FRAMEWORK_SIZE_OR_TYPE_NOT_ALLOWED", self.observe)
        self.framework.rmdir()
        self.framework.write_bytes(b"too short")
        self.error("FRAMEWORK_SIZE_OR_TYPE_NOT_ALLOWED", self.observe)

    def test_framework_mutation_during_scan_is_not_accepted(self):
        real = audit.inspect_file
        def changed(*args):
            result = real(*args)
            with self.framework.open("ab") as file:
                file.write(b"changed synthetic fixture")
            return result
        with mock.patch.object(audit, "inspect_file", side_effect=changed):
            self.error("OFFICIAL_FRAMEWORK_CHANGED_DURING_AUDIT", self.observe)

    def test_non_official_bundle_id_is_rejected(self):
        (self.app / "Contents/Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "example.synthetic"}))
        self.error("OFFICIAL_APP_BUNDLE_ID_REQUIRED", self.observe)

    def test_exact_two_module_layouts_and_missing_dependency(self):
        for name in ("native-capability-audit", "environment-capabilities"):
            project = self.root / name
            module = project / name / "audit_macos_app.py"
            module.parent.mkdir(parents=True)
            module.write_text("SYNTHETIC = True\n", encoding="utf-8")
            self.assertIs(audit.load_capability(project).SYNTHETIC, True)
        with mock.patch.object(audit, "CAPABILITY", None):
            self.error("STATIC_CAPABILITY_MODULE_UNAVAILABLE", self.observe)

    def test_signature_output_and_invalid_response_are_bounded(self):
        for response in ((True, b"", b""), (0, "text", b""), (0, b"x" * (audit.CAPABILITY.COMMAND_OUTPUT_LIMIT + 1), b"")):
            self.error("SIGNATURE_COMMAND_RESPONSE_INVALID", lambda response=response: audit.audit_app(str(self.app), runner=lambda *_: response, _test_platform="darwin"))

    def test_aliases_remain_inside_bundle_and_deduplicate_same_actual_file(self):
        # Pure resolver fixture; no OS privilege requirement for symlink creation.
        candidate = self.app / audit.CANDIDATES[0]
        real_lstat, real_readlink = Path.lstat, os.readlink
        def lstat(path):
            if path == candidate:
                values = list(real_lstat(self.framework))
                values[0] = 0o120777
                values[6] = len("Versions/A/Electron Framework")
                return os.stat_result(values)
            return real_lstat(path)
        def readlink(path):
            return "Versions/A/Electron Framework" if path == candidate else real_readlink(path)
        with mock.patch.object(Path, "lstat", lstat), mock.patch.object(audit.os, "readlink", side_effect=readlink):
            path, _ = audit.canonical_candidate(self.app, audit.CANDIDATES[0])
        self.assertEqual(path, self.framework)

    def test_alias_escape_absolute_cycle_and_link_size_are_rejected(self):
        candidate = self.app / audit.CANDIDATES[0]
        real_lstat = Path.lstat
        def symlink_info(path):
            if path == candidate:
                return os.stat_result((0o120777, 1, 1, 1, 0, 0, 20, 0, 0, 0))
            return real_lstat(path)
        for target, code in (("../../../../outside", "FRAMEWORK_LINK_ESCAPES_BUNDLE"),
                             (str(self.root / "outside"), "FRAMEWORK_LINK_TARGET_NOT_ALLOWED"),
                             ("Electron Framework", "FRAMEWORK_LINK_LIMIT")):
            with mock.patch.object(Path, "lstat", symlink_info), mock.patch.object(audit.os, "readlink", return_value=target):
                self.error(code, lambda: audit.canonical_candidate(self.app, audit.CANDIDATES[0]))


if __name__ == "__main__":
    unittest.main()
