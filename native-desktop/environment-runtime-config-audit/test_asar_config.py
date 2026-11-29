import io
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import audit_asar_config as audit


def fixture_bytes(files, data=b""):
    raw = json.dumps({"files": files}, separators=(",", ":")).encode()
    padded = raw + b"\0" * ((-len(raw)) % 4)
    header = struct.pack("<II", 4 + len(padded), len(raw)) + padded
    return struct.pack("<II", 4, len(header)) + header + data


class ConfigArchiveFixtures(unittest.TestCase):
    def setUp(self):
        base = Path(__file__).resolve().parent / "tmp"
        base.mkdir(exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(prefix="static-config-", dir=base)
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "fixture.asar"

    def inspect(self, data):
        self.path.write_bytes(data)
        return audit.inspect_archive(self.path)

    def test_valid_factory_shape_reports_literals_without_source_or_account_data(self):
        body = b'function f(){ let s="DO_NOT_EXPORT_RAW_SOURCE"; return join(app.getPath("userData"),"developer_settings.json"); } if (allowDevTools) app.openDevTools();'
        result = self.inspect(fixture_bytes({"main.js": {"size": len(body), "offset": "0"}}, body))
        self.assertEqual(result["literalCounts"]["allowDevTools"], 1)
        row = next(x for x in result["matchedFiles"][0]["literalLocations"] if x["marker"] == "developer_settings.json")
        self.assertIn("userData", row["nearbyKnownLiterals"])
        self.assertIn("getPath", row["nearbyKnownMethods"])
        self.assertNotIn("DO_NOT_EXPORT_RAW_SOURCE", json.dumps(result))
        for key in ("vendorJavaScriptExportedOrExecuted", "officialClientLaunched", "configurationPathConfirmedByExecution", "nativeModelConsumed", "fullEnvironmentAccepted"):
            self.assertIs(result[key], False)

    def test_empty_file_and_deduplicated_ranges_are_supported(self):
        body = b'const option="allowDevTools";'
        result = self.inspect(fixture_bytes({"a.js": {"size": len(body), "offset": "0"}, "b.js": {"size": len(body), "offset": "0"}, "empty.js": {"size": 0, "offset": "0"}}, body))
        self.assertEqual(result["literalCounts"]["allowDevTools"], 2)
        self.assertEqual(result["indexedFiles"], 3)

    def test_unpacked_and_links_are_not_followed(self):
        result = self.inspect(fixture_bytes({"outside.js": {"link": "../../private"}, "unpacked.js": {"unpacked": True, "size": 99}}))
        self.assertEqual(result["unpackedOrLinkedEntriesNotRead"], 2)
        self.assertEqual(result["scannedBytes"], 0)

    def test_literal_across_stream_chunk_is_counted_once_and_context_merges(self):
        body = b" " * (audit.CHUNK - 6) + b'"developer_settings.json"; const x="Claude-Data";'
        result = self.inspect(fixture_bytes({"main.js": {"size": len(body), "offset": "0"}}, body))
        self.assertEqual(result["literalCounts"]["developer_settings.json"], 1)
        self.assertIn("Claude-Data", result["matchedFiles"][0]["literalLocations"][0]["nearbyKnownLiterals"])

    def test_invalid_pickle_bounds_and_padding_are_rejected(self):
        valid = fixture_bytes({"x.js": {"offset": "0", "size": 0}})
        for offset, value in ((0, 8), (4, audit.MAX_HEADER + 4), (8, 1), (12, 0xFFFFFFFF)):
            data = bytearray(valid)
            struct.pack_into("<I", data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(audit.AuditError):
                self.inspect(data)
        with self.assertRaises(audit.AuditError):
            audit.read_index(io.BytesIO(valid[:15]), len(valid))

    def test_duplicate_json_member_rejected(self):
        raw = b'{"files":{},"files":{}}'
        padded = raw + b"\0" * ((-len(raw)) % 4)
        header = struct.pack("<II", 4 + len(padded), len(raw)) + padded
        with self.assertRaisesRegex(audit.AuditError, "DUPLICATE"):
            self.inspect(struct.pack("<II", 4, len(header)) + header)

    def test_traversal_separator_and_control_names_rejected(self):
        for name in ("..", "a/b", "a\\b", "C:", "line\nnext", ""):
            with self.subTest(name=name), self.assertRaises(audit.AuditError):
                self.inspect(fixture_bytes({name: {"size": 0, "offset": "0"}}))

    def test_invalid_ranges_and_types_are_rejected(self):
        for node in ({"size": True, "offset": "0"}, {"size": -1, "offset": "0"}, {"size": 9, "offset": "0"}, {"size": 0, "offset": "-1"}, {"size": 0, "offset": "01"}, {"size": 0, "offset": 0}):
            with self.subTest(node=node), self.assertRaises(audit.AuditError):
                self.inspect(fixture_bytes({"x.js": node}))

    def test_scan_budget_exclusions_remain_explicit(self):
        body = b"allowDevTools"
        with mock.patch.object(audit, "MAX_ENTRY", 1):
            result = self.inspect(fixture_bytes({"main.js": {"size": len(body), "offset": "0"}}, body))
        self.assertEqual(result["oversizedOrBudgetExcludedFiles"], 1)
        self.assertEqual(result["scannedBytes"], 0)
        self.assertFalse(result["configurationPathConfirmedByExecution"])

    def test_context_only_exports_known_labels_and_environment_names(self):
        body = b'const network="PRIVATE_VALUE_MUST_NOT_LEAK"; process.env.TZ; let allowDevTools=false;'
        result = self.inspect(fixture_bytes({"main.js": {"size": len(body), "offset": "0"}}, body))
        self.assertEqual(result["matchedFiles"][0]["literalLocations"][0]["nearbyEnvironmentKeyNames"], ["TZ"])
        self.assertNotIn("PRIVATE_VALUE_MUST_NOT_LEAK", json.dumps(result))

    def test_changes_during_scan_fail_before_returning_evidence(self):
        body = b"allowDevTools"
        self.path.write_bytes(fixture_bytes({"main.js": {"size": len(body), "offset": "0"}}, body))
        original = audit.scan_file
        def mutate(*args):
            result = original(*args)
            with self.path.open("ab") as stream:
                stream.write(b"changed")
            return result
        with mock.patch.object(audit, "scan_file", mutate), self.assertRaisesRegex(audit.AuditError, "CHANGED"):
            audit.inspect_archive(self.path)

    def test_local_official_entry_refuses_before_signing_or_launch(self):
        with mock.patch.object(audit.sys, "platform", "win32"), self.assertRaisesRegex(audit.AuditError, "DISPOSABLE_MAC_CI_ONLY"):
            audit.official_mac_audit("C:/Applications/Claude.app")


if __name__ == "__main__":
    unittest.main()
