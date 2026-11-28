"""Synthetic ZIP preflight fixtures. Nothing is extracted or executed."""
import contextlib
import io
import json
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock
import warnings
import zipfile

import validate_mac_archive as subject


class ArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parent = Path(__file__).resolve().parent / "tmp"
        cls.parent.mkdir(exist_ok=True)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="zip-preflight-", dir=self.parent)
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "fixture.zip"

    def write(self, rows):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.path, "w") as archive:
                for row in rows:
                    name, value, *rest = row
                    kind = rest[0] if rest else "file"
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = ((stat.S_IFLNK if kind == "link" else stat.S_IFDIR if kind == "directory" else stat.S_IFREG) | 0o755) << 16
                    archive.writestr(info, value.encode("utf-8") if type(value) is str else value)

    def error(self, code):
        with self.assertRaises(subject.ArchiveError) as caught:
            subject.validate_archive(str(self.path))
        self.assertEqual(caught.exception.code, code)

    def test_plain_archive_is_read_only(self):
        self.write([("Claude.app/Contents/MacOS/Claude", b"synthetic bytes")])
        before = self.path.read_bytes()
        result = subject.validate_archive(str(self.path))
        self.assertEqual(result["status"], "ZIP_PREFLIGHT_PASSED")
        self.assertFalse(result["extracted"])
        self.assertFalse(result["signatureVerified"])
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual({entry.name for entry in self.path.parent.iterdir()}, {"fixture.zip"})

    def test_framework_links_remain_compatible(self):
        base = "Claude.app/Contents/Frameworks/F.framework/"
        self.write([(base + "Versions/A/Resources/file.txt", b"fixture"),
                    (base + "Versions/Current", "A", "link"),
                    (base + "Resources", "Versions/Current/Resources", "link")])
        self.assertEqual(subject.validate_archive(str(self.path))["symlinks"], 2)

    def test_safe_parent_inside_root_is_resolved(self):
        self.write([("Claude.app/Contents/file.txt", b"fixture"),
                    ("Claude.app/alias", "Contents/../Contents", "link")])
        self.assertEqual(subject.validate_archive(str(self.path))["status"], "ZIP_PREFLIGHT_PASSED")

    def test_exact_parent_target_cannot_escape(self):
        self.write([("escape", "..", "link"), ("escape/payload", b"fixture")])
        self.error("ZIP_LINK_ESCAPES_ROOT")

    def test_parent_after_intermediate_link_cannot_escape(self):
        self.write([("x/y", "..", "link"), ("a", "x/y/..", "link"), ("a/payload", b"fixture")])
        self.error("ZIP_LINK_ESCAPES_ROOT")

    def test_link_cycle_is_rejected(self):
        self.write([("a", "b", "link"), ("b", "a", "link")])
        self.error("ZIP_LINK_CYCLE")

    def test_long_acyclic_chain_is_bounded(self):
        self.write([("a" + str(index), "a" + str(index + 1), "link") for index in range(66)] + [("a66", b"fixture")])
        self.error("ZIP_LINK_EXPANSION_LIMIT")

    def test_oversized_link_is_not_decompressed(self):
        self.write([("a", b"x" * (subject.MAX_LINK + 1), "link")])
        with mock.patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("link must be bounded before read")):
            self.error("ZIP_LINK_SIZE_LIMIT")

    def test_absolute_or_control_link_target_is_rejected(self):
        for target in ("/absolute", "a\\b", "a\x00b", "a\nb", ""):
            self.write([("a", target, "link")])
            self.error("ZIP_LINK_SIZE_LIMIT" if not target else "ZIP_LINK_NOT_ALLOWED")

    def test_duplicate_names_are_rejected(self):
        self.write([("a", b"one"), ("a", b"two")])
        self.error("ZIP_DUPLICATE_OR_MAC_ALIAS_NAME")

    def test_mac_case_aliases_are_rejected(self):
        self.write([("Folder/a", b"one"), ("folder/A", b"two")])
        self.error("ZIP_DUPLICATE_OR_MAC_ALIAS_NAME")

    def test_mac_unicode_aliases_are_rejected(self):
        self.write([("\u00e9.txt", b"one"), ("e\u0301.txt", b"two")])
        self.error("ZIP_DUPLICATE_OR_MAC_ALIAS_NAME")

    def test_aliased_actual_destinations_are_rejected(self):
        self.write([("real/data", b"one"), ("alias", "real", "link"), ("alias/data", b"two")])
        self.error("ZIP_ALIASED_EXTRACTION_DESTINATION")

    def test_regular_file_cannot_be_parent(self):
        self.write([("a", b"file"), ("a/child", b"fixture")])
        self.error("ZIP_FILE_USED_AS_PARENT")

    def test_parent_and_noncanonical_entry_paths_are_rejected(self):
        for name in ("../escape", "/absolute", "a/../escape", "./alias", "a//b", "a\nb"):
            self.write([(name, b"fixture")])
            self.error("ZIP_PATH_NOT_ALLOWED")
        # Windows ZipInfo writers normalize '\\' before serializing; test the
        # raw-entry predicate directly instead of pretending it stayed in ZIP.
        with self.assertRaises(subject.ArchiveError):
            subject.entry_parts("a\\b")

    def test_expanded_size_is_checked_without_inflating(self):
        self.write([("a", b"12")])
        with mock.patch.object(subject, "MAX_EXPANDED", 1):
            self.error("ZIP_EXPANDED_SIZE_LIMIT")

    def test_entry_count_is_bounded_before_loading_directory(self):
        self.write([("a", b"one"), ("b", b"two")])
        with mock.patch.object(subject, "MAX_ENTRIES", 1):
            self.error("ZIP_DIRECTORY_LIMIT_OR_RANGE_INVALID")

    def test_special_file_is_rejected(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            item = zipfile.ZipInfo("fifo")
            item.create_system = 3
            item.external_attr = (stat.S_IFIFO | 0o600) << 16
            archive.writestr(item, b"")
        self.error("ZIP_SPECIAL_FILE_NOT_ALLOWED")

    def test_local_header_cannot_name_another_path(self):
        self.write([("safe.txt", b"fixture")])
        data = bytearray(self.path.read_bytes())
        data[30:38] = b"../x.txt"
        self.path.write_bytes(data)
        self.error("ZIP_LOCAL_NAME_MISMATCH")

    def test_alternate_unicode_path_metadata_cannot_escape(self):
        info = zipfile.ZipInfo("safe.txt")
        value = b"\1" + b"\0" * 4 + b"../escape"
        info.extra = struct.pack("<HH", 0x7075, len(value)) + value
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr(info, b"fixture")
        self.error("ZIP_ALTERNATE_PATH_NOT_ALLOWED")

    def test_secondary_hardlink_metadata_is_rejected(self):
        info = zipfile.ZipInfo("safe.txt")
        value = b"\0" * 12 + b"../outside"
        info.extra = struct.pack("<HH", 0x000D, len(value)) + value
        with zipfile.ZipFile(self.path, "w") as archive:
            archive.writestr(info, b"fixture")
        self.error("ZIP_SECONDARY_LINK_METADATA_NOT_ALLOWED")

    def test_zip64_local_header_is_supported(self):
        with zipfile.ZipFile(self.path, "w") as archive:
            with archive.open("fixture", "w", force_zip64=True) as file:
                file.write(b"synthetic")
        self.assertEqual(subject.validate_archive(str(self.path))["entries"], 1)

    def test_zip64_directory_end_is_supported_and_bounded(self):
        self.write([("a", b"fixture")])
        data = self.path.read_bytes()
        _, _, _, count, total, length, offset, _ = struct.unpack("<4s4H2IH", data[-22:])
        position = len(data) - 22
        record = struct.pack("<4sQ2H2I4Q", b"PK\x06\x06", 44, 45, 45, 0, 0, count, total, length, offset)
        locator = struct.pack("<4sIQI", b"PK\x06\x07", 0, position, 1)
        end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
        self.path.write_bytes(data[:-22] + record + locator + end)
        self.assertEqual(subject.validate_archive(str(self.path))["entries"], 1)

    def test_cli_error_has_no_input_path_or_raw_exception(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            result = subject.main([str(self.path)])
        self.assertEqual(result, 2)
        report = json.loads(stream.getvalue())
        self.assertEqual(report["status"], "BLOCKED")
        self.assertNotIn(str(self.path), stream.getvalue())


if __name__ == "__main__":
    unittest.main()
