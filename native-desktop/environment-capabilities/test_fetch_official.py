import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import fetch_official as subject


class Reply(io.BytesIO):
    def __init__(self, data, final, headers=None):
        super().__init__(data)
        self.final = final
        self.headers = headers or {}
        self.status = 200

    def geturl(self):
        return self.final


class Opener:
    def __init__(self, reply):
        self.reply = reply

    def open(self, request, timeout):
        return self.reply


class OfficialFetchGuards(unittest.TestCase):
    def test_redirect_destinations_are_constrained_before_following(self):
        for url in ["http://downloads.claude.ai/a.zip", "https://claude.ai.evil.test/a",
                    "https://example.test/a", "https://name@downloads.claude.ai/a",
                    "https://downloads.claude.ai:444/a", "https://downloads.claude.ai/a?token=x",
                    "https://downloads.claude.ai/%2e%2e/a", "https://downloads.claude.ai/a#x"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                subject.approved_url(url)

    def test_content_bounds_apply_even_without_content_length(self):
        reply = Reply(b"012345", "https://downloads.claude.ai/test.msix")
        sink = io.BytesIO()
        with self.assertRaisesRegex(ValueError, "SIZE_LIMIT"):
            subject.read_response(Opener(reply), reply.final, 5, sink)
        self.assertEqual(sink.getvalue(), b"")

    def test_truncation_is_not_a_valid_download(self):
        reply = Reply(b"123", "https://downloads.claude.ai/test.msix", {"Content-Length": "4"})
        with self.assertRaisesRegex(ValueError, "INCOMPLETE"):
            subject.read_response(Opener(reply), reply.final, 10)

    def test_release_selection_rejects_duplicates_and_mismatched_paths(self):
        row = {"version": "1.2.3", "updateTo": {"url":
               "https://downloads.claude.ai/releases/darwin/universal/1.2.3/Claude.zip"}}
        document = {"currentRelease": "1.2.3", "releases": [row]}
        self.assertEqual(subject.package_url_from_metadata(json.dumps(document).encode())[1], "1.2.3")
        document["releases"] = [row, row]
        with self.assertRaisesRegex(ValueError, "NOT_UNIQUE"):
            subject.package_url_from_metadata(json.dumps(document).encode())
        row["updateTo"]["url"] = "https://downloads.claude.ai/releases/other/Claude.zip"
        document["releases"] = [row]
        with self.assertRaisesRegex(ValueError, "NOT_ALLOWED"):
            subject.package_url_from_metadata(json.dumps(document).encode())

    def test_wrong_final_package_cleans_only_own_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sentinel = root / "unrelated.txt"
            sentinel.write_text("preserve")
            reply = Reply(b"123", "https://downloads.claude.ai/not-a-package.html")
            with mock.patch.object(subject.urllib.request, "build_opener", return_value=Opener(reply)):
                with self.assertRaisesRegex(ValueError, "FINAL_URL_INVALID"):
                    subject.fetch("win-x64", root)
            self.assertEqual(sentinel.read_text(), "preserve")
            self.assertFalse((root / "Claude.msix").exists())
            self.assertFalse((root / "Claude.msix.partial").exists())

    def test_existing_package_is_never_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "Claude.msix"
            package.write_bytes(b"owned-by-other-run")
            with self.assertRaisesRegex(ValueError, "ALREADY_EXISTS"):
                subject.fetch("win-x64", Path(directory))
            self.assertEqual(package.read_bytes(), b"owned-by-other-run")

    def test_receipt_has_only_public_source_and_no_machine_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            reply = Reply(b"package-fixture", "https://downloads.claude.ai/test.msix")
            with mock.patch.object(subject.urllib.request, "build_opener", return_value=Opener(reply)):
                receipt = subject.fetch("win-x64", root)
            self.assertNotIn(str(root), json.dumps(receipt))
            self.assertFalse(receipt["packageInstalled"])
            self.assertFalse(receipt["packageExecuted"])
            self.assertEqual(receipt["sizeBytes"], (root / "Claude.msix").stat().st_size)
            self.assertEqual(len(receipt["sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
