"""Fixed synthetic metadata/PNG-header tests; no app, capture or account access."""
import base64
import contextlib
import io
import json
from pathlib import Path
import unittest
from unittest import mock

import run_gui_probe as subject


class ThumbnailProtocolFixtures(unittest.TestCase):
    PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==")

    def error(self, code, operation):
        with self.assertRaises(subject.ProbeError) as error:
            operation()
        self.assertEqual(error.exception.code, code)

    def diagnostic(self):
        value = {key: False for key in subject.THUMBNAIL_BOOLEAN_KEYS}
        for key in ("permissionCheckedHere", "screenCaptureAccess", "captureRequested", "windowMappingVerified", "identityReverifiedBeforeWrite"):
            value[key] = True
        value.update(schema="hongai.owned-window-thumbnail.v1", status="CAPTURED_TOP_STRIP_ONLY",
                     code="OWNED_TOP_STRIP_DIAGNOSTIC_WRITTEN", scope="FRESH_CI_OWNED_SINGLE_WINDOW_TOP_STRIP",
                     contentScope="MAY_INCLUDE_FRESH_UNAUTHENTICATED_PAGE_OR_DOM_TEXT",
                     pngWidth=1, pngHeight=1, pngBytes=len(self.PNG))
        return value

    def report(self):
        value = {key: False for key in subject.BOOLEAN_KEYS}
        value.update(schema=subject.SCHEMA, source="PUBLIC_BUILTIN_DEVTOOLS_GUI", status="NOT_ACCEPTED",
                     phase="VERIFYING_UNIQUE_NEW_WINDOW_DEVTOOLS_STRUCTURE", code="OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_STRUCTURE",
                     permissionsScope="CURRENT_GUI_BROKER_ONLY", runID="a" * 32, uiDiagnostics={}, windowThumbnailDiagnostic=self.diagnostic())
        return value

    def test_capture_diagnostic_never_satisfies_stage1_success(self):
        report = self.report()
        parsed = subject.parse_report(json.dumps(report).encode(), "a" * 32)
        self.assertEqual(parsed["status"], "NOT_ACCEPTED")
        self.assertEqual(parsed["code"], "OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_STRUCTURE")
        report["status"] = "READ_ONLY_RENDERER_METADATA_OBSERVED"
        self.error("NATIVE_GUI_READBACK_EVIDENCE_INCOMPLETE", lambda: subject.parse_report(json.dumps(report).encode(), "a" * 32))

    def test_missing_permission_mapping_or_prewrite_identity_rejects_capture_claim(self):
        for key in ("permissionCheckedHere", "screenCaptureAccess", "captureRequested", "windowMappingVerified", "identityReverifiedBeforeWrite"):
            with self.subTest(key=key):
                self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_EVIDENCE_INCOMPLETE",
                           lambda key=key: subject.validate_thumbnail_diagnostic({**self.diagnostic(), key: False}))

    def test_capture_bounds_are_strict_integer_limits(self):
        for key, value in (("pngWidth", 1025), ("pngHeight", 257), ("pngBytes", 512 * 1024 + 1), ("pngWidth", True)):
            self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_BOUND_INVALID", lambda key=key, value=value: subject.validate_thumbnail_diagnostic({**self.diagnostic(), key: value}))

    def test_scope_cannot_include_full_frame_other_windows_accounts_or_new_acceptance(self):
        for key in ("fullFramePersisted", "otherWindowsCaptured", "accountOrProfileRead", "changesStage1Acceptance"):
            self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_SCOPE_OVERCLAIM", lambda key=key: subject.validate_thumbnail_diagnostic({**self.diagnostic(), key: True}))
        self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_FIELDS_INVALID", lambda: subject.validate_thumbnail_diagnostic({**self.diagnostic(), "rawWindowTitle": "SYNTHETIC_PRIVATE"}))
        self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_SCOPE_INVALID", lambda: subject.validate_thumbnail_diagnostic({**self.diagnostic(), "code": "ARBITRARY_RAW_TEXT"}))

    def test_png_signature_and_actual_ihdr_dimensions_must_match_top_strip_metadata(self):
        value = self.diagnostic()
        self.assertEqual(len(subject.validate_thumbnail_png_bytes(self.PNG, value)), 64)
        self.error("WINDOW_THUMBNAIL_ARTIFACT_BYTES_INVALID", lambda: subject.validate_thumbnail_png_bytes(self.PNG, {**value, "pngHeight": 2}))
        wide = self.PNG[:16] + (2048).to_bytes(4, "big") + self.PNG[20:]
        self.error("WINDOW_THUMBNAIL_ARTIFACT_BYTES_INVALID", lambda: subject.validate_thumbnail_png_bytes(wide, value))
        self.error("WINDOW_THUMBNAIL_ARTIFACT_BYTES_INVALID", lambda: subject.validate_thumbnail_png_bytes(b"x" * len(self.PNG), value))

    def test_permission_missing_is_not_capture_and_keeps_zero_artifact_counts(self):
        value = self.diagnostic()
        value.update(status="NOT_CAPTURED", code="SCREEN_CAPTURE_PERMISSION_NOT_PRESENT", screenCaptureAccess=False,
                     captureRequested=False, windowMappingVerified=False, identityReverifiedBeforeWrite=False,
                     pngWidth=0, pngHeight=0, pngBytes=0)
        subject.validate_thumbnail_diagnostic(value)
        self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_EVIDENCE_INCOMPLETE", lambda: subject.validate_thumbnail_diagnostic({**value, "pngBytes": 1}))

    def test_native_crop_fixture_receipt_is_synthetic_not_real_window_evidence(self):
        value = {"schema": "hongai.thumbnail-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE", "status": "PASS", "checks": 8, "realWindowCaptured": False}
        self.assertEqual(subject.parse_thumbnail_policy_fixtures(json.dumps(value).encode()), value)
        for key, item in (("checks", 7), ("realWindowCaptured", True), ("source", "REAL_CAPTURE")):
            self.error("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID", lambda key=key, item=item: subject.parse_thumbnail_policy_fixtures(json.dumps({**value, key: item}).encode()))
        self.error("NATIVE_THUMBNAIL_POLICY_FIXTURE_RECEIPT_INVALID", lambda: subject.parse_thumbnail_policy_fixtures(b'{"checks":8,"checks":8}'))

    def test_receipt_retains_failure_and_exports_only_fixed_cropped_filename(self):
        directory = Path(__file__).resolve().parent / "tmp" / "SYNTHETIC-NOT-READ"
        report = self.report()
        with mock.patch.object(subject, "read_private_thumbnail_file", return_value=self.PNG), mock.patch.object(subject, "write_private_new_file") as write:
            receipt = subject.save_thumbnail_receipt(directory, report)
        self.assertEqual(report["code"], "OWNED_NEW_WINDOW_WITHOUT_DEVTOOLS_STRUCTURE")
        self.assertEqual(receipt["file"], "owned-window-thumbnail.png")
        self.assertEqual(receipt["stage1Status"], "NOT_ACCEPTED")
        self.assertEqual(write.call_args.args[0].name, "thumbnail-diagnostic.json")
        bad = {**receipt, "file": "../../SYNTHETIC-PROFILE"}
        with mock.patch.object(subject, "read_private_thumbnail_file", return_value=json.dumps(bad).encode()), mock.patch.object(subject, "write_private_new_file") as write:
            self.error("WINDOW_THUMBNAIL_RECEIPT_INVALID", lambda: subject.export_thumbnail_artifacts(directory, directory))
        write.assert_not_called()

    def test_thumbnail_is_opt_in_and_local_guard_still_precedes_any_compilation(self):
        for flag in ([], ["--diagnostic-window-thumbnail"]):
            output = io.StringIO()
            with mock.patch.object(subject, "run", return_value={"status": "NOT_ACCEPTED", "code": "SYNTHETIC"}) as run, contextlib.redirect_stdout(output):
                subject.main(["--app", "/SYNTHETIC/Claude.app", "--archive", "/SYNTHETIC/Claude.zip", "--session", "/SYNTHETIC/session", *flag])
            self.assertEqual(run.call_args.kwargs["diagnostic_window_thumbnail"], bool(flag))

    def test_visual_strip_scope_does_not_claim_no_page_or_dom_text(self):
        self.error("WINDOW_THUMBNAIL_DIAGNOSTIC_SCOPE_INVALID",
                   lambda: subject.validate_thumbnail_diagnostic({**self.diagnostic(), "contentScope": "NO_PAGE_TEXT"}))


if __name__ == "__main__":
    unittest.main()
