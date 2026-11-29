"""Pure synthetic protocol/preparation fixtures. Never starts any GUI/app/tool."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import run_gui_probe as subject


class GuiProbeFixtures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = Path(__file__).resolve().parent / "tmp"
        cls.base.mkdir(exist_ok=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="synthetic-gui-", dir=self.base)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.run_id = "a" * 32

    def error(self, code, operation):
        with self.assertRaises(subject.ProbeError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def record(self):
        result = {key: False for key in subject.BOOLEAN_KEYS}
        for key in ("devToolsOpened", "targetIdentified", "metadataReadbackAccepted", "cleanupVerified",
                    "permissionsCheckedHere", "accessibilityTrusted", "postEventAccess", "consolePromptIdentified",
                    "consoleOutputContainerIdentified", "consoleFocusVerified", "freshMarkersVerified", "sameDevToolsWindowObserved"):
            result[key] = True
        result.update(schema=subject.SCHEMA, source="PUBLIC_BUILTIN_DEVTOOLS_GUI",
                      status="READ_ONLY_RENDERER_METADATA_OBSERVED", code="STAGE1_REAL_GUI_METADATA_READBACK",
                      phase="CONFIRMING_SAME_DEVTOOLS_WINDOW_METADATA", permissionsScope="CURRENT_GUI_BROKER_ONLY",
                      runID=self.run_id, originCategory="CLAUDE_HTTPS", initialTimeZone="UTC", confirmationTimeZone="UTC",
                      uiDiagnostics={"initialMainWindowVerified": True, "initialActivationVerified": True,
                                     "newOwnedWindowCount": 1, "newDevToolsCandidateCount": 1,
                                     "devToolsStructureVerified": True, "devToolsStructureMode": "DIRECT_CONSOLE_STRUCTURE",
                                     "consolePromptCount": 1, "consoleOutputStructureCount": 1,
                                     "consoleOutputIdentifierSource": "AX_DOM_IDENTIFIER",
                                     "consolePromptAnchorSource": "AX_DOM_IDENTIFIER", "consolePromptDOMAnchorCount": 1,
                                     "consolePromptInputRoleCount": 1, "consolePromptEnabledInputCount": 1,
                                     "consolePromptDOMScopeComplete": True, "consolePromptAncestryVerified": True,
                                     "consolePromptSelectionStatus": "FOCUSABLE_INPUT_CANDIDATE",
                                     "manualAccessibilitySettableStatus": "OBSERVED", "manualAccessibilitySettable": True,
                                     "manualAccessibilityOriginalReadStatus": "OBSERVED", "manualAccessibilityOriginalValue": "FALSE",
                                     "manualAccessibilityEnableRequested": True, "manualAccessibilityEnableStatus": "OBSERVED",
                                     "manualAccessibilityReadbackStatus": "OBSERVED", "manualAccessibilityReadbackValue": "FALSE",
                                     "manualAccessibilityRestoreRequested": True, "manualAccessibilityRestoreStatus": "OBSERVED",
                                     "manualAccessibilityRestoreReadbackStatus": "OBSERVED", "manualAccessibilityRestoreReadbackValue": "FALSE",
                                     "manualAccessibilityRestoreReadbackMatches": True})
        return result

    def parse(self, value):
        return subject.parse_report(json.dumps(value).encode(), self.run_id)

    def test_only_explicit_fresh_arm64_github_host_is_allowed(self):
        env = {"GITHUB_ACTIONS": "true", "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64",
               "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(self.root)}
        subject.require_ci(env, "darwin")
        for key in env:
            self.error("FRESH_GITHUB_HOSTED_MAC_ARM64_CI_REQUIRED", lambda key=key: subject.require_ci({**env, key: "" if key == "RUNNER_TEMP" else "other"}, "darwin"))
        self.error("FRESH_GITHUB_HOSTED_MAC_ARM64_CI_REQUIRED", lambda: subject.require_ci(env, "win32"))

    def test_local_cli_refusal_cannot_compile_or_start_client(self):
        output = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(subject.subprocess, "Popen") as popen, contextlib.redirect_stdout(output):
            self.assertEqual(subject.main(["--app", "/example/Claude.app", "--archive", "/example/Claude.zip", "--session", "/example/new"]), 2)
        popen.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["code"], "FRESH_GITHUB_HOSTED_MAC_ARM64_CI_REQUIRED")

    def test_session_creation_stays_in_new_explicit_temp_directory(self):
        session = subject.new_session(str(self.root / "session"), str(self.root))
        self.assertEqual(list(path.name for path in session.iterdir()), ["temp"])
        self.error("NEW_ABSOLUTE_CI_SESSION_REQUIRED", lambda: subject.new_session(str(session), str(self.root)))
        self.error("SESSION_OUTSIDE_APPROVED_RUNNER_TEMP", lambda: subject.new_session(str(self.root.parent / "not-approved"), str(self.root)))

    def test_settings_only_create_exact_new_profile_and_never_overwrite(self):
        (self.root / "Library/Application Support").mkdir(parents=True)
        profile = subject.write_fresh_settings(self.root)
        self.assertEqual((profile / "developer_settings.json").read_bytes(), b'{"allowDevTools":true}\n')
        self.error("EXISTING_DEFAULT_PROFILE_REFUSES_GUI_PROBE", lambda: subject.write_fresh_settings(self.root))
        self.assertEqual({path.name for path in profile.iterdir()}, {"developer_settings.json"})

    def test_any_known_existing_profile_blocks_before_new_settings(self):
        (self.root / "Library/Application Support").mkdir(parents=True)
        for index, path in enumerate(subject.fresh_candidates(self.root)):
            with self.subTest(index=index):
                path.mkdir(parents=True)
                self.error("EXISTING_DEFAULT_PROFILE_REFUSES_GUI_PROBE", lambda: subject.require_fresh_profiles(self.root))
                path.rmdir()

    def test_success_requires_current_run_id_and_all_evidence(self):
        self.assertEqual(self.parse(self.record())["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")
        self.error("NATIVE_GUI_REPORT_IDENTITY_MISMATCH", lambda: self.parse({**self.record(), "runID": "b" * 32}))
        for key in ("targetIdentified", "metadataReadbackAccepted", "consoleOutputContainerIdentified", "freshMarkersVerified", "cleanupVerified"):
            self.error("NATIVE_GUI_READBACK_EVIDENCE_INCOMPLETE", lambda key=key: self.parse({**self.record(), key: False}))

    def test_source_and_permission_scope_cannot_be_borrowed_from_other_process(self):
        for key, value in (("source", "SYNTHETIC_FIXED_FIXTURE"), ("permissionsScope", "SOME_OTHER_BROKER")):
            self.error("NATIVE_GUI_REPORT_IDENTITY_MISMATCH", lambda key=key, value=value: self.parse({**self.record(), key: value}))

    def test_origin_and_two_readback_consistency_are_required(self):
        self.error("NATIVE_GUI_ORIGIN_NOT_ALLOWLISTED", lambda: self.parse({**self.record(), "originCategory": "OTHER"}))
        self.error("NATIVE_GUI_TIMEZONE_CONFIRMATION_INVALID", lambda: self.parse({**self.record(), "confirmationTimeZone": "America/New_York"}))
        self.error("NATIVE_GUI_TIMEZONE_CONFIRMATION_INVALID", lambda: self.parse({**self.record(), "initialTimeZone": "https://example.test", "confirmationTimeZone": "https://example.test"}))

    def test_no_success_can_claim_override_native_hardware_or_business_session(self):
        for key in subject.ALWAYS_FALSE:
            self.error("NATIVE_GUI_REPORT_SCOPE_OVERCLAIM", lambda key=key: self.parse({**self.record(), key: True}))

    def test_no_paths_raw_tree_console_or_credentials_allowed_in_report(self):
        for key in ("path", "rawAXTree", "consoleOutput", "cookie", "token", "url", "clipboard"):
            self.error("NATIVE_GUI_REPORT_UNKNOWN_FIELD", lambda key=key: self.parse({**self.record(), key: "SYNTHETIC_PRIVATE"}))

    def test_numeric_boolean_duplicate_json_and_unbounded_report_are_rejected(self):
        self.error("NATIVE_GUI_REPORT_BOOLEAN_INVALID", lambda: self.parse({**self.record(), "cleanupVerified": 1}))
        self.error("NATIVE_GUI_REPORT_DUPLICATE_FIELD", lambda: subject.parse_report(b'{"schema":"one","schema":"two"}', self.run_id))
        self.error("NATIVE_GUI_REPORT_LIMIT", lambda: subject.parse_report(b"x" * 8193, self.run_id))

    def test_failures_remain_failures_and_preserve_bounded_fixed_stage(self):
        value = {**self.record(), "status": "NOT_ACCEPTED", "code": "BUILTIN_DEVTOOLS_WINDOWS_NOT_IDENTIFIED",
                 "phase": "OPENING_BUILTIN_DEVTOOLS", "devToolsOpened": False, "targetIdentified": False,
                 "metadataReadbackAccepted": False, "cleanupVerified": False}
        self.assertEqual(self.parse(value)["status"], "NOT_ACCEPTED")
        self.error("NATIVE_GUI_REPORT_SYMBOLIC_CODE_INVALID", lambda: self.parse({**value, "code": "/raw/path/error"}))

    def test_no_optional_capture_permission_requirement_is_invented(self):
        value = {**self.record(), "screenCaptureAccess": False}
        self.assertEqual(self.parse(value)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")

    def test_hash_reader_is_bounded_and_uses_actual_bytes(self):
        import hashlib
        value, size = subject.stream_hash(io.BytesIO(b"SYNTHETIC"), 16, float("inf"))
        self.assertEqual(value, hashlib.sha256(b"SYNTHETIC").hexdigest())
        self.assertEqual(size, 9)
        self.error("OFFICIAL_SOURCE_SIZE_LIMIT", lambda: subject.stream_hash(io.BytesIO(b"x" * 20), 16, float("inf")))
        self.error("OFFICIAL_SOURCE_HASH_TIME_LIMIT", lambda: subject.stream_hash(io.BytesIO(b"x"), 16, 0))

    def test_ui_diagnostics_only_allow_counts_booleans_and_fixed_error_categories(self):
        diagnostics = {"axWindowStatus": "UNSUPPORTED", "axWindowCount": None,
                       "windowServerStatus": "OBSERVED", "ownedOnscreenNormalWindowCount": 1,
                       "applicationActive": True, "activationPolicy": "REGULAR"}
        subject.validate_ui_diagnostics(diagnostics)
        for key in ("windowTitle", "menuText", "pid", "url", "axTree", "profilePath"):
            self.error("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED", lambda key=key: subject.validate_ui_diagnostics({key: "SYNTHETIC_PRIVATE"}))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID", lambda: subject.validate_ui_diagnostics({"axWindowStatus": "raw error path"}))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_BOOLEAN_INVALID", lambda: subject.validate_ui_diagnostics({"applicationActive": 1}))
        for number in (-1, 4097, True, "1"):
            self.error("NATIVE_GUI_UI_DIAGNOSTIC_COUNT_INVALID", lambda number=number: subject.validate_ui_diagnostics({"axWindowCount": number}))

    def test_keyboard_events_and_title_candidates_cannot_replace_initial_window_proof(self):
        report = {**self.record(), "keyboardEventsSent": True,
                  "uiDiagnostics": {"initialMainWindowVerified": False, "initialActivationVerified": False,
                                    "newDevToolsCandidateCount": 2, "devToolsTitleClassCount": 2}}
        self.error("NATIVE_GUI_INITIAL_WINDOW_EVIDENCE_INCOMPLETE", lambda: self.parse(report))

    def test_no_ax_windows_and_unavailable_ax_are_distinct_diagnostic_states(self):
        subject.validate_ui_diagnostics({"axWindowStatus": "EMPTY", "axWindowCount": 0,
                                         "windowServerStatus": "OBSERVED", "ownedOnscreenNormalWindowCount": 0})
        subject.validate_ui_diagnostics({"axWindowStatus": "CANNOT_COMPLETE", "axWindowCount": None,
                                         "windowServerStatus": "OBSERVED", "ownedOnscreenNormalWindowCount": 1})

    def test_direct_console_structure_needs_unique_window_prompt_and_messages_mapping(self):
        evidence = self.record()["uiDiagnostics"]
        subject.validate_structure_evidence(evidence)
        for key in ("newOwnedWindowCount", "newDevToolsCandidateCount", "consolePromptCount", "consoleOutputStructureCount"):
            for count in (0, 2):
                with self.subTest(key=key, count=count):
                    self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE",
                               lambda key=key, count=count: subject.validate_structure_evidence({**evidence, key: count}))
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE",
                   lambda: subject.validate_structure_evidence({**evidence, "devToolsStructureVerified": False}))

    def test_panels_structure_needs_same_group_companions_customize_and_selected_console(self):
        evidence = {**self.record()["uiDiagnostics"], "devToolsStructureMode": "PANELS_CONTROLS_STRUCTURE",
                    "panelsTabGroupCount": 1, "panelsConsoleTabCount": 1, "panelsCompanionTabCount": 2,
                    "devToolsCustomizeButtonCount": 1, "consoleTabActionInvoked": True, "consoleTabSelected": True}
        subject.validate_structure_evidence(evidence)
        for key, invalid in (("panelsTabGroupCount", 2), ("panelsConsoleTabCount", 2),
                             ("panelsCompanionTabCount", 1), ("devToolsCustomizeButtonCount", 0),
                             ("consoleTabActionInvoked", False), ("consoleTabSelected", False)):
            with self.subTest(key=key):
                self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE",
                           lambda key=key, invalid=invalid: subject.validate_structure_evidence({**evidence, key: invalid}))

    def test_title_shortcut_and_new_window_cannot_replace_console_structure(self):
        evidence = {"initialMainWindowVerified": True, "initialActivationVerified": True,
                    "newOwnedWindowCount": 1, "newDevToolsCandidateCount": 1, "devToolsTitleClassCount": 1,
                    "newOwnedWindowObserved": True, "devToolsStructureMode": "NOT_IDENTIFIED",
                    "consolePromptCount": 0, "consoleOutputStructureCount": 0}
        report = {**self.record(), "uiDiagnostics": evidence, "keyboardEventsSent": True,
                  "shortcutCandidate": "MCP_CURRENT_CMD_OPTION_I"}
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: self.parse(report))

    def test_missing_messages_mapping_stays_not_accepted_even_with_realistic_ui_counters(self):
        report = self.record()
        report["uiDiagnostics"]["consoleOutputStructureCount"] = 0
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: self.parse(report))
        report.update(status="NOT_ACCEPTED", code="DEVTOOLS_CONSOLE_OUTPUT_STRUCTURE_NOT_OBSERVED",
                      metadataReadbackAccepted=False, consoleOutputContainerIdentified=False)
        self.assertEqual(self.parse(report)["status"], "NOT_ACCEPTED")

    def test_structural_diagnostics_do_not_allow_raw_labels_or_unknown_identity_modes(self):
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED",
                   lambda: subject.validate_ui_diagnostics({"actualConsoleLabel": "SYNTHETIC_PRIVATE"}))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID",
                   lambda: subject.validate_ui_diagnostics({"devToolsStructureMode": "TITLE_MATCH"}))

    def test_manual_accessibility_needs_supported_settable_and_actual_request_trace(self):
        evidence = self.record()["uiDiagnostics"]
        for key, value in (("manualAccessibilitySettableStatus", "UNSUPPORTED"),
                           ("manualAccessibilitySettable", False), ("manualAccessibilityEnableRequested", False),
                           ("manualAccessibilityEnableStatus", "CANNOT_COMPLETE")):
            with self.subTest(key=key):
                self.error("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE",
                           lambda key=key, value=value: subject.validate_manual_accessibility_evidence({**evidence, key: value}))

    def test_manual_false_or_unavailable_getter_does_not_replace_structural_gate(self):
        report = self.record()  # Exact-mode getter FALSE is an observation, not enable failure.
        self.assertEqual(self.parse(report)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")
        report["uiDiagnostics"].update(manualAccessibilityReadbackStatus="UNSUPPORTED", manualAccessibilityReadbackValue="UNKNOWN")
        self.assertEqual(self.parse(report)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")
        report["uiDiagnostics"]["consoleOutputStructureCount"] = 0
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: self.parse(report))

    def test_manual_known_boolean_requires_own_restore_request_and_matching_readback(self):
        evidence = self.record()["uiDiagnostics"]
        for key, value in (("manualAccessibilityRestoreRequested", False), ("manualAccessibilityRestoreStatus", "OWNER_IDENTITY_CHANGED"),
                           ("manualAccessibilityRestoreReadbackMatches", False), ("manualAccessibilityRestoreReadbackValue", "TRUE")):
            with self.subTest(key=key):
                self.error("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE",
                           lambda key=key, value=value: subject.validate_manual_accessibility_evidence({**evidence, key: value}))
        subject.validate_manual_accessibility_evidence({**evidence, "manualAccessibilityOriginalValue": "TRUE",
            "manualAccessibilityEnableRequested": False, "manualAccessibilityEnableStatus": "ALREADY_TRUE_NOT_CHANGED",
            "manualAccessibilityRestoreRequested": False, "manualAccessibilityRestoreStatus": "NOT_CHANGED"})

    def test_manual_unknown_original_or_unknown_readback_is_not_silently_false(self):
        evidence = self.record()["uiDiagnostics"]
        self.error("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE", lambda: subject.validate_manual_accessibility_evidence({
            **evidence, "manualAccessibilityOriginalReadStatus": "TYPE_NOT_BOOLEAN", "manualAccessibilityOriginalValue": "UNKNOWN"}))
        self.error("NATIVE_GUI_MANUAL_ACCESSIBILITY_EVIDENCE_INCOMPLETE", lambda: subject.validate_manual_accessibility_evidence({
            **evidence, "manualAccessibilityReadbackStatus": "OBSERVED", "manualAccessibilityReadbackValue": "UNKNOWN"}))
        report = self.record()
        report.update(status="NOT_ACCEPTED", code="DOCUMENTED_RENDERER_ACCESSIBILITY_ORIGINAL_NOT_OBSERVED")
        report["uiDiagnostics"].update(manualAccessibilityOriginalReadStatus="UNSUPPORTED", manualAccessibilityOriginalValue="UNKNOWN")
        self.assertEqual(self.parse(report)["status"], "NOT_ACCEPTED")

    def test_native_process_policy_receipt_is_explicitly_synthetic_and_complete(self):
        value = {"schema": "hongai.gui-process-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE",
                 "status": "PASS", "checks": 12, "code": "PROCESS_POLICY_FIXTURES_PASSED"}
        self.assertEqual(subject.parse_process_policy_fixtures(json.dumps(value).encode()), value)
        for key, item in (("source", "REAL_OBSERVATION"), ("status", "FAIL"), ("checks", 11),
                          ("checks", "12"), ("code", "PROCESS_SNAPSHOT_TIME_LIMIT")):
            with self.subTest(key=key, item=item):
                self.error("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID",
                           lambda key=key, item=item: subject.parse_process_policy_fixtures(json.dumps({**value, key: item}).encode()))
        self.error("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID",
                   lambda: subject.parse_process_policy_fixtures(json.dumps({**value, "rawProcesses": []}).encode()))

    def test_native_process_policy_receipt_rejects_duplicates_and_unbounded_output(self):
        for value in (b'{"checks":12,"checks":12}', b"not-json", b"x" * 1025):
            self.error("NATIVE_PROCESS_POLICY_FIXTURE_RECEIPT_INVALID", lambda value=value: subject.parse_process_policy_fixtures(value))

    def test_process_scope_diagnostics_do_not_export_pid_parent_path_or_host_processes(self):
        subject.validate_ui_diagnostics({"processSnapshotMode": "OWNED_SUBTREE", "processSnapshotBasicCount": 1000,
                                         "processSnapshotPreciseCandidateCount": 4})
        subject.validate_ui_diagnostics({"processSnapshotMode": "FULL_BUNDLE_PREFILTER", "processSnapshotBasicCount": None,
                                         "processSnapshotPreciseCandidateCount": 4})
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED",
                   lambda: subject.validate_ui_diagnostics({"rawProcesses": [{"pid": 123, "path": "SYNTHETIC_PRIVATE"}]}))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID",
                   lambda: subject.validate_ui_diagnostics({"processSnapshotMode": "ALL_HOST_PATHS_CANONICALIZED"}))

    def test_public_console_selection_title_and_action_are_not_readback_evidence(self):
        report = self.record()
        report["uiDiagnostics"].update(publicDevToolsTitleCandidate=True, publicConsoleSelectionRequested=True,
                                       publicConsoleSelectionAction="CHROME_CMD_OPTION_J", consoleOutputStructureCount=0)
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: self.parse(report))
        report["uiDiagnostics"]["consoleOutputStructureCount"] = 1
        self.assertEqual(self.parse(report)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")

    def test_native_identifier_never_substitutes_for_dom_output_identifier(self):
        report = self.record()
        report["uiDiagnostics"]["consoleOutputIdentifierSource"] = "NOT_OBSERVED"
        report["uiDiagnostics"]["consoleOutputNativeIdentifierReadableCount"] = 10
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: self.parse(report))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID", lambda: subject.validate_ui_diagnostics({"consoleOutputIdentifierSource": "AX_IDENTIFIER"}))

    def test_public_console_action_is_allowlisted_and_requires_owned_title_candidate(self):
        evidence = self.record()["uiDiagnostics"]
        evidence.update(publicConsoleSelectionRequested=True, publicConsoleSelectionAction="CHROME_CMD_OPTION_J", publicDevToolsTitleCandidate=False)
        self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda: subject.validate_structure_evidence(evidence))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID", lambda: subject.validate_ui_diagnostics({"publicConsoleSelectionAction": "TYPE_ARBITRARY_JAVASCRIPT"}))

    def test_known_ui_diagnostics_are_fixed_counts_not_raw_tree_or_page_text(self):
        subject.validate_ui_diagnostics({"knownAXNodeCount": 50, "knownAXWebAreaCount": 1, "knownAXTextEntryCount": 1,
                                         "knownConsolePromptDOMCount": 1, "knownConsoleMessagesDOMCount": 1,
                                         "axTraversalDepthBoundObserved": True})
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED", lambda: subject.validate_ui_diagnostics({"knownAXLabels": ["SYNTHETIC_PAGE_TEXT"]}))
        self.error("NATIVE_GUI_EXTRACTION_SCOPE_INVALID", lambda: self.parse({**self.record(), "pageBodyOrNetworkReadScope": "NO_VISUAL_PAGE_TEXT_EVER"}))

    def test_native_console_policy_fixtures_remain_synthetic_not_actual_console_proof(self):
        value = {"schema": "hongai.console-policy-fixtures.v1", "source": "SYNTHETIC_FIXED_FIXTURE", "status": "PASS", "checks": 18, "realConsoleOpened": False}
        self.assertEqual(subject.parse_console_policy_fixtures(json.dumps(value).encode()), value)
        for key, item in (("checks", 17), ("realConsoleOpened", True), ("source", "REAL_CONSOLE")):
            self.error("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID",
                       lambda key=key, item=item: subject.parse_console_policy_fixtures(json.dumps({**value, key: item}).encode()))
        self.error("NATIVE_CONSOLE_POLICY_FIXTURE_RECEIPT_INVALID", lambda: subject.parse_console_policy_fixtures(b'{"checks":6,"checks":6}'))

    def test_console_press_requires_real_unique_main_tab_structure_and_action_acceptance(self):
        report = self.record()
        report["uiDiagnostics"].update(publicDevToolsTitleCandidate=True, publicConsoleSelectionRequested=True,
            publicConsoleSelectionAction="AX_PRESS_MAIN_CONSOLE_TAB", publicConsoleMatchingGroupCount=1,
            publicConsoleMatchingTabCount=1, publicConsoleSelectionStatus="AX_PRESS_ACCEPTED",
            axTraversalMaximumDepth=32, axTraversalMaximumNodes=512)
        self.assertEqual(self.parse(report)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")
        for key, value in (("publicConsoleMatchingGroupCount", 2), ("publicConsoleMatchingTabCount", 0),
                           ("publicConsoleSelectionStatus", "AX_PRESS_FAILED")):
            changed = {**report, "uiDiagnostics": {**report["uiDiagnostics"], key: value}}
            self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda changed=changed: self.parse(changed))

    def test_prompt_dom_anchor_and_editor_scope_must_both_be_unique_complete_and_owned(self):
        report = self.record()
        for key, value in (("consolePromptDOMAnchorCount", 0), ("consolePromptDOMAnchorCount", 2),
                           ("consolePromptInputRoleCount", 2), ("consolePromptEnabledInputCount", 0),
                           ("consolePromptDOMScopeComplete", False), ("consolePromptAncestryVerified", False),
                           ("consolePromptSelectionStatus", "EDITOR_NOT_UNIQUE")):
            changed = {**report, "uiDiagnostics": {**report["uiDiagnostics"], key: value}}
            self.error("NATIVE_GUI_DEVTOOLS_STRUCTURE_EVIDENCE_INCOMPLETE", lambda changed=changed: self.parse(changed))
        self.error("NATIVE_GUI_UI_DIAGNOSTIC_ENUM_INVALID", lambda: subject.validate_ui_diagnostics({"consolePromptAnchorSource": "ENGLISH_LABEL_ONLY"}))

    def test_ax_value_settable_is_diagnostic_not_a_keyboard_execution_equivalence(self):
        report = self.record()
        report["uiDiagnostics"].update(consolePromptValueSettable=False, consolePromptValueSettableStatus="UNSUPPORTED")
        self.assertEqual(self.parse(report)["status"], "READ_ONLY_RENDERER_METADATA_OBSERVED")
        report["freshMarkersVerified"] = False
        self.error("NATIVE_GUI_READBACK_EVIDENCE_INCOMPLETE", lambda: self.parse(report))

    def test_prompt_scope_diagnostics_cannot_export_editor_content_or_foreign_labels(self):
        for key in ("editorValue", "promptText", "anchorHTML", "allEditableLabels"):
            self.error("NATIVE_GUI_UI_DIAGNOSTIC_FIELD_NOT_ALLOWED", lambda key=key: subject.validate_ui_diagnostics({key: "SYNTHETIC_PRIVATE"}))


if __name__ == "__main__":
    unittest.main()
