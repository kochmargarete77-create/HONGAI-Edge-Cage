import copy
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("windows_uia_probe", Path(__file__).with_name("run_probe.py"))
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


def ready():
    return dict(type="ready", startupBaselineOnly=False, normalStartupWithFreshDevToolsSetting=True,
                freshDevToolsSettingWritten=True, settingPathMode="DOCUMENTED_APPDATA_CLAUDE",
                signatureVerified=True, stableOfficialProcessObserved=True, startupObservedSeconds=30,
                loopbackListenerVerified=False, pid=145, processCreatedFileTime=133799250000000001)


def structure():
    value = dict(schema="hongai.windows-devtools-uia-structure.v1", source="OFFICIAL_OWNED_WINDOW_UIA",
                 status="OBSERVED", code="DEVTOOLS_STRUCTURE_ONLY_OBSERVED", newOwnedWindowCount=1,
                 scannedControlCount=84, ownerDiagnostics=dict(rootNodeCount=84, verifiedDescendantNodeCount=0,
                 rejectedNodeCount=0, zeroPidNodeCount=0, verifiedDescendantProcessCount=0, firstRejectedOwnerClass="NONE"))
    value.update({key: key not in probe.ALWAYS_FALSE for key in probe.STRUCTURE_BOOL})
    return value


class ProtocolTests(unittest.TestCase):
    def test_no_local_or_self_hosted_launch(self):
        good = dict(GITHUB_ACTIONS="true", RUNNER_OS="Windows", RUNNER_ENVIRONMENT="github-hosted", RUNNER_TEMP="E:/ci")
        for key in good:
            altered = dict(good)
            altered.pop(key)
            with self.assertRaises(probe.ProbeError):
                probe.require_ci(altered, "win32")
        with self.assertRaises(probe.ProbeError):
            probe.require_ci(good, "darwin")

    def test_ready_requires_explicit_new_setting_experiment(self):
        self.assertEqual(probe.validate_ready(ready()), (145, 133799250000000001))
        for key, value in (("startupBaselineOnly", True), ("freshDevToolsSettingWritten", False),
                           ("normalStartupWithFreshDevToolsSetting", False), ("signatureVerified", False),
                           ("loopbackListenerVerified", True), ("startupObservedSeconds", 29),
                           ("settingPathMode", "PRIVATE_GUESSED_PATH"), ("pid", True),
                           ("processCreatedFileTime", 0)):
            altered = ready()
            altered[key] = value
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_ready(altered)

    def test_observed_structure_is_not_metadata_adoption(self):
        self.assertIs(probe.validate_structure(structure())["fullEnvironmentAccepted"], False)
        for key in probe.ALWAYS_FALSE:
            altered = structure()
            altered[key] = True
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_structure(altered)

    def test_success_requires_all_ownership_and_structure_gates(self):
        for key in probe.STRUCTURE_BOOL - probe.ALWAYS_FALSE:
            altered = structure()
            altered[key] = False
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_structure(altered)

    def test_arbitrary_uia_text_or_extra_raw_fields_refused(self):
        for key in ("windowTitle", "rawTree", "prompt", "path", "url", "processCommandLine"):
            altered = structure()
            altered[key] = "synthetic private data"
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_structure(altered)

    def test_ambiguous_window_and_large_scan_counts_refused(self):
        for key, value in (("newOwnedWindowCount", 3), ("scannedControlCount", 1025),
                           ("scannedControlCount", True), ("scannedControlCount", 0)):
            altered = structure()
            altered[key] = value
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_structure(altered)

    def test_fixed_failure_is_explicit_missing(self):
        altered = structure()
        altered.update(status="NOT_OBSERVED", code="INTERACTIVE_DEFAULT_DESKTOP_UNAVAILABLE",
                       devToolsStructureVerified=False, consoleTabIdentified=False)
        self.assertEqual(probe.validate_structure(altered)["status"], "NOT_OBSERVED")
        altered["code"] = "user supplied path or exception"
        with self.assertRaises(probe.ProbeError):
            probe.validate_structure(altered)

    def test_owner_rejection_retains_scan_but_never_metadata_success(self):
        altered = structure()
        altered.update(status="NOT_OBSERVED", code="UIA_DESCENDANT_OWNER_CHANGED",
                       devToolsStructureVerified=False, consoleTabIdentified=False, scannedControlCount=7)
        altered["ownerDiagnostics"].update(rootNodeCount=6, rejectedNodeCount=1, firstRejectedOwnerClass="OTHER_PACKAGE")
        self.assertEqual(probe.validate_structure(altered)["scannedControlCount"], 7)
        altered["ownerDiagnostics"]["rejectedNodeCount"] = 0
        with self.assertRaises(probe.ProbeError):
            probe.validate_structure(altered)

    def test_owner_diagnostics_are_bounded_classifications_only(self):
        for key, value in (("rawPid", 42), ("rootNodeCount", 1025), ("verifiedDescendantProcessCount", 17),
                           ("firstRejectedOwnerClass", "caller supplied process path")):
            altered = structure()
            altered["ownerDiagnostics"][key] = value
            with self.assertRaises(probe.ProbeError, msg=key):
                probe.validate_structure(altered)

    def test_only_new_session_below_explicit_runner_temp(self):
        with tempfile.TemporaryDirectory(prefix="hongai-uia-") as raw:
            parent = Path(raw).resolve()
            selected = probe.new_session(str(parent / "HONG AI 工具测试"), str(parent))
            self.assertTrue((selected / "temp").is_dir())
            with self.assertRaises(probe.ProbeError):
                probe.new_session(str(selected), str(parent))
            outside = parent.parent / (parent.name + "-outside")
            with self.assertRaises(probe.ProbeError):
                probe.new_session(str(outside), str(parent))

    def test_reparse_or_symlink_ancestor_refused(self):
        with tempfile.TemporaryDirectory(prefix="hongai-uia-") as raw:
            parent = Path(raw).resolve()
            target = parent / "real"
            target.mkdir()
            alias = parent / "alias"
            try:
                alias.symlink_to(target, target_is_directory=True)
            except OSError:
                self.skipTest("OS did not grant fixture symlink creation")
            with self.assertRaises(probe.ProbeError):
                probe.plain_chain(alias)


if __name__ == "__main__":
    unittest.main(verbosity=2)
