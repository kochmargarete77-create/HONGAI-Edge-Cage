"""CI-only, read-only AST relationships for two hash-pinned factory entries.

No factory JavaScript is extracted, imported or evaluated. Only a verified MIT
Acorn parser is imported by the self-owned Node projection. Output is bounded
metadata; neither snippets nor unrecognized string/identifier text is exported.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import urllib.request

import audit_asar_config as decoder

PARSER_VERSION = "8.15.0"
PARSER_URL = "https://registry.npmjs.org/acorn/-/acorn-8.15.0.tgz"
PARSER_INTEGRITY = "sha512-NZyJarBfL7nWwIq+FDL6Zp/yHEhePMNnnJ0y3qfieCrmNvYct8uvtiV41UvlSe6apAfk0fY1FbWx+NwfmpvtTg=="
PARSER_FILES = {
    "package/dist/acorn.mjs": ("acorn.mjs", 229792, "b4c8c70200e72bae33cf1085e0ecb1e792c1b6924ed50cab817caf14f51bb249"),
    "package/LICENSE": ("LICENSE", 1099, "76a876cf886ff9be2a8b5e2e86514fed06223c8c9f0c1e9ee9606e93841e00b7"),
}
ASAR_SHA256 = "8c10482076f72213de7127d261fb1467041bccb4df058259fd82ca799cf0209a"
FACTORY_ENTRIES = {
    ".vite/build/index.pre.js": 608559,
    ".vite/build/index.chunk-zlLu4KiP.js": 7682702,
}
MAX_ENTRY = 16 * 1024 * 1024
MAX_PARSER_DOWNLOAD = 1024 * 1024
MAX_METADATA = 1500000
TOTAL_SECONDS = 90
SCHEMA = "hongai.official-factory-config-ast.v1"


class TraceError(ValueError):
    pass


def fail(code):
    raise TraceError(code)


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        fail("AST_TOTAL_TIME_LIMIT")
    return value


def _regular(path, expected_size=None, expected_hash=None):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or path.is_symlink():
        fail("AST_DEPENDENCY_REGULAR_FILE_REQUIRED")
    if expected_size is not None and before.st_size != expected_size:
        fail("AST_DEPENDENCY_SIZE_MISMATCH")
    with path.open("rb") as stream:
        if not decoder.same_file(before, os.fstat(stream.fileno())):
            fail("AST_DEPENDENCY_IDENTITY_CHANGED")
        raw = stream.read(MAX_PARSER_DOWNLOAD + 1)
        if len(raw) > MAX_PARSER_DOWNLOAD:
            fail("AST_DEPENDENCY_SIZE_LIMIT")
        if not decoder.same_file(before, os.fstat(stream.fileno())):
            fail("AST_DEPENDENCY_IDENTITY_CHANGED")
    if not decoder.same_file(before, path.lstat()):
        fail("AST_DEPENDENCY_IDENTITY_CHANGED")
    if expected_hash is not None and hashlib.sha256(raw).hexdigest() != expected_hash:
        fail("AST_DEPENDENCY_HASH_MISMATCH")
    return raw


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fail("AST_DEPENDENCY_REDIRECT_REJECTED")


def _fetch_parser(deadline):
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(PARSER_URL, headers={"User-Agent": "HONGAI-ReadOnly-ConfigAudit/1"})
    with opener.open(request, timeout=min(20, remaining(deadline))) as response:
        if response.geturl() != PARSER_URL or response.status != 200:
            fail("AST_DEPENDENCY_SOURCE_REJECTED")
        raw = response.read(MAX_PARSER_DOWNLOAD + 1)
        if len(raw) > MAX_PARSER_DOWNLOAD:
            fail("AST_DEPENDENCY_SIZE_LIMIT")
    remaining(deadline)
    return raw


def parser_members(raw):
    """Validate exact SRI and select two regular members without extraction."""
    if len(raw) > MAX_PARSER_DOWNLOAD:
        fail("AST_DEPENDENCY_SIZE_LIMIT")
    actual = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
    if actual != PARSER_INTEGRITY:
        fail("AST_DEPENDENCY_SRI_MISMATCH")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        count = 0
        for entry in archive:
            count += 1
            if count > 256:
                fail("AST_DEPENDENCY_MEMBER_LIMIT")
            if entry.name not in PARSER_FILES:
                continue  # Other package members are never extracted/executed.
            if entry.name in result or not entry.isfile() or entry.issym() or entry.islnk():
                fail("AST_DEPENDENCY_MEMBER_REJECTED")
            _, size, digest = PARSER_FILES[entry.name]
            if entry.size != size:
                fail("AST_DEPENDENCY_SIZE_MISMATCH")
            stream = archive.extractfile(entry)
            data = stream.read(size + 1) if stream else b""
            if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
                fail("AST_DEPENDENCY_HASH_MISMATCH")
            result[entry.name] = data
    if set(result) != set(PARSER_FILES):
        fail("AST_DEPENDENCY_MEMBERS_MISSING")
    return result


def ensure_parser(raw_path, deadline=None):
    """Small explicit cache only; no lifecycle scripts or vendor code downloads."""
    deadline = deadline or time.monotonic() + 30
    cache = Path(raw_path)
    if not cache.is_absolute() or cache.name in ("", ".", ".."):
        fail("AST_EXPLICIT_PARSER_CACHE_REQUIRED")
    parent = cache.parent.resolve(strict=True)
    if parent != cache.parent or parent.is_symlink() or not parent.is_dir():
        fail("AST_PARSER_CACHE_PARENT_REJECTED")
    if os.name == "nt" and cache.drive.upper() == "C:":
        fail("AST_PARSER_CACHE_PROJECT_DRIVE_REQUIRED")
    try:
        cache.mkdir(mode=0o700)
    except FileExistsError:
        pass
    before = cache.lstat()
    if cache.is_symlink() or not stat.S_ISDIR(before.st_mode) or cache.resolve(strict=True) != cache:
        fail("AST_PARSER_CACHE_PATH_REJECTED")
    allowed = {item[0] for item in PARSER_FILES.values()}
    if any(item.name not in allowed for item in cache.iterdir()):
        fail("AST_PARSER_CACHE_UNKNOWN_CONTENTS")
    missing = []
    for member, (name, size, digest) in PARSER_FILES.items():
        file = cache / name
        if file.exists() or file.is_symlink():
            _regular(file, size, digest)
        else:
            missing.append(member)
    if missing:
        parts = parser_members(_fetch_parser(deadline))
        for member in missing:
            file = cache / PARSER_FILES[member][0]
            fd = os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(parts[member])
                stream.flush()
            _regular(file, PARSER_FILES[member][1], PARSER_FILES[member][2])
    after = cache.lstat()
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) or cache.resolve(strict=True) != cache:
        fail("AST_PARSER_CACHE_IDENTITY_CHANGED")
    return cache / "acorn.mjs"


def _node_env():
    # Node preloads/options would execute unrelated code before our analyzer.
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("NODE_", "ELECTRON_", "DYLD_", "LD_PRELOAD", "LD_AUDIT"))}


def analyze_bytes(raw, entry, parser, deadline, heap=1408):
    if entry != "fixture" and entry not in FACTORY_ENTRIES:
        fail("AST_ENTRY_NOT_ALLOWED")
    if len(raw) > (64 * 1024 if entry == "fixture" else MAX_ENTRY):
        fail("AST_INPUT_LIMIT")
    node = shutil.which("node")
    if not node:
        fail("AST_NODE_RUNTIME_UNAVAILABLE")
    script = Path(__file__).resolve().with_name("ast_config_trace.mjs")
    completed = subprocess.run(
        [node, f"--max-old-space-size={heap}", str(script), "--parser", str(parser), "--entry", entry],
        input=raw, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=remaining(deadline), env=_node_env(), check=False,
    )
    remaining(deadline)
    if len(completed.stdout) > MAX_METADATA:
        fail("AST_METADATA_OUTPUT_LIMIT")
    try:
        result = json.loads(completed.stdout, object_pairs_hook=decoder.strict_object)
    except Exception:
        fail("AST_METADATA_NOT_RECOGNIZED")
    if completed.returncode != 0:
        code = result.get("code") if type(result) is dict else None
        fail(code if type(code) is str and re.fullmatch(r"AST_[A-Z0-9_]+", code) else "AST_ANALYSIS_UNAVAILABLE")
    if (type(result) is not dict or result.get("schema") != "hongai.factory-config-ast.v1"
            or result.get("status") not in ("STATIC_AST_RELATIONSHIPS_OBSERVED", "STATIC_AST_RELATIONSHIPS_LIMITED")
            or result.get("entryBytes") != len(raw) or result.get("entrySHA256") != hashlib.sha256(raw).hexdigest()
            or result.get("factoryEntry") != (None if entry == "fixture" else entry)
            or result.get("syntheticFixture") is not (entry == "fixture")
            or any(result.get(k) is not False for k in (
                "unknownStringsExported", "vendorJavaScriptExportedOrExecuted", "officialClientLaunched",
                "configurationPathConfirmedByExecution", "nativeModelConsumed", "fullEnvironmentAccepted"))):
        fail("AST_METADATA_SCOPE_MISMATCH")
    return result


def _ci_bundle(raw):
    if (sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        fail("AST_DISPOSABLE_MAC_CI_ONLY")
    bundle = Path(raw)
    if not bundle.is_absolute() or bundle.suffix != ".app" or bundle.is_symlink():
        fail("AST_ABSOLUTE_FRESH_CI_APP_REQUIRED")
    canonical = bundle.resolve(strict=True)
    canonical.relative_to(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True))
    if canonical != bundle:
        fail("AST_FACTORY_APP_LINK_REJECTED")
    return canonical


def _signature_verifier(bundle):
    parent = Path(__file__).resolve().parent.parent
    source = next((parent / name / "audit_macos_app.py" for name in (
        "native-capability-audit", "environment-capabilities")
        if (parent / name / "audit_macos_app.py").is_file()
        and not (parent / name / "audit_macos_app.py").is_symlink()), None)
    if source is None:
        fail("AST_SIGNATURE_AUDITOR_UNAVAILABLE")
    spec = importlib.util.spec_from_file_location("_hongai_ast_signature", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def verify():
        result = module.audit_app(str(bundle))
        if result.get("status") != "OBSERVED" or result.get("signature", {}).get("requirementVerified") is not True:
            fail("AST_ORIGINAL_SIGNATURE_NOT_OBSERVED")
        return result["app"]
    return verify


def selected_entries(stream, size, deadline, expected_hash=ASAR_SHA256, expected_entries=None):
    """Pure decoder helper; callers only pass a signed fixed archive handle."""
    expected_entries = FACTORY_ENTRIES if expected_entries is None else expected_entries
    entries, skipped, header_hash = decoder.read_index(stream, size)
    chosen = [e for e in entries if e[0] in expected_entries]
    if len(chosen) != len(expected_entries) or {e[0] for e in chosen} != set(expected_entries):
        fail("AST_FIXED_FACTORY_ENTRIES_MISSING")
    for name, _, length in chosen:
        if length != expected_entries[name] or length > MAX_ENTRY:
            fail("AST_FACTORY_ENTRY_SIZE_MISMATCH")
    stream.seek(0)
    digest = hashlib.sha256()
    while data := stream.read(decoder.CHUNK):
        remaining(deadline)
        digest.update(data)
    if digest.hexdigest() != expected_hash:
        fail("AST_FACTORY_ARCHIVE_HASH_MISMATCH")
    return sorted(chosen), skipped, header_hash


def official_ast_audit(raw_app, raw_cache):
    deadline = time.monotonic() + TOTAL_SECONDS - 1
    bundle = _ci_bundle(raw_app)  # Reject host/customer app before any reads.
    cache = Path(raw_cache)
    cache.resolve(strict=False).relative_to(Path(os.environ["RUNNER_TEMP"]).resolve(strict=True))
    parser = ensure_parser(cache, deadline)
    verify = _signature_verifier(bundle)
    first = verify()
    remaining(deadline)
    archive = bundle / "Contents/Resources/app.asar"
    if archive.resolve(strict=True) != archive:
        fail("AST_FACTORY_ARCHIVE_LINK_REJECTED")
    before = archive.lstat()
    if not stat.S_ISREG(before.st_mode) or not 16 <= before.st_size <= decoder.MAX_ARCHIVE:
        fail("AST_FACTORY_REGULAR_ARCHIVE_REQUIRED")
    fd = os.open(archive, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    result_entries = []
    with os.fdopen(fd, "rb") as stream:
        if not decoder.same_file(before, os.fstat(stream.fileno())):
            fail("AST_FACTORY_IDENTITY_CHANGED")
        chosen, skipped, header_hash = selected_entries(stream, before.st_size, deadline)
        for name, offset, length in chosen:
            stream.seek(offset)
            raw = stream.read(length)
            if len(raw) != length:
                fail("AST_FACTORY_ENTRY_TRUNCATED")
            result_entries.append(analyze_bytes(raw, name, parser, deadline))
            del raw
        if not decoder.same_file(before, os.fstat(stream.fileno())) or not decoder.same_file(before, archive.lstat()):
            fail("AST_FACTORY_CHANGED_DURING_INSPECTION")
    if verify() != first:
        fail("AST_ORIGINAL_APP_IDENTITY_CHANGED")
    remaining(deadline)
    return {
        "schema": SCHEMA, "status": ("STATIC_AST_RELATIONSHIPS_LIMITED" if any(
            item["limitsReached"] for item in result_entries) else "STATIC_AST_RELATIONSHIPS_OBSERVED"),
        "source": "SIGNED_FIXED_FACTORY_MAC_APP_NO_LAUNCH", "app": first,
        "asarSHA256": ASAR_SHA256, "asarBytes": before.st_size, "headerSHA256": header_hash,
        "unpackedOrLinkedEntriesNotRead": skipped, "entries": result_entries,
        "signatureVerifiedBefore": True, "signatureVerifiedAfter": True,
        "dependency": {"name": "acorn", "version": PARSER_VERSION, "license": "MIT",
                       "registryTarball": PARSER_URL, "integrity": PARSER_INTEGRITY,
                       "moduleSHA256": PARSER_FILES["package/dist/acorn.mjs"][2],
                       "lifecycleScriptsExecuted": False},
        "scope": "BOUNDED_LEXICAL_RELATIONSHIPS_NOT_RUNTIME_ADOPTION_OR_COMPLETE_DATAFLOW",
        "factoryFilesExtracted": False, "vendorJavaScriptExportedOrExecuted": False,
        "unknownStringsExported": False, "officialClientLaunched": False,
        "officialCodeModified": False, "profileOrAccountRead": False,
        "configurationPathConfirmedByExecution": False, "nativeModelConsumed": False,
        "fullEnvironmentAccepted": False,
    }


def error_result(error):
    code = str(error) if isinstance(error, TraceError) else "AST_AUDIT_UNAVAILABLE"
    if re.fullmatch(r"AST_[A-Z0-9_]+", code) is None:
        code = "AST_AUDIT_UNAVAILABLE"
    return {"schema": SCHEMA, "status": "NOT_OBSERVED", "code": code,
            "vendorJavaScriptExportedOrExecuted": False, "unknownStringsExported": False,
            "officialClientLaunched": False, "officialCodeModified": False,
            "profileOrAccountRead": False, "configurationPathConfirmedByExecution": False,
            "nativeModelConsumed": False, "fullEnvironmentAccepted": False}


def run_isolated(app, cache):
    """Hard overall Mac timeout; kill only our fresh worker process group."""
    _ci_bundle(app)
    command = [sys.executable, "-S", str(Path(__file__).resolve()), "--app", app,
               "--parser-cache", cache, "--_worker"]
    worker = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=_node_env(), start_new_session=True)
    try:
        output, _ = worker.communicate(timeout=TOTAL_SECONDS)
    except subprocess.TimeoutExpired:
        os.killpg(worker.pid, signal.SIGKILL)
        worker.communicate()
        fail("AST_TOTAL_TIME_LIMIT")
    if len(output) > MAX_METADATA * 2 + 100000:
        fail("AST_METADATA_OUTPUT_LIMIT")
    result = json.loads(output, object_pairs_hook=decoder.strict_object)
    if type(result) is not dict or result.get("schema") != SCHEMA:
        fail("AST_METADATA_NOT_RECOGNIZED")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app")
    parser.add_argument("--parser-cache", required=True)
    parser.add_argument("--prepare-parser", action="store_true")
    parser.add_argument("--_worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        if args.prepare_parser:
            if args.app or args._worker:
                fail("AST_ARGUMENTS_INVALID")
            ensure_parser(args.parser_cache)
            result = {"schema": SCHEMA, "status": "PARSER_VERIFIED", "version": PARSER_VERSION,
                      "moduleSHA256": PARSER_FILES["package/dist/acorn.mjs"][2],
                      "factoryFilesRead": False, "lifecycleScriptsExecuted": False}
        elif not args.app:
            fail("AST_APP_REQUIRED")
        elif args._worker:
            result = official_ast_audit(args.app, args.parser_cache)
        else:
            result = run_isolated(args.app, args.parser_cache)
    except Exception as error:
        result = error_result(error)
    print(json.dumps(result, separators=(",", ":"), ensure_ascii=True))
    return 0 if result["status"] in ("PARSER_VERIFIED", "STATIC_AST_RELATIONSHIPS_OBSERVED", "STATIC_AST_RELATIONSHIPS_LIMITED") else 2


if __name__ == "__main__":
    raise SystemExit(main())
