"""Fetch an original public Claude package into a caller-selected CI directory.

This does not install or execute the package. Only a small source receipt is
printed; redirects are limited to the two official HTTPS hosts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

MAX_PACKAGE = 1_200_000_000
MAX_METADATA = 1_048_576
ALLOWED_HOSTS = {"claude.ai", "downloads.claude.ai"}
ENDPOINTS = {
    "mac": "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json",
    "win-x64": "https://claude.ai/api/desktop/win32/x64/msix/latest/redirect",
    "win-arm64": "https://claude.ai/api/desktop/win32/arm64/msix/latest/redirect",
}


def approved_url(url: str) -> str:
    value = urllib.parse.urlsplit(url)
    if (value.scheme != "https" or value.hostname not in ALLOWED_HOSTS
            or value.port not in (None, 443) or value.username is not None
            or value.password is not None or value.query or value.fragment
            or not value.path.startswith("/") or "\\" in value.path
            or ".." in urllib.parse.unquote(value.path).split("/")):
        raise ValueError("OFFICIAL_SOURCE_URL_NOT_ALLOWED")
    return url


class OfficialRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers,
                                        approved_url(newurl))


def read_response(opener, url: str, maximum: int, sink=None):
    request = urllib.request.Request(approved_url(url), headers={
        "User-Agent": "HONGAI-Public-Capability-Audit/1.0",
        "Accept-Encoding": "identity",
    })
    with opener.open(request, timeout=60) as response:
        final = approved_url(response.geturl())
        if response.status != 200:
            raise ValueError("OFFICIAL_SOURCE_STATUS_NOT_200")
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("OFFICIAL_SOURCE_ENCODING_NOT_ALLOWED")
        advertised = response.headers.get("Content-Length")
        if advertised is not None and (not advertised.isdecimal()
                                       or int(advertised) > maximum):
            raise ValueError("OFFICIAL_SOURCE_SIZE_LIMIT")
        digest, count, parts = hashlib.sha256(), 0, []
        while True:
            data = response.read(min(128 * 1024, maximum - count + 1))
            if not data:
                break
            count += len(data)
            if count > maximum:
                raise ValueError("OFFICIAL_SOURCE_SIZE_LIMIT")
            digest.update(data)
            if sink is None:
                parts.append(data)
            else:
                sink.write(data)
        if count < 1 or (advertised is not None and count != int(advertised)):
            raise ValueError("OFFICIAL_SOURCE_INCOMPLETE")
        return final, count, digest.hexdigest(), b"".join(parts)


def package_url_from_metadata(data: bytes) -> tuple[str, str]:
    model = json.loads(data)
    version = model["currentRelease"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2,3}", version):
        raise ValueError("OFFICIAL_RELEASE_VERSION_INVALID")
    rows = [x for x in model["releases"] if x["version"] == version]
    if len(rows) != 1:
        raise ValueError("OFFICIAL_RELEASE_NOT_UNIQUE")
    url = approved_url(rows[0]["updateTo"]["url"])
    parsed = urllib.parse.urlsplit(url)
    if parsed.hostname != "downloads.claude.ai" or not parsed.path.startswith(
            "/releases/darwin/universal/" + version + "/") or not parsed.path.endswith(".zip"):
        raise ValueError("OFFICIAL_RELEASE_PACKAGE_NOT_ALLOWED")
    return url, version


def fetch(platform: str, directory: Path) -> dict:
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("AUDIT_OUTPUT_NOT_DIRECTORY")
    # The output is an exact single new file, never a merged customer folder.
    name = "Claude.zip" if platform == "mac" else "Claude.msix"
    destination, temporary = directory / name, directory / (name + ".partial")
    if destination.exists() or temporary.exists():
        raise ValueError("AUDIT_OUTPUT_ALREADY_EXISTS")
    opener = urllib.request.build_opener(OfficialRedirect())
    endpoint, declared_version = ENDPOINTS[platform], None
    if platform == "mac":
        _, _, _, metadata = read_response(opener, endpoint, MAX_METADATA)
        endpoint, declared_version = package_url_from_metadata(metadata)
    created = False
    try:
        with temporary.open("xb") as stream:
            created = True
            final, size, sha256, _ = read_response(opener, endpoint, MAX_PACKAGE, stream)
            parsed = urllib.parse.urlsplit(final)
            if parsed.hostname != "downloads.claude.ai" or not parsed.path.endswith(
                    ".zip" if platform == "mac" else ".msix"):
                raise ValueError("OFFICIAL_PACKAGE_FINAL_URL_INVALID")
            stream.flush()
            os.fsync(stream.fileno())
        # Fail if a concurrent caller created the final destination; do not overwrite.
        with destination.open("xb") as final_stream, temporary.open("rb") as staged:
            while data := staged.read(128 * 1024):
                final_stream.write(data)
        temporary.unlink()
    except Exception:
        if created and temporary.exists():
            temporary.unlink()
        raise
    return {
        "schema": "hongai.official-public-source.v1",
        "platform": platform,
        "source": final,
        "declaredVersion": declared_version,
        "packageName": name,
        "sizeBytes": size,
        "sha256": sha256,
        "packageInstalled": False,
        "packageExecuted": False,
        "signatureVerificationRequired": True,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--platform", choices=sorted(ENDPOINTS), required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        receipt = fetch(args.platform, args.directory)
    except Exception as exc:
        code = str(exc)
        if not re.fullmatch(r"[A-Z0-9_]{1,90}", code):
            code = "OFFICIAL_PACKAGE_FETCH_FAILED"
        print(json.dumps({"status": "BLOCKED", "code": code}), file=sys.stderr)
        return 2
    print(json.dumps(receipt, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
