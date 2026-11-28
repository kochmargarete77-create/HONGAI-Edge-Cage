"""Extract one pinned original MSIX main image; never install or run it."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
import sys
from xml.etree import ElementTree
from zipfile import ZipFile

EXPECTED_SHA = 'd95045a5354f2058fc380b5f1400ad3b66c841692644cb4c0c70ca3d4b6ccd5a'
MAX_IMAGE = 512 * 1024 * 1024
NS = '{http://schemas.microsoft.com/appx/manifest/foundation/windows10}'

def require(value, code):
    if not value:
        raise ValueError(code)

def main_entry(xml):
    require(type(xml) is bytes and len(xml) <= 256 * 1024, 'BOUNDED_PLAIN_MANIFEST_REQUIRED')
    declarations = xml.replace(b'\x00', b'').upper()
    require(b'<!DOCTYPE' not in declarations and b'<!ENTITY' not in declarations, 'BOUNDED_PLAIN_MANIFEST_REQUIRED')
    root = ElementTree.fromstring(xml)
    require(root.tag == NS + 'Package', 'PACKAGE_MANIFEST_NAMESPACE_REQUIRED')
    identities = root.findall(NS + 'Identity')
    require(len(identities) == 1 and identities[0].get('Name') == 'Claude', 'ORIGINAL_CLAUDE_PACKAGE_REQUIRED')
    apps = [x for x in root.findall(NS + 'Applications/' + NS + 'Application') if x.get('Id') == 'Claude']
    require(len(apps) == 1, 'UNIQUE_MAIN_APPLICATION_REQUIRED')
    value = apps[0].get('Executable', '')
    path = PureWindowsPath(value)
    parts = value.replace('\\', '/').split('/')
    require(value and not path.is_absolute() and not path.drive and not path.root and all(p not in ('', '.', '..') for p in parts) and ':' not in value and not any(ord(c) < 32 or ord(c) == 127 for c in value), 'MAIN_IMAGE_PATH_REJECTED')
    require(parts[-1].lower() == 'claude.exe', 'MAIN_IMAGE_FILENAME_REQUIRED')
    return '/'.join(parts)

def entry_index(archive):
    infos = archive.infolist()
    require(0 < len(infos) <= 20000, 'PACKAGE_ENTRY_LIMIT')
    by_name = {}
    for info in infos:
        name = info.filename
        path = PurePosixPath(name)
        require(name and not path.is_absolute() and '\\' not in name and ':' not in name and '..' not in path.parts and not any(ord(c) < 32 or ord(c) == 127 for c in name), 'PACKAGE_ENTRY_PATH_REJECTED')
        key = name.casefold()
        require(key not in by_name, 'PACKAGE_DUPLICATE_ENTRY_REJECTED')
        by_name[key] = info
    return by_name

def main():
    require(os.name == 'nt' and all(os.environ.get(k) == v for k, v in {'GITHUB_ACTIONS':'true','RUNNER_OS':'Windows','RUNNER_ENVIRONMENT':'github-hosted'}.items()), 'DISPOSABLE_WINDOWS_CI_ONLY')
    require(len(sys.argv) == 3, 'EXPLICIT_PACKAGE_AND_NEW_OUTPUT_REQUIRED')
    package, destination = map(Path, sys.argv[1:])
    temp = Path(os.environ['RUNNER_TEMP']).resolve(strict=True)
    package_info = package.lstat()
    require(stat.S_ISREG(package_info.st_mode) and not getattr(package_info, 'st_file_attributes', 0) & 0x400 and package_info.st_size == 312231751 and package.resolve(strict=True).is_relative_to(temp), 'PINNED_REGULAR_CI_PACKAGE_REQUIRED')
    require(package.is_absolute() and destination.is_absolute() and not destination.exists() and destination.parent.is_dir(), 'ABSOLUTE_NEW_IMAGE_OUTPUT_REQUIRED')
    require(destination.name == 'Claude.exe' and destination.parent.resolve().is_relative_to(temp) and not destination.parent.is_symlink() and not getattr(destination.parent.lstat(), 'st_file_attributes', 0) & 0x400, 'OWN_CI_IMAGE_OUTPUT_REQUIRED')
    with package.open('rb') as stream:
        package_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
    require(package_hash == EXPECTED_SHA, 'PINNED_ORIGINAL_PACKAGE_HASH_REQUIRED')
    with ZipFile(package) as archive:
        entries = entry_index(archive)
        info = entries.get('appxmanifest.xml')
        require(info is not None and info.file_size <= 256 * 1024, 'BOUNDED_PACKAGE_MANIFEST_REQUIRED')
        selected = entries.get(main_entry(archive.read(info)).casefold())
        require(selected is not None and 32 <= selected.file_size <= MAX_IMAGE and not selected.is_dir() and not selected.flag_bits & 1 and stat.S_IFMT(selected.external_attr >> 16) != stat.S_IFLNK, 'BOUNDED_REGULAR_MAIN_IMAGE_REQUIRED')
        written, digest = 0, hashlib.sha256()
        with archive.open(selected) as source, destination.open('xb') as output:
            while True:
                chunk = source.read(min(1024 * 1024, MAX_IMAGE - written + 1))
                if not chunk:
                    break
                require(written + len(chunk) <= MAX_IMAGE, 'MAIN_IMAGE_WRITE_LIMIT')
                require(output.write(chunk) == len(chunk), 'MAIN_IMAGE_WRITE_INCOMPLETE')
                written += len(chunk)
                digest.update(chunk)
        require(written == selected.file_size, 'MAIN_IMAGE_SIZE_MISMATCH')
    print(json.dumps({'schema':'hongai.pinned-msix-main-extraction.v1','packageSha256':package_hash,'mainImageSha256':digest.hexdigest(),'mainImageBytes':written,'packageInstalled':False,'officialClientExecuted':False,'mainImageSignatureVerificationStillRequired':True}, separators=(',', ':')))

if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        code = str(error)
        if not code or not all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789' for c in code) or len(code) > 100:
            code = 'ORIGINAL_MAIN_EXTRACTION_FAILED'
        print(json.dumps({'status':'NOT_OBSERVED','code':code}))
        sys.exit(2)
