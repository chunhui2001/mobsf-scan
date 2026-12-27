"""Read embedded build_info.json (git commit / author) from uploaded packages."""
from __future__ import annotations

import json
import logging
import zipfile
from pathlib import Path

from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)

_MAX_JSON = 8 * 1024


def _sanitize(info: dict) -> dict:
    commit = str(info.get('commit') or '').strip()
    author = str(info.get('author') or '').strip()
    if not author:
        name = str(info.get('authorName') or '').strip()
        email = str(info.get('authorEmail') or '').strip()
        if name and email:
            author = f'{name} <{email}>'
        else:
            author = name or email
    return {
        'commit': commit,
        'commit_short': str(
            info.get('commitShort') or (commit[:7] if commit else ''),
        ).strip(),
        'author': author,
        'author_name': str(info.get('authorName') or '').strip(),
        'author_email': str(info.get('authorEmail') or '').strip(),
        'committed_at': str(info.get('committedAt') or '').strip(),
        'subject': str(info.get('subject') or '').strip(),
        'branch': str(info.get('branch') or '').strip(),
        'dirty': bool(info.get('dirty')),
    }


def _parse_bytes(raw: bytes) -> dict:
    if not raw or len(raw) > _MAX_JSON:
        return {}
    try:
        data = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return _sanitize(data)


def _from_zip(archive: Path) -> dict:
    try:
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
            for name in (
                'assets/build_info.json',
                'base/assets/build_info.json',
            ):
                if name in names:
                    info = _parse_bytes(zf.read(name))
                    if info.get('commit') or info.get('author'):
                        return info
            for name in names:
                if name.endswith('/build_info.json') or name == 'build_info.json':
                    # Prefer app-bundle root over nested noise
                    if 'Payload/' in name and name.count('/') > 3:
                        continue
                    info = _parse_bytes(zf.read(name))
                    if info.get('commit') or info.get('author'):
                        return info
    except (OSError, zipfile.BadZipFile):
        logger.debug('Failed reading build_info from %s', archive, exc_info=True)
    return {}


def empty_build_info() -> dict:
    """Stable empty shape so templates can safely read .commit / .author."""
    return _sanitize({})


def get_build_info(checksum: str, scan_archive: bool = True) -> dict:
    """
    Return build_info for a MobSF upload hash.

    Always returns the sanitized key set (empty strings when missing) so
    templates like ``{% if e.BUILD_INFO.commit %}`` do not raise
    VariableDoesNotExist under DEBUG.
    Set scan_archive=False on list pages so large packages are never opened.
    """
    from mobsf.MobSF.expo_runtime import _app_dir, _payload_files

    empty = empty_build_info()
    if not checksum or not is_md5(checksum):
        return empty
    app_dir = _app_dir(checksum, scan_archive)
    if app_dir is None:
        return empty

    sidecars = [
        app_dir / 'assets' / 'build_info.json',
        *_payload_files(app_dir, 'build_info.json'),
    ]
    for path in sidecars:
        if path.is_file():
            info = _parse_bytes(path.read_bytes())
            if info.get('commit') or info.get('author'):
                return info

    if not scan_archive:
        return empty

    for ext in ('.apk', '.aab', '.ipa', '.xapk', '.apks'):
        archive = app_dir / f'{checksum}{ext}'
        if archive.is_file():
            info = _from_zip(archive)
            if info:
                return info
    return empty
