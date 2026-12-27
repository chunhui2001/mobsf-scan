"""Read Expo Updates runtimeVersion (fingerprint) from uploaded packages."""
from __future__ import annotations

import logging
import zipfile
from pathlib import Path

from mobsf.MobSF.storage import get_scan_cache
from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)

_MAX_FP_LEN = 128


def _read_text(path: Path) -> str:
    try:
        value = path.read_text(encoding='utf-8', errors='ignore').strip()
    except OSError:
        return ''
    if not value or len(value) > _MAX_FP_LEN or '\n' in value or '\x00' in value:
        return ''
    return value


def _payload_files(app_dir: Path, *relative_parts: str):
    """Yield Payload/*.app/<relative> files without listing the extract tree."""
    payload = app_dir / 'Payload'
    try:
        if not payload.is_dir() or payload.is_symlink():
            return
        children = payload.iterdir()
    except OSError:
        return
    for app in children:
        if not app.name.endswith('.app'):
            continue
        try:
            if app.is_symlink() or not app.is_dir():
                continue
        except OSError:
            continue
        path = app.joinpath(*relative_parts)
        if path.is_file():
            yield path


def _app_dir(checksum: str, scan_archive: bool) -> Path | None:
    if scan_archive:
        app_dir = get_scan_cache().ensure_workspace(checksum)
        try:
            if not app_dir.is_dir() or not any(app_dir.iterdir()):
                return None
        except OSError:
            return None
        return app_dir
    from django.conf import settings
    app_dir = Path(settings.UPLD_DIR) / checksum
    try:
        if app_dir.is_symlink() or not app_dir.is_dir():
            return None
    except OSError:
        return None
    return app_dir


def _from_zip(archive: Path) -> str:
    try:
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
            candidates = (
                'assets/fingerprint',
                'base/assets/fingerprint',
            )
            for name in candidates:
                if name in names:
                    raw = zf.read(name).decode('utf-8', errors='ignore').strip()
                    if raw and len(raw) <= _MAX_FP_LEN and '\n' not in raw:
                        return raw
            for name in names:
                if name.endswith('EXUpdates.bundle/fingerprint'):
                    raw = zf.read(name).decode('utf-8', errors='ignore').strip()
                    if raw and len(raw) <= _MAX_FP_LEN and '\n' not in raw:
                        return raw
    except (OSError, zipfile.BadZipFile):
        logger.debug('Failed reading fingerprint from %s', archive, exc_info=True)
    return ''


def get_expo_runtime_version(checksum: str, scan_archive: bool = True) -> str:
    """
    Return embedded Expo Updates fingerprint for a MobSF upload hash.

    Looks at extracted scan dirs first, then the original apk/aab/ipa zip.
    Empty string when missing or not an Expo Updates build.
    Set scan_archive=False on list pages so large packages are never opened.
    """
    if not checksum or not is_md5(checksum):
        return ''
    app_dir = _app_dir(checksum, scan_archive)
    if app_dir is None:
        return ''

    extracted = app_dir / 'assets' / 'fingerprint'
    if extracted.is_file():
        value = _read_text(extracted)
        if value:
            return value

    for fp in _payload_files(app_dir, 'EXUpdates.bundle', 'fingerprint'):
        value = _read_text(fp)
        if value:
            return value

    if not scan_archive:
        return ''

    for ext in ('.apk', '.aab', '.ipa', '.xapk', '.apks'):
        archive = app_dir / f'{checksum}{ext}'
        if archive.is_file():
            value = _from_zip(archive)
            if value:
                return value
    return ''
