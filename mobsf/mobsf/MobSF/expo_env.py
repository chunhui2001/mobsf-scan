"""Infer Expo / @expo/env load chain from embedded app.config (OTA channel)."""
from __future__ import annotations

import json
import logging
import zipfile
from pathlib import Path

logger = logging.getLogger(__name__)

_MAX_JSON = 256 * 1024

# Matches Expo's @expo/env resolution order for NODE_ENV / __EXPO_CONFIG_MODE.
ENV_CHAINS = {
    'development': (
        '.env.development.local → .env.local → .env.development → .env'
    ),
    'production': (
        '.env.production.local → .env.local → .env.production → .env'
    ),
}

_APP_CONFIG_CANDIDATES = (
    'assets/app.config',
    'base/assets/app.config',
)


def empty_expo_env() -> dict:
    """Stable empty shape for templates / filters."""
    return {
        'channel': '',
        'mode': '',
        'env_chain': '',
        'updates_url': '',
    }


def mode_from_channel(channel: str) -> str:
    """
    Map expo-channel-name to Expo config mode.

    Project convention: EXPO_PUBLIC_OTASHIP_CHANNEL ends with -production /
    -development (e.g. arko-production). Preview / release-style channels
    use the production env files under NODE_ENV=production.
    """
    c = (channel or '').strip().lower()
    if not c:
        return ''
    if 'development' in c or c.endswith('-dev') or c in {'dev', 'debug'}:
        return 'development'
    if 'production' in c or 'preview' in c or 'release' in c:
        return 'production'
    return ''


def _headers_dict(updates: dict) -> dict:
    headers = updates.get('requestHeaders') or updates.get('request_headers')
    return headers if isinstance(headers, dict) else {}


def parse_app_config(raw: bytes | str) -> dict:
    """Extract channel / updates URL / env chain from Expo app.config JSON."""
    empty = empty_expo_env()
    if not raw:
        return empty
    if isinstance(raw, bytes):
        if len(raw) > _MAX_JSON:
            return empty
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            return empty
    else:
        text = raw
        if len(text) > _MAX_JSON:
            return empty
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return empty
    if not isinstance(data, dict):
        return empty

    updates = data.get('updates')
    if not isinstance(updates, dict):
        return empty

    updates_url = str(updates.get('url') or '').strip()
    headers = _headers_dict(updates)
    channel = str(
        headers.get('expo-channel-name')
        or headers.get('expo-channel')
        or '',
    ).strip()
    mode = mode_from_channel(channel)
    return {
        'channel': channel,
        'mode': mode,
        'env_chain': ENV_CHAINS.get(mode, ''),
        'updates_url': updates_url,
    }


def _from_path(path: Path) -> dict:
    try:
        return parse_app_config(path.read_bytes())
    except OSError:
        logger.debug('Failed reading app.config from %s', path, exc_info=True)
        return empty_expo_env()


def _from_zip(archive: Path) -> dict:
    try:
        with zipfile.ZipFile(archive) as zf:
            names = zf.namelist()
            for name in _APP_CONFIG_CANDIDATES:
                if name in names:
                    info = parse_app_config(zf.read(name))
                    if info.get('channel') or info.get('updates_url'):
                        return info
            for name in names:
                if name.endswith('/app.config') or name == 'app.config':
                    # Prefer app-bundle root over nested noise
                    if 'Payload/' in name and name.count('/') > 3:
                        continue
                    info = parse_app_config(zf.read(name))
                    if info.get('channel') or info.get('updates_url'):
                        return info
    except (OSError, zipfile.BadZipFile):
        logger.debug('Failed reading app.config from %s', archive, exc_info=True)
    return empty_expo_env()


def get_expo_env(checksum: str, scan_archive: bool = True) -> dict:
    """
    Return Expo env metadata for a MobSF upload hash.

    Always returns the sanitized key set (empty strings when missing) so
    templates like ``{% if e.EXPO_ENV.env_chain %}`` do not raise under DEBUG.
    Set scan_archive=False on list pages so large packages are never opened.
    """
    # Local import keeps parse helpers usable without Django settings.
    from mobsf.MobSF.expo_runtime import _app_dir, _payload_files
    from mobsf.MobSF.utils import is_md5

    empty = empty_expo_env()
    if not checksum or not is_md5(checksum):
        return empty
    app_dir = _app_dir(checksum, scan_archive)
    if app_dir is None:
        return empty

    sidecars = [
        app_dir / 'assets' / 'app.config',
        app_dir / 'base' / 'assets' / 'app.config',
        *_payload_files(app_dir, 'app.config'),
    ]
    for path in sidecars:
        if path.is_file():
            info = _from_path(path)
            if info.get('channel') or info.get('updates_url'):
                return info

    if not scan_archive:
        return empty

    for ext in ('.apk', '.aab', '.ipa', '.xapk', '.apks'):
        archive = app_dir / f'{checksum}{ext}'
        if archive.is_file():
            info = _from_zip(archive)
            if info.get('channel') or info.get('updates_url'):
                return info
    return empty
