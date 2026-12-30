# -*- coding: utf_8 -*-
"""iOS signer identity sidecar storage.

mobsf_scan.py inspects a signed IPA on the host, then pushes the resolved
Apple ID to MobSF. Results are stored under MOBSF_HOME/ios_signer/<md5>.json.
"""
import json
import logging
from pathlib import Path

from django.conf import settings

from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)

_MAX_FIELD = 256


def _result_dir() -> Path:
    result_dir = Path(settings.MOBSF_HOME) / 'ios_signer'
    result_dir.mkdir(parents=True, exist_ok=True)
    return result_dir


def _result_path(md5: str) -> Path:
    return _result_dir() / f'{md5}.json'


def _clip(value: object) -> str:
    text = str(value or '').strip()
    if len(text) > _MAX_FIELD:
        return text[:_MAX_FIELD]
    return text


def sanitize_signer_identity(data: dict) -> dict:
    """Keep only the public signer fields used by the UI."""
    return {
        'signed': bool(data.get('signed')),
        'authority': _clip(data.get('authority')),
        'apple_id': _clip(data.get('apple_id')),
        'team_name': _clip(data.get('team_name')),
        'team_id': _clip(data.get('team_id')),
        'uid': _clip(data.get('uid')),
    }


def save_ios_signer_result(md5: str, data: dict) -> bool:
    """Save host-resolved IPA signer identity. Returns True on success."""
    if not is_md5(md5):
        logger.error('iOS signer: Invalid MD5 %s', md5)
        return False
    try:
        path = _result_path(md5)
        tmp = path.with_suffix('.json.tmp')
        tmp.write_text(
            json.dumps(sanitize_signer_identity(data), ensure_ascii=False, indent=2),
            encoding='utf-8')
        tmp.replace(path)
        logger.info('iOS signer: saved result for %s -> %s', md5, path)
        return True
    except Exception:
        logger.exception('iOS signer: failed to save result for %s', md5)
        return False


def load_ios_signer_result(md5: str) -> dict | None:
    """Load stored IPA signer identity, or None when missing."""
    if not is_md5(md5):
        return None
    try:
        path = _result_path(md5)
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict):
            return None
        return sanitize_signer_identity(data)
    except Exception:
        logger.exception('iOS signer: failed to load result for %s', md5)
        return None


def delete_ios_signer_result(md5: str) -> None:
    """Delete stored IPA signer identity when a scan is removed."""
    try:
        path = _result_path(md5)
        if path.is_file():
            path.unlink()
    except Exception:
        logger.exception('iOS signer: failed to delete result for %s', md5)
