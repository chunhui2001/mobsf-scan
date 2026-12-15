"""Build the configured storage backend singleton."""
import logging
import os
import threading

from django.conf import settings

from mobsf.MobSF.storage.local import LocalStorageBackend

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_backend = None


def _build_backend():
    name = getattr(
        settings,
        'STORAGE_BACKEND',
        os.getenv('MOBSF_STORAGE_BACKEND', 'local'),
    ).strip().lower()
    if name in ('', 'local', 'fs', 'filesystem'):
        return LocalStorageBackend()
    if name in ('s3', 'minio', 'rustfs'):
        from mobsf.MobSF.storage.s3 import S3StorageBackend
        endpoint = getattr(settings, 'S3_ENDPOINT', '') or None
        return S3StorageBackend(
            bucket=getattr(settings, 'S3_BUCKET', 'mobsf'),
            endpoint_url=endpoint or None,
            access_key=getattr(settings, 'S3_ACCESS_KEY', '') or None,
            secret_key=getattr(settings, 'S3_SECRET_KEY', '') or None,
            region=getattr(settings, 'S3_REGION', 'us-east-1') or 'us-east-1',
        )
    raise ValueError(f'Unsupported MOBSF_STORAGE_BACKEND: {name}')


def get_storage():
    """Return the process-wide storage backend instance."""
    global _backend
    if _backend is not None:
        return _backend
    with _lock:
        if _backend is None:
            _backend = _build_backend()
            logger.info('Storage backend: %s', getattr(_backend, 'name', _backend))
    return _backend


def reset_storage():
    """Clear singleton (tests)."""
    global _backend
    with _lock:
        _backend = None


def configured_backend_name():
    """Return the configured storage backend name."""
    return getattr(
        settings,
        'STORAGE_BACKEND',
        os.getenv('MOBSF_STORAGE_BACKEND', 'local'),
    ).strip().lower() or 'local'


def check_storage_status():
    """Probe object storage connectivity for UI status.

    Returns dict with ok, backend, mode ('local' or 'object').
    """
    name = configured_backend_name()
    if name in ('', 'local', 'fs', 'filesystem'):
        return {
            'ok': True,
            'backend': 'local',
            'mode': 'local',
        }
    try:
        backend = get_storage()
        return {
            'ok': bool(backend.ping()),
            'backend': name,
            'mode': 'object',
        }
    except Exception:
        logger.exception('Object storage health check failed')
        return {
            'ok': False,
            'backend': name,
            'mode': 'object',
        }
