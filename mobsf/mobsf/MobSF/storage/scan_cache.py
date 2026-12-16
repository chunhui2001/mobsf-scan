"""Scan package / workspace / artifact cache over a StorageBackend."""
import json
import logging
import tarfile
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from django.conf import settings
from django.core.serializers.json import DjangoJSONEncoder

from mobsf.MobSF.security import is_path_traversal, is_safe_path
from mobsf.MobSF.storage.factory import configured_backend_name, get_storage
from mobsf.MobSF.storage.local import LocalStorageBackend
from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)

_OBJECT_STORAGE_BACKENDS = frozenset({'s3', 'minio', 'rustfs'})
_lock = threading.Lock()
_cache = None


def package_key(checksum, filename):
    return f'packages/{checksum}/{filename}'


def workspace_key(checksum):
    return f'workspaces/{checksum}.tar'


def artifact_key(checksum, filename):
    return f'artifacts/{checksum}/{filename}'


def report_key(checksum):
    return f'reports/{checksum}/report.json'


def _json_default(obj):
    if isinstance(obj, Path):
        return obj.as_posix()
    if isinstance(obj, set):
        return list(obj)
    if isinstance(obj, bytes):
        return obj.decode('utf-8', errors='replace')
    return str(obj)


class ScanCache:
    """Local UPLD/DWD cache with optional object-store durability."""

    def __init__(self, backend=None):
        self.backend = backend or get_storage()

    @property
    def _strict(self):
        return bool(getattr(settings, 'STORAGE_STRICT', False))

    @property
    def _is_local_only(self):
        return isinstance(self.backend, LocalStorageBackend)

    @property
    def _object_storage_enabled(self):
        """True only when MOBSF_STORAGE_BACKEND is an object store."""
        return configured_backend_name() in _OBJECT_STORAGE_BACKENDS

    @property
    def _should_sync_remote(self):
        """Remote put/backfill only for configured object-storage backends."""
        return self._object_storage_enabled and not self._is_local_only

    def _upld(self):
        return Path(settings.UPLD_DIR)

    def _dwd(self):
        return Path(settings.DWD_DIR)

    def _check_md5(self, checksum):
        if not is_md5(checksum):
            raise ValueError(f'Invalid scan hash: {checksum}')

    def _safe_name(self, name):
        name = Path(str(name)).name
        if not name or is_path_traversal(name):
            raise ValueError(f'Unsafe object name: {name}')
        return name

    def _handle_remote_error(self, action, checksum, exc):
        logger.exception('%s failed for %s', action, checksum)
        if self._strict:
            raise exc

    def find_package_path(self, checksum):
        """Return local package Path if present under uploads/{md5}/."""
        self._check_md5(checksum)
        app_dir = self._upld() / checksum
        if not app_dir.is_dir():
            return None
        for path in sorted(app_dir.iterdir()):
            if path.is_file() and path.stem == checksum:
                return path
        return None

    def persist_package(self, checksum, local_path=None):
        """Upload original package to object storage."""
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        path = Path(local_path) if local_path else self.find_package_path(checksum)
        if not path or not path.is_file():
            logger.warning('persist_package: no local package for %s', checksum)
            return
        filename = self._safe_name(path.name)
        key = package_key(checksum, filename)
        try:
            self.backend.put_file(key, path)
        except Exception as exc:
            self._handle_remote_error('persist_package', checksum, exc)

    def persist_workspace(self, checksum):
        """Tar uploads/{md5}/ and upload as a single workspace object."""
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        app_dir = self._upld() / checksum
        if not app_dir.is_dir() or not any(app_dir.iterdir()):
            logger.warning(
                'persist_workspace: empty local workspace for %s', checksum)
            return
        key = workspace_key(checksum)
        try:
            with tempfile.NamedTemporaryFile(
                    suffix='.tar', delete=False) as tmp:
                tmp_path = Path(tmp.name)
            try:
                with tarfile.open(tmp_path, 'w') as tar:
                    tar.add(app_dir.as_posix(), arcname=checksum)
                self.backend.put_file(key, tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            self._handle_remote_error('persist_workspace', checksum, exc)

    def persist_artifacts(self, checksum):
        """Upload downloads files whose names start with {md5}-."""
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        dwd = self._dwd()
        if not dwd.is_dir():
            return
        prefix = f'{checksum}-'
        for path in dwd.iterdir():
            if not path.is_file() or not path.name.startswith(prefix):
                continue
            try:
                filename = self._safe_name(path.name)
                self.backend.put_file(
                    artifact_key(checksum, filename), path)
            except Exception as exc:
                self._handle_remote_error(
                    f'persist_artifacts:{path.name}', checksum, exc)

    def persist_artifact_file(self, checksum, local_path):
        """Upload a single downloads artifact."""
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        path = Path(local_path)
        if not path.is_file():
            return
        try:
            filename = self._safe_name(path.name)
            if not filename.startswith(f'{checksum}-'):
                logger.warning(
                    'persist_artifact_file: name %s does not match %s',
                    filename, checksum)
                return
            self.backend.put_file(artifact_key(checksum, filename), path)
        except Exception as exc:
            self._handle_remote_error(
                'persist_artifact_file', checksum, exc)

    def persist_scan_results(self, checksum):
        """Persist workspace archive and download artifacts after analysis."""
        self.persist_workspace(checksum)
        self.persist_artifacts(checksum)

    def persist_report(self, checksum, context, platform=None):
        """Backup scan report JSON to object storage (DB remains source of truth)."""
        if not self._should_sync_remote:
            return
        if not context:
            return
        self._check_md5(checksum)
        payload = {
            'md5': checksum,
            'platform': platform or context.get('app_type') or '',
            'backed_up_at': datetime.now(timezone.utc).isoformat(),
            'version': context.get('version') or getattr(
                settings, 'MOBSF_VER', ''),
            'report': context,
        }
        key = report_key(checksum)
        try:
            with tempfile.NamedTemporaryFile(
                    mode='w',
                    encoding='utf-8',
                    suffix='.json',
                    delete=False) as tmp:
                tmp_path = Path(tmp.name)
                json.dump(
                    payload,
                    tmp,
                    cls=DjangoJSONEncoder,
                    default=_json_default,
                    ensure_ascii=False,
                    indent=2,
                )
            try:
                self.backend.put_file(key, tmp_path)
            finally:
                tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            self._handle_remote_error('persist_report', checksum, exc)

    def ensure_report_persisted(self, checksum, context, platform=None):
        """Backfill report JSON when remote backup is missing."""
        if not self._should_sync_remote or not context:
            return
        self._check_md5(checksum)
        try:
            if self.backend.exists(report_key(checksum)):
                return
            self.persist_report(checksum, context, platform=platform)
        except Exception as exc:
            self._handle_remote_error(
                'ensure_report_persisted', checksum, exc)

    def ensure_package_persisted(self, checksum):
        """Backfill original package when remote copy is missing.

        Only runs when MOBSF_STORAGE_BACKEND is s3/minio/rustfs. Called when
        opening an existing report: uploads from local uploads/{md5}/ if
        packages/{md5}/ is absent in object storage.
        """
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        path = self.find_package_path(checksum)
        if not path:
            return
        key = package_key(checksum, path.name)
        try:
            if self.backend.exists(key):
                return
            self.persist_package(checksum, path)
        except Exception as exc:
            self._handle_remote_error(
                'ensure_package_persisted', checksum, exc)

    def ensure_scan_persisted(self, checksum):
        """Backfill workspace/artifacts when serving a cached DB report.

        Only runs when MOBSF_STORAGE_BACKEND is s3/minio/rustfs. Full scan
        objects are written after analysis save; DB cache hits skip that path,
        so ensure remote copies exist when local files remain.
        """
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        try:
            if self.backend.exists(workspace_key(checksum)):
                return
            self.persist_scan_results(checksum)
        except Exception as exc:
            self._handle_remote_error('ensure_scan_persisted', checksum, exc)

    def ensure_package(self, checksum, filename=None):
        """Ensure package exists locally; pull from object store if needed.

        Returns local Path or None.
        """
        self._check_md5(checksum)
        existing = self.find_package_path(checksum)
        if existing:
            return existing
        if self._is_local_only:
            return None
        app_dir = self._upld() / checksum
        app_dir.mkdir(parents=True, exist_ok=True)
        if filename:
            candidates = [self._safe_name(filename)]
        else:
            # Probe common extensions; prefer DB-provided name when callers pass it.
            candidates = [
                f'{checksum}.{ext}'
                for ext in (
                    'apk', 'xapk', 'apks', 'aab', 'jar', 'aar', 'so',
                    'dex', 'zip', 'ipa', 'dylib', 'a', 'appx',
                )
            ]
        for name in candidates:
            dest = app_dir / name
            if not is_safe_path(app_dir.as_posix(), dest.as_posix(), name):
                continue
            key = package_key(checksum, name)
            try:
                if self.backend.get_file(key, dest):
                    logger.info('Hydrated package %s from object storage', key)
                    return dest
            except Exception as exc:
                self._handle_remote_error('ensure_package', checksum, exc)
                return None
        # Fallback: list is not available on Local; try exact key if filename set.
        return None

    def ensure_workspace(self, checksum, package_filename=None):
        """Ensure uploads/{md5}/ is present; restore from workspace tar if needed.

        Falls back to ensure_package when no workspace archive exists.
        Returns local app_dir Path.
        """
        self._check_md5(checksum)
        app_dir = self._upld() / checksum
        if app_dir.is_dir() and any(app_dir.iterdir()):
            return app_dir
        if self._is_local_only:
            app_dir.mkdir(parents=True, exist_ok=True)
            return app_dir
        key = workspace_key(checksum)
        try:
            if self.backend.exists(key):
                with tempfile.NamedTemporaryFile(
                        suffix='.tar', delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                try:
                    if self.backend.get_file(key, tmp_path):
                        self._extract_workspace_tar(tmp_path, checksum)
                        logger.info(
                            'Hydrated workspace %s from object storage', key)
                        return app_dir
                finally:
                    tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            self._handle_remote_error('ensure_workspace', checksum, exc)
        # Package-only restore — caller may need to re-scan for full tree.
        self.ensure_package(checksum, filename=package_filename)
        app_dir.mkdir(parents=True, exist_ok=True)
        return app_dir

    def _extract_workspace_tar(self, tar_path, checksum):
        root = self._upld()
        root.mkdir(parents=True, exist_ok=True)
        with tarfile.open(tar_path, 'r') as tar:
            # Python 3.12+ data filter rejects traversal / links.
            tar.extractall(root.as_posix(), filter='data')
        app_dir = root / checksum
        if not app_dir.is_dir():
            raise RuntimeError(
                f'Workspace tar did not contain {checksum}/')

    def ensure_artifact(self, checksum, filename):
        """Ensure a downloads artifact exists locally.

        Returns local Path or None.
        """
        self._check_md5(checksum)
        filename = self._safe_name(filename)
        dest = self._dwd() / filename
        if dest.is_file():
            return dest
        if self._is_local_only:
            return None
        if not is_safe_path(self._dwd().as_posix(), dest.as_posix(), filename):
            raise ValueError(f'Unsafe artifact path: {filename}')
        key = artifact_key(checksum, filename)
        try:
            if self.backend.get_file(key, dest):
                logger.info('Hydrated artifact %s from object storage', key)
                return dest
        except Exception as exc:
            self._handle_remote_error('ensure_artifact', checksum, exc)
        return None

    def purge_scan(self, checksum):
        """Remove remote objects for a scan hash."""
        if not self._should_sync_remote:
            return
        self._check_md5(checksum)
        try:
            self.backend.delete_prefix(f'packages/{checksum}/')
            self.backend.delete_key(workspace_key(checksum))
            self.backend.delete_prefix(f'artifacts/{checksum}/')
            self.backend.delete_prefix(f'reports/{checksum}/')
        except Exception as exc:
            self._handle_remote_error('purge_scan', checksum, exc)


def get_scan_cache():
    """Return process-wide ScanCache."""
    global _cache
    if _cache is not None:
        return _cache
    with _lock:
        if _cache is None:
            _cache = ScanCache()
    return _cache


def reset_scan_cache():
    """Clear singleton (tests)."""
    global _cache
    with _lock:
        _cache = None
