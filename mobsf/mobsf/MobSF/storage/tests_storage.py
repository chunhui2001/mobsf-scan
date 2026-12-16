"""Unit tests for object storage adapters and ScanCache."""
import shutil
import tempfile
from pathlib import Path

from django.test import SimpleTestCase, override_settings

from mobsf.MobSF.storage.factory import get_storage, reset_storage
from mobsf.MobSF.storage.local import LocalStorageBackend
from mobsf.MobSF.storage.scan_cache import (
    ScanCache,
    artifact_key,
    package_key,
    report_key,
    reset_scan_cache,
    workspace_key,
)

CHECKSUM = 'a' * 32


class FakeStorageBackend:
    """In-memory StorageBackend for tests."""

    name = 'fake'

    def __init__(self):
        self.objects = {}

    def put_file(self, key, local_path):
        self.objects[key] = Path(local_path).read_bytes()

    def get_file(self, key, local_path):
        data = self.objects.get(key)
        if data is None:
            return False
        dest = Path(local_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return True

    def exists(self, key):
        return key in self.objects

    def delete_prefix(self, prefix):
        for key in list(self.objects):
            if key.startswith(prefix):
                del self.objects[key]

    def delete_key(self, key):
        self.objects.pop(key, None)

    def ping(self):
        return True

    def list_keys(self, prefix):
        return [key for key in self.objects if key.startswith(prefix)]


class StorageFactoryTests(SimpleTestCase):

    def tearDown(self):
        reset_storage()
        reset_scan_cache()

    @override_settings(STORAGE_BACKEND='local')
    def test_default_local_backend(self):
        reset_storage()
        backend = get_storage()
        self.assertIsInstance(backend, LocalStorageBackend)


class ScanCacheTests(SimpleTestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.upld = self.tmp / 'uploads'
        self.dwd = self.tmp / 'downloads'
        self.upld.mkdir()
        self.dwd.mkdir()
        self.fake = FakeStorageBackend()
        self.cache = ScanCache(backend=self.fake)
        self.settings_ctx = override_settings(
            UPLD_DIR=str(self.upld) + '/',
            DWD_DIR=str(self.dwd) + '/',
            STORAGE_STRICT=False,
            # Fake backend stands in for object storage; sync is gated on this.
            STORAGE_BACKEND='rustfs',
        )
        self.settings_ctx.enable()

    def tearDown(self):
        self.settings_ctx.disable()
        shutil.rmtree(self.tmp, ignore_errors=True)
        reset_storage()
        reset_scan_cache()

    def test_persist_and_ensure_package(self):
        app_dir = self.upld / CHECKSUM
        app_dir.mkdir()
        pkg = app_dir / f'{CHECKSUM}.apk'
        pkg.write_bytes(b'apk-bytes')
        self.cache.persist_package(CHECKSUM, pkg)
        key = package_key(CHECKSUM, f'{CHECKSUM}.apk')
        self.assertIn(key, self.fake.objects)

        shutil.rmtree(app_dir)
        restored = self.cache.ensure_package(
            CHECKSUM, filename=f'{CHECKSUM}.apk')
        self.assertIsNotNone(restored)
        self.assertTrue(restored.is_file())
        self.assertEqual(restored.read_bytes(), b'apk-bytes')

    def test_persist_and_ensure_workspace(self):
        app_dir = self.upld / CHECKSUM
        app_dir.mkdir()
        (app_dir / f'{CHECKSUM}.apk').write_bytes(b'pkg')
        (app_dir / 'java_source').mkdir()
        (app_dir / 'java_source' / 'A.java').write_text('class A {}')
        self.cache.persist_workspace(CHECKSUM)
        self.assertIn(workspace_key(CHECKSUM), self.fake.objects)

        shutil.rmtree(app_dir)
        restored = self.cache.ensure_workspace(CHECKSUM)
        self.assertTrue((restored / 'java_source' / 'A.java').is_file())
        self.assertEqual(
            (restored / f'{CHECKSUM}.apk').read_bytes(), b'pkg')

    def test_persist_and_ensure_artifact(self):
        icon = self.dwd / f'{CHECKSUM}-icon.webp'
        icon.write_bytes(b'webp')
        self.cache.persist_artifacts(CHECKSUM)
        key = artifact_key(CHECKSUM, icon.name)
        self.assertIn(key, self.fake.objects)

        icon.unlink()
        restored = self.cache.ensure_artifact(CHECKSUM, icon.name)
        self.assertIsNotNone(restored)
        self.assertEqual(restored.read_bytes(), b'webp')

    def test_persist_and_ensure_report(self):
        context = {
            'md5': CHECKSUM,
            'app_name': 'Demo',
            'security_score': 80,
            'code_analysis': {'findings': {}},
        }
        self.cache.persist_report(CHECKSUM, context, platform='android')
        key = report_key(CHECKSUM)
        self.assertIn(key, self.fake.objects)
        payload = self.fake.objects[key].decode('utf-8')
        self.assertIn('"platform": "android"', payload)
        self.assertIn('"app_name": "Demo"', payload)

        del self.fake.objects[key]
        self.cache.ensure_report_persisted(
            CHECKSUM, context, platform='android')
        self.assertIn(key, self.fake.objects)

    def test_ensure_package_persisted_backfills_missing(self):
        app_dir = self.upld / CHECKSUM
        app_dir.mkdir()
        pkg = app_dir / f'{CHECKSUM}.apk'
        pkg.write_bytes(b'apk-bytes')
        key = package_key(CHECKSUM, f'{CHECKSUM}.apk')

        self.cache.ensure_package_persisted(CHECKSUM)
        self.assertIn(key, self.fake.objects)
        self.assertEqual(self.fake.objects[key], b'apk-bytes')

        # Idempotent when remote already has the object.
        self.fake.objects[key] = b'stale'
        self.cache.ensure_package_persisted(CHECKSUM)
        self.assertEqual(self.fake.objects[key], b'stale')

    @override_settings(STORAGE_BACKEND='local')
    def test_ensure_package_persisted_skips_when_backend_local(self):
        app_dir = self.upld / CHECKSUM
        app_dir.mkdir()
        pkg = app_dir / f'{CHECKSUM}.apk'
        pkg.write_bytes(b'apk-bytes')
        self.cache.ensure_package_persisted(CHECKSUM)
        self.assertEqual(self.fake.objects, {})

    def test_purge_scan(self):
        self.fake.objects[package_key(CHECKSUM, f'{CHECKSUM}.apk')] = b'x'
        self.fake.objects[workspace_key(CHECKSUM)] = b'y'
        self.fake.objects[artifact_key(CHECKSUM, f'{CHECKSUM}-icon.webp')] = b'z'
        self.fake.objects[report_key(CHECKSUM)] = b'{}'
        self.cache.purge_scan(CHECKSUM)
        self.assertEqual(self.fake.objects, {})

    def test_local_backend_skips_remote(self):
        local_cache = ScanCache(backend=LocalStorageBackend())
        app_dir = self.upld / CHECKSUM
        app_dir.mkdir()
        pkg = app_dir / f'{CHECKSUM}.apk'
        pkg.write_bytes(b'apk')
        local_cache.persist_package(CHECKSUM, pkg)
        # No exception; nothing remote.
        self.assertIsNone(
            local_cache.ensure_package(
                'b' * 32, filename=f'{"b" * 32}.apk'))

    def test_rejects_bad_hash(self):
        with self.assertRaises(ValueError):
            self.cache.persist_package('not-an-md5')
