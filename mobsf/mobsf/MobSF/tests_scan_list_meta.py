# -*- coding: utf_8 -*-
"""Scan-list metadata must not open packages or walk extract trees."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from mobsf.MobSF.build_info import empty_build_info, get_build_info
from mobsf.MobSF.expo_env import empty_expo_env, get_expo_env
from mobsf.MobSF.expo_runtime import get_expo_runtime_version
from mobsf.MobSF.views.home import _list_package_meta

DIGEST = 'ab' * 16


def _write_apk_with(app_dir: Path, **entries: bytes) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, payload in entries.items():
            zf.writestr(name, payload)
    (app_dir / f'{DIGEST}.apk').write_bytes(buf.getvalue())


class ScanArchiveFalseTests(SimpleTestCase):

    def test_runtime_reads_extracted_sidecar(self):
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            (app_dir / 'assets').mkdir(parents=True)
            (app_dir / 'assets' / 'fingerprint').write_text(
                'fp-disk', encoding='utf-8')
            _write_apk_with(app_dir, **{'assets/fingerprint': b'fp-zip'})
            with override_settings(UPLD_DIR=tmp), patch(
                    'mobsf.MobSF.expo_runtime.zipfile.ZipFile') as zf:
                self.assertEqual(
                    get_expo_runtime_version(DIGEST, scan_archive=False),
                    'fp-disk')
                zf.assert_not_called()

    def test_runtime_skips_zip_when_sidecar_missing(self):
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            app_dir.mkdir()
            _write_apk_with(app_dir, **{'assets/fingerprint': b'fp-zip'})
            with override_settings(UPLD_DIR=tmp), patch(
                    'mobsf.MobSF.expo_runtime.zipfile.ZipFile') as zf:
                self.assertEqual(
                    get_expo_runtime_version(DIGEST, scan_archive=False), '')
                zf.assert_not_called()

    def test_env_reads_extracted_sidecar(self):
        raw = json.dumps({
            'updates': {
                'url': 'https://ota.example/manifest',
                'requestHeaders': {'expo-channel-name': 'arko-production'},
            },
        }).encode('utf-8')
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            (app_dir / 'assets').mkdir(parents=True)
            (app_dir / 'assets' / 'app.config').write_bytes(raw)
            with override_settings(UPLD_DIR=tmp):
                info = get_expo_env(DIGEST, scan_archive=False)
            self.assertEqual(info['channel'], 'arko-production')

    def test_env_skips_zip_when_sidecar_missing(self):
        raw = json.dumps({
            'updates': {
                'url': 'https://ota.example/manifest',
                'requestHeaders': {'expo-channel-name': 'arko-production'},
            },
        }).encode('utf-8')
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            app_dir.mkdir()
            _write_apk_with(app_dir, **{'assets/app.config': raw})
            with override_settings(UPLD_DIR=tmp), patch(
                    'mobsf.MobSF.expo_env.zipfile.ZipFile') as zf:
                self.assertEqual(
                    get_expo_env(DIGEST, scan_archive=False), empty_expo_env())
                zf.assert_not_called()

    def test_build_info_reads_extracted_sidecar(self):
        raw = json.dumps({
            'commit': 'abcdef1234567890',
            'author': 'Ada',
        }).encode('utf-8')
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            (app_dir / 'assets').mkdir(parents=True)
            (app_dir / 'assets' / 'build_info.json').write_bytes(raw)
            with override_settings(UPLD_DIR=tmp):
                info = get_build_info(DIGEST, scan_archive=False)
            self.assertEqual(info['commit'], 'abcdef1234567890')
            self.assertEqual(info['author'], 'Ada')

    def test_build_info_skips_zip_when_sidecar_missing(self):
        raw = json.dumps({'commit': 'abcdef1234567890'}).encode('utf-8')
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            app_dir.mkdir()
            _write_apk_with(app_dir, **{'assets/build_info.json': raw})
            with override_settings(UPLD_DIR=tmp), patch(
                    'mobsf.MobSF.build_info.zipfile.ZipFile') as zf:
                self.assertEqual(
                    get_build_info(DIGEST, scan_archive=False),
                    empty_build_info())
                zf.assert_not_called()

    def test_ios_payload_sidecar_without_app_dir_glob(self):
        with TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / DIGEST
            bundle = app_dir / 'Payload' / 'Demo.app' / 'EXUpdates.bundle'
            bundle.mkdir(parents=True)
            (bundle / 'fingerprint').write_text('ios-fp', encoding='utf-8')
            decoy = app_dir / 'smali'
            decoy.mkdir()
            for index in range(50):
                (decoy / f'{index}.smali').write_text('x')
            with override_settings(UPLD_DIR=tmp), patch.object(
                    Path, 'glob', side_effect=AssertionError('glob')):
                self.assertEqual(
                    get_expo_runtime_version(DIGEST, scan_archive=False),
                    'ios-fp')


class IncompleteScanMetaTests(SimpleTestCase):

    def test_unfinished_row_skips_lookups(self):
        entry = {
            'MD5': DIGEST,
            'APP_NAME': '',
            'PACKAGE_NAME': '',
        }
        with patch(
                'mobsf.MobSF.views.home.get_expo_runtime_version') as runtime, \
                patch('mobsf.MobSF.views.home.get_expo_env') as env, \
                patch('mobsf.MobSF.views.home.get_build_info') as build:
            runtime_v, expo, info = _list_package_meta(entry)
        runtime.assert_not_called()
        env.assert_not_called()
        build.assert_not_called()
        self.assertEqual(runtime_v, '')
        self.assertEqual(expo, empty_expo_env())
        self.assertEqual(info, empty_build_info())

    def test_finished_row_reads_sidecars_without_archives(self):
        entry = {
            'MD5': DIGEST,
            'APP_NAME': 'Demo',
            'PACKAGE_NAME': 'com.example.demo',
        }
        with patch(
                'mobsf.MobSF.views.home.get_expo_runtime_version',
                return_value='fp') as runtime, \
                patch(
                    'mobsf.MobSF.views.home.get_expo_env',
                    return_value=empty_expo_env()) as env, \
                patch(
                    'mobsf.MobSF.views.home.get_build_info',
                    return_value=empty_build_info()) as build:
            runtime_v, expo, info = _list_package_meta(entry)
        runtime.assert_called_once_with(DIGEST, scan_archive=False)
        env.assert_called_once_with(DIGEST, scan_archive=False)
        build.assert_called_once_with(DIGEST, scan_archive=False)
        self.assertEqual(runtime_v, 'fp')
        self.assertEqual(expo, empty_expo_env())
        self.assertEqual(info, empty_build_info())


def _android_scorecard_context(md5=DIGEST):
    return {
        'md5': md5,
        'app_name': 'demo',
        'file_name': 'demo.apk',
        'icon_path': '',
        'version_name': '1.0',
        'package_name': 'demo.app',
        'code_analysis': {'findings': {}},
        'js_analysis': {'findings': {}},
        'permissions': {},
        'file_analysis': [],
        'domains': {},
        'firebase_urls': [],
        'trackers': {'trackers': [], 'total_trackers': 0},
        'secrets': [],
    }


class AppsecListCacheTests(SimpleTestCase):

    def test_from_ctx_does_not_hydrate_db(self):
        from mobsf.StaticAnalyzer.views.common.appsec import summarize_appsec
        with patch(
                'mobsf.StaticAnalyzer.views.common.appsec.adb') as adb:
            summary = summarize_appsec(_android_scorecard_context(), 'android')
        adb.assert_not_called()
        self.assertIsNotNone(summary)
        self.assertIn('score', summary)
        self.assertEqual(summary['high'], 0)

    def test_cache_key_matches_list_page(self):
        from datetime import datetime, timezone
        from mobsf.StaticAnalyzer.views.common.appsec import appsec_cache_key
        stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(
            appsec_cache_key(DIGEST, stamp, 'rev'),
            f'appsec_summary:{DIGEST}:{stamp.timestamp()}:rev')

    def test_warm_writes_same_key_as_list(self):
        from datetime import datetime, timezone
        from django.core.cache import cache
        from mobsf.StaticAnalyzer.views.common.appsec import (
            appsec_cache_key,
            warm_appsec_list_cache,
        )
        stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
        with patch(
                'mobsf.MobSF.views.home._suppression_revisions',
                return_value={}):
            key = warm_appsec_list_cache(
                DIGEST,
                _android_scorecard_context(),
                'android',
                stamp,
                'demo.app',
            )
        self.assertEqual(key, appsec_cache_key(DIGEST, stamp, ''))
        self.assertIsInstance(cache.get(key), dict)
        self.assertIn('score', cache.get(key))
