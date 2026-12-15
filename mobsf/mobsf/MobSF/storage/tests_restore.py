"""Tests for object-storage DB restore helpers."""
from django.test import SimpleTestCase, TestCase

from mobsf.MobSF.storage.restore import (
    _detect_platform,
    _unwrap_findings,
    _unwrap_manifest,
    restore_report_payload,
)
from mobsf.StaticAnalyzer.models import (
    RecentScansDB,
    StaticAnalyzerAndroid,
)

CHECKSUM = 'c' * 32


class RestoreHelperTests(SimpleTestCase):

    def test_unwrap_findings(self):
        self.assertEqual(
            _unwrap_findings({'findings': {'r1': {'files': {}}}}),
            {'r1': {'files': {}}},
        )
        self.assertEqual(_unwrap_findings({'r1': 1}), {'r1': 1})

    def test_unwrap_manifest(self):
        self.assertEqual(
            _unwrap_manifest({'manifest_findings': [{'rule': 'a'}]}),
            [{'rule': 'a'}],
        )

    def test_detect_platform(self):
        self.assertEqual(
            _detect_platform({'platform': 'ios'}, {}), 'ios')
        self.assertEqual(
            _detect_platform({}, {'bundle_id': 'a.b'}), 'ios')
        self.assertEqual(
            _detect_platform({}, {'package_name': 'a.b'}), 'android')


class RestoreAndroidDbTests(TestCase):

    def test_restore_android_report_payload(self):
        payload = {
            'md5': CHECKSUM,
            'platform': 'android',
            'report': {
                'md5': CHECKSUM,
                'file_name': 'demo.apk',
                'app_name': 'Demo',
                'app_type': 'apk',
                'package_name': 'com.demo.app',
                'version_name': '1.0',
                'code_analysis': {
                    'findings': {'rule.one': {'files': {}}},
                    'summary': {'high': 0},
                },
                'manifest_analysis': {
                    'manifest_findings': [{'rule': 'exported'}],
                    'manifest_summary': {},
                },
                'permissions': {},
                'secrets': [],
            },
        }
        checksum, platform = restore_report_payload(payload)
        self.assertEqual(checksum, CHECKSUM)
        self.assertEqual(platform, 'android')
        row = StaticAnalyzerAndroid.objects.get(MD5=CHECKSUM)
        self.assertEqual(row.APP_NAME, 'Demo')
        self.assertEqual(row.PACKAGE_NAME, 'com.demo.app')
        self.assertIn('rule.one', str(row.CODE_ANALYSIS))
        recent = RecentScansDB.objects.get(MD5=CHECKSUM)
        self.assertEqual(recent.SCAN_TYPE, 'apk')
        self.assertEqual(recent.FILE_NAME, 'demo.apk')
