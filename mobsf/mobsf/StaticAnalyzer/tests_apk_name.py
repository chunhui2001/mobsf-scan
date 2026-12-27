# -*- coding: utf_8 -*-
"""Launcher app name from android:label, zh splits, and .apks promotion."""
from __future__ import annotations

import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase

from mobsf.StaticAnalyzer.views.android.aapt import (
    parse_application_labels,
    pick_application_label,
)
from mobsf.StaticAnalyzer.views.android.app import (
    get_apk_name,
    string_from_arsc,
    string_resource_name,
)
from mobsf.StaticAnalyzer.views.android.xapk import (
    handle_split_apk,
    is_android_apk_zip,
)

DIGEST = 'ab' * 16


def _write_apk_zip(path, *names):
    path = Path(path)
    with zipfile.ZipFile(path, 'w') as archive:
        for name in names:
            archive.writestr(name, b'<manifest/>')
    return path


class AndroidApkZipTests(SimpleTestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_detects_real_apk(self):
        apk = _write_apk_zip(self.root / 'app.apk', 'AndroidManifest.xml')
        self.assertTrue(is_android_apk_zip(apk))

    def test_rejects_apks_container(self):
        container = self.root / 'app.apk'
        with zipfile.ZipFile(container, 'w') as archive:
            archive.writestr('base.apk', b'pk')
            archive.writestr('split_config.zh.apk', b'pk')
        self.assertFalse(is_android_apk_zip(container))


class HandleSplitApkPromoteTests(SimpleTestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_skips_when_checksum_apk_is_already_an_apk(self):
        stored = _write_apk_zip(
            self.root / f'{DIGEST}.apk', 'AndroidManifest.xml')
        (self.root / 'AndroidManifest.xml').write_text('<manifest/>')
        with patch(
                'mobsf.StaticAnalyzer.views.android.xapk.unzip') as unzip:
            result = handle_split_apk({
                'md5': DIGEST,
                'app_dir': self.root,
            })
        self.assertTrue(result)
        unzip.assert_not_called()
        self.assertTrue(is_android_apk_zip(stored))

    @patch('mobsf.StaticAnalyzer.views.common.shared_func.append_scan_status')
    @patch('mobsf.StaticAnalyzer.views.android.xapk._extract_sibling_splits')
    @patch('mobsf.StaticAnalyzer.views.android.xapk._write_split_metadata')
    def test_promotes_base_when_extracted_manifest_exists(
            self, _meta, _extract, _status):
        stored = self.root / f'{DIGEST}.apk'
        base = self.root / 'nested-base.apk'
        _write_apk_zip(base, 'AndroidManifest.xml', 'classes.dex')
        lang = self.root / 'split_config.zh.apk'
        _write_apk_zip(lang, 'resources.arsc')
        with zipfile.ZipFile(stored, 'w') as archive:
            archive.write(base, 'base.apk')
            archive.write(lang, 'split_config.zh.apk')
        base.unlink()
        lang.unlink()
        (self.root / 'AndroidManifest.xml').write_bytes(b'<manifest/>')
        result = handle_split_apk({
            'md5': DIGEST,
            'app_dir': self.root,
        })
        self.assertTrue(result)
        self.assertTrue(is_android_apk_zip(stored))
        self.assertFalse((self.root / 'base.apk').exists())


class AaptLabelTests(SimpleTestCase):

    def test_prefers_zh_cn_over_default(self):
        output = (
            "application-label:'DefaultApp'\n"
            "application-label-zh:'示例'\n"
            "application-label-zh-CN:'示例'\n"
        )
        labels = parse_application_labels(output)
        self.assertEqual(labels[''], 'DefaultApp')
        self.assertEqual(labels['zh-CN'], '示例')
        self.assertEqual(pick_application_label(labels), '示例')

    def test_falls_back_to_default_label(self):
        labels = parse_application_labels("application-label:'VideoApp'\n")
        self.assertEqual(pick_application_label(labels), 'VideoApp')


class GetApkNameTests(SimpleTestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _write_apktool(self, label, strings, zh_strings=None):
        apktool = self.root / 'apktool_out'
        apktool.mkdir()
        (apktool / 'AndroidManifest.xml').write_text(
            '<?xml version="1.0"?>\n'
            '<manifest>\n'
            f'  <application android:label="{label}" '
            'android:icon="@mipmap/ic"/>\n'
            '</manifest>\n',
            encoding='utf-8',
        )
        self._write_strings(
            apktool / 'res' / 'values' / 'strings.xml', strings)
        if zh_strings:
            self._write_strings(
                apktool / 'res' / 'values-zh-rCN' / 'strings.xml',
                zh_strings)

    def _write_strings(self, path, strings):
        path.parent.mkdir(parents=True, exist_ok=True)
        body = '\n'.join(
            f'    <string name="{key}">{value}</string>'
            for key, value in strings.items())
        path.write_text(
            f'<resources>\n{body}\n</resources>\n',
            encoding='utf-8')

    def test_string_resource_name(self):
        self.assertEqual(
            string_resource_name('@string/n_app_name'), 'n_app_name')
        self.assertEqual(
            string_resource_name('@com.example.app:string/application_name'),
            'application_name')
        self.assertEqual(string_resource_name('DefaultApp'), '')

    def test_uses_n_app_name_not_module_app_name(self):
        self._write_apktool('@string/n_app_name', {
            'app_name': 'module_name',
            'n_app_name': 'DefaultApp',
        })
        app_dic = {
            'app_dir': self.root,
            'androguard_apk_name': '',
            'apk_features': {'application_label': None},
        }
        get_apk_name(app_dic)
        self.assertEqual(app_dic['real_name'], 'DefaultApp')

    def test_zh_values_overlay_wins_over_default(self):
        self._write_apktool(
            '@string/n_app_name',
            {'app_name': 'module_name', 'n_app_name': 'DefaultApp'},
            {'n_app_name': '示例'},
        )
        app_dic = {
            'app_dir': self.root,
            'androguard_apk_name': 'DefaultApp',
            'apk_features': {'application_label': 'DefaultApp'},
        }
        get_apk_name(app_dic)
        self.assertEqual(app_dic['real_name'], '示例')

    def test_application_name_without_app_name(self):
        self._write_apktool('@string/application_name', {
            'application_name': 'VideoApp',
        })
        app_dic = {
            'app_dir': self.root,
            'androguard_apk_name': '',
            'apk_features': {},
        }
        get_apk_name(app_dic)
        self.assertEqual(app_dic['real_name'], 'VideoApp')

    def test_arsc_prefers_zh_rcn(self):
        resources = MagicMock()
        resources.get_packages_names.return_value = ['com.example.app']
        resources.get_locales.return_value = ['\x00\x00', 'zh-rCN']

        def _get_string(_pkg, name, locale='\x00\x00'):
            if locale == 'zh-rCN':
                return [name, '示例']
            return [name, 'DefaultApp']

        resources.get_string.side_effect = _get_string
        self.assertEqual(string_from_arsc(resources, 'n_app_name'), '示例')
