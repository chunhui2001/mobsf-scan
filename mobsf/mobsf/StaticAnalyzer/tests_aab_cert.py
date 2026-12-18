# -*- coding: utf_8 -*-
"""AAB JAR signature parsing used after bundletool conversion."""
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from mobsf.StaticAnalyzer.views.android.cert_analysis import (
    aab_cert_data,
    original_aab_path,
    prefer_original_aab_cert,
)


def _tool(name):
    return shutil.which(name)


@unittest.skipUnless(
    _tool('keytool') and _tool('jarsigner') and _tool('jar'),
    'keytool, jarsigner, and jar are required',
)
class AabCertTests(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tmpdir.name)

    def tearDown(self):
        self.tmpdir.cleanup()

    def _unsigned_aab(self, name='unsigned.aab'):
        path = self.root / name
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('BundleConfig.pb', b'config')
            archive.writestr('base/manifest/AndroidManifest.xml', b'<manifest/>')
        return path

    def _signed_aab(self):
        unsigned = self._unsigned_aab('plain.aab')
        keystore = self.root / 'release.jks'
        subprocess.run(
            [
                _tool('keytool'), '-genkeypair',
                '-alias', 'release',
                '-keyalg', 'RSA',
                '-keysize', '2048',
                '-validity', '2',
                '-keystore', str(keystore),
                '-storepass', 'password',
                '-keypass', 'password',
                '-dname', 'CN=Release, OU=Development, O=IndieApp, C=US',
                '-noprompt',
            ],
            check=True,
            capture_output=True,
        )
        signed = self.root / 'signed.aab'
        shutil.copy(unsigned, signed)
        subprocess.run(
            [
                _tool('jarsigner'),
                '-keystore', str(keystore),
                '-storepass', 'password',
                '-keypass', 'password',
                str(signed),
                'release',
            ],
            check=True,
            capture_output=True,
        )
        return signed

    def test_unsigned_aab_is_not_signed(self):
        data = aab_cert_data('abc', self._unsigned_aab())
        self.assertFalse(data['signed'])
        self.assertIn('Binary is not signed', data['cert_data'])
        self.assertFalse(data['v1'])

    def test_signed_aab_exposes_release_certificate(self):
        data = aab_cert_data('abc', self._signed_aab())
        self.assertTrue(data['signed'])
        self.assertTrue(data['v1'])
        self.assertFalse(data['v2'])
        self.assertTrue(data['aab_jar'])
        self.assertIn('Binary is signed', data['cert_data'])
        self.assertIn('CN=Release', data['cert_data'])

    def test_prefer_aab_cert_when_converted_apk_is_unsigned(self):
        checksum = 'ba4d4e640ed4bbf774200dc388e093d5'
        signed = self._signed_aab()
        target = self.root / f'{checksum}.aab'
        shutil.copy(signed, target)
        app_dic = {
            'md5': checksum,
            'app_dir': str(self.root) + '/',
        }
        self.assertEqual(original_aab_path(app_dic), target)
        unsigned = {
            'cert_data': 'Binary is not signed\nMissing certificate',
            'signed': False,
            'v1': False,
            'v2': False,
            'v3': False,
            'v4': False,
            'min_sdk': None,
        }
        data = prefer_original_aab_cert(app_dic, unsigned)
        self.assertTrue(data['signed'])
        self.assertIn('CN=Release', data['cert_data'])
