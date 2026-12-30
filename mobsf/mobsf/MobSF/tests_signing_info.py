# -*- coding: utf_8 -*-
"""Signing-tab summary built from stored scan report fields."""
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from mobsf.MobSF.signing_info import (
    apk_signing_block_info,
    build_package_signing,
    list_ios_signing_summary,
)


SIGNED_IOS = '\n'.join((
    'Signer: User ID: 3L785CCHH8, Common Name: '
    'iPhone Developer: chunhui Zhang (57U9X95X2G), '
    'Organizational Unit: ZA4H8Z97BV, Organization: chunhui Zhang, '
    'Country: US',
    'Team Name: chunhui Zhang',
    'Team ID: ZA4H8Z97BV',
    'Application ID: ZA4H8Z97BV.com.anonymous.arko-mobile.ZA4H8Z97BV',
    'Provisioning Profile: iOS Team Provisioning Profile: '
    'com.anonymous.arko-mobile.ZA4H8Z97BV',
    '',
    'Entitlements:',
    '  application-identifier: '
    'ZA4H8Z97BV.com.anonymous.arko-mobile.ZA4H8Z97BV',
    '  com.apple.developer.team-identifier: ZA4H8Z97BV',
    '  get-task-allow: True',
))

SIGNED_APK = (
    'Binary is signed\n'
    'v1 signature: False\n'
    'v2 signature: True\n'
    'v3 signature: False\n'
    'v4 signature: False\n'
    'X.509 Subject: C=US, ST=State, L=City, O=IndieApp, OU=Development, CN=Release\n'
    'Signature Algorithm: rsassa_pkcs1v15\n'
    'Valid From: 2026-12-10 05:46:47+00:00\n'
    'Valid To: 2054-04-27 05:46:47+00:00\n'
    'Issuer: C=US, ST=State, L=City, O=IndieApp, OU=Development, CN=Release\n'
    'Serial Number: 0xdbd74d3c203eaca9\n'
)

UNSIGNED_APK = (
    'Binary is not signed\n'
    'Missing certificate\n'
    'v1 signature: False\n'
    'v2 signature: False\n'
    'v3 signature: False\n'
    'v4 signature: False'
)


class SigningInfoTests(unittest.TestCase):

    def test_unsigned_ios_without_report_or_workspace(self):
        with mock.patch(
                'mobsf.MobSF.signing_info._cached_ios_workspace_details',
                return_value={}):
            info = build_package_signing(
                'ios',
                md5='5f0a02d8087e3f44fd1694e585ed7f55',
                binary_info={'arch': 'ARM64', 'bit': '64-bit'},
                bundle_id='com.anonymous.arko-mobile',
            )
        self.assertFalse(info['signed'])
        self.assertEqual(info['status_label'], '未签名')
        self.assertEqual(info['rows'], [])

    def test_signed_ios_from_report_text(self):
        with mock.patch(
                'mobsf.MobSF.signing_info._cached_ios_workspace_details',
                return_value={}):
            info = build_package_signing(
                'ios',
                md5='fd8f1d4c41eb2a1aff1a3978c38050dd',
                binary_info={
                    'arch': 'ARM64',
                    'bit': '64-bit',
                    'code_signing': SIGNED_IOS,
                },
                bundle_id='com.anonymous.arko-mobile.ZA4H8Z97BV',
            )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertTrue(info['signed'])
        self.assertEqual(rows['状态'], '已签名')
        self.assertEqual(rows['identifier'], 'com.anonymous.arko-mobile.ZA4H8Z97BV')
        self.assertEqual(rows['team'], 'ZA4H8Z97BV')
        self.assertEqual(
            rows['authority'],
            'iPhone Developer: chunhui Zhang (57U9X95X2G)',
        )
        self.assertEqual(
            rows['signer'].splitlines(),
            [
                'User ID: 3L785CCHH8',
                'Common Name: iPhone Developer: chunhui Zhang (57U9X95X2G)',
                'Organizational Unit: ZA4H8Z97BV',
                'Organization: chunhui Zhang',
                'Country: US',
            ],
        )
        self.assertIn('Development', rows['签名方式'])
        self.assertEqual(rows['team_name'], 'chunhui Zhang')
        self.assertNotIn('apple_id', rows)
        self.assertEqual(len(info['entitlements']), 3)

    def test_signed_ios_includes_stored_apple_id(self):
        with mock.patch(
                'mobsf.MobSF.signing_info._cached_ios_workspace_details',
                return_value={}), mock.patch(
                    'mobsf.MobSF.ios_signer_store.load_ios_signer_result',
                    return_value={
                        'signed': True,
                        'apple_id': 'signer@example.com',
                        'authority': (
                            'iPhone Developer: chunhui Zhang (57U9X95X2G)'),
                        'team_name': 'chunhui Zhang',
                        'team_id': 'ZA4H8Z97BV',
                    }):
            info = build_package_signing(
                'ios',
                md5='fd8f1d4c41eb2a1aff1a3978c38050dd',
                binary_info={
                    'arch': 'ARM64',
                    'bit': '64-bit',
                    'code_signing': SIGNED_IOS,
                },
                bundle_id='com.anonymous.arko-mobile.ZA4H8Z97BV',
            )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertEqual(rows['apple_id'], 'signer@example.com')
        self.assertEqual(rows['team_name'], 'chunhui Zhang')

    def test_list_summary_reads_report_text_without_opening_ipa(self):
        with mock.patch(
                'mobsf.MobSF.ios_signer_store.load_ios_signer_result',
                return_value={'apple_id': 'signer@example.com'}):
            summary = list_ios_signing_summary(
                'fd8f1d4c41eb2a1aff1a3978c38050dd',
                {'code_signing': SIGNED_IOS},
            )
        self.assertTrue(summary['signed'])
        self.assertEqual(
            summary['authority'],
            'iPhone Developer: chunhui Zhang (57U9X95X2G)',
        )
        self.assertEqual(summary['team_name'], 'chunhui Zhang')
        self.assertEqual(summary['apple_id'], 'signer@example.com')

    def test_list_summary_unsigned_without_report_or_sidecar(self):
        with mock.patch(
                'mobsf.MobSF.ios_signer_store.load_ios_signer_result',
                return_value=None):
            summary = list_ios_signing_summary(
                '5f0a02d8087e3f44fd1694e585ed7f55',
                {'arch': 'ARM64'},
            )
        self.assertFalse(summary['signed'])
        self.assertEqual(summary['authority'], '')
        self.assertEqual(summary['apple_id'], '')

    def test_unsigned_android(self):
        info = build_package_signing(
            'android',
            certificate_analysis={'certificate_info': UNSIGNED_APK},
            package_name='com.anonymous.arkomobile',
        )
        self.assertFalse(info['signed'])
        self.assertEqual(info['status_label'], '未签名')

    def test_signed_android_v2(self):
        info = build_package_signing(
            'android',
            certificate_analysis={'certificate_info': SIGNED_APK},
            package_name='com.anonymous.arkomobile',
        )
        rows = {row['label']: row['value'] for row in info['rows']}
        cert = {row['label']: row['value'] for row in info['certificate_rows']}
        self.assertTrue(info['signed'])
        self.assertEqual(rows['签名方式'], 'v2')
        self.assertEqual(rows['package'], 'com.anonymous.arkomobile')
        self.assertEqual(
            cert['X.509 Subject'].splitlines(),
            [
                'C=US',
                'ST=State',
                'L=City',
                'O=IndieApp',
                'OU=Development',
                'CN=Release',
            ],
        )
        self.assertEqual(cert['Issuer'].splitlines()[-1], 'CN=Release')
        self.assertNotIn('来源文件', rows)

    def test_android_v2_source_is_apk_in_extract_dir(self):
        checksum = 'e9ed1569f20e6da0c22c363912385aa0'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / f'{checksum}.apk').write_bytes(b'apk')
            with mock.patch(
                    'mobsf.MobSF.signing_info._workspace_dir',
                    return_value=root):
                info = build_package_signing(
                    'android',
                    md5=checksum,
                    certificate_analysis={'certificate_info': SIGNED_APK},
                    package_name='com.anonymous.arkomobile',
                )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertEqual(rows['来源文件'], f'{checksum}.apk')
        self.assertEqual(info['signing_block_rows'], [])

    def test_android_v1_source_is_extracted_meta_inf(self):
        checksum = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        cert_info = SIGNED_APK.replace(
            'v1 signature: False', 'v1 signature: True').replace(
            'v2 signature: True', 'v2 signature: False')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            meta = root / 'META-INF'
            meta.mkdir()
            (meta / 'CERT.RSA').write_bytes(b'rsa')
            (root / f'{checksum}.apk').write_bytes(b'apk')
            with mock.patch(
                    'mobsf.MobSF.signing_info._workspace_dir',
                    return_value=root):
                info = build_package_signing(
                    'android',
                    md5=checksum,
                    certificate_analysis={'certificate_info': cert_info},
                    package_name='com.anonymous.arkomobile',
                )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertEqual(rows['来源文件'], 'META-INF/CERT.RSA')

    def test_aab_source_is_signature_member_inside_bundle(self):
        checksum = 'ba4d4e640ed4bbf774200dc388e093d5'
        cert_info = SIGNED_APK.replace(
            'v1 signature: False', 'v1 signature: True').replace(
            'v2 signature: True', 'v2 signature: False')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aab = root / f'{checksum}.aab'
            with zipfile.ZipFile(aab, 'w') as archive:
                archive.writestr('META-INF/RELEASE.RSA', b'rsa')
                archive.writestr('META-INF/MANIFEST.MF', b'mf')
            (root / f'{checksum}.apk').write_bytes(b'apk')
            with mock.patch(
                    'mobsf.MobSF.signing_info._workspace_dir',
                    return_value=root):
                info = build_package_signing(
                    'android',
                    md5=checksum,
                    certificate_analysis={'certificate_info': cert_info},
                    package_name='com.anonymous.arkomobile',
                )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertEqual(
            rows['来源文件'],
            f'{checksum}.aab!/META-INF/RELEASE.RSA',
        )

    def test_signed_ios_source_paths_are_relative_to_extract_dir(self):
        with mock.patch(
                'mobsf.MobSF.signing_info._cached_ios_workspace_details',
                return_value={
                    'signed': True,
                    'source_paths': [
                        'Payload/arkomobile.app/arkomobile',
                        'Payload/arkomobile.app/embedded.mobileprovision',
                    ],
                }):
            info = build_package_signing(
                'ios',
                md5='fd8f1d4c41eb2a1aff1a3978c38050dd',
                binary_info={'code_signing': SIGNED_IOS},
                bundle_id='com.anonymous.arko-mobile.ZA4H8Z97BV',
            )
        rows = {row['label']: row['value'] for row in info['rows']}
        self.assertEqual(
            rows['来源文件'].splitlines(),
            [
                'Payload/arkomobile.app/arkomobile',
                'Payload/arkomobile.app/embedded.mobileprovision',
            ],
        )


def _apk_with_signing_block(path, payload=b'pairs'):
    """Write a tiny ZIP whose central directory is preceded by a signing block."""
    prefix = b'apk-bytes'
    block_size = len(payload) + 8 + 16
    block = (
        struct.pack('<Q', block_size)
        + payload
        + struct.pack('<Q', block_size)
        + b'APK Sig Block 42'
    )
    central = b'PK\x01\x02' + b'\x00' * 42
    cd_offset = len(prefix) + len(block)
    eocd = (
        b'PK\x05\x06'
        + struct.pack('<HHHHIIH', 0, 0, 1, 1, len(central), cd_offset, 0)
    )
    path.write_bytes(prefix + block + central + eocd)
    return {
        'file_size': path.stat().st_size,
        'block_start': len(prefix),
        'block_size': block_size,
        'cd_offset': cd_offset,
    }


class ApkSigningBlockTests(unittest.TestCase):

    def test_parser_reads_block_offsets(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / 'sample.apk'
            expected = _apk_with_signing_block(apk)
            info = apk_signing_block_info(apk)
        self.assertEqual(info['file_size'], expected['file_size'])
        self.assertEqual(info['block_start'], expected['block_start'])
        self.assertEqual(info['block_size'], expected['block_size'])
        self.assertEqual(info['magic'], 'APK Sig Block 42')
        self.assertEqual(info['cd_offset'], expected['cd_offset'])

    def test_signing_tab_shows_block_for_v2_apk(self):
        checksum = 'e9ed1569f20e6da0c22c363912385aa0'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = _apk_with_signing_block(root / f'{checksum}.apk')
            with mock.patch(
                    'mobsf.MobSF.signing_info._workspace_dir',
                    return_value=root):
                info = build_package_signing(
                    'android',
                    md5=checksum,
                    certificate_analysis={'certificate_info': SIGNED_APK},
                    package_name='com.anonymous.arkomobile',
                )
        rows = {
            row['label']: row['value']
            for row in info['signing_block_rows']
        }
        self.assertEqual(rows['文件大小'], f"{expected['file_size']} 字节")
        self.assertEqual(
            rows['Signing Block 起点'],
            f"第 {expected['block_start']} 字节",
        )
        self.assertEqual(
            rows['Signing Block 大小'],
            f"{expected['block_size']} 字节",
        )
        self.assertEqual(rows['块尾标记'], 'APK Sig Block 42')
        self.assertEqual(
            rows['中央目录起点'],
            f"第 {expected['cd_offset']} 字节",
        )

    def test_aab_scan_does_not_show_converted_apk_block(self):
        checksum = 'ba4d4e640ed4bbf774200dc388e093d5'
        cert_info = SIGNED_APK.replace(
            'v1 signature: False', 'v1 signature: True').replace(
            'v2 signature: True', 'v2 signature: False')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            aab = root / f'{checksum}.aab'
            with zipfile.ZipFile(aab, 'w') as archive:
                archive.writestr('META-INF/RELEASE.RSA', b'rsa')
            _apk_with_signing_block(root / f'{checksum}.apk')
            with mock.patch(
                    'mobsf.MobSF.signing_info._workspace_dir',
                    return_value=root):
                info = build_package_signing(
                    'android',
                    md5=checksum,
                    certificate_analysis={'certificate_info': cert_info},
                    package_name='com.anonymous.arkomobile',
                )
        self.assertEqual(info['signing_block_rows'], [])
