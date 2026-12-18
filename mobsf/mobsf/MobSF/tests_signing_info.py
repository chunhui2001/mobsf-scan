# -*- coding: utf_8 -*-
"""Signing-tab summary built from stored scan report fields."""
import unittest
from unittest import mock

from mobsf.MobSF.signing_info import build_package_signing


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
        self.assertEqual(len(info['entitlements']), 3)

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
