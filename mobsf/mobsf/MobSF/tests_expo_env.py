"""Unit tests for Expo env-chain inference from embedded app.config."""
from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

import unittest

from mobsf.MobSF.expo_env import (
    ENV_CHAINS,
    empty_expo_env,
    mode_from_channel,
    parse_app_config,
    _from_zip,
)


def _app_config(**updates_fields) -> bytes:
    payload = {'updates': updates_fields} if updates_fields else {}
    return json.dumps(payload).encode('utf-8')


class ModeFromChannelTests(unittest.TestCase):

    def test_production_and_development(self):
        self.assertEqual(mode_from_channel('arko-production'), 'production')
        self.assertEqual(mode_from_channel('arko-development'), 'development')
        self.assertEqual(mode_from_channel('preview'), 'production')
        self.assertEqual(mode_from_channel(''), '')
        self.assertEqual(mode_from_channel('custom-channel'), '')


class ParseAppConfigTests(unittest.TestCase):

    def test_production_chain(self):
        raw = _app_config(
            url='https://ota.snnmo.com/manifest',
            requestHeaders={'expo-channel-name': 'arko-production'},
        )
        info = parse_app_config(raw)
        self.assertEqual(info['channel'], 'arko-production')
        self.assertEqual(info['mode'], 'production')
        self.assertEqual(info['env_chain'], ENV_CHAINS['production'])
        self.assertEqual(info['updates_url'], 'https://ota.snnmo.com/manifest')
        self.assertEqual(
            info['env_chain'],
            '.env.production.local → .env.local → .env.production → .env',
        )

    def test_development_chain(self):
        raw = _app_config(
            url='https://ota.example/manifest',
            requestHeaders={'expo-channel-name': 'arko-development'},
        )
        info = parse_app_config(raw)
        self.assertEqual(info['mode'], 'development')
        self.assertEqual(info['env_chain'], ENV_CHAINS['development'])

    def test_empty_without_updates(self):
        self.assertEqual(parse_app_config(b'{}'), empty_expo_env())
        self.assertEqual(parse_app_config(b'not-json'), empty_expo_env())


class FromZipTests(unittest.TestCase):

    def test_reads_assets_app_config(self):
        raw = _app_config(
            url='https://ota.snnmo.com/manifest',
            requestHeaders={'expo-channel-name': 'arko-production'},
        )
        with TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'sample.apk'
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as zf:
                zf.writestr('assets/app.config', raw)
            archive.write_bytes(buf.getvalue())
            info = _from_zip(archive)
        self.assertEqual(info['channel'], 'arko-production')
        self.assertEqual(
            info['env_chain'],
            '.env.production.local → .env.local → .env.production → .env',
        )
