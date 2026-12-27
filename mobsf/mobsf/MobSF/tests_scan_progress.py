# -*- coding: utf_8 -*-
"""Timing rules for scans that are still running."""
import tempfile
import unittest
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from pathlib import Path
from types import SimpleNamespace

from mobsf.MobSF import scan_progress as progress


def _now():
    return datetime(2026, 12, 16, 8, 37, tzinfo=timezone.utc)


def _entry(**overrides):
    data = {
        'MD5': 'ab' * 16,
        'APP_NAME': '',
        'PACKAGE_NAME': '',
        'TIMESTAMP': _now() - timedelta(seconds=42),
        'SCAN_LOGS': [],
    }
    data.update(overrides)
    return data


class ParseHashTests(unittest.TestCase):

    def test_keeps_unique_md5s(self):
        digest = 'ab' * 16
        raw = f'nope, {digest.upper()}, {digest}, {"g" * 32}'
        self.assertEqual(progress.parse_hashes(raw), [digest])

    def test_caps_the_list(self):
        parts = [f'{index:032x}' for index in range(progress.MAX_HASHES + 1)]
        found = progress.parse_hashes(','.join(parts))
        self.assertEqual(len(found), progress.MAX_HASHES)
        self.assertNotIn(f'{progress.MAX_HASHES:032x}', found)


class EstimateTests(unittest.TestCase):

    def test_default_rate_without_history(self):
        ten_mb = 10 * 1024 * 1024
        self.assertEqual(progress.estimate_seconds(ten_mb, []), 60)

    def test_median_rate_from_history(self):
        samples = ((10, 100), (30, 90))
        ten_mb = 10 * 1024 * 1024
        self.assertEqual(progress.estimate_seconds(ten_mb, samples), 65)

    def test_unknown_size_uses_typical_duration(self):
        self.assertEqual(
            progress.estimate_seconds(0, ((10, 90), (12, 110))),
            100,
        )

    def test_clamps_tiny_and_huge_packages(self):
        self.assertEqual(progress.estimate_seconds(1, []), progress.MIN_ESTIMATE)
        huge = 10 * 1024 * 1024 * 1024
        self.assertEqual(
            progress.estimate_seconds(huge, []),
            progress.MAX_ESTIMATE,
        )


class ActiveScanTests(unittest.TestCase):

    def test_recent_incomplete_scan_is_active(self):
        self.assertTrue(progress.is_active_scan(_entry(), None, _now()))

    def test_named_app_is_finished(self):
        entry = _entry(APP_NAME='Arko', PACKAGE_NAME='com.example.arko')
        self.assertFalse(progress.is_active_scan(entry, None, _now()))

    def test_old_incomplete_scan_is_not_active(self):
        entry = _entry(TIMESTAMP=_now() - timedelta(hours=5))
        self.assertFalse(progress.is_active_scan(entry, None, _now()))

    def test_fatal_log_stops_the_clock(self):
        entry = _entry(SCAN_LOGS=[{
            'status': progress.FATAL_STATUS,
            'exception': 'boom',
        }])
        self.assertFalse(progress.is_active_scan(entry, None, _now()))

    def test_fatal_log_stored_as_text(self):
        entry = _entry(SCAN_LOGS=(
            "[{'status': 'Error Performing Static Analysis',"
            " 'exception': 'boom'}]"
        ))
        self.assertFalse(progress.is_active_scan(entry, None, _now()))

    def test_finished_task_is_not_active(self):
        task = SimpleNamespace(
            started_at=_now() - timedelta(minutes=1),
            completed_at=_now(),
            status='Scan Timeout',
            app_name='Failed',
            created_at=_now() - timedelta(minutes=2),
        )
        self.assertFalse(progress.is_active_scan(_entry(), task, _now()))

    def test_queued_task_keeps_the_full_estimate(self):
        started = _now() - timedelta(minutes=10)
        task = SimpleNamespace(
            started_at=None,
            completed_at=None,
            status='Enqueued',
            app_name='',
            created_at=started,
        )
        info = progress.describe_scan(
            _entry(TIMESTAMP=started),
            task,
            _now(),
            [],
            10 * 1024 * 1024,
        )
        self.assertTrue(info['SCANNING'])
        self.assertEqual(info['ELAPSED_SECONDS'], 600)
        self.assertEqual(info['REMAINING_SECONDS'], 60)
        self.assertEqual(info['ELAPSED_LABEL'], '10m 00s')
        self.assertEqual(info['ETA_LABEL'], '~1m 00s left')

    def test_overrunning_scan_is_finishing_up(self):
        info = progress.describe_scan(
            _entry(TIMESTAMP=_now() - timedelta(seconds=100)),
            None,
            _now(),
            [],
            10 * 1024 * 1024,
        )
        self.assertEqual(info['REMAINING_SECONDS'], 0)
        self.assertEqual(info['ETA_LABEL'], 'finishing up')
        self.assertEqual(info['ELAPSED_LABEL'], '1m 40s')


class SampleFileTests(unittest.TestCase):

    def test_round_trip_and_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'scan_durations.json'
            original = progress.MAX_SAMPLES
            progress.MAX_SAMPLES = 2
            try:
                progress.remember_sample(path, 5 * 1024 * 1024, 30)
                progress.remember_sample(path, 8 * 1024 * 1024, 40)
                progress.remember_sample(path, 9 * 1024 * 1024, 50)
            finally:
                progress.MAX_SAMPLES = original
            self.assertEqual(
                progress.read_samples(path),
                [(8.0, 40.0), (9.0, 50.0)],
            )

    def test_ignores_a_useless_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'scan_durations.json'
            progress.remember_sample(path, 0, 30)
            self.assertFalse(path.exists())


class UploadSizeTests(unittest.TestCase):

    def test_uses_the_package_file_only(self):
        digest = 'cd' * 16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package_dir = root / digest
            package_dir.mkdir()
            (package_dir / f'{digest}.apk').write_bytes(b'a' * 100)
            nested = package_dir / 'extracted'
            nested.mkdir()
            (nested / 'classes.dex').write_bytes(b'b' * 1000)
            outside = root / 'outside.bin'
            outside.write_bytes(b'c' * 5000)
            (package_dir / f'{digest}.link').symlink_to(outside)
            self.assertEqual(progress.upload_bytes(root, digest), 100)

    def test_ignores_a_busy_extract_tree(self):
        digest = 'cd' * 16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            package_dir = root / digest
            package_dir.mkdir()
            (package_dir / f'{digest}.apk').write_bytes(b'a' * 100)
            for index in range(300):
                (package_dir / f'class{index}.smali').write_text('x')
            self.assertEqual(progress.upload_bytes(root, digest), 100)

    def test_rejects_a_symlink_directory_and_a_bad_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / 'real'
            real.mkdir()
            (real / 'aa.apk').write_bytes(b'abcdef')
            link = root / ('ab' * 16)
            link.symlink_to(real, target_is_directory=True)
            self.assertEqual(progress.upload_bytes(root, 'ab' * 16), 0)
            self.assertEqual(progress.upload_bytes(root, '../etc'), 0)


class DurationFormatTests(unittest.TestCase):

    def test_format_duration(self):
        self.assertEqual(progress.format_duration(0), '0s')
        self.assertEqual(progress.format_duration(60), '1m 00s')
        self.assertEqual(progress.format_duration(3661), '1h 1m 01s')

    def test_format_remaining(self):
        self.assertEqual(progress.format_remaining(90, 30), '~1m 00s left')
        self.assertEqual(progress.format_remaining(30, 40), 'finishing up')


if __name__ == '__main__':
    unittest.main()
