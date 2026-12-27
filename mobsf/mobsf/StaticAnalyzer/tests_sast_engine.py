# -*- coding: utf_8 -*-
"""SAST multiprocessing strategy for gunicorn --threads."""
from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from mobsf.StaticAnalyzer.views.sast_engine import get_multiprocessing_strategy


class MultiprocessingStrategyTests(SimpleTestCase):

    @override_settings(MULTIPROCESSING=None, ASYNC_ANALYSIS=False)
    def test_defaults_to_thread(self):
        self.assertEqual(get_multiprocessing_strategy(), 'thread')

    @override_settings(MULTIPROCESSING='default', ASYNC_ANALYSIS=False)
    def test_explicit_process_pool_is_honored(self):
        self.assertEqual(get_multiprocessing_strategy(), 'default')

    @override_settings(MULTIPROCESSING=None, ASYNC_ANALYSIS=True)
    def test_async_uses_billiard(self):
        self.assertEqual(get_multiprocessing_strategy(), 'billiard')

    @override_settings(MULTIPROCESSING=None, ASYNC_ANALYSIS=True)
    def test_windows_async_uses_thread(self):
        with patch(
                'mobsf.StaticAnalyzer.views.sast_engine.platform.system',
                return_value='Windows'):
            self.assertEqual(get_multiprocessing_strategy(), 'thread')
