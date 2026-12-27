# -*- coding: utf_8 -*-
"""Async scan enqueue: --rescan must bypass the 60-minute duplicate window."""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, override_settings

from mobsf.StaticAnalyzer.views.common.async_task import async_analysis

DIGEST = 'ab' * 16


def _recent_qs(exists=True):
    row = SimpleNamespace(APP_NAME='App', PACKAGE_NAME='demo.app')
    qs = MagicMock()
    qs.filter.return_value = qs
    qs.exists.return_value = exists
    qs.__getitem__.return_value = row
    return qs


def _task_qs(exists=False, in_progress=False, count=0):
    qs = MagicMock()
    qs.filter.return_value = qs
    qs.exists.return_value = exists
    qs.count.return_value = count
    excluded = MagicMock()
    excluded.exists.return_value = in_progress
    qs.exclude.return_value = excluded
    return qs


class AsyncAnalysisForceTests(SimpleTestCase):

    @override_settings(ASYNC_ANALYSIS_TIMEOUT=60)
    @patch('mobsf.StaticAnalyzer.views.common.async_task.append_scan_status')
    @patch(
        'mobsf.StaticAnalyzer.views.common.async_task.async_task',
        return_value='task-1')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.EnqueuedTask')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.RecentScansDB')
    def test_force_reenqueues_completed_scan(
            self, recent_db, enqueued, async_task, _status):
        recent_db.objects = _recent_qs(True)
        tasks = _task_qs(exists=True, in_progress=False, count=0)
        enqueued.objects = tasks
        resp = async_analysis(
            DIGEST, True, 'app.apk', MagicMock(), DIGEST, {}, True,
            force=True)
        self.assertEqual(resp['task_id'], 'task-1')
        async_task.assert_called_once()
        tasks.create.assert_called_once()

    @override_settings(ASYNC_ANALYSIS_TIMEOUT=60)
    @patch('mobsf.StaticAnalyzer.views.common.async_task.append_scan_status')
    @patch(
        'mobsf.StaticAnalyzer.views.common.async_task.async_task',
        return_value='task-1')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.EnqueuedTask')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.RecentScansDB')
    def test_without_force_rejects_recent_completion(
            self, recent_db, enqueued, async_task, _status):
        recent_db.objects = _recent_qs(True)
        enqueued.objects = _task_qs(exists=True, in_progress=False, count=0)
        resp = async_analysis(
            DIGEST, True, 'app.apk', MagicMock(), DIGEST, {}, False,
            force=False)
        self.assertIsNone(resp['task_id'])
        self.assertIn('already completed', resp['message'])
        async_task.assert_not_called()

    @override_settings(ASYNC_ANALYSIS_TIMEOUT=60)
    @patch('mobsf.StaticAnalyzer.views.common.async_task.async_task')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.EnqueuedTask')
    @patch('mobsf.StaticAnalyzer.views.common.async_task.RecentScansDB')
    def test_force_still_rejects_in_progress(
            self, recent_db, enqueued, async_task):
        recent_db.objects = _recent_qs(True)
        enqueued.objects = _task_qs(exists=True, in_progress=True, count=0)
        resp = async_analysis(
            DIGEST, True, 'app.apk', MagicMock(), DIGEST, {}, True,
            force=True)
        self.assertIsNone(resp['task_id'])
        self.assertIn('already enqueued', resp['message'])
        async_task.assert_not_called()
