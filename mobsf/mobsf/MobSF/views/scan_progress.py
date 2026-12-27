# -*- coding: utf_8 -*-
"""Attach live scan clocks to package rows and serve progress polls."""
import logging
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

from django.conf import settings
from django.core.cache import cache
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from mobsf.MobSF.scan_progress import (
    describe_scan,
    parse_hashes,
    read_samples,
    remember_sample,
    upload_bytes as package_bytes,
)
from mobsf.MobSF.views.authentication import login_required
from mobsf.StaticAnalyzer.models import (
    EnqueuedTask,
    RecentScansDB,
)

logger = logging.getLogger(__name__)
_SAMPLE_CACHE_KEY = 'scan_progress_samples'
_SAMPLE_CACHE_TTL = 60


def _aware(value):
    if value is None:
        return None
    if timezone.is_naive(value):
        return timezone.make_aware(value, timezone.get_current_timezone())
    return value


def _window():
    try:
        minutes = int(settings.ASYNC_ANALYSIS_TIMEOUT)
    except (TypeError, ValueError):
        minutes = 60
    return timedelta(seconds=max(minutes * 60, 3 * 60 * 60))


def _samples_path():
    return Path(settings.MOBSF_HOME) / 'scan_durations.json'


def _normalize_task(task):
    """Copy task timestamps onto a small object the pure helper can read."""
    if task is None:
        return None
    return SimpleNamespace(
        started_at=_aware(getattr(task, 'started_at', None)),
        created_at=_aware(getattr(task, 'created_at', None)),
        completed_at=_aware(getattr(task, 'completed_at', None)),
        status=getattr(task, 'status', ''),
        app_name=getattr(task, 'app_name', ''),
    )


def _tasks_for(checksums):
    found = {}
    if not checksums:
        return found
    rows = EnqueuedTask.objects.filter(
        checksum__in=checksums).order_by('created_at')
    for row in rows:
        found[row.checksum] = row
    return found


def _task_samples():
    samples = []
    rows = EnqueuedTask.objects.filter(
        status='Success',
        started_at__isnull=False,
        completed_at__isnull=False,
    ).order_by('-completed_at')[:40]
    for row in rows:
        started = _aware(row.started_at)
        finished = _aware(row.completed_at)
        if not started or not finished or finished < started:
            continue
        seconds = (finished - started).total_seconds()
        size = package_bytes(settings.UPLD_DIR, row.checksum)
        if size > 0 and seconds > 1:
            samples.append((size / (1024 * 1024), seconds))
    return samples


def load_duration_samples():
    """Recent durations from disk and completed queue tasks."""
    cached = cache.get(_SAMPLE_CACHE_KEY)
    if isinstance(cached, list):
        return cached
    samples = read_samples(_samples_path())
    try:
        samples.extend(_task_samples())
    except Exception:
        logger.exception('Reading completed scan durations')
    cache.set(_SAMPLE_CACHE_KEY, samples, _SAMPLE_CACHE_TTL)
    return samples


def annotate_scan_progress(entries):
    """Mark running rows and attach elapsed / remaining-time fields."""
    for entry in entries:
        entry['SCANNING'] = False
    pending = [
        entry for entry in entries
        if not entry.get('APP_NAME') and not entry.get('PACKAGE_NAME')
    ]
    if not pending:
        return
    try:
        _fill_pending(pending)
    except Exception:
        logger.exception('Annotating scan progress')
        for entry in pending:
            entry['SCANNING'] = False


def _fill_pending(pending):
    checksums = [entry['MD5'] for entry in pending]
    missing_logs = [
        checksum for checksum, entry in zip(checksums, pending, strict=True)
        if 'SCAN_LOGS' not in entry]
    logs = {}
    if missing_logs:
        logs = dict(
            RecentScansDB.objects.filter(
                MD5__in=missing_logs).values_list('MD5', 'SCAN_LOGS'))
    tasks = _tasks_for(checksums)
    now = timezone.now()
    samples = load_duration_samples()
    window = _window()
    for entry in pending:
        if 'SCAN_LOGS' not in entry:
            entry['SCAN_LOGS'] = logs.get(entry['MD5']) or []
        normalized = dict(entry)
        normalized['TIMESTAMP'] = _aware(entry.get('TIMESTAMP'))
        info = describe_scan(
            normalized,
            _normalize_task(tasks.get(entry['MD5'])),
            now,
            samples,
            package_bytes(settings.UPLD_DIR, entry.get('MD5', '')),
            window,
        )
        entry.update(info)


def record_completed_scan(checksum, started_at, finished_at):
    """Remember how long a finished scan took. Never raises."""
    try:
        started = _aware(started_at)
        finished = _aware(finished_at)
        if not started or not finished:
            return
        remember_sample(
            _samples_path(),
            package_bytes(settings.UPLD_DIR, checksum),
            (finished - started).total_seconds(),
        )
        cache.delete(_SAMPLE_CACHE_KEY)
    except Exception:
        logger.exception('Recording scan duration')


def progress_snapshot(checksums):
    """Progress payload for the checksums still on the page."""
    if not checksums:
        return {}
    rows = RecentScansDB.objects.filter(MD5__in=checksums).values(
        'MD5', 'APP_NAME', 'PACKAGE_NAME', 'TIMESTAMP', 'SCAN_LOGS')
    by_md5 = {row['MD5']: row for row in rows}
    annotate_scan_progress(list(by_md5.values()))
    scans = {}
    for checksum in checksums:
        entry = by_md5.get(checksum)
        if not entry or not entry.get('SCANNING'):
            scans[checksum] = {'scanning': False}
            continue
        scans[checksum] = {
            'scanning': True,
            'elapsed': entry['ELAPSED_SECONDS'],
            'remaining': entry['REMAINING_SECONDS'],
        }
    return scans


@login_required
@require_http_methods(['POST'])
def scan_progress(request):
    """JSON elapsed time and estimate for scans on the current page."""
    checksums = parse_hashes(request.POST.get('hashes', ''))
    try:
        scans = progress_snapshot(checksums)
    except Exception:
        logger.exception('Fetching scan progress')
        return JsonResponse({'scans': {}}, status=500)
    return JsonResponse({'scans': scans})
