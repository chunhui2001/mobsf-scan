# -*- coding: utf_8 -*-
"""Elapsed time and remaining-time estimate for a running scan.

Pure helpers: no Django imports, so the timing rules can be tested
without the rest of the MobSF stack.
"""
import ast
import json
import re
import threading
from datetime import (
    timedelta,
    timezone,
)
from pathlib import Path

MD5_PATTERN = re.compile(r'^[0-9a-f]{32}$')
_PACKAGE_SUFFIXES = (
    '', '.apk', '.aab', '.ipa', '.xapk', '.apks', '.zip',
    '.jar', '.aar', '.so', '.dylib', '.a', '.dex', '.appx',
)
DEFAULT_SEC_PER_MB = 6.0
MIN_ESTIMATE = 30
MAX_ESTIMATE = 45 * 60
MAX_SAMPLES = 40
MAX_HASHES = 250
ACTIVE_WINDOW = timedelta(hours=3)
FATAL_STATUS = 'Error Performing Static Analysis'
_SAMPLE_LOCK = threading.Lock()


def parse_hashes(raw):
    """Unique lowercase MD5s from a comma-separated request field."""
    found = []
    seen = set()
    for part in str(raw or '').split(',')[:MAX_HASHES]:
        digest = part.strip().lower()
        if MD5_PATTERN.match(digest) and digest not in seen:
            seen.add(digest)
            found.append(digest)
    return found


def format_duration(seconds):
    """Compact duration, matching the packages-page clock."""
    total = int(max(0, seconds))
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f'{hours}h {minutes}m {secs:02d}s'
    if minutes:
        return f'{minutes}m {secs:02d}s'
    return f'{secs}s'


def format_remaining(estimate, elapsed):
    """Human remaining time. Overrun means the scan is past the estimate."""
    remaining = int(estimate) - int(max(0, elapsed))
    if remaining <= 0:
        return 'finishing up'
    return f'~{format_duration(remaining)} left'


def estimate_seconds(size_bytes, samples):
    """Total expected analysis time from file size and past durations."""
    pairs = [pair for pair in samples if _usable_pair(pair)]
    if size_bytes <= 0:
        durations = sorted(seconds for _, seconds in pairs)
        if not durations:
            return _clamp(180)
        return _clamp(_median(durations))
    return _clamp(_seconds_per_mb(pairs) * (size_bytes / (1024 * 1024)))


def scan_started_at(entry, task):
    """When this attempt started: worker start, else the upload row."""
    if task is not None and getattr(task, 'started_at', None):
        return task.started_at
    if entry.get('TIMESTAMP'):
        return entry['TIMESTAMP']
    if task is not None and getattr(task, 'created_at', None):
        return task.created_at
    return None


def is_active_scan(entry, task, now, window=ACTIVE_WINDOW):
    """True while an unfinished scan is still inside the active window."""
    if entry.get('APP_NAME') or entry.get('PACKAGE_NAME'):
        return False
    if _task_finished(task):
        return False
    if _last_status(entry) == FATAL_STATUS:
        return False
    started = _stamp(scan_started_at(entry, task))
    current = _stamp(now)
    if started is None or current is None:
        return False
    if current - started > window or current < started:
        return False
    return True


def _analysis_seconds(task, elapsed):
    """Time already spent inside analysis, excluding time waiting in queue."""
    if task is not None and not getattr(task, 'started_at', None):
        return 0
    return elapsed


def describe_scan(entry, task, now, samples, size_bytes,
                  window=ACTIVE_WINDOW):
    """Template fields for one row. Idle rows only carry SCANNING."""
    if not is_active_scan(entry, task, now, window):
        return {'SCANNING': False}
    elapsed = int((
        _stamp(now) - _stamp(scan_started_at(entry, task))
    ).total_seconds())
    elapsed = max(0, elapsed)
    estimate = estimate_seconds(size_bytes, samples)
    consumed = _analysis_seconds(task, elapsed)
    return {
        'SCANNING': True,
        'ELAPSED_SECONDS': elapsed,
        'REMAINING_SECONDS': max(0, estimate - consumed),
        'ELAPSED_LABEL': format_duration(elapsed),
        'ETA_LABEL': format_remaining(estimate, consumed),
    }


def read_samples(path):
    """Stored (megabytes, seconds) pairs. Bad files yield an empty list."""
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    pairs = []
    for item in data:
        pair = _sample_pair(item)
        if pair:
            pairs.append(pair)
    return pairs


def remember_sample(path, size_bytes, seconds):
    """Append one completed scan so later estimates can use it."""
    mb = size_bytes / (1024 * 1024)
    if mb <= 0 or seconds <= 1 or seconds > 6 * 3600:
        return
    dest = Path(path)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with _SAMPLE_LOCK:
            current = read_samples(dest)
            current.append((round(mb, 3), round(float(seconds), 1)))
            payload = [
                {'mb': item_mb, 'seconds': item_seconds}
                for item_mb, item_seconds in current[-MAX_SAMPLES:]
            ]
            temp = dest.with_suffix('.json.tmp')
            temp.write_text(json.dumps(payload), encoding='utf-8')
            temp.replace(dest)
    except OSError:
        return


def upload_bytes(root, checksum):
    """Size of the uploaded package, ignoring files extracted beside it."""
    if not isinstance(checksum, str) or not MD5_PATTERN.match(checksum):
        return 0
    try:
        base = Path(root).resolve()
        raw = Path(root) / checksum
        if raw.is_symlink():
            return 0
        directory = raw.resolve()
    except OSError:
        return 0
    if directory.parent != base or not directory.is_dir():
        return 0
    best = 0
    for suffix in _PACKAGE_SUFFIXES:
        size = _package_file_size(
            directory, checksum, directory / f'{checksum}{suffix}')
        if size > best:
            best = size
    return best


def _package_file_size(directory, checksum, child):
    name = child.name
    named = name == checksum or name.startswith(checksum + '.')
    if not named or child.is_symlink() or not child.is_file():
        return 0
    try:
        if child.resolve().parent != directory:
            return 0
        return child.stat().st_size
    except OSError:
        return 0


def _sample_pair(item):
    if not isinstance(item, dict):
        return None
    try:
        mb = float(item['mb'])
        seconds = float(item['seconds'])
    except (KeyError, TypeError, ValueError):
        return None
    if mb <= 0 or seconds <= 0:
        return None
    return (mb, seconds)


def _usable_pair(pair):
    if not isinstance(pair, tuple) or len(pair) != 2:
        return False
    mb, seconds = pair
    return mb > 0 and seconds > 0


def _seconds_per_mb(pairs):
    rates = [seconds / mb for mb, seconds in pairs if mb >= 0.1]
    if len(rates) < 2:
        return DEFAULT_SEC_PER_MB
    return _median(rates)


def _median(values):
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) / 2


def _clamp(seconds):
    return int(min(MAX_ESTIMATE, max(MIN_ESTIMATE, round(seconds))))


def _stamp(value):
    """Make naive and aware datetimes comparable. Naive values are UTC."""
    if value is None:
        return None
    if value.tzinfo is None or value.tzinfo.utcoffset(value) is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _task_finished(task):
    if task is None:
        return False
    if getattr(task, 'completed_at', None):
        return True
    if (getattr(task, 'app_name', '') or '') == 'Failed':
        return True
    status = (getattr(task, 'status', '') or '').strip().lower()
    return status in {'failed', 'scan timeout'}


def _last_status(entry):
    logs = _parse_logs(entry.get('SCAN_LOGS'))
    if not logs or not isinstance(logs[-1], dict):
        return ''
    return str(logs[-1].get('status') or '')


def _parse_logs(raw):
    if isinstance(raw, list):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return []
    for loader in (ast.literal_eval, json.loads):
        try:
            parsed = loader(raw)
        except (SyntaxError, ValueError, TypeError, MemoryError):
            continue
        if isinstance(parsed, list):
            return parsed
    return []
