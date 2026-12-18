"""Build package signing summary for the static report Signing tab."""
from __future__ import annotations

import logging
import plistlib
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from mobsf.MobSF.security import is_pipe_or_link, is_safe_path
from mobsf.MobSF.storage import get_scan_cache
from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)

_CN_RE = re.compile(r'Common Name:\s*([^,]+)')
_TEAM_OU_RE = re.compile(r'Organizational Unit:\s*([A-Z0-9]{10})')
_DN_LABELS = {
    'signer',
    'Subject',
    'Issuer',
    'X.509 Subject',
    'X.509 Issuer',
}


def empty_signing_info(platform=''):
    """Stable empty shape for templates."""
    return {
        'signed': False,
        'status_label': '未签名',
        'platform': platform or '',
        'rows': [],
        'entitlements': [],
        'certificate_rows': [],
    }


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _text(value):
    if value is None:
        return ''
    return str(value).strip()


def _fmt_time(value):
    if value is None or value == '':
        return ''
    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        local = dt.astimezone()
        stamp = local.strftime('%Y-%m-%d %H:%M:%S')
        tzname = local.tzname() or ''
        return f'{stamp} {tzname}'.strip()
    return _text(value)


def _format_dn(value):
    """Put each DN attribute on its own line, splitting on ', '."""
    text = _text(value)
    if ', ' not in text:
        return text
    return '\n'.join(
        part.strip() for part in text.split(', ') if part.strip())


def _add_row(rows, label, value):
    text = _text(value)
    if not text:
        return
    if label in _DN_LABELS:
        text = _format_dn(text)
    rows.append({'label': label, 'value': text})


def _common_name(subject):
    match = _CN_RE.search(subject or '')
    if match:
        return match.group(1).strip()
    return _text(subject)


def _ios_method(authority, entitlements, profile_name):
    cn = authority or ''
    if 'iPhone Distribution' in cn or 'Apple Distribution' in cn:
        return '发布签名（Distribution）'
    if 'iPhone Developer' in cn or 'Apple Development' in cn:
        return '开发签名（Development）'
    if entitlements.get('get-task-allow') is True:
        return '开发签名（Development）'
    if profile_name and 'Team Provisioning Profile' in profile_name:
        return '开发签名（Development）'
    if cn:
        return cn
    return ''


def _parse_ios_report_text(text):
    parsed = {
        'signer': '',
        'team_name': '',
        'team_id': '',
        'app_id': '',
        'profile_name': '',
        'entitlements': {},
    }
    if not text:
        return parsed
    in_ents = False
    for raw_line in str(text).splitlines():
        line = raw_line.rstrip()
        if not line:
            continue
        if line.strip() == 'Entitlements:':
            in_ents = True
            continue
        if in_ents:
            item = line.strip()
            if ':' not in item:
                continue
            key, _, value = item.partition(':')
            parsed['entitlements'][key.strip()] = value.strip()
            continue
        if line.startswith('Signer:'):
            parsed['signer'] = line.split(':', 1)[1].strip()
        elif line.startswith('Team Name:'):
            parsed['team_name'] = line.split(':', 1)[1].strip()
        elif line.startswith('Team ID:'):
            parsed['team_id'] = line.split(':', 1)[1].strip()
        elif line.startswith('Application ID:'):
            parsed['app_id'] = line.split(':', 1)[1].strip()
        elif line.startswith('Provisioning Profile:'):
            parsed['profile_name'] = line.split(':', 1)[1].strip()
        elif line.startswith('Signed Time:'):
            parsed['signed_time'] = line.split(':', 1)[1].strip()
    return parsed


def _safe_file(root, path, raw_name):
    if not path or not root or not raw_name:
        return False
    return (
        is_safe_path(root, path, raw_name)
        and path.is_file()
        and not is_pipe_or_link(path)
    )


def _ios_workspace_details(checksum):
    if not checksum or not is_md5(checksum):
        return {}
    try:
        app_dir = get_scan_cache().ensure_workspace(checksum)
    except Exception:
        logger.debug('Signing workspace unavailable for %s', checksum, exc_info=True)
        return {}
    if not app_dir.is_dir():
        return {}
    apps = sorted(app_dir.glob('Payload/*.app'))
    if not apps:
        return {}
    dot_app = apps[0]
    if not is_safe_path(app_dir, dot_app, f'Payload/{dot_app.name}'):
        return {}
    info_plist = dot_app / 'Info.plist'
    executable = ''
    bundle_id = ''
    if _safe_file(dot_app, info_plist, 'Info.plist'):
        try:
            loaded = plistlib.loads(info_plist.read_bytes())
            if isinstance(loaded, dict):
                executable = _text(loaded.get('CFBundleExecutable'))
                bundle_id = _text(loaded.get('CFBundleIdentifier'))
        except Exception:
            logger.debug('Failed reading Info.plist for signing tab', exc_info=True)
    details = {
        'bundle_id': bundle_id,
        'provision_present': (dot_app / 'embedded.mobileprovision').is_file(),
    }
    if executable and Path(executable).name == executable:
        bin_path = dot_app / executable
        if _safe_file(dot_app, bin_path, executable):
            from mobsf.StaticAnalyzer.views.ios.entitlements import (
                extract_macho_signature_details,
                extract_mobileprovision,
            )
            macho = extract_macho_signature_details(bin_path)
            details.update(macho)
            profile = extract_mobileprovision(dot_app)
            if profile:
                details['profile'] = profile
                if not details.get('signer'):
                    details['signer'] = profile.get('signer') or ''
    return details


@lru_cache(maxsize=64)
def _cached_ios_workspace_details(checksum):
    return _ios_workspace_details(checksum)


def _ios_signing_info(checksum, binary_info, bundle_id):
    info = empty_signing_info('ios')
    binary_info = _as_dict(binary_info)
    report = _parse_ios_report_text(binary_info.get('code_signing') or '')
    live = {}
    if checksum:
        try:
            live = dict(_cached_ios_workspace_details(checksum))
        except Exception:
            logger.debug('Live iOS signing extract failed', exc_info=True)
            live = {}

    entitlements = live.get('entitlements') or report.get('entitlements') or {}
    profile = live.get('profile') or {}
    signer = live.get('signer') or report.get('signer') or profile.get('signer') or ''
    authority = _common_name(signer)
    team_id = (
        _text(entitlements.get('com.apple.developer.team-identifier'))
        or report.get('team_id')
        or profile.get('team_id')
        or ''
    )
    if not team_id:
        match = _TEAM_OU_RE.search(signer)
        if match:
            team_id = match.group(1)
    team_name = report.get('team_name') or profile.get('team_name') or ''
    app_id = (
        _text(entitlements.get('application-identifier'))
        or report.get('app_id')
        or ''
    )
    identifier = (
        _text(bundle_id)
        or live.get('bundle_id')
        or (app_id.split('.', 1)[-1] if app_id and '.' in app_id else '')
    )
    profile_name = report.get('profile_name') or profile.get('profile_name') or ''
    signed = bool(
        live.get('signed')
        or live.get('provision_present')
        or binary_info.get('code_signing')
        or signer
        or entitlements,
    )
    if not signed:
        return info

    info['signed'] = True
    info['status_label'] = '已签名'
    rows = info['rows']
    _add_row(rows, '状态', '已签名')
    _add_row(rows, '签名方式', _ios_method(authority, entitlements, profile_name))
    _add_row(rows, 'identifier', identifier)
    _add_row(rows, 'team', team_id)
    _add_row(rows, 'team_name', team_name)
    _add_row(rows, 'authority', authority)
    _add_row(rows, 'signer', signer)
    signed_at = live.get('signed_time') or report.get('signed_time')
    _add_row(rows, 'signed', _fmt_time(signed_at))
    fmt = live.get('format') or ''
    if not fmt:
        arch = _text(binary_info.get('arch'))
        bit = _text(binary_info.get('bit'))
        extra = ' '.join(part for part in (bit, arch) if part)
        if extra:
            fmt = f'app bundle with Mach-O ({extra})'
    _add_row(rows, 'format', fmt)
    _add_row(rows, 'application_id', app_id)
    _add_row(rows, 'profile', profile_name)

    cert = live.get('certificate') or {}
    cert_rows = info['certificate_rows']
    _add_row(cert_rows, 'Subject', cert.get('subject') or signer)
    _add_row(cert_rows, 'Issuer', cert.get('issuer'))
    _add_row(cert_rows, 'Serial', cert.get('serial'))
    _add_row(cert_rows, 'Valid From', _fmt_time(cert.get('not_before')))
    _add_row(cert_rows, 'Valid To', _fmt_time(cert.get('not_after')))
    _add_row(cert_rows, 'SHA-256', cert.get('sha256'))

    for key in sorted(entitlements):
        info['entitlements'].append({
            'label': key,
            'value': _text(entitlements.get(key)),
        })
    return info


def _android_signed(certificate_info):
    text = certificate_info or ''
    if 'Binary is not signed' in text:
        return False
    return 'Binary is signed' in text


def _parse_android_cert_info(certificate_info):
    parsed = {
        'schemes': [],
        'fields': [],
    }
    for raw_line in str(certificate_info or '').splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith('v') and ' signature:' in line:
            name, _, value = line.partition(':')
            scheme = name.replace(' signature', '').strip()
            enabled = value.strip().lower() == 'true'
            parsed['schemes'].append((scheme, enabled))
            continue
        skip = line.startswith('Binary ') or line == 'Missing certificate'
        if ':' in line and not skip:
            key, _, value = line.partition(':')
            parsed['fields'].append((key.strip(), value.strip()))
    return parsed


def _android_signing_info(certificate_analysis, package_name):
    info = empty_signing_info('android')
    cert = _as_dict(certificate_analysis)
    certificate_info = _text(cert.get('certificate_info'))
    if not _android_signed(certificate_info):
        return info

    parsed = _parse_android_cert_info(certificate_info)
    enabled = [name for name, on in parsed['schemes'] if on]
    method = '、'.join(enabled) if enabled else '已签名'
    info['signed'] = True
    info['status_label'] = '已签名'
    rows = info['rows']
    _add_row(rows, '状态', '已签名')
    _add_row(rows, '签名方式', method)
    _add_row(rows, 'package', package_name)
    for scheme, on in parsed['schemes']:
        _add_row(rows, f'{scheme} signature', 'True' if on else 'False')

    cert_rows = info['certificate_rows']
    for key, value in parsed['fields']:
        _add_row(cert_rows, key, value)
    return info


def build_package_signing(
        platform,
        md5='',
        binary_info=None,
        certificate_analysis=None,
        bundle_id='',
        package_name='',
        app_type=''):
    """Return signing summary for the current static report."""
    platform = _text(platform).lower()
    app_type = _text(app_type).lower()
    if platform == 'ios':
        if app_type in ('dylib', 'a'):
            return empty_signing_info('ios')
        return _ios_signing_info(md5, binary_info, bundle_id)
    if platform == 'android':
        if app_type == 'so':
            return empty_signing_info('android')
        return _android_signing_info(certificate_analysis, package_name)
    return empty_signing_info(platform)
