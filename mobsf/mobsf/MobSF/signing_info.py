"""Build package signing summary for the static report Signing tab."""
from __future__ import annotations

import logging
import plistlib
import re
import struct
import zipfile
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from mobsf.MobSF.security import is_path_traversal, is_pipe_or_link, is_safe_path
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
_SIG_SUFFIXES = ('.rsa', '.dsa', '.ec')
_APK_BLOCK_SCHEMES = ('v2', 'v3', 'v3.1', 'v3.2', 'v4')
_APK_SIG_MAGIC = b'APK Sig Block 42'
_EOCD_SIG = b'PK\x05\x06'
_ZIP64_EOCD_SIG = b'PK\x06\x06'
_ZIP64_LOCATOR_SIG = b'PK\x06\x07'
_MAX_ZIP_COMMENT = 65535


def empty_signing_info(platform=''):
    """Stable empty shape for templates."""
    return {
        'signed': False,
        'status_label': '未签名',
        'platform': platform or '',
        'rows': [],
        'entitlements': [],
        'certificate_rows': [],
        'signing_block_rows': [],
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


def _workspace_dir(checksum):
    """Return the extracted scan directory for a report hash."""
    if not checksum or not is_md5(checksum):
        return None
    try:
        app_dir = get_scan_cache().ensure_workspace(checksum)
    except Exception:
        logger.debug(
            'Signing workspace unavailable for %s', checksum, exc_info=True)
        return None
    if app_dir and app_dir.is_dir():
        return app_dir
    return None


def _relative_file(root, path, raw_name):
    """Return a workspace-relative path when the file is safe to read."""
    if _safe_file(root, path, raw_name):
        return raw_name.replace('\\', '/')
    return ''


def _extracted_signature_files(root):
    """Return extracted META-INF JAR signature files, relative to root."""
    meta = root / 'META-INF'
    if not meta.is_dir() or is_pipe_or_link(meta):
        return []
    if not is_safe_path(root, meta, 'META-INF'):
        return []
    found = []
    try:
        children = sorted(meta.iterdir())
    except OSError:
        return []
    for child in children:
        if child.suffix.lower() not in _SIG_SUFFIXES:
            continue
        relative = _relative_file(root, child, f'META-INF/{child.name}')
        if relative:
            found.append(relative)
    return found


def _aab_signature_members(aab_path):
    """Return META-INF signature member names stored inside an AAB."""
    members = []
    try:
        with zipfile.ZipFile(aab_path) as archive:
            for name in archive.namelist():
                normalized = name.replace('\\', '/')
                if is_path_traversal(normalized):
                    continue
                parts = normalized.split('/')
                if len(parts) != 2 or parts[0].upper() != 'META-INF':
                    continue
                if parts[1].lower().endswith(_SIG_SUFFIXES):
                    members.append(normalized)
    except Exception:
        logger.debug('Failed listing AAB signature members', exc_info=True)
    return sorted(set(members))


def _find_eocd(handle, file_size):
    """Return the End of Central Directory offset, or None."""
    if file_size < 22:
        return None
    read_size = min(file_size, 22 + _MAX_ZIP_COMMENT)
    handle.seek(file_size - read_size)
    tail = handle.read(read_size)
    index = tail.rfind(_EOCD_SIG)
    while index != -1:
        if index + 22 <= len(tail):
            comment_len = struct.unpack_from('<H', tail, index + 20)[0]
            if index + 22 + comment_len == len(tail):
                return file_size - read_size + index
        index = tail.rfind(_EOCD_SIG, 0, index)
    return None


def _central_directory_offset(handle, eocd_offset):
    """Return the ZIP central directory offset, including ZIP64 archives."""
    handle.seek(eocd_offset + 16)
    offset = struct.unpack('<I', handle.read(4))[0]
    if offset != 0xFFFFFFFF:
        return offset
    locator = eocd_offset - 20
    if locator < 0:
        return None
    handle.seek(locator)
    record = handle.read(20)
    if len(record) != 20 or record[:4] != _ZIP64_LOCATOR_SIG:
        return None
    zip64_offset = struct.unpack_from('<Q', record, 8)[0]
    handle.seek(zip64_offset)
    header = handle.read(56)
    if len(header) != 56 or header[:4] != _ZIP64_EOCD_SIG:
        return None
    return struct.unpack_from('<Q', header, 48)[0]


def apk_signing_block_info(apk_path):
    """Return APK Signing Block offsets for a v2/v3 signed APK."""
    path = Path(apk_path)
    try:
        file_size = path.stat().st_size
        with path.open('rb') as handle:
            eocd_offset = _find_eocd(handle, file_size)
            if eocd_offset is None:
                return None
            cd_offset = _central_directory_offset(handle, eocd_offset)
            if cd_offset is None or cd_offset < 24 or cd_offset > file_size:
                return None
            handle.seek(cd_offset - 24)
            tail = handle.read(24)
            if len(tail) != 24 or tail[8:] != _APK_SIG_MAGIC:
                return None
            block_size = struct.unpack_from('<Q', tail, 0)[0]
            block_start = cd_offset - 8 - block_size
            if block_size < 24 or block_start < 0:
                return None
            handle.seek(block_start)
            leading = handle.read(8)
            if len(leading) != 8:
                return None
            if struct.unpack('<Q', leading)[0] != block_size:
                return None
    except OSError:
        logger.debug('Failed reading APK Signing Block', exc_info=True)
        return None
    return {
        'file_size': file_size,
        'block_start': block_start,
        'block_size': block_size,
        'magic': _APK_SIG_MAGIC.decode('ascii'),
        'cd_offset': cd_offset,
    }


def _signing_block_rows(checksum):
    """Signing Block rows for the stored APK, relative to this scan."""
    root = _workspace_dir(checksum)
    if root is None:
        return []
    aab_name = f'{checksum}.aab'
    if _safe_file(root, root / aab_name, aab_name):
        return []
    apk_name = f'{checksum}.apk'
    apk_path = root / apk_name
    if not _safe_file(root, apk_path, apk_name):
        return []
    info = apk_signing_block_info(apk_path)
    if not info:
        return []
    rows = []
    _add_row(rows, '文件大小', f"{info['file_size']} 字节")
    _add_row(rows, 'Signing Block 起点', f"第 {info['block_start']} 字节")
    _add_row(rows, 'Signing Block 大小', f"{info['block_size']} 字节")
    _add_row(rows, '块尾标记', info['magic'])
    _add_row(rows, '中央目录起点', f"第 {info['cd_offset']} 字节")
    return rows


def _android_source_paths(checksum, schemes):
    """Signing source paths relative to the extracted scan directory."""
    root = _workspace_dir(checksum)
    if root is None:
        return []
    enabled = {name for name, on in schemes if on}
    aab_name = f'{checksum}.aab'
    aab_path = root / aab_name
    if _safe_file(root, aab_path, aab_name):
        members = _aab_signature_members(aab_path)
        if members:
            return [f'{aab_name}!/{member}' for member in members]
        return [aab_name]

    paths = []
    if 'v1' in enabled:
        paths.extend(_extracted_signature_files(root))
    needs_apk = bool(enabled.intersection(_APK_BLOCK_SCHEMES)) or not paths
    apk_name = f'{checksum}.apk'
    apk_relative = _relative_file(root, root / apk_name, apk_name)
    if needs_apk and apk_relative:
        paths.append(apk_relative)
    return paths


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
    app_relative = f'Payload/{dot_app.name}'
    details = {
        'bundle_id': bundle_id,
        'provision_present': (dot_app / 'embedded.mobileprovision').is_file(),
        'source_paths': [],
    }
    if executable and Path(executable).name == executable:
        bin_path = dot_app / executable
        bin_relative = f'{app_relative}/{executable}'
        if _safe_file(dot_app, bin_path, executable):
            from mobsf.StaticAnalyzer.views.ios.entitlements import (
                extract_macho_signature_details,
                extract_mobileprovision,
            )
            macho = extract_macho_signature_details(bin_path)
            details.update(macho)
            if macho.get('signed') and _relative_file(
                    app_dir, bin_path, bin_relative):
                details['source_paths'].append(bin_relative)
            profile = extract_mobileprovision(dot_app)
            if profile:
                details['profile'] = profile
                if not details.get('signer'):
                    details['signer'] = profile.get('signer') or ''
    provision = dot_app / 'embedded.mobileprovision'
    provision_relative = f'{app_relative}/embedded.mobileprovision'
    if details['provision_present'] and _relative_file(
            app_dir, provision, provision_relative):
        details['source_paths'].append(provision_relative)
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
    stored = {}
    if checksum:
        try:
            from mobsf.MobSF.ios_signer_store import load_ios_signer_result
            stored = load_ios_signer_result(checksum) or {}
        except Exception:
            logger.debug('Stored iOS signer identity unavailable', exc_info=True)
            stored = {}
    if not team_name:
        team_name = _text(stored.get('team_name'))
    if not authority:
        authority = _text(stored.get('authority'))
    apple_id = _text(stored.get('apple_id'))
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
    source_paths = live.get('source_paths') or []
    if source_paths:
        _add_row(rows, '来源文件', '\n'.join(source_paths))
    _add_row(rows, 'identifier', identifier)
    _add_row(rows, 'team', team_id)
    _add_row(rows, 'team_name', team_name)
    _add_row(rows, 'authority', authority)
    _add_row(rows, 'apple_id', apple_id)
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


def _android_signing_info(certificate_analysis, package_name, md5=''):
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
    source_paths = _android_source_paths(md5, parsed['schemes'])
    if source_paths:
        _add_row(rows, '来源文件', '\n'.join(source_paths))
    _add_row(rows, 'package', package_name)
    for scheme, on in parsed['schemes']:
        _add_row(rows, f'{scheme} signature', 'True' if on else 'False')

    cert_rows = info['certificate_rows']
    for key, value in parsed['fields']:
        _add_row(cert_rows, key, value)
    info['signing_block_rows'] = _signing_block_rows(md5)
    return info


def empty_list_signing():
    """Stable empty signing summary for scan list rows."""
    return {
        'signed': False,
        'authority': '',
        'apple_id': '',
        'team_name': '',
        'team_id': '',
    }


def list_ios_signing_summary(checksum, binary_info=None):
    """Compact signed-IPA identity for Recent Scans. Does not open the IPA."""
    summary = empty_list_signing()
    binary_info = _as_dict(binary_info)
    report = _parse_ios_report_text(binary_info.get('code_signing') or '')
    stored = {}
    if checksum:
        try:
            from mobsf.MobSF.ios_signer_store import load_ios_signer_result
            stored = load_ios_signer_result(checksum) or {}
        except Exception:
            logger.debug('Stored iOS signer identity unavailable', exc_info=True)
            stored = {}
    authority = _common_name(report.get('signer') or '') or _text(
        stored.get('authority'))
    team_name = report.get('team_name') or _text(stored.get('team_name'))
    team_id = report.get('team_id') or _text(stored.get('team_id'))
    apple_id = _text(stored.get('apple_id'))
    signed = bool(
        binary_info.get('code_signing')
        or stored.get('signed')
        or authority
        or team_name
        or team_id
    )
    if not signed:
        return summary
    summary['signed'] = True
    summary['authority'] = authority
    summary['apple_id'] = apple_id
    summary['team_name'] = team_name
    summary['team_id'] = team_id
    return summary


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
        return _android_signing_info(certificate_analysis, package_name, md5)
    return empty_signing_info(platform)
