"""Rebuild scan DB rows from object-storage report backups."""
import json
import logging
import tempfile
from pathlib import Path

from django.utils import timezone

from mobsf.MobSF.storage.local import LocalStorageBackend
from mobsf.MobSF.storage.scan_cache import get_scan_cache
from mobsf.MobSF.utils import is_md5
from mobsf.StaticAnalyzer.models import (
    RecentScansDB,
    StaticAnalyzerAndroid,
    StaticAnalyzerIOS,
    StaticAnalyzerWindows,
)

logger = logging.getLogger(__name__)


def _unwrap_findings(value):
    """Prefer raw findings when context stored a processed suppression wrapper."""
    if isinstance(value, dict) and 'findings' in value:
        return value.get('findings') or {}
    return value if value is not None else {}


def _unwrap_manifest(value):
    if isinstance(value, dict) and 'manifest_findings' in value:
        return value.get('manifest_findings') or []
    return value if value is not None else []


def _unwrap_js(value):
    if not isinstance(value, dict):
        return {}
    # Already DB-shaped or processed; keep frameworks/hermes/findings.
    if 'findings' in value or 'frameworks' in value or 'hermes' in value:
        findings = value.get('findings')
        if isinstance(findings, dict) and 'findings' in findings:
            findings = findings.get('findings') or {}
        return {
            'frameworks': value.get('frameworks', []),
            'hermes': value.get('hermes', {}),
            'findings': findings if isinstance(findings, dict) else {},
        }
    return value


def _g(report, key, default=''):
    val = report.get(key, default)
    return default if val is None else val


def _android_values(report):
    return {
        'FILE_NAME': _g(report, 'file_name'),
        'APP_NAME': _g(report, 'app_name'),
        'APP_TYPE': _g(report, 'app_type'),
        'SIZE': _g(report, 'size'),
        'MD5': _g(report, 'md5'),
        'SHA1': _g(report, 'sha1'),
        'SHA256': _g(report, 'sha256'),
        'PACKAGE_NAME': _g(report, 'package_name'),
        'MAIN_ACTIVITY': _g(report, 'main_activity'),
        'EXPORTED_ACTIVITIES': _g(report, 'exported_activities'),
        'BROWSABLE_ACTIVITIES': _g(report, 'browsable_activities', {}),
        'ACTIVITIES': _g(report, 'activities', []),
        'RECEIVERS': _g(report, 'receivers', []),
        'PROVIDERS': _g(report, 'providers', []),
        'SERVICES': _g(report, 'services', []),
        'LIBRARIES': _g(report, 'libraries', []),
        'TARGET_SDK': _g(report, 'target_sdk'),
        'MAX_SDK': _g(report, 'max_sdk'),
        'MIN_SDK': _g(report, 'min_sdk'),
        'VERSION_NAME': _g(report, 'version_name'),
        'VERSION_CODE': _g(report, 'version_code'),
        'ICON_PATH': _g(report, 'icon_path'),
        'PERMISSIONS': _g(report, 'permissions', {}),
        'MALWARE_PERMISSIONS': _g(report, 'malware_permissions', {}),
        'CERTIFICATE_ANALYSIS': _g(report, 'certificate_analysis', {}),
        'MANIFEST_ANALYSIS': _unwrap_manifest(report.get('manifest_analysis')),
        'BINARY_ANALYSIS': _g(report, 'binary_analysis', []),
        'FILE_ANALYSIS': _g(report, 'file_analysis', []),
        'ANDROID_API': _g(report, 'android_api', {}),
        'CODE_ANALYSIS': _unwrap_findings(report.get('code_analysis')),
        'NIAP_ANALYSIS': _g(report, 'niap_analysis', {}),
        'PERMISSION_MAPPING': _g(report, 'permission_mapping', {}),
        'URLS': _g(report, 'urls', []),
        'DOMAINS': _g(report, 'domains', {}),
        'EMAILS': _g(report, 'emails', []),
        'STRINGS': _g(report, 'strings', {}),
        'FIREBASE_URLS': _g(report, 'firebase_urls', []),
        'FILES': _g(report, 'files', []),
        'EXPORTED_COUNT': _g(report, 'exported_count', {}),
        'APKID': _g(report, 'apkid', {}),
        'QUARK': _g(report, 'behaviour', {}),
        'TRACKERS': _g(report, 'trackers', {}),
        'PLAYSTORE_DETAILS': _g(report, 'playstore_details', {}),
        'NETWORK_SECURITY': _g(report, 'network_security', {}),
        'SECRETS': _g(report, 'secrets', []),
        'SBOM': _g(report, 'sbom', {}),
        'JS_ANALYSIS': _unwrap_js(report.get('js_analysis')),
    }


def _ios_values(report):
    return {
        'FILE_NAME': _g(report, 'file_name'),
        'APP_NAME': _g(report, 'app_name'),
        'APP_TYPE': _g(report, 'app_type'),
        'SIZE': _g(report, 'size'),
        'MD5': _g(report, 'md5'),
        'SHA1': _g(report, 'sha1'),
        'SHA256': _g(report, 'sha256'),
        'BUILD': _g(report, 'build'),
        'APP_VERSION': _g(report, 'app_version'),
        'SDK_NAME': _g(report, 'sdk_name'),
        'PLATFORM': _g(report, 'platform'),
        'MIN_OS_VERSION': _g(report, 'min_os_version'),
        'BUNDLE_ID': _g(report, 'bundle_id'),
        'BUNDLE_URL_TYPES': _g(report, 'bundle_url_types', []),
        'BUNDLE_SUPPORTED_PLATFORMS': _g(
            report, 'bundle_supported_platforms', []),
        'ICON_PATH': _g(report, 'icon_path'),
        'INFO_PLIST': _g(report, 'info_plist'),
        'BINARY_INFO': _g(report, 'binary_info', {}),
        'PERMISSIONS': _g(report, 'permissions', {}),
        'ATS_ANALYSIS': _g(report, 'ats_analysis', {}),
        'BINARY_ANALYSIS': _unwrap_findings(report.get('binary_analysis')),
        'MACHO_ANALYSIS': _g(report, 'macho_analysis', {}),
        'DYLIB_ANALYSIS': _g(report, 'dylib_analysis', []),
        'FRAMEWORK_ANALYSIS': _g(report, 'framework_analysis', []),
        'IOS_API': _g(report, 'ios_api', {}),
        'CODE_ANALYSIS': _unwrap_findings(report.get('code_analysis')),
        'FILE_ANALYSIS': _g(report, 'file_analysis', []),
        'LIBRARIES': _g(report, 'libraries', []),
        'FILES': _g(report, 'files', []),
        'URLS': _g(report, 'urls', []),
        'DOMAINS': _g(report, 'domains', {}),
        'EMAILS': _g(report, 'emails', []),
        'STRINGS': _g(report, 'strings', []),
        'FIREBASE_URLS': _g(report, 'firebase_urls', []),
        'APPSTORE_DETAILS': _g(report, 'appstore_details', {}),
        'SECRETS': _g(report, 'secrets', []),
        'TRACKERS': _g(report, 'trackers', {}),
        'SBOM': _g(report, 'sbom', {}),
        'JS_ANALYSIS': _unwrap_js(report.get('js_analysis')),
    }


def _windows_values(report):
    return {
        'FILE_NAME': _g(report, 'file_name'),
        'APP_NAME': _g(report, 'app_name'),
        'PUBLISHER_NAME': _g(report, 'publisher_name'),
        'PACKAGE_NAME': _g(report, 'package_name'),
        'PUBLISHER': _g(report, 'publisher'),
        'PACKAGE_TYPE': _g(report, 'package_type'),
        'SIZE': _g(report, 'size'),
        'MD5': _g(report, 'md5'),
        'SHA1': _g(report, 'sha1'),
        'SHA256': _g(report, 'sha256'),
        'APP_VERSION': _g(report, 'app_version'),
        'ARCHITECTURE': _g(report, 'architecture'),
        'MIN_OS_VERSION': _g(report, 'min_os_version'),
        'COMPILER_VERSION': _g(report, 'compiler_version'),
        'VISUAL_STUDIO_VERSION': _g(report, 'visual_studio_version'),
        'VISUAL_STUDIO_EDITION': _g(report, 'visual_studio_edition'),
        'TARGET_OS': _g(report, 'target_os'),
        'APPX_DLL_VERSION': _g(report, 'appx_dll_version'),
        'PROJ_GUID': _g(report, 'proj_guid'),
        'OPTI_TOOL': _g(report, 'opti_tool'),
        'TARGET_RUN': _g(report, 'target_run'),
        'FILES': _g(report, 'files', []),
        'STRINGS': _g(report, 'strings', []),
        'PE_ANALYSIS': _g(report, 'pe_analysis', []),
        'MANIFEST_ANALYSIS': _g(report, 'manifest_analysis', []),
        'CAPABILITIES': _g(report, 'capabilities', []),
        'PACKAGE_SIGNATURE': _g(report, 'package_signature', {}),
        'URLS': _g(report, 'urls', []),
        'EMAILS': _g(report, 'emails', []),
        'DOMAINS': _g(report, 'domains', {}),
        'SECRETS': _g(report, 'secrets', []),
        'TRACKERS': _g(report, 'trackers', {}),
        'BINARY_ANALYSIS': _g(report, 'binary_analysis', []),
        'BINARY_WARNINGS': _g(report, 'binary_warnings', []),
    }


def _detect_platform(payload, report):
    platform = (payload.get('platform') or '').strip().lower()
    if platform in ('android', 'ios', 'windows'):
        return platform
    if report.get('bundle_id') or report.get('info_plist') is not None:
        return 'ios'
    if report.get('publisher_name') or report.get('package_type') in (
            'appx', 'msix'):
        return 'windows'
    return 'android'


def _scan_type(report, platform):
    app_type = str(report.get('app_type') or '').strip().lower()
    if app_type:
        return app_type[:10]
    name = str(report.get('file_name') or '')
    if '.' in name:
        return name.rsplit('.', 1)[-1].lower()[:10]
    return {
        'android': 'apk',
        'ios': 'ipa',
        'windows': 'appx',
    }.get(platform, 'apk')


def _upsert_recent(report, platform):
    checksum = report.get('md5')
    package = report.get('package_name') or report.get('bundle_id') or ''
    version = (
        report.get('version_name')
        or report.get('app_version')
        or ''
    )
    RecentScansDB.objects.update_or_create(
        MD5=checksum,
        defaults={
            'ANALYZER': 'static_analyzer',
            'SCAN_TYPE': _scan_type(report, platform),
            'FILE_NAME': _g(report, 'file_name'),
            'APP_NAME': _g(report, 'app_name'),
            'PACKAGE_NAME': package,
            'VERSION_NAME': str(version)[:50],
            'TIMESTAMP': timezone.now(),
            'SCAN_LOGS': report.get('logs') or [],
        },
    )


def restore_report_payload(payload):
    """Restore one backup payload into analyzer + RecentScans tables.

    Returns (checksum, platform) on success.
    """
    report = payload.get('report') or {}
    checksum = payload.get('md5') or report.get('md5')
    if not checksum or not is_md5(checksum):
        raise ValueError('Report backup missing valid md5')
    report = dict(report)
    report['md5'] = checksum
    platform = _detect_platform(payload, report)
    if platform == 'android':
        values = _android_values(report)
        StaticAnalyzerAndroid.objects.update_or_create(
            MD5=checksum, defaults=values)
    elif platform == 'ios':
        values = _ios_values(report)
        StaticAnalyzerIOS.objects.update_or_create(
            MD5=checksum, defaults=values)
    else:
        values = _windows_values(report)
        StaticAnalyzerWindows.objects.update_or_create(
            MD5=checksum, defaults=values)
    _upsert_recent(report, platform)
    return checksum, platform


def _load_report_json(cache, key):
    with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        if not cache.backend.get_file(key, tmp_path):
            return None
        with tmp_path.open('r', encoding='utf-8') as handle:
            return json.load(handle)
    finally:
        tmp_path.unlink(missing_ok=True)


def restore_all_reports_from_storage():
    """Import every reports/*/report.json into the local DB.

    Returns dict with restored/skipped/failed counts.
    """
    cache = get_scan_cache()
    result = {'restored': 0, 'skipped': 0, 'failed': 0, 'items': []}
    if isinstance(cache.backend, LocalStorageBackend):
        logger.info('Storage backend is local; nothing to restore')
        return result
    keys = [
        key for key in cache.backend.list_keys('reports/')
        if key.endswith('/report.json')
    ]
    logger.info('Found %s report backup(s) in object storage', len(keys))
    for key in keys:
        try:
            payload = _load_report_json(cache, key)
            if not payload:
                result['failed'] += 1
                continue
            checksum, platform = restore_report_payload(payload)
            result['restored'] += 1
            result['items'].append(
                {'md5': checksum, 'platform': platform, 'key': key})
            logger.info(
                'Restored %s report %s from %s', platform, checksum, key)
        except Exception:
            result['failed'] += 1
            logger.exception('Failed restoring report from %s', key)
    return result


def restore_from_storage_if_db_empty():
    """When RecentScansDB is empty, rebuild rows from object-storage reports."""
    if RecentScansDB.objects.exists():
        logger.info(
            'RecentScansDB already has data; skip object-storage restore')
        return {
            'restored': 0,
            'skipped': 1,
            'failed': 0,
            'items': [],
            'reason': 'db_not_empty',
        }
    cache = get_scan_cache()
    if isinstance(cache.backend, LocalStorageBackend):
        return {
            'restored': 0,
            'skipped': 1,
            'failed': 0,
            'items': [],
            'reason': 'local_backend',
        }
    logger.warning(
        'RecentScansDB is empty; restoring scan reports from object storage')
    return restore_all_reports_from_storage()
