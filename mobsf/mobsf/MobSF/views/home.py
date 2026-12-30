# -*- coding: utf_8 -*-
"""MobSF File Upload and Home Routes."""
import json
import logging
import os
import platform
import re
import shutil
from pathlib import Path
from datetime import timedelta
from wsgiref.util import FileWrapper

from django.conf import settings
from django.core.cache import cache
from django.utils.timezone import now
from django.core.paginator import Paginator
from django.http import HttpResponse, HttpResponseRedirect
from django.views.decorators.http import require_http_methods
from django.utils import timezone
from django.shortcuts import (
    redirect,
    render,
)
from django.template.defaulttags import register

from mobsf.MobSF.forms import FormUtil, UploadFileForm
from mobsf.MobSF.utils import (
    MD5_REGEX,
    get_md5,
    has_ofac,
    http_url,
    is_dir_exists,
    is_file_exists,
    is_http_url,
    is_md5,
    key,
    malware_first,
    print_n_send_error_response,
    python_dict,
    replace,
    scan_state_dir,
)
from mobsf.MobSF.build_info import empty_build_info, get_build_info
from mobsf.MobSF.signing_info import (
    build_package_signing,
    empty_list_signing,
    list_ios_signing_summary,
)
from mobsf.MobSF.expo_env import empty_expo_env, get_expo_env
from mobsf.MobSF.expo_runtime import get_expo_runtime_version
from mobsf.MobSF.init import api_key
from mobsf.MobSF.min_os import (
    android_min_label,
    format_min_os_requirement,
    ios_min_label,
)
from mobsf.MobSF.security import is_safe_path, sanitize_filename, sanitize_svg
from mobsf.MobSF.storage import get_scan_cache
from mobsf.MobSF.views.helpers import FileType
from mobsf.MobSF.views.scan_progress import (
    annotate_scan_progress,
    record_completed_scan,
)
from mobsf.MobSF.views.scanning import Scanning
from mobsf.StaticAnalyzer.models import (
    EnqueuedTask,
    RecentScansDB,
    StaticAnalyzerAndroid,
    StaticAnalyzerIOS,
    StaticAnalyzerWindows,
    SuppressFindings,
)
from mobsf.StaticAnalyzer.views.common.technology import (
    detect_technologies,
)
from mobsf.DynamicAnalyzer.views.common.shared import (
    invalid_params,
    send_response,
)
from mobsf.MobSF.views.authentication import (
    login_required,
)
from mobsf.MobSF.views.authorization import (
    MAINTAINER_GROUP,
    Permissions,
    permission_required,
)

LINUX_PLATFORM = ['Darwin', 'Linux']
HTTP_BAD_REQUEST = 400
HTTP_STATUS_404 = 404
HTTP_SERVER_ERROR = 500
NO_SCORECARD_EXT = ('.so', '.dylib', '.a')
_SCAN_LIST_FIELDS = (
    'MD5', 'FILE_NAME', 'APP_NAME', 'PACKAGE_NAME', 'VERSION_NAME',
    'TIMESTAMP', 'ANALYZER', 'SCAN_TYPE',
)
logger = logging.getLogger(__name__)
register.filter('key', key)
register.filter('malware_first', malware_first)
register.filter('has_ofac', has_ofac)
register.filter('is_http_url', is_http_url)
register.filter('http_url', http_url)
register.filter('replace', replace)
register.filter('expo_runtime_version', get_expo_runtime_version)
register.filter('expo_env', get_expo_env)
register.filter('build_info', get_build_info)
register.filter('android_min_label', android_min_label)
register.filter('ios_min_label', ios_min_label)


@register.simple_tag(takes_context=True)
def technologies(context, os_name):
    """Technology fingerprints for the report header."""
    return detect_technologies(context, os_name)


@register.simple_tag(takes_context=True)
def package_signing(context, platform):
    """Signing summary for the static report Signing tab."""
    return build_package_signing(
        platform,
        md5=context.get('md5') or '',
        binary_info=context.get('binary_info'),
        certificate_analysis=context.get('certificate_analysis'),
        bundle_id=context.get('bundle_id') or '',
        package_name=context.get('package_name') or '',
        app_type=context.get('app_type') or '',
    )


@login_required
def index(request):
    """Index Route."""
    mimes = (settings.APK_MIME
             + settings.IPA_MIME
             + settings.ZIP_MIME
             + settings.APPX_MIME)
    exts = (settings.ANDROID_EXTS
            + settings.IOS_EXTS
            + settings.WINDOWS_EXTS)
    context = {
        'version': settings.MOBSF_VER,
        'mimes': mimes,
        'exts': '|'.join(exts),
        'async_scans': settings.ASYNC_ANALYSIS,
    }
    template = 'general/home.html'
    return render(request, template, context)


class Upload(object):
    """Handle File Upload based on App type."""

    def __init__(self, request):
        self.request = request
        self.form = UploadFileForm(request.POST, request.FILES)
        self.file_type = None
        self.file = None

    @staticmethod
    @login_required
    @permission_required(Permissions.SCAN)
    def as_view(request):
        upload = Upload(request)
        return upload.upload_html()

    def resp_json(self, data):
        resp = HttpResponse(json.dumps(data),
                            content_type='application/json; charset=utf-8')
        resp['Access-Control-Allow-Origin'] = '*'
        return resp

    def platform_error(self):
        """Return the platform restriction message for this file, if any."""
        if self.file_type.is_ipa() and platform.system() not in LINUX_PLATFORM:
            return 'Static Analysis of iOS IPA requires Mac or Linux'
        return None

    def upload_html(self):
        request = self.request
        response_data = {
            'description': '',
            'status': 'error',
        }
        if request.method != 'POST':
            msg = 'Method not Supported!'
            logger.error(msg)
            response_data['description'] = msg
            return self.resp_json(response_data)

        if not self.form.is_valid():
            msg = 'Invalid Form Data!'
            logger.error(msg)
            response_data['description'] = msg
            return self.resp_json(response_data)

        self.file = request.FILES['file']
        self.file_type = FileType(self.file)
        if not self.file_type.is_allow_file():
            msg = 'File format not Supported!'
            logger.error(msg)
            response_data['description'] = msg
            return self.resp_json(response_data)

        msg = self.platform_error()
        if msg:
            logger.error(msg)
            response_data['description'] = msg
            return self.resp_json(response_data)

        response_data = self.upload()
        return self.resp_json(response_data)

    def upload_api(self):
        """API File Upload."""
        api_response = {}
        request = self.request
        if not self.form.is_valid():
            api_response['error'] = FormUtil.errors_message(self.form)
            return api_response, HTTP_BAD_REQUEST
        self.file = request.FILES['file']
        self.file_type = FileType(self.file)
        if not self.file_type.is_allow_file():
            api_response['error'] = 'File format not Supported!'
            return api_response, HTTP_BAD_REQUEST
        msg = self.platform_error()
        if msg:
            logger.error(msg)
            api_response['error'] = msg
            return api_response, HTTP_BAD_REQUEST
        api_response = self.upload()
        return api_response, 200

    def upload(self):
        request = self.request
        scanning = Scanning(request)
        content_type = self.file.content_type
        file_name = sanitize_filename(self.file.name)
        logger.info('MIME Type: %s FILE: %s', content_type, file_name)
        if self.file_type.is_apk():
            return scanning.scan_apk()
        elif self.file_type.is_xapk():
            return scanning.scan_xapk()
        elif self.file_type.is_apks():
            return scanning.scan_apks()
        elif self.file_type.is_aab():
            return scanning.scan_aab()
        elif self.file_type.is_jar():
            return scanning.scan_jar()
        elif self.file_type.is_aar():
            return scanning.scan_aar()
        elif self.file_type.is_so():
            return scanning.scan_so()
        elif self.file_type.is_dex():
            return scanning.scan_dex()
        elif self.file_type.is_zip():
            return scanning.scan_zip()
        elif self.file_type.is_ipa():
            return scanning.scan_ipa()
        elif self.file_type.is_dylib():
            return scanning.scan_dylib()
        elif self.file_type.is_a():
            return scanning.scan_a()
        elif self.file_type.is_appx():
            return scanning.scan_appx(self.file_type.windows_ext())


@login_required
def api_docs(request):
    """Api Docs Route."""
    key = '*******'
    try:
        if (settings.DISABLE_AUTHENTICATION
                or request.user.is_staff
                or request.user.groups.filter(name=MAINTAINER_GROUP).exists()):
            key = api_key(settings.MOBSF_HOME)
    except Exception:
        logger.exception('[ERROR] Failed to get API key')
    context = {
        'title': 'API Docs',
        'api_key': key,
        'version': settings.MOBSF_VER,
    }
    template = 'general/apidocs.html'
    return render(request, template, context)


def about(request):
    """About Route."""
    context = {
        'title': 'About',
        'version': settings.MOBSF_VER,
    }
    template = 'general/about.html'
    return render(request, template, context)


def donate(request):
    """Donate Route."""
    context = {
        'title': 'Donate',
        'version': settings.MOBSF_VER,
    }
    template = 'general/donate.html'
    return render(request, template, context)


def error(request):
    """Error Route."""
    context = {
        'title': 'Error',
        'version': settings.MOBSF_VER,
    }
    template = 'general/error.html'
    return render(request, template, context)


def zip_format(request):
    """Zip Format Message Route."""
    context = {
        'title': 'Zipped Source Instruction',
        'version': settings.MOBSF_VER,
    }
    template = 'general/zip.html'
    return render(request, template, context)


def robots_txt(request):
    content = 'User-agent: *\nDisallow: /*/\nAllow: /*\n'
    return HttpResponse(content, content_type='text/plain')


@login_required
def dynamic_analysis(request):
    """Dynamic Analysis Landing."""
    context = {
        'title': 'Dynamic Analysis',
        'version': settings.MOBSF_VER,
    }
    template = 'general/dynamic.html'
    return render(request, template, context)


def _tracker_count(trackers):
    """Number of detected trackers, or None when unavailable."""
    try:
        count = python_dict(trackers).get('detected_trackers')
    except (ValueError, SyntaxError, AttributeError, TypeError):
        return None
    return count if isinstance(count, int) else None


def _suppression_revisions(packages):
    """Fingerprint of the suppression rules for each package."""
    rules = {}
    rows = SuppressFindings.objects.filter(
        PACKAGE_NAME__in=packages).order_by('id').values_list(
            'PACKAGE_NAME', 'SUPPRESS_TYPE', 'SUPPRESS_RULE_ID',
            'SUPPRESS_FILES')
    for package, *values in rows:
        rules.setdefault(package, []).append(values)
    return {
        package: get_md5(repr(values).encode('utf-8'))
        for package, values in rules.items()}


def _appsec_summaries(entries):
    """Scorecard summaries per MD5, cached per scan and suppression state."""
    # Imported here: db_interaction imports this module.
    from mobsf.StaticAnalyzer.views.common.appsec import (
        SUMMARY_CACHE_TTL,
        appsec_cache_key,
        appsec_summary,
    )
    summaries = {}
    pending = {}
    revisions = _suppression_revisions(
        {e['PACKAGE_NAME'] for e in entries if e['PACKAGE_NAME']})
    for entry in entries:
        name = entry['FILE_NAME'].lower()
        if (entry['ANALYZER'] == 'static_analyzer_windows'
                or name.endswith(NO_SCORECARD_EXT)):
            continue
        revision = revisions.get(entry['PACKAGE_NAME'], '')
        key = appsec_cache_key(entry['MD5'], entry['TIMESTAMP'], revision)
        cached = cache.get(key)
        if cached is not None:
            summaries[entry['MD5']] = cached or None
        else:
            pending[entry['MD5']] = key
    # iOS source zips are recorded under the Android analyzer.
    for platform_name, model in (('android', StaticAnalyzerAndroid),
                                 ('ios', StaticAnalyzerIOS)):
        if not pending:
            break
        for db_entry in model.objects.filter(MD5__in=list(pending)):
            summary = appsec_summary(db_entry, platform_name)
            cache.set(
                pending.pop(db_entry.MD5), summary or {}, SUMMARY_CACHE_TTL)
            summaries[db_entry.MD5] = summary
    return summaries


def _list_package_meta(entry):
    """Expo / build sidecars for a list row. Skip unfinished and zip reads."""
    if not entry.get('APP_NAME') and not entry.get('PACKAGE_NAME'):
        return '', empty_expo_env(), empty_build_info()
    checksum = entry['MD5']
    return (
        get_expo_runtime_version(checksum, scan_archive=False),
        get_expo_env(checksum, scan_archive=False),
        get_build_info(checksum, scan_archive=False),
    )


def _recent_scans_context(page_size=10, page_number=1):
    """Context for the Recent Scans list."""
    entries = []
    paginator = Paginator(
        RecentScansDB.objects.all().order_by('-TIMESTAMP').values(
            *_SCAN_LIST_FIELDS),
        page_size)
    page_obj = paginator.get_page(page_number)
    page_obj.page_size = page_size
    md5_list = [i['MD5'] for i in page_obj]

    android = StaticAnalyzerAndroid.objects.filter(
        MD5__in=md5_list).only(
            'PACKAGE_NAME', 'MD5', 'ICON_PATH', 'SIZE', 'TRACKERS',
            'SHA1', 'SHA256')
    ios = StaticAnalyzerIOS.objects.filter(
        MD5__in=md5_list).only(
            'MD5', 'ICON_PATH', 'SIZE', 'TRACKERS', 'SHA1', 'SHA256',
            'BINARY_INFO')
    windows = StaticAnalyzerWindows.objects.filter(
        MD5__in=md5_list).only('MD5', 'SIZE', 'TRACKERS', 'SHA1', 'SHA256')

    summaries = _appsec_summaries(page_obj)
    updir = Path(settings.UPLD_DIR)
    details = {}
    for item in android:
        details[item.MD5] = {
            'PACKAGE': item.PACKAGE_NAME,
            'ICON_PATH': item.ICON_PATH,
            'SIZE': item.SIZE,
            'TRACKER_COUNT': _tracker_count(item.TRACKERS),
            'SHA1': item.SHA1,
            'SHA256': item.SHA256,
        }
    for item in ios:
        details[item.MD5] = {
            'ICON_PATH': item.ICON_PATH,
            'SIZE': item.SIZE,
            'TRACKER_COUNT': _tracker_count(item.TRACKERS),
            'SHA1': item.SHA1,
            'SHA256': item.SHA256,
            'BINARY_INFO': item.BINARY_INFO,
        }
    for item in windows:
        details[item.MD5] = {
            'SIZE': item.SIZE,
            'TRACKER_COUNT': _tracker_count(item.TRACKERS),
            'SHA1': item.SHA1,
            'SHA256': item.SHA256,
        }

    for entry in page_obj:
        info = details.get(entry['MD5'], {})
        entry['PACKAGE'] = info.get('PACKAGE', '')
        entry['ICON_PATH'] = info.get('ICON_PATH', '')
        entry['SIZE'] = info.get('SIZE', '')
        entry['TRACKER_COUNT'] = info.get('TRACKER_COUNT')
        entry['APPSEC'] = summaries.get(entry['MD5'])
        entry['SHA1'] = info.get('SHA1', '')
        entry['SHA256'] = info.get('SHA256', '')
        runtime, expo_env, build_info = _list_package_meta(entry)
        entry['RUNTIME_VERSION'] = runtime
        entry['EXPO_ENV'] = expo_env
        entry['BUILD_INFO'] = build_info
        if str(entry.get('FILE_NAME') or '').lower().endswith('.ipa'):
            binary_info = {}
            raw_info = info.get('BINARY_INFO')
            if raw_info:
                try:
                    binary_info = python_dict(raw_info)
                except Exception:
                    binary_info = {}
            entry['SIGNING'] = list_ios_signing_summary(
                entry['MD5'], binary_info)
        else:
            entry['SIGNING'] = empty_list_signing()

        if entry['FILE_NAME'].endswith('.ipa'):
            entry['BUNDLE_HASH'] = get_md5(
                entry['PACKAGE_NAME'].encode('utf-8'))
            report_file = updir / entry['BUNDLE_HASH'] / 'mobsf_dump_file.txt'
        else:
            report_file = updir / entry['MD5'] / 'logcat.txt'
        entry['DYNAMIC_REPORT_EXISTS'] = report_file.exists()
        entries.append(entry)
    annotate_scan_progress(entries)
    return {
        'title': 'Recent Scans',
        'heading': 'Recent Scans',
        'entries': entries,
        'version': settings.MOBSF_VER,
        'page_obj': page_obj,
        'async_scans': settings.ASYNC_ANALYSIS,
        'efr01': bool(settings.EFR_01),
        'paginate_url': 'scans_paginated',
    }


@login_required
def recent_scans(request, page_size=10, page_number=1):
    """Show Recent Scans Route (full action buttons)."""
    return render(
        request,
        'general/recent.html',
        _recent_scans_context(page_size, page_number),
    )


@login_required
def search(request, api=False):
    """Search scan by checksum or text."""
    if request.method == 'POST':
        query = request.POST['query']
    else:
        query = request.GET['query']

    if not query:
        msg = 'No search query provided.'
        return print_n_send_error_response(request, msg, api)

    checksum = query if re.match(MD5_REGEX, query) else find_checksum(query)

    if checksum and re.match(MD5_REGEX, checksum):
        db_obj = RecentScansDB.objects.filter(MD5=checksum).first()
        if db_obj:
            url = f'/{db_obj.ANALYZER}/{db_obj.MD5}/'
            if api:
                return {'checksum': db_obj.MD5}
            else:
                return HttpResponseRedirect(url)

    msg = 'You can search by MD5, app name, package name, or file name.'
    return print_n_send_error_response(request, msg, api, 'Scan not found')


def find_checksum(query):
    """Get the first matching checksum from the database."""
    search_fields = ['FILE_NAME', 'PACKAGE_NAME', 'APP_NAME']

    for field in search_fields:
        result = RecentScansDB.objects.filter(
            **{f'{field}__icontains': query}).first()
        if result:
            return result.MD5

    return None

# AJAX


@login_required
@require_http_methods(['POST'])
def scan_status(request, api=False):
    """Get Current Status of a scan in progress."""
    try:
        scan_hash = request.POST['hash']
        if not is_md5(scan_hash):
            return invalid_params(api)
        robj = RecentScansDB.objects.filter(MD5=scan_hash)
        if not robj.exists():
            data = {'status': 'failed', 'error': 'scan hash not found'}
            return send_response(data, api)
        data = {'status': 'ok', 'logs': python_dict(robj[0].SCAN_LOGS)}
    except Exception as exp:
        logger.exception('Fetching Scan Status')
        data = {'status': 'failed', 'message': str(exp)}
    return send_response(data, api)


def file_download(dwd_file, filename, content_type):
    """HTTP file download response."""
    def create_response(content, is_binary=True):
        """Helper function to create HTTP response."""
        if is_binary:
            wrapper = FileWrapper(content)
            response = HttpResponse(wrapper, content_type=content_type)
            response['Content-Length'] = dwd_file.stat().st_size
        else:
            response = HttpResponse(content, content_type=content_type)
        if filename:
            # Remove CRLF from filename to prevent header injection
            safe_filename = filename.replace('\r', '').replace('\n', '')
            val = f'attachment; filename="{safe_filename}"'
            response['Content-Disposition'] = val
        return response

    # Handle SVG files with XML allowlist sanitization to prevent XSS attacks
    if dwd_file.suffix == '.svg':
        with open(dwd_file, 'r', encoding='utf-8') as file:
            svg_content = file.read()
            cleaned_svg = sanitize_svg(svg_content)
            response = create_response(cleaned_svg, is_binary=False)
            response['Content-Security-Policy'] = (
                "default-src 'none'; style-src 'unsafe-inline'")
            return response

    # Handle all other binary file types
    with open(dwd_file, 'rb') as file:
        return create_response(file)


def _resolve_binary_path(checksum):
    """Locate uploaded binary for checksum.

    Returns (path, file_name, mime) or an error HttpResponse.
    """
    allowed_exts = settings.ALLOWED_EXTENSIONS
    if not is_md5(checksum):
        return HttpResponse(
            'Invalid MD5 Hash',
            status=HTTP_STATUS_404)
    robj = RecentScansDB.objects.filter(MD5=checksum).first()
    if not robj:
        return HttpResponse(
            'Scan hash not found',
            status=HTTP_STATUS_404)
    file_ext = f'.{robj.SCAN_TYPE}'
    if file_ext not in allowed_exts.keys():
        return HttpResponse(
            'Invalid Scan Type',
            status=HTTP_STATUS_404)
    filename = f'{checksum}{file_ext}'
    cache_store = get_scan_cache()
    cache_store.ensure_workspace(checksum, package_filename=filename)
    dwd_file = cache_store.find_package_path(checksum)
    if not dwd_file:
        dwd_file = Path(settings.UPLD_DIR) / checksum / filename
    if not dwd_file.exists():
        return HttpResponse(
            'File not found',
            status=HTTP_STATUS_404)
    return (
        dwd_file,
        sanitize_filename(robj.FILE_NAME),
        allowed_exts[file_ext],
    )


def _icon_data_url(icon_path):
    """Embed download-dir icon as data URL for public pages (no auth)."""
    if not icon_path:
        return ''
    # basename only — ICON_PATH is stored as "<md5>-icon.webp"
    name = Path(str(icon_path)).name
    checksum = name.split('-', 1)[0]
    if is_md5(checksum):
        get_scan_cache().ensure_artifact(checksum, name)
    icon_file = Path(settings.DWD_DIR) / name
    if not icon_file.is_file():
        return ''
    suffix = icon_file.suffix.lower()
    mime = {
        '.webp': 'image/webp',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.gif': 'image/gif',
    }.get(suffix, 'application/octet-stream')
    try:
        import base64
        encoded = base64.b64encode(icon_file.read_bytes()).decode('ascii')
        return f'data:{mime};base64,{encoded}'
    except Exception:
        logger.exception('Failed to read icon for public install page')
        return ''


def _package_summary(checksum):
    """Build package summary for public install landing page."""
    if not is_md5(checksum):
        return None
    robj = RecentScansDB.objects.filter(MD5=checksum).first()
    if not robj:
        return None
    scan_type = (robj.SCAN_TYPE or '').lower()
    android_types = {'apk', 'xapk', 'apks', 'aab', 'jar', 'aar', 'so', 'dex'}
    ios_types = {'ipa', 'dylib', 'a'}
    if scan_type in android_types:
        platform = 'android'
    elif scan_type in ios_types:
        platform = 'ios'
    else:
        platform = 'unknown'

    size = ''
    app_type = scan_type
    icon_path = ''
    sha1 = ''
    sha256 = ''
    min_sdk = ''
    min_os_version = ''
    if platform == 'android':
        entry = StaticAnalyzerAndroid.objects.filter(MD5=checksum).first()
        if entry:
            size = entry.SIZE or ''
            app_type = entry.APP_TYPE or scan_type
            icon_path = entry.ICON_PATH or ''
            sha1 = entry.SHA1 or ''
            sha256 = entry.SHA256 or ''
            min_sdk = entry.MIN_SDK or ''
    elif platform == 'ios':
        entry = StaticAnalyzerIOS.objects.filter(MD5=checksum).first()
        if entry:
            size = entry.SIZE or ''
            app_type = entry.APP_TYPE or scan_type
            icon_path = entry.ICON_PATH or ''
            sha1 = entry.SHA1 or ''
            sha256 = entry.SHA256 or ''
            min_os_version = entry.MIN_OS_VERSION or ''

    public_domain = getattr(settings, 'PUBLIC_DOMAIN', '') or ''
    download_url = (
        f'{public_domain}/install/{checksum}/download/'
        if public_domain else f'/install/{checksum}/download/'
    )
    min_os_requirement = format_min_os_requirement(
        platform=platform,
        min_sdk=min_sdk,
        min_os_version=min_os_version,
    )
    return {
        'md5': checksum,
        'file_name': robj.FILE_NAME,
        'app_name': robj.APP_NAME,
        'package_name': robj.PACKAGE_NAME,
        'version_name': robj.VERSION_NAME,
        'scan_type': scan_type,
        'app_type': app_type,
        'platform': platform,
        'size': size,
        'icon_path': icon_path,
        'icon_data_url': _icon_data_url(icon_path),
        'sha1': sha1,
        'sha256': sha256,
        'min_sdk': min_sdk,
        'min_os_version': min_os_version,
        'min_os_requirement': min_os_requirement,
        'runtime_version': get_expo_runtime_version(checksum),
        'expo_env': get_expo_env(checksum),
        'build_info': get_build_info(checksum),
        'timestamp': robj.TIMESTAMP,
        'public_domain': public_domain,
        'download_url': download_url,
    }


@login_required
@require_http_methods(['GET'])
def download_binary(request, checksum, api=False):
    """Download binary from uploads directory."""
    try:
        resolved = _resolve_binary_path(checksum)
        if isinstance(resolved, HttpResponse):
            return resolved
        dwd_file, file_name, mime = resolved
        return file_download(dwd_file, file_name, mime)
    except Exception:
        logger.exception('Download Binary Failed')
        return HttpResponse(
            'Failed to download file due to an error',
            status=HTTP_SERVER_ERROR)


@require_http_methods(['GET'])
def public_install(request, checksum):
    """Public responsive install landing page (no login)."""
    summary = _package_summary(checksum)
    if not summary:
        return HttpResponse(
            'Package not found',
            status=HTTP_STATUS_404)
    return render(
        request,
        'general/public_install.html',
        summary)


@require_http_methods(['GET'])
def public_download(request, checksum):
    """Public package download for phone QR (no login)."""
    try:
        resolved = _resolve_binary_path(checksum)
        if isinstance(resolved, HttpResponse):
            return resolved
        dwd_file, file_name, mime = resolved
        return file_download(dwd_file, file_name, mime)
    except Exception:
        logger.exception('Public Download Failed')
        return HttpResponse(
            'Failed to download file due to an error',
            status=HTTP_SERVER_ERROR)


@login_required
@require_http_methods(['GET'])
def download(request):
    """Download from mobsf downloads directory."""
    root = settings.DWD_DIR
    filename = request.path.replace('/download/', '', 1)
    dwd_file = Path(root) / filename

    # Security Checks
    if not is_safe_path(root, dwd_file, filename):
        msg = 'Path Traversal Attack Detected'
        return print_n_send_error_response(request, msg)

    # Hydrate from object storage when local cache misses
    base = Path(filename).name
    checksum = base.split('-', 1)[0]
    if is_md5(checksum) and base.startswith(f'{checksum}-'):
        hydrated = get_scan_cache().ensure_artifact(checksum, base)
        if hydrated:
            dwd_file = hydrated

    # File and Extension Check
    ext = dwd_file.suffix
    allowed_exts = settings.ALLOWED_EXTENSIONS
    if ext in allowed_exts and dwd_file.is_file():
        return file_download(
            dwd_file,
            None,
            allowed_exts[ext])

    # Special Case for Certain Image Files
    if filename.endswith((
            'screen/screen.png', '-icon.png', '-icon.svg', '-icon.webp')):
        return HttpResponse('')

    return HttpResponse(status=HTTP_STATUS_404)


@login_required
def generate_download(request):
    """Generate downloads for smali/java zip."""
    try:
        logger.info('Generating Downloads')
        md5 = request.GET['hash']
        file_type = request.GET['file_type']
        if (not is_md5(md5)
                or file_type not in ('smali', 'java')):
            msg = 'Invalid download type or hash'
            logger.exception(msg)
            return print_n_send_error_response(request, msg)
        app_dir = get_scan_cache().ensure_workspace(md5)
        dwd_dir = Path(settings.DWD_DIR)
        file_name = ''
        if file_type == 'java':
            # For Java zipped source code
            directory = app_dir / 'java_source'
            dwd_file = dwd_dir / f'{md5}-java'
            shutil.make_archive(
                dwd_file.as_posix(), 'zip', directory.as_posix())
            file_name = f'{md5}-java.zip'
        elif file_type == 'smali':
            # For Smali zipped source code
            directory = app_dir / 'smali_source'
            dwd_file = dwd_dir / f'{md5}-smali'
            shutil.make_archive(
                dwd_file.as_posix(), 'zip', directory.as_posix())
            file_name = f'{md5}-smali.zip'
        get_scan_cache().persist_artifact_file(
            md5, dwd_dir / file_name)
        return redirect(f'/download/{file_name}')
    except Exception:
        msg = 'Generating Downloads'
        logger.exception(msg)
        return print_n_send_error_response(request, msg)


@login_required
@permission_required(Permissions.DELETE)
@require_http_methods(['POST'])
def delete_scan(request, api=False):
    """Delete Scan from DB and remove the scan related files."""
    try:
        if api:
            md5_hash = request.POST['hash']
        else:
            md5_hash = request.POST['md5']

        if not re.match(MD5_REGEX, md5_hash):
            return send_response({'deleted': 'Invalid scan hash'}, api)

        # Delete DB Entries
        scan = RecentScansDB.objects.filter(MD5=md5_hash)
        if not scan.exists():
            return send_response({'deleted': 'Scan not found in Database'}, api)
        if settings.ASYNC_ANALYSIS:
            # Handle Async Tasks
            et = EnqueuedTask.objects.filter(checksum=md5_hash).first()
            if et:
                max_time_passed = now() - et.created_at > timedelta(
                    minutes=settings.ASYNC_ANALYSIS_TIMEOUT)
                if not (et.completed_at or max_time_passed):
                    # Queue is in progress, cannot delete the task
                    return send_response(
                        {'deleted': 'A scan can only be deleted after it is completed'},
                        api)
        # Delete all related DB entries
        EnqueuedTask.objects.filter(checksum=md5_hash).all().delete()
        RecentScansDB.objects.filter(MD5=md5_hash).delete()
        StaticAnalyzerAndroid.objects.filter(MD5=md5_hash).delete()
        StaticAnalyzerIOS.objects.filter(MD5=md5_hash).delete()
        StaticAnalyzerWindows.objects.filter(MD5=md5_hash).delete()
        # Delete Upload Dir Contents
        app_upload_dir = os.path.join(settings.UPLD_DIR, md5_hash)
        if is_dir_exists(app_upload_dir):
            shutil.rmtree(app_upload_dir)
        # Delete host-side scan state
        state_dir = scan_state_dir(md5_hash)
        if state_dir.is_dir() and not state_dir.is_symlink():
            shutil.rmtree(state_dir)
        # Delete Download Dir Contents
        dw_dir = settings.DWD_DIR
        for item in os.listdir(dw_dir):
            item_path = os.path.join(dw_dir, item)
            valid_item = item.startswith(md5_hash + '-')
            # Delete all related files
            if is_file_exists(item_path) and valid_item:
                os.remove(item_path)
            # Delete related directories
            if is_dir_exists(item_path) and valid_item:
                shutil.rmtree(item_path, ignore_errors=True)
        get_scan_cache().purge_scan(md5_hash)
        from mobsf.MobSF.ios_signer_store import delete_ios_signer_result
        delete_ios_signer_result(md5_hash)
        return send_response({'deleted': 'yes'}, api)
    except Exception as exp:
        msg = str(exp)
        exp_doc = exp.__doc__
        return print_n_send_error_response(request, msg, api, exp_doc)


class RecentScans(object):

    def __init__(self, request):
        self.request = request

    def recent_scans(self):
        page = self.request.GET.get('page', 1)
        page_size = self.request.GET.get('page_size', 10)
        result = RecentScansDB.objects.all().values().order_by('-TIMESTAMP')
        try:
            paginator = Paginator(result, page_size)
            content = paginator.page(page)
            data = {
                'content': list(content),
                'count': paginator.count,
                'num_pages': paginator.num_pages,
            }
        except Exception as exp:
            data = {'error': str(exp)}
        return data


def update_scan_timestamp(scan_hash):
    """Stamp scan completion and keep the duration for later estimates."""
    finished = timezone.now()
    started = RecentScansDB.objects.filter(
        MD5=scan_hash).values_list('TIMESTAMP', flat=True).first()
    RecentScansDB.objects.filter(MD5=scan_hash).update(TIMESTAMP=finished)
    if started:
        record_completed_scan(scan_hash, started, finished)
