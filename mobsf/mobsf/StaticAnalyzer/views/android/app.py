# -*- coding: utf_8 -*-
"""Module for apk analysis."""
import logging
import os
import re
from pathlib import Path

from mobsf.MobSF.security import (
    is_pipe_or_link,
    is_safe_path,
)
from mobsf.MobSF.utils import (
    append_scan_status,
)
from mobsf.StaticAnalyzer.tools.androguard4 import (
    apk,
)
from mobsf.StaticAnalyzer.tools.androguard4.axml import (
    ARSCParser,
)
from mobsf.StaticAnalyzer.views.android import (
    aapt,
)
from mobsf.StaticAnalyzer.views.android.xapk import (
    is_android_apk_zip,
)

logger = logging.getLogger(__name__)

APPLICATION_LABEL_RE = re.compile(
    r'<application\b[^>]*?\bandroid:label\s*=\s*"([^"]*)"',
    re.IGNORECASE | re.DOTALL,
)
STRING_RESOURCE_RE = re.compile(
    r'(?:^@[^/]*string/|/string/)([\w.]+)$',
)
ZH_LOCALE_RANK = {
    'zh-rcn': 0,
    'zh-cn': 1,
    'zhcn': 2,
    'zh-hans': 3,
    'zh': 4,
    'zh-tw': 5,
    'zh-rtw': 6,
    'zh-hk': 7,
    'zh-rhk': 8,
}


def _apk_path_for_parse(app_dict):
    """Prefer a real APK (base.apk) over an .apks container."""
    app_path = app_dict.get('app_path')
    if app_path and is_android_apk_zip(app_path):
        return app_path
    app_dir = Path(app_dict.get('app_dir') or '')
    for name in ('base.apk', 'base-master.apk'):
        candidate = app_dir / name
        if is_android_apk_zip(candidate):
            return candidate.as_posix()
    return app_path


def aapt_parse(app_dict):
    """Extract features from APK using aapt/aapt2."""
    checksum = app_dict['md5']
    app_dict['apk_features'] = {}
    app_dict['apk_strings'] = []
    try:
        msg = 'Extracting APK features using aapt/aapt2'
        logger.info(msg)
        append_scan_status(checksum, msg)
        aapt_obj = aapt.AndroidAAPT(_apk_path_for_parse(app_dict))
        app_dict['apk_features'] = aapt_obj.get_apk_features()
        if not app_dict.get('files'):
            app_dict['files'] = aapt_obj.get_apk_files()
        app_dict['apk_strings'] = aapt_obj.get_apk_strings()
    except FileNotFoundError:
        msg = 'aapt and aapt2 not found, skipping APK feature extraction'
        logger.warning(msg)
        append_scan_status(checksum, msg)
    except Exception as exp:
        msg = 'Failed to extract APK features using aapt/aapt2'
        logger.warning(msg)
        append_scan_status(checksum, msg, repr(exp))


def androguard_parse(app_dict):
    """Extract features from APK using androguard."""
    checksum = app_dict['md5']
    app_dict['androguard_apk'] = None
    app_dict['androguard_manifest_xml'] = None
    app_dict['androguard_apk_resources'] = None
    app_dict['androguard_apk_name'] = None
    app_dict['androguard_apk_icon'] = None
    try:
        msg = 'Parsing APK with androguard'
        logger.info(msg)
        append_scan_status(checksum, msg)
        a = apk.APK(_apk_path_for_parse(app_dict))
        if not a:
            msg = 'Failed to parse APK with androguard'
            logger.warning(msg)
            append_scan_status(checksum, msg)
            return
        app_dict['androguard_apk'] = a
        try:
            app_dict['androguard_apk_name'] = a.get_app_name()
        except Exception as exp:
            msg = 'Failed to get app name with androguard'
            logger.warning(msg)
            append_scan_status(checksum, msg, repr(exp))
        try:
            app_dict['androguard_apk_icon'] = a.get_app_icon(max_dpi=0xFFFE - 1)
        except Exception as exp:
            msg = 'Failed to get app icon with androguard'
            logger.warning(msg)
            append_scan_status(checksum, msg, repr(exp))
        try:
            xml = a.get_android_manifest_axml().get_xml()
            app_dict['androguard_manifest_xml'] = xml
        except Exception as exp:
            msg = 'Failed to parse AndroidManifest.xml with androguard'
            logger.warning(msg)
            append_scan_status(checksum, msg, repr(exp))
        try:
            app_dict['androguard_apk_resources'] = a.get_android_resources()
        except Exception as exp:
            msg = 'Failed to parse resources with androguard'
            logger.warning(msg)
            append_scan_status(checksum, msg, repr(exp))
    except Exception as exp:
        msg = 'Failed to parse APK with androguard'
        logger.error(msg)
        append_scan_status(checksum, msg, repr(exp))


def get_apk_name(app_dic):
    """Get launcher app name, preferring zh resources when present."""
    app_dir = Path(app_dic['app_dir'])
    parsed = (
        (app_dic.get('androguard_apk_name') or '')
        or (app_dic.get('apk_features') or {}).get('application_label')
        or ''
    )
    if not isinstance(parsed, str):
        parsed = ''
    parsed = parsed.strip()

    label_ref = application_label_ref(app_dir)
    if label_ref and not label_ref.startswith('@'):
        literal = label_ref.strip()
    else:
        literal = ''
    res_name = string_resource_name(label_ref)
    localized = lookup_localized_string(app_dic, res_name) if res_name else ''
    if localized:
        app_dic['real_name'] = localized
        return
    if parsed:
        app_dic['real_name'] = parsed
        return
    if literal:
        app_dic['real_name'] = literal
        return
    if res_name:
        default = lookup_values_string(app_dir, res_name)
        if default:
            app_dic['real_name'] = default
            return
    fallback = (
        lookup_values_string(app_dir, 'app_name')
        or get_source_app_name(app_dir)
    )
    if fallback:
        app_dic['real_name'] = fallback
        return
    logger.warning('Cannot find app name')
    app_dic['real_name'] = ''


def application_label_ref(app_dir):
    """Return android:label from the application element, if present."""
    app_dir = Path(app_dir)
    candidates = [
        app_dir / 'apktool_out' / 'AndroidManifest.xml',
        app_dir / 'AndroidManifest.xml',
        app_dir / 'app' / 'src' / 'main' / 'AndroidManifest.xml',
    ]
    for manifest in candidates:
        if not _safe_regular_file(app_dir, manifest):
            continue
        try:
            text = manifest.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        match = APPLICATION_LABEL_RE.search(text)
        if match:
            return match.group(1).strip()
    return ''


def string_resource_name(label_ref):
    """Extract a string resource name from @string/foo or @pkg:string/foo."""
    if not label_ref or not label_ref.startswith('@'):
        return ''
    match = STRING_RESOURCE_RE.search(label_ref)
    return match.group(1) if match else ''


def lookup_localized_string(app_dic, res_name):
    """Look up a string in zh language splits, then values-zh* folders."""
    if not res_name:
        return ''
    app_dir = Path(app_dic['app_dir'])
    from_split = string_from_zh_splits(app_dic, res_name)
    if from_split:
        return from_split
    return lookup_values_string(app_dir, res_name, zh_only=True)


def string_from_zh_splits(app_dic, res_name):
    """Resolve a string from zh config splits (APK or extracted ARSC)."""
    app_dir = Path(app_dic['app_dir'])
    for split_apk in _zh_split_apks(app_dir):
        try:
            parsed = apk.APK(split_apk.as_posix())
            resources = parsed.get_android_resources()
        except Exception:
            logger.debug('Failed to parse language split %s', split_apk.name)
            continue
        value = string_from_arsc(resources, res_name)
        if value:
            return value
    for arsc_path in _zh_split_arsc_files(app_dir):
        try:
            resources = ARSCParser(arsc_path.read_bytes())
        except Exception:
            logger.debug('Failed to parse %s', arsc_path)
            continue
        value = string_from_arsc(resources, res_name)
        if value:
            return value
    return ''


def string_from_arsc(resources, res_name):
    """Return a zh-preferred string from an ARSCParser, else default."""
    if not resources or not res_name:
        return ''
    try:
        packages = resources.get_packages_names()
    except Exception:
        return ''
    for package in packages:
        try:
            locales = list(resources.get_locales(package) or [])
        except Exception:
            locales = []
        for locale in _ranked_locales(locales):
            value = _arsc_string(resources, package, res_name, locale)
            if value:
                return value
        value = _arsc_string(resources, package, res_name, '\x00\x00')
        if value:
            return value
        value = _arsc_string(resources, package, res_name, None)
        if value:
            return value
    return ''


def _arsc_string(resources, package, res_name, locale):
    try:
        if locale is None:
            raw = resources.get_string(package, res_name)
        else:
            raw = resources.get_string(package, res_name, locale)
    except Exception:
        return ''
    if not raw:
        return ''
    if isinstance(raw, (list, tuple)) and len(raw) > 1:
        return str(raw[1]).strip()
    if isinstance(raw, str):
        return raw.strip()
    return ''


def _ranked_locales(locales):
    """Yield zh locales first (zh-rCN, zh-CN, zh, ...)."""
    ranked = []
    for locale in locales:
        if not locale or locale == '\x00\x00':
            continue
        key = str(locale).replace('_', '-').replace('\x00', '-').lower()
        if 'zh' not in key:
            continue
        rank = 50
        for prefix, pref in ZH_LOCALE_RANK.items():
            if key == prefix or key.startswith(prefix + '-'):
                rank = pref
                break
        ranked.append((rank, locale))
    ranked.sort(key=lambda item: item[0])
    return [locale for _, locale in ranked]


def _zh_split_apks(app_dir):
    """Yield zh language split APK paths under the upload root."""
    app_dir = Path(app_dir)
    seen = set()
    candidates = []
    for folder in (app_dir, app_dir / 'split_apks'):
        if not folder.is_dir():
            continue
        try:
            children = list(folder.iterdir())
        except OSError:
            continue
        for child in children:
            name = child.name.lower()
            if not name.endswith('.apk'):
                continue
            if 'config.zh' not in name:
                continue
            candidates.append(child)
    for candidate in candidates:
        if not _safe_regular_file(app_dir, candidate):
            continue
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield candidate


def _zh_split_arsc_files(app_dir):
    """Yield extracted resources.arsc files from zh config splits."""
    app_dir = Path(app_dir)
    splits = app_dir / 'split_apks'
    try:
        if splits.is_symlink() or not splits.is_dir():
            return
        children = list(splits.iterdir())
    except OSError:
        return
    for child in children:
        try:
            if child.is_symlink() or not child.is_dir():
                continue
        except OSError:
            continue
        if 'config.zh' not in child.name.lower():
            continue
        arsc = child / 'resources.arsc'
        if _safe_regular_file(app_dir, arsc):
            yield arsc


def lookup_values_string(app_dir, res_name, zh_only=False):
    """Look up a string resource in apktool/source values folders."""
    if not res_name:
        return ''
    app_dir = Path(app_dir)
    res_roots = [
        app_dir / 'apktool_out' / 'res',
        app_dir / 'app' / 'src' / 'main' / 'res',
        app_dir / 'res',
    ]
    for res_root in res_roots:
        value = lookup_values_string_in_res(res_root, res_name, zh_only)
        if value:
            return value
    return ''


def lookup_values_string_in_res(res_root, res_name, zh_only=False):
    """Look up res_name under one res/ tree, zh folders first."""
    if not res_root.is_dir():
        return ''
    try:
        folders = [
            child for child in res_root.iterdir()
            if child.is_dir() and child.name.startswith('values')
        ]
    except OSError:
        return ''
    folders.sort(key=_values_folder_rank)
    for folder in folders:
        rank = _values_folder_rank(folder)
        if zh_only and rank >= 100:
            continue
        value = get_app_name_from_values_folder(
            folder.as_posix(), res_name)
        if value:
            return value
    return ''


def _values_folder_rank(folder):
    """Lower is preferred. zh-rCN first, default values last."""
    name = folder.name.lower()
    qualifier = name[6:].lstrip('-') if name.startswith('values') else name
    if not qualifier:
        return 100
    key = qualifier.replace('_', '-')
    for prefix, pref in ZH_LOCALE_RANK.items():
        if key == prefix or key.startswith(prefix + '-'):
            return pref
    return 80


def get_source_app_name(app_dir):
    """Last-resort app_name from Android source layouts."""
    app_dir = Path(app_dir)
    for path in (
            app_dir / 'app' / 'src' / 'main' / 'res' / 'values',
            app_dir / 'res' / 'values',
    ):
        if path.is_dir():
            try:
                value = get_app_name_from_values_folder(path.as_posix())
            except Exception:
                logger.error('Failed to get app name from source code')
                continue
            if value:
                return value
    return ''


def _safe_regular_file(root, path):
    """Return True if path is a regular file inside root."""
    try:
        path = Path(path)
        if is_pipe_or_link(path) or not path.is_file():
            return False
        relative = path.resolve().relative_to(Path(root).resolve())
    except (OSError, ValueError):
        return False
    return is_safe_path(root, path, relative.as_posix())


def get_app_name_from_values_folder(values_dir, string_name='app_name'):
    """Get all the files in values folder and checks them for a string."""
    files = [f for f in os.listdir(values_dir) if
             (os.path.isfile(os.path.join(values_dir, f)))
             and (f.endswith('.xml'))]
    for f in files:
        app_name = get_app_name_from_file(
            os.path.join(values_dir, f), string_name)
        if app_name:
            return app_name
    return ''


def get_app_name_from_file(file_path, string_name='app_name'):
    """Looks for a named string resource in a specific file."""
    with open(file_path, 'r', encoding='utf-8') as handle:
        data = handle.read()

    app_name_match = re.search(
        r'<string\b[^>]*\bname="%s"[^>]*>(.{0,300})</string>'
        % re.escape(string_name),
        data,
        re.DOTALL)
    if (not app_name_match) or (len(app_name_match.group()) <= 0):
        return ''
    return app_name_match.group(app_name_match.lastindex).strip()
