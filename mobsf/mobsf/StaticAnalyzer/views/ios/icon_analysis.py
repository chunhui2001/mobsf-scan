# -*- coding: utf_8 -*-
"""Module holding the functions for icon analysis."""

import glob
import logging
import os
import platform
import shutil
import subprocess
from pathlib import Path
from plistlib import load as plist_load

from django.conf import settings

from mobsf.MobSF.security import (
    is_path_traversal,
    is_pipe_or_link,
    is_safe_path,
)
from mobsf.MobSF.utils import (
    append_scan_status,
)

logger = logging.getLogger(__name__)

# Legacy / common app-icon filename prefixes when Info.plist names are absent.
_DEFAULT_ICON_PREFIXES = ('AppIcon', 'Icon-')


def _safe_icon_basename(name):
    """Return a path-safe icon basename without .png, or None."""
    if not isinstance(name, str):
        return None
    name = name.strip()
    if (not name
            or '/' in name
            or '\\' in name
            or '..' in name
            or is_path_traversal(name)):
        return None
    if name.lower().endswith('.png'):
        name = name[:-4]
    return name or None


def icon_basenames_from_plist(plist_obj):
    """Collect CFBundle icon file / catalog names from Info.plist."""
    names = []
    if not isinstance(plist_obj, dict):
        return names

    def _from_primary(primary):
        if not isinstance(primary, dict):
            return
        icon_name = _safe_icon_basename(primary.get('CFBundleIconName'))
        if icon_name:
            names.append(icon_name)
        files = primary.get('CFBundleIconFiles') or []
        if isinstance(files, str):
            files = [files]
        if isinstance(files, list):
            for entry in files:
                basename = _safe_icon_basename(entry)
                if basename:
                    names.append(basename)

    for key in ('CFBundleIcons', 'CFBundleIcons~ipad'):
        section = plist_obj.get(key)
        if isinstance(section, dict):
            _from_primary(section.get('CFBundlePrimaryIcon'))

    # Pre-iOS 5 / rare legacy keys
    legacy_files = plist_obj.get('CFBundleIconFiles') or []
    if isinstance(legacy_files, str):
        legacy_files = [legacy_files]
    if isinstance(legacy_files, list):
        for entry in legacy_files:
            basename = _safe_icon_basename(entry)
            if basename:
                names.append(basename)
    legacy_file = _safe_icon_basename(plist_obj.get('CFBundleIconFile'))
    if legacy_file:
        names.append(legacy_file)

    # Preserve order, drop duplicates
    seen = set()
    unique = []
    for name in names:
        if name not in seen:
            seen.add(name)
            unique.append(name)
    return unique


def _safe_png_under_app(app_root, icon_file):
    """Return True if icon_file is a regular PNG file inside app_root."""
    try:
        relative_icon = icon_file.relative_to(app_root)
    except ValueError:
        return False
    return (is_safe_path(app_root, icon_file, relative_icon)
            and icon_file.exists()
            and icon_file.is_file()
            and not is_pipe_or_link(icon_file)
            and icon_file.suffix.lower() == '.png')


def find_ipa_icon_file(app_root, basenames=None):
    """Pick the best icon PNG under an extracted .app directory.

    Modern Expo / asset-catalog IPAs often ship loose PNGs named after
    CFBundleIconFiles (e.g. expo60x60@2x.png) instead of AppIcon*.png.
    """
    app_root = Path(app_root)
    if not app_root.is_dir() or is_pipe_or_link(app_root):
        return None

    prefixes = list(basenames or [])
    if not prefixes:
        plist_path = app_root / 'Info.plist'
        if plist_path.is_file() and not is_pipe_or_link(plist_path):
            try:
                with open(plist_path, 'rb') as fp:
                    prefixes = icon_basenames_from_plist(plist_load(fp))
            except Exception:
                logger.debug('Failed reading Info.plist for icon names',
                             exc_info=True)
                prefixes = []
    prefixes.extend(_DEFAULT_ICON_PREFIXES)

    # De-dupe while keeping plist names ahead of defaults
    seen_prefixes = set()
    ordered = []
    for prefix in prefixes:
        if prefix not in seen_prefixes:
            seen_prefixes.add(prefix)
            ordered.append(prefix)

    icons = []
    for prefix in ordered:
        # Match both "Name.png" and "Name60x60@2x.png" / "Name~ipad.png"
        for pattern in (f'{prefix}*.png', f'{prefix}.png'):
            for icon in glob.glob((app_root / pattern).as_posix()):
                icon_file = Path(icon)
                if _safe_png_under_app(app_root, icon_file):
                    icons.append(icon_file)

    if not icons:
        return None
    # Prefer the largest candidate (usually the highest-resolution asset)
    icons.sort(key=lambda path: path.stat().st_size, reverse=True)
    return icons[0]


def _export_icon_png(icon_file, outfile):
    """Write icon_file to outfile, converting CgBI when needed."""
    tools_dir = Path(settings.BASE_DIR) / 'StaticAnalyzer' / 'tools' / 'ios'
    arch = platform.machine()
    system = platform.system()
    # Uncrush PNG. CgBI -> PNG
    # https://iphonedevwiki.net/index.php/CgBI_file_format
    if system == 'Darwin':
        args = ['xcrun', '-sdk', 'iphoneos', 'pngcrush', '-q',
                '-revert-iphone-optimizations',
                icon_file.as_posix(), outfile.as_posix()]
        try:
            out = subprocess.run(args, capture_output=True)
            if (out.returncode != 0
                    or b'libpng error:' in out.stdout
                    or not outfile.is_file()):
                raise ValueError('pngcrush unavailable or PNG is not CgBI')
        except Exception:
            try:
                subprocess.run(
                    [
                        'sips',
                        '-s',
                        'format',
                        'png',
                        icon_file.as_posix(),
                        '--out',
                        outfile.as_posix(),
                    ],
                    capture_output=True,
                    check=True,
                )
            except Exception:
                shutil.copy2(icon_file.as_posix(), outfile.as_posix())
        return

    # Windows/Linux
    cgbipng_bin = None
    if system == 'Windows' and arch in ('AMD64', 'x86'):
        cgbipng_bin = 'CgbiPngFix.exe'
    elif system == 'Linux' and arch == 'x86_64':
        cgbipng_bin = 'CgbiPngFix_amd64'
    elif system == 'Linux' and arch == 'aarch64':
        cgbipng_bin = 'CgbiPngFix_arm64'
    if cgbipng_bin:
        cbin = tools_dir / 'CgbiPngFix' / cgbipng_bin
        args = [cbin.as_posix(), '-i',
                icon_file.as_posix(), '-o', outfile.as_posix()]
        try:
            out = subprocess.run(args, capture_output=True)
            if out.returncode != 0 or not outfile.is_file():
                shutil.copy2(icon_file.as_posix(), outfile.as_posix())
        except Exception:
            # Fails or PNG is not crushed
            shutil.copy2(icon_file.as_posix(), outfile.as_posix())
    else:
        logger.warning('CgbiPngFix not available for %s %s', system, arch)
        shutil.copy2(icon_file.as_posix(), outfile.as_posix())


def get_icon_from_ipa(app_dict):
    """Get app icon from IPA."""
    try:
        binary = app_dict['infoplist'].get('bin')
        md5 = app_dict['md5_hash']
        scan_root = Path(app_dict['app_dir'])
        payload_root = Path(app_dict['bin_dir'])
        app_root = Path(app_dict['app_root'])
        msg = 'Fetching IPA icon path'
        logger.info(msg)
        append_scan_status(md5, msg)
        if binary and is_path_traversal(binary):
            logger.warning('Unsafe CFBundleExecutable value')
            return

        try:
            app_relative = app_root.relative_to(scan_root)
            payload_relative = app_root.relative_to(payload_root)
        except ValueError:
            logger.warning('Application bundle escapes scan directory')
            return
        if (not is_safe_path(scan_root, app_root, app_relative)
                or not is_safe_path(
                    payload_root, app_root, payload_relative)
                or not app_root.is_dir()
                or is_pipe_or_link(app_root)):
            logger.warning('Unsafe application bundle path')
            return

        icon_file = find_ipa_icon_file(app_root)
        if not icon_file:
            logger.warning('Could not find app icon')
            return
        outfile = Path(settings.DWD_DIR) / f'{md5}-icon.png'
        _export_icon_png(icon_file, outfile)
        if outfile.is_file():
            app_dict['icon_path'] = outfile.name
    except Exception as exp:
        msg = 'Error Fetching IPA icon'
        logger.exception(msg)
        append_scan_status(md5, msg, repr(exp))


def get_icon_source(app_dict):
    checksum = app_dict['md5_hash']
    src_dir = Path(app_dict['app_dir'])
    """Get app icon from iOS ZIP."""
    msg = 'Fetching icon path'
    logger.info(msg)
    append_scan_status(checksum, msg)
    try:
        appiconset = []
        for dirname, _, files in os.walk(src_dir):
            for img in files:
                full_path = Path(dirname) / img
                if '__MACOSX' in full_path.as_posix():
                    continue
                try:
                    relative_icon = full_path.relative_to(src_dir)
                except ValueError:
                    continue
                if ('.appiconset' in full_path.as_posix()
                        and img.endswith('.png')
                        and is_safe_path(
                            src_dir, full_path, relative_icon)
                        and full_path.exists()
                        and full_path.is_file()
                        and not is_pipe_or_link(full_path)):
                    appiconset.append(full_path)
        if not appiconset:
            return
        # Prefer the largest asset in the AppIcon set
        appiconset.sort(key=lambda path: path.stat().st_size, reverse=True)
        icon_file = appiconset[0]
        outfile = Path(settings.DWD_DIR) / f'{checksum}-icon.png'
        shutil.copy2(icon_file.as_posix(), outfile.as_posix())
        app_dict['icon_path'] = outfile.name
    except Exception as exp:
        msg = 'Error Fetching icon'
        logger.exception(msg)
        append_scan_status(checksum, msg, repr(exp))
