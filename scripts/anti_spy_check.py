#!/usr/bin/env python3
"""APK 防抓包能力全面体检。

检测维度：
1. Manifest 安全配置（debuggable、allowBackup、usesCleartextTraffic、networkSecurityConfig）
2. Network Security Config 内容（trust-anchors 的 user/system、pin-set、cleartextTrafficPermitted）
3. DEX 中的 SSL Pinning 实现（CertificatePinner、TrustManager、HostnameVerifier）
4. DEX 中的反调试/反模拟器/反Root检测
5. 加固壳/安全SDK 检测（网易易盾、腾讯乐固等）
6. SO 文件中的安全特征

输出：终端报告 + JSON 报告（可选）
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import TypedDict

logger = logging.getLogger(__name__)


class ManifestResult(TypedDict):
    """Manifest 安全配置结果（字段值均为字符串或 None）。"""
    debuggable: str | None
    allowBackup: str | None
    usesCleartextTraffic: str | None
    networkSecurityConfig: str | None
    extractNativeLibs: str | None
    package: str | None
    versionName: str | None
    minSdkVersion: str | None


class NetsecResult(TypedDict):
    """Network Security Config 分析结果。"""
    found: bool
    file: str | None
    trust_user: bool
    trust_system: bool
    trust_raw: bool
    has_pin_set: bool
    cleartext_base: str | None
    cleartext_domains: list[str]
    override_pins: bool
    strings: list[str]


class SslPinningResult(TypedDict):
    classes: list[str]
    methods: list[str]
    detected: bool


class AntiDetectResult(TypedDict):
    methods: list[str]
    classes: list[str]
    detected: bool


class PackerResult(TypedDict):
    classes: list[str]
    detected: bool


class SoFilesResult(TypedDict):
    total: int
    secure: list[str]
    has_secure: bool


class SecuritySdk(TypedDict):
    vendor: str
    product: str
    evidence: str


class ObfuscationMarker(TypedDict):
    name: str
    evidence: str


class ObfuscationResult(TypedDict):
    detected: bool
    markers: list[ObfuscationMarker]
    total_classes: int
    single_char_classes: int
    short_name_classes: int
    short_name_ratio: float
    name_obfuscated: bool


class UrlsResult(TypedDict):
    total: int
    host_count: int
    hosts: dict[str, list[str]]


class GrabbingResult(TypedDict):
    level: str
    conclusion: str
    reasons: list[str]
    is_flutter: bool
    http_cleartext: bool
    https_config_open: bool
    pinning: bool


class AnalyzeResult(TypedDict):
    """完整体检结果。"""
    apk: str
    manifest: ManifestResult
    netsec: NetsecResult
    ssl_pinning: SslPinningResult
    anti_detect: AntiDetectResult
    packer: PackerResult
    so_files: SoFilesResult
    security_sdks: list[SecuritySdk]
    obfuscation: ObfuscationResult
    urls: UrlsResult
    grabbing: GrabbingResult
    dex_string_count: int
    score: float
    max_score: int
    suggestions: list[str]
    risks: list[str]

# SSL Pinning 相关 DEX 类描述符（精确匹配，避免误报）
SSL_PINNING_CLASS_PATTERNS = [
    r'^Lokhttp3/CertificatePinner;?',
    r'^Lokhttp3/CertificatePinner\$Pin;?',
    r'^Ljavax/net/ssl/X509TrustManager;?',
    r'^Ljavax/net/ssl/HostnameVerifier;?',
    r'^Ljavax/net/ssl/SSLSocketFactory;?',
    r'^Ljavax/net/ssl/SSLContext;?',
]

# SSL Pinning 相关方法名
SSL_PINNING_METHOD_PATTERNS = [
    r'^checkServerTrusted',
    r'^getCertificatePinner',
    r'^setCertificatePinner',
    r'Certificate pinning failure',
]

# 反调试/反模拟器/反Root 相关方法名（精确匹配）
ANTI_DETECT_METHOD_PATTERNS = [
    r'^isRooted',
    r'^isEmulator',
    r'^isEmulatorAndApi21',
    r'^isEmulatorByCpu',
    r'^checkRootPermission',
    r'^checkRootFragment',
    r'^isDebuggerConnected',
    r'^detectFrida',
    r'^detectXposed',
    r'^detectHook',
]

# 反调试/反模拟器/反Root 相关 DEX 类描述符
ANTI_DETECT_CLASS_PATTERNS = [
    r'^Landroid/os/Debug;?',
]

# 加固壳/安全SDK 相关 DEX 类描述符
PACKER_CLASS_PATTERNS = [
    r'^Lcom/netease/nis/wrapper',      # 网易易盾 wrapper
    r'^Lcom/netease/antihijack',       # 网易反劫持
    r'^Lcom/tencent/leges',            # 腾讯乐固
    r'^Lcom/tencent/mars',             # 腾讯 Mars
]

# 安全 SO 库模式
SECURE_SO_PATTERNS = [
    r'libnesec\.so',
    r'libnesec-x86\.so',
    r'libsecsdk\.so',
    r'libmsaoaidsec\.so',
]

# 安全SDK指纹库：(证据正则, 厂商, 产品名)
# 仅收录有明确证据的映射，未命中的安全SO只列路径不猜厂商。
SECURITY_SDK_FINGERPRINTS = [
    (r'com/netease/nis/', '网易', '网易易盾 (NIS wrapper)'),
    (r'com/netease/antihijack', '网易', '网易反劫持'),
    (r'libnesec', '网易', '网易安全 SO (libnesec)'),
    (r'com/tencent/leges', '腾讯', '腾讯乐固'),
    (r'com/tencent/mars', '腾讯', '腾讯 Mars'),
    (r'libmsaoaidsec', '小米', 'MSAOAID 安全组件'),
]

#代码混淆检测。
# 特征一：混淆器特征包/字符串（明确证据）
OBFUSCATION_MARKER_PATTERNS = [
    (r'cn/fly/tools/proguard', 'ProGuard 增强工具 (cn.fly.tools.proguard)'),
    (r'DexGuard', 'DexGuard'),
    (r'Allatori', 'Allatori'),
    (r'_resource_name_obfuscated', '资源名称混淆标记'),
]
#特征二：类名混淆统计。单字母/短名类过多是混淆的强特征。
OBFUSCATION_SHORT_NAME_THRESHOLD = 500   # 单字母类数量阈值
OBFUSCATION_SHORT_RATIO_THRESHOLD = 0.05  # 长度<=2 类比例阈值

# 接口地址（URL）提取与噪音过滤。
URL_RE = re.compile(r'https?://[^\s"\'<>\\]+')
# 噪音域名：XML namespace、Java 包名、示例域、文档/issue 链接站点等，不是运行时接口
NOISE_HOST_PATTERNS = [
    r'schemas\.android\.com', r'schemas\.microsoft\.com',
    r'schemas\.openxmlformats\.org', r'iptc\.org', r'purl\.org',
    r'ns\.adobe\.com', r'ns\.useplus\.org', r'apache\.org',
    r'w3\.org', r'ccil\.org', r'dashif\.org', r'xml\.soap',
    r'your-api-endpoint\.com', r'image\.cnamedomain\.com',
    r'^xml\.org$', r'^xmlpull\.org$', r'slf4j\.org', r'^javax\.',
    r'example\.com', r'^default\.url$', r'oracle\.com',
    # 文档/issue 链接站点（代码注释中的参考链接，非接口）
    r'github\.com', r'developer\.android\.com', r'developer\.apple\.com',
    r'code\.google\.com', r'issuetracker\.google\.com', r'cs\.android\.com',
    r'android\.googlesource\.com', r'docs\.flutter\.dev', r'wikipedia\.org',
    r'gist\.github\.com', r'youtrack\.jetbrains\.com', r'dev\.to',
    r'greenrobot\.org', r'cloud\.google\.com', r'stackoverflow\.com',
    r'aomedia\.org', r'smpte-ra\.org',
]
_HOST_LABEL_RE = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?$')


def _valid_host(host: str) -> bool:
    """判断主机是否像合法域名/IP（排除 .css、www.a、含 | 等垃圾）。"""
    h = host.split(':')[0]  # 去掉端口
    if not h or h.startswith('.') or h.endswith('.'):
        return False
    labels = h.split('.')
    if len(labels) < 2:
        return False
    for lab in labels:
        if not lab or len(lab) > 63 or not _HOST_LABEL_RE.match(lab):
            return False
    # 顶级域至少 2字符，排除 www.a 这类垃圾
    if len(labels[-1]) < 2:
        return False
    # www.x 这类只有两级的垃圾域（来自 CSS/HTML 字符串），正常站点应为 www.域名.tld
    return not (labels[0].lower() == 'www' and len(labels) < 3)

# Network Security Config 识别关键词（binary XML 中可搜到）
NETSEC_MARKERS = [
    b'network-security-config',
    b'base-config',
    b'domain-config',
    b'trust-anchors',
    b'pin-set',
]


def run_apkanalyzer(apk: Path, args: list[str]) -> str:
    """调用 apkanalyzer 并返回输出。"""
    cmd = ['apkanalyzer', *args, str(apk)]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        return result.stdout + result.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return ''


def extract_dex_strings(apk: Path) -> set[str]:
    """从 APK 的所有 classes*.dex 中提取字符串。"""
    strings: set[str] = set()
    try:
        with zipfile.ZipFile(apk) as zf:
            for name in zf.namelist():
                if re.match(r'classes\d*\.dex$', name):
                    data = zf.read(name)
                    for match in re.finditer(rb'[ -~]{6,}', data):
                        s = match.group().decode('ascii', errors='ignore')
                        strings.add(s)
    except zipfile.BadZipFile:
        pass
    return strings


def list_so_files(apk: Path) -> list[str]:
    """列出 APK 中的 SO 文件。"""
    try:
        with zipfile.ZipFile(apk) as zf:
            return [n for n in zf.namelist() if n.endswith('.so')]
    except zipfile.BadZipFile:
        return []


def extract_axml_strings(data: bytes) -> set[str]:
    """从 Android binary XML 中提取 UTF-16LE 和 UTF-8 字符串。"""
    strings: set[str] = set()
    # UTF-16LE 字符串
    for m in re.finditer(rb'(?:[ -~]\x00){3,}', data):
        s = m.group().decode('utf-16-le', errors='ignore')
        if s.strip():
            strings.add(s)
    # UTF-8/ASCII 字符串
    for m in re.finditer(rb'[ -~]{4,}', data):
        s = m.group().decode('ascii', errors='ignore')
        if s.strip():
            strings.add(s)
    return strings


def find_and_analyze_netsec(apk: Path) -> NetsecResult:
    """在 APK 中找到并分析 Network Security Config（binary XML）。"""
    result: NetsecResult = {
        'found': False,
        'file': None,
        'trust_user': False,
        'trust_system': False,
        'trust_raw': False,
        'has_pin_set': False,
        'cleartext_base': None,
        'cleartext_domains': [],
        'override_pins': False,
        'strings': [],
    }
    try:
        with zipfile.ZipFile(apk) as zf:
            for name in zf.namelist():
                if not name.endswith('.xml'):
                    continue
                # 快速过滤：文件要包含 netsec 关键词才进一步分析
                try:
                    data = zf.read(name)
                except (KeyError, zipfile.BadZipFile, RuntimeError) as exp:
                    logger.debug('AntiSPY: 读取 %s 失败: %r', name, exp)
                    continue
                if not any(marker in data for marker in NETSEC_MARKERS):
                    continue
                strings = extract_axml_strings(data)
                # 确认这是 network security config
                if 'network-security-config' not in strings and 'trust-anchors' not in strings:
                    continue
                result['found'] = True
                result['file'] = name
                result['strings'] = sorted(strings)
                # 分析关键配置
                if 'user' in strings:
                    result['trust_user'] = True
                if 'system' in strings:
                    result['trust_system'] = True
                if any('raw' in s for s in strings):
                    result['trust_raw'] = True
                if 'pin-set' in strings or 'pin' in strings:
                    result['has_pin_set'] = True
                if 'overridePins' in strings:
                    result['override_pins'] = True
                # cleartextTrafficPermitted 的真实值需要解析 attribute，
                # binary XML 中属性值是 typed value，这里仅记录关键词存在
                if 'cleartextTrafficPermitted' in strings:
                    result['cleartext_base'] = 'configured'
                break  # 找到一个即可
    except zipfile.BadZipFile:
        pass
    return result


def check_manifest(apk: Path) -> ManifestResult:
    """检查 Manifest 安全配置。"""
    output = run_apkanalyzer(apk, ['manifest', 'print'])

    def _attr(name: str) -> str | None:
        match = re.search(rf'android:{name}="([^"]+)"', output)
        return match.group(1) if match else None

    pkg_match = re.search(r'package="([^"]+)"', output)
    return {
        'debuggable': _attr('debuggable'),
        'allowBackup': _attr('allowBackup'),
        'usesCleartextTraffic': _attr('usesCleartextTraffic'),
        'networkSecurityConfig': _attr('networkSecurityConfig'),
        'extractNativeLibs': _attr('extractNativeLibs'),
        'package': pkg_match.group(1) if pkg_match else None,
        'versionName': _attr('versionName'),
        'minSdkVersion': _attr('minSdkVersion'),
    }


def match_class_patterns(strings: set[str], patterns: list[str]) -> list[str]:
    """匹配 DEX 类描述符模式，返回命中的类名。"""
    hits: list[str] = []
    for pattern in patterns:
        regex = re.compile(pattern)
        for s in strings:
            if regex.match(s):
                hits.append(s)
                break
    return hits


def match_method_patterns(strings: set[str], patterns: list[str]) -> list[str]:
    """匹配方法名模式，返回命中的方法名/字符串。"""
    hits: list[str] = []
    for pattern in patterns:
        regex = re.compile(pattern)
        for s in strings:
            if regex.search(s) and len(s) < 200:  # 排除超长字符串（如正则表达式）
                hits.append(s[:100])
                break
    return hits


def identify_security_sdks(dex_strings: set[str], so_files: list[str]) -> list[SecuritySdk]:
    """根据DEX类名和SO路径识别安全SDK/加固厂商，返回结构化列表。"""
    identified: list[SecuritySdk] = []
    haystack = list(dex_strings) + so_files
    for pattern, vendor, product in SECURITY_SDK_FINGERPRINTS:
        regex = re.compile(pattern)
        evidence = next((s for s in haystack if regex.search(s)), None)
        if evidence:
            identified.append({
                'vendor': vendor,
                'product': product,
                'evidence': evidence[:120],
            })
    return identified


def detect_obfuscation(dex_strings: set[str]) -> ObfuscationResult:
    """检测代码混淆：混淆器特征字符串 + 类名混淆统计。"""
    markers: list[ObfuscationMarker] = []
    for pattern, name in OBFUSCATION_MARKER_PATTERNS:
        regex = re.compile(pattern)
        evidence = next((s for s in dex_strings if regex.search(s)), None)
        if evidence:
            markers.append({'name': name, 'evidence': evidence[:120]})
    # 类名混淆统计：提取简单名（最后一个 / 后的部分）
    simple_names: list[str] = []
    for s in dex_strings:
        if re.match(r'^L[\w/$]{1,120};$', s):
            simple_names.append(s[1:-1].rsplit('/', 1)[-1])
    total = len(simple_names)
    single_char = sum(1 for n in simple_names if len(n) == 1)
    short = sum(1 for n in simple_names if len(n) <= 2)
    ratio = short / total if total else 0.0
    name_obfuscated = (
        single_char > OBFUSCATION_SHORT_NAME_THRESHOLD
        or ratio > OBFUSCATION_SHORT_RATIO_THRESHOLD
    )
    return {
        'detected': len(markers) > 0 or name_obfuscated,
        'markers': markers,
        'total_classes': total,
        'single_char_classes': single_char,
        'short_name_classes': short,
        'short_name_ratio': round(ratio, 4),
        'name_obfuscated': name_obfuscated,
    }


def extract_urls(dex_strings: set[str]) -> UrlsResult:
    """从 DEX 字符串中提取接口地址（URL），过滤 XML namespace 等噪音。

    返回按 host 分组的结构，便于在报告中集中展示。
    """
    candidates: set[str] = set()
    for s in dex_strings:
        for m in URL_RE.finditer(s):
            candidates.add(m.group().rstrip('.,);\'"'))
    hosts: dict[str, list[str]] = {}
    for u in candidates:
        if ' ' in u:
            continue
        m = re.match(r'^https?://([^/\s]+)', u)
        if not m:
            continue
        host = m.group(1).lower()
        if not _valid_host(host):
            continue
        if any(re.search(p, host) for p in NOISE_HOST_PATTERNS):
            continue
        hosts.setdefault(host, []).append(u)
    # 按 host 排序，host 内 URL 去重排序
    grouped = {h: sorted(set(v)) for h, v in sorted(hosts.items())}
    total = sum(len(v) for v in grouped.values())
    return {
        'total': total,
        'host_count': len(grouped),
        'hosts': grouped,
    }


def is_flutter_app(so_files: list[str], dex_strings: set[str]) -> bool:
    """检测是否为 Flutter 应用（Flutter 业务请求不走 OkHttp）。"""
    if any('libflutter' in s for s in so_files):
        return True
    return any('io/flutter' in s for s in dex_strings)


def assess_grabbing(manifest: ManifestResult, netsec: NetsecResult,
                    ssl_pinning: SslPinningResult,
                    is_flutter: bool) -> GrabbingResult:
    """评估是否可通过 Charles 等工具抓包，给出结论与理由。"""
    reasons: list[str] = []
    http_clear = manifest.get('usesCleartextTraffic') == 'true'
    if http_clear:
        reasons.append('usesCleartextTraffic=true：HTTP 明文接口可直接被 Charles 抓包')
    https_open = False
    if netsec.get('found'):
        if netsec.get('trust_user') and not netsec.get('has_pin_set'):
            https_open = True
            reasons.append('networkSecurityConfig 信任 user 证书且无 pin-set：Charles 自签名证书可被系统信任，HTTPS 可被抓包')
        elif not netsec.get('trust_user') and netsec.get('has_pin_set'):
            reasons.append('networkSecurityConfig 不信任 user 证书且有 pin-set：配置层可拦截抓包')
    else:
        reasons.append('未配置 networkSecurityConfig：Android 7.0+ 默认不信任用户证书，HTTPS 抓包受限')
    pinning = bool(ssl_pinning.get('detected'))
    if pinning:
        if is_flutter:
            reasons.append('DEX中有 OkHttp CertificatePinner，但该应用为 Flutter，业务请求不走 OkHttp，该 pinning 对业务请求可能无效')
        else:
            reasons.append('DEX中有 SSL Pinning 实现，可能拦截抓包（需实际测试）')
    # 结论分级
    if http_clear or https_open:
        level = 'high'
        conclusion = '可通过 Charles 抓包（高风险）'
    elif pinning and not is_flutter:
        level = 'low'
        conclusion = '难以通过 Charles 抓包（有 SSL Pinning）'
    else:
        level = 'medium'
        conclusion = '有条件可抓包，建议实际用 Charles 测试验证'
    return {
        'level': level,
        'conclusion': conclusion,
        'reasons': reasons,
        'is_flutter': is_flutter,
        'http_cleartext': http_clear,
        'https_config_open': https_open,
        'pinning': pinning,
    }


def analyze(apk: Path) -> AnalyzeResult:
    """执行完整分析并返回结果字典。"""
    result: AnalyzeResult = {
        'apk': str(apk),
        'manifest': check_manifest(apk),
        'netsec': find_and_analyze_netsec(apk),
        'ssl_pinning': {'classes': [], 'methods': [], 'detected': False},
        'anti_detect': {'methods': [], 'classes': [], 'detected': False},
        'packer': {'classes': [], 'detected': False},
        'so_files': {'total': 0, 'secure': [], 'has_secure': False},
        'security_sdks': [],
        'obfuscation': {'detected': False, 'markers': [], 'total_classes': 0,
                        'single_char_classes': 0, 'short_name_classes': 0,
                        'short_name_ratio': 0.0, 'name_obfuscated': False},
        'urls': {'total': 0, 'host_count': 0, 'hosts': {}},
        'grabbing': {'level': '', 'conclusion': '', 'reasons': [],
                     'is_flutter': False, 'http_cleartext': False,
                     'https_config_open': False, 'pinning': False},
        'dex_string_count': 0,
        'score': 0,
        'max_score': 10,
        'suggestions': [],
        'risks': [],
    }

    # 提取 DEX 字符串
    dex_strings = extract_dex_strings(apk)
    result['dex_string_count'] = len(dex_strings)

    # SSL Pinning 检测
    ssl_classes = match_class_patterns(dex_strings, SSL_PINNING_CLASS_PATTERNS)
    ssl_methods = match_method_patterns(dex_strings, SSL_PINNING_METHOD_PATTERNS)
    result['ssl_pinning'] = {
        'classes': ssl_classes,
        'methods': ssl_methods,
        'detected': len(ssl_classes) > 0 or len(ssl_methods) > 0,
    }

    # 反检测检测
    anti_methods = match_method_patterns(dex_strings, ANTI_DETECT_METHOD_PATTERNS)
    anti_classes = match_class_patterns(dex_strings, ANTI_DETECT_CLASS_PATTERNS)
    result['anti_detect'] = {
        'methods': anti_methods,
        'classes': anti_classes,
        'detected': len(anti_methods) > 0 or len(anti_classes) > 0,
    }

    # 加固壳检测
    packer_classes = match_class_patterns(dex_strings, PACKER_CLASS_PATTERNS)
    result['packer'] = {
        'classes': packer_classes,
        'detected': len(packer_classes) > 0,
    }

    # SO 文件检测
    so_files = list_so_files(apk)
    secure_so = [s for s in so_files if any(re.search(p, s) for p in SECURE_SO_PATTERNS)]
    result['so_files'] = {
        'total': len(so_files),
        'secure': secure_so,
        'has_secure': len(secure_so) > 0,
    }

    # 安全SDK/加固指纹识别（厂商与产品名）
    result['security_sdks'] = identify_security_sdks(dex_strings, so_files)

    # 代码混淆检测
    result['obfuscation'] = detect_obfuscation(dex_strings)

    # 接口地址（URL）提取
    result['urls'] = extract_urls(dex_strings)

    # 抓包结论评估（Charles 等）
    flutter = is_flutter_app(so_files, dex_strings)
    result['grabbing'] = assess_grabbing(
        result['manifest'], result['netsec'], result['ssl_pinning'], flutter)

    # === 评分与风险 ===
    score = 0.0
    risks: list[str] = []
    suggestions: list[str] = []
    m = result['manifest']
    ns = result['netsec']

    # Manifest 配置（3分）
    if m.get('debuggable') == 'false':
        score += 1
    else:
        risks.append('debuggable 未关闭')
    if m.get('allowBackup') == 'false':
        score += 1
    else:
        risks.append('allowBackup 未关闭')
    if m.get('usesCleartextTraffic') == 'false':
        score += 1
    elif m.get('networkSecurityConfig'):
        score += 0.5
        risks.append('usesCleartextTraffic=true（有 netsec config 但明文未完全禁用）')
    else:
        risks.append('usesCleartextTraffic=true 且无 networkSecurityConfig')

    # Network Security Config 内容（2分）
    if ns['found']:
        if ns['trust_user']:
            risks.append('HIGH: networkSecurityConfig 信任 user 证书（可被抓包）')
        else:
            score += 1
        if ns['has_pin_set']:
            score += 1
        else:
            risks.append('networkSecurityConfig 中无 pin-set（配置层未做证书固定）')
    else:
        risks.append('未找到 networkSecurityConfig 文件')

    # DEX 层防抓包（3分）
    if result['ssl_pinning']['detected']:
        score += 1.5
    else:
        suggestions.append('集成 SSL Pinning（OkHttp CertificatePinner 或自定义 TrustManager）')
    if result['anti_detect']['detected']:
        score += 1
    else:
        suggestions.append('添加反调试/反模拟器/反Root检测')
    if result['packer']['detected'] or result['so_files']['has_secure']:
        score += 0.5
    else:
        suggestions.append('考虑使用加固保护（如网易易盾、腾讯乐固）')
    # 代码混淆（反逆向，1分）
    if result['obfuscation'].get('detected'):
        score += 1
    else:
        suggestions.append('启用代码混淆（ProGuard/R8）提高逆向难度')

    result['score'] = score
    result['risks'] = risks
    result['suggestions'] = suggestions
    return result


def print_report(result: AnalyzeResult) -> None:
    """打印终端报告。"""
    m = result['manifest']
    ns = result['netsec']
    print(f'\n[*] APK: {result["apk"]}')
    if m.get('package'):
        print(f'    包名: {m["package"]}  版本: {m.get("versionName", "?")}  minSdk: {m.get("minSdkVersion", "?")}')
    print('=' * 60)

    grabbing = result.get('grabbing', {})
    if grabbing:
        level_icon = {'high': '✗', 'medium': '⚠', 'low': '✓'}.get(grabbing.get('level'), '•')
        print(f'\n== 抓包结论（Charles 等）: {grabbing.get("conclusion")} ==')
        if grabbing.get('is_flutter'):
            print('  (Flutter 应用：OkHttp 的 SSL Pinning 对业务请求可能无效)')
        for r in grabbing.get('reasons', []):
            print(f'  {level_icon} {r}')

    print('\n== 1. Manifest 安全配置 ==')
    checks = [
        (m['debuggable'], 'debuggable', '调试模式', 'false'),
        (m['allowBackup'], 'allowBackup', '允许备份', 'false'),
        (m['usesCleartextTraffic'], 'usesCleartextTraffic', '明文交通', 'false'),
    ]
    for val, key, label, secure_val in checks:
        ok = val == secure_val
        icon = '✓' if ok else '✗'
        risk = ' [风险!]' if not ok and val is not None else ''
        print(f'  {icon} {label} ({key}): {val}{risk}')
    nsc = m['networkSecurityConfig']
    icon = '✓' if nsc else '✗'
    print(f'  {icon} 网络安全配置 (networkSecurityConfig): {nsc or "未配置"}')

    print('\n== 2. Network Security Config 内容 ==')
    if ns['found']:
        print(f'  文件: {ns["file"]}')
        tu = '✓ 信任 user 证书 [高危!]' if ns['trust_user'] else '✓ 不信任 user 证书'
        print(f'  {tu}')
        print(f'  {"✓" if ns["trust_system"] else "○"} 信任 system 证书: {ns["trust_system"]}')
        print(f'  {"✓" if ns["has_pin_set"] else "✗"} pin-set 证书固定: {"已配置" if ns["has_pin_set"] else "未配置"}')
        print(f'  {"✗" if ns["override_pins"] else "✓"} overridePins 旁路: {ns["override_pins"]}')
    else:
        print('  ✗ 未找到 networkSecurityConfig 文件')

    print('\n== 3. SSL Pinning 检测 (DEX) ==')
    sp = result['ssl_pinning']
    if sp['detected']:
        print('  ✓ 发现 SSL Pinning 相关实现:')
        for c in sp['classes'][:4]:
            print(f'    类: {c}')
        for meth in sp['methods'][:4]:
            print(f'    方法/字符串: {meth}')
    else:
        print('  ✗ 未发现 SSL Pinning 相关实现')

    print('\n== 4. 反调试/反模拟器/反Root 检测 (DEX) ==')
    ad = result['anti_detect']
    if ad['detected']:
        print('  ✓ 发现反检测相关实现:')
        for meth in ad['methods'][:6]:
            print(f'    方法: {meth}')
    else:
        print('  ✗ 未发现反检测相关实现')

    print('\n== 5. 加固壳/安全SDK 检测 ==')
    pk = result['packer']
    so = result['so_files']
    sdks = result.get('security_sdks', [])
    if sdks:
        print('  ✓ 识别到安全SDK/加固:')
        for sdk in sdks:
            print(f'    - [{sdk["vendor"]}] {sdk["product"]}  (证据: {sdk["evidence"]})')
    if pk['detected']:
        print('  ✓ 发现加固/安全SDK (DEX):')
        for c in pk['classes'][:4]:
            print(f'    类: {c}')
    if so['has_secure']:
        print('  ✓ 发现安全SO库:')
        for s in so['secure'][:4]:
            print(f'    SO: {s}')
    if not pk['detected'] and not so['has_secure']:
        print('  ✗ 未发现已知加固壳/安全SDK特征')
    print(f'  (共 {so["total"]} 个 SO 文件)')

    print('\n== 6. 代码混淆检测 ==')
    obf = result['obfuscation']
    if obf.get('detected'):
        print('  ✓ 检测到代码混淆:')
        for mk in obf.get('markers', []):
            print(f'    - {mk["name"]}  (证据: {mk["evidence"]})')
        total_cls = obf['total_classes']
        single_cls = obf['single_char_classes']
        short_cls = obf['short_name_classes']
        ratio_pct = obf['short_name_ratio'] * 100
        print(f'    类名统计: 总类 {total_cls}，单字母类 {single_cls}，短名类(<=2) {short_cls} ({ratio_pct:.1f}%)')
    else:
        print('  ✗ 未检测到代码混淆特征')

    print('\n== 7. 接口地址（硬编码 URL，已过滤噪音）==')
    urls = result['urls']
    if urls.get('total'):
        print(f'  共提取 {urls["total"]} 个 URL，分布在 {urls["host_count"]} 个域名下（JSON 报告有完整清单）')
        # 优先显示含业务特征的域名，其余只计数量
        for host, us in list(urls['hosts'].items())[:5]:
            print(f'    {host} ({len(us)} 条)')
        if urls['host_count'] > 5:
            print(f'    ... 共 {urls["host_count"]} 个域名，详见 AntiSPY 页面 / JSON 报告')
    else:
        print('  未提取到有效 URL')

    print('\n' + '=' * 60)
    print(f'== 防抓包评分: {result["score"]}/{result["max_score"]} ==')

    if result['risks']:
        print('\n== 风险项 ==')
        for r in result['risks']:
            print(f'  ✗ {r}')
    if result['suggestions']:
        print('\n== 建议 ==')
        for s in result['suggestions']:
            print(f'  ⚠ {s}')


class Args(argparse.Namespace):
    """命令行参数，声明具体类型以避免 Namespace 属性为 Any。"""

    def __init__(self) -> None:
        super().__init__()
        self.apk: Path = Path()
        self.output: Path | None = None
        self.json: bool = False


def parse_args() -> Args:
    parser = argparse.ArgumentParser(description='APK 防抓包能力体检')
    _ = parser.add_argument('apk', type=Path, help='APK 文件路径')
    _ = parser.add_argument('-o', '--output', type=Path, help='JSON 报告输出文件')
    _ = parser.add_argument('--json', action='store_true', help='以 JSON 格式输出')
    return parser.parse_args(namespace=Args())


def main() -> None:
    args = parse_args()

    apk = args.apk.resolve()
    if not apk.is_file():
        print(f'[x] 文件不存在: {apk}', file=sys.stderr)
        sys.exit(1)
    if apk.suffix.lower() != '.apk':
        print(f'[x] 不是 APK 文件: {apk}', file=sys.stderr)
        sys.exit(1)

    result = analyze(apk)

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print_report(result)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        _ = args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
        print(f'\n[*] JSON 报告已保存: {args.output}', file=sys.stderr)


if __name__ == '__main__':
    main()
