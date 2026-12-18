# -*- coding: utf_8 -*-
"""Module holding the functions for code analysis."""

import hashlib
import logging
import os
import re
import subprocess
import zipfile
from pathlib import Path

import asn1crypto
from asn1crypto import cms

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    rsa,
)

from django.conf import settings
from django.utils.html import escape

from mobsf.MobSF.security import (
    is_path_traversal,
    is_safe_path,
)
from mobsf.MobSF.utils import (
    append_scan_status,
    find_java_binary,
    gen_sha256_hash,
    java_command,
    java_launcher_env,
)
from mobsf.StaticAnalyzer.tools.androguard4 import (
    util,
)

logger = logging.getLogger(__name__)
ANDROID_8_1_LEVEL = 27
AAB_META_READ_LIMIT = 2 * 1024 * 1024
AAB_SIGNATURE_SUFFIXES = ('.rsa', '.dsa', '.ec')
HIGH = 'high'
WARNING = 'warning'
INFO = 'info'
HASH_FUNCS = {
    'md5': hashlib.md5,
    'sha1': hashlib.sha1,
    'sha256': hashlib.sha256,
    'sha512': hashlib.sha512,
}


def get_hardcoded_cert_keystore(app_dic):
    """Returns the hardcoded certificate keystore."""
    app_dic['file_analysis'] = []
    checksum = app_dic['md5']
    try:
        files = app_dic.get('files') or app_dic.get('apk_files')
        msg = 'Getting Hardcoded Certificates/Keystores'
        logger.info(msg)
        append_scan_status(checksum, msg)
        findings = []
        certz = []
        key_store = []
        if not files:
            return
        for file_name in files:
            if '.' not in file_name:
                continue
            ext = Path(file_name).suffix
            if ext in ('.cer', '.pem', '.cert', '.crt',
                       '.pub', '.key', '.pfx', '.p12', '.der'):
                certz.append(escape(file_name))
            if ext in ('.jks', '.bks'):
                key_store.append(escape(file_name))
        if certz:
            desc = 'Certificate/Key files hardcoded inside the app.'
            findings.append({'finding': desc, 'files': certz})
        if key_store:
            desc = 'Hardcoded Keystore found.'
            findings.append({'finding': desc, 'files': key_store})
        app_dic['file_analysis'] = findings
    except Exception as exp:
        msg = 'Getting Hardcoded Certificates/Keystores'
        append_scan_status(checksum, msg, repr(exp))
        logger.exception(msg)


def get_cert_details(data):
    """Get certificate details."""
    certlist = []
    x509_cert = asn1crypto.x509.Certificate.load(data)
    subject = util.get_certificate_name_string(x509_cert.subject, short=True)
    certlist.append(f'X.509 Subject: {subject}')
    certlist.append(f'Signature Algorithm: {x509_cert.signature_algo}')
    valid_from = x509_cert['tbs_certificate']['validity']['not_before'].native
    certlist.append(f'Valid From: {valid_from}')
    valid_to = x509_cert['tbs_certificate']['validity']['not_after'].native
    certlist.append(f'Valid To: {valid_to}')
    issuer = util.get_certificate_name_string(x509_cert.issuer, short=True)
    certlist.append(f'Issuer: {issuer}')
    certlist.append(f'Serial Number: {hex(x509_cert.serial_number)}')
    certlist.append(f'Hash Algorithm: {x509_cert.hash_algo}')
    for k, v in HASH_FUNCS.items():
        certlist.append(f'{k}: {v(data).hexdigest()}')
    return certlist


def get_pub_key_details(data):
    """Get public key details."""
    certlist = []

    x509_public_key = serialization.load_der_public_key(
        data,
        backend=default_backend())
    alg = 'unknown'
    fingerprint = ''
    to_hash = None
    if isinstance(x509_public_key, rsa.RSAPublicKey):
        alg = 'rsa'
        modulus = x509_public_key.public_numbers().n
        public_exponent = x509_public_key.public_numbers().e
        to_hash = f'{modulus}:{public_exponent}'
    elif isinstance(x509_public_key, dsa.DSAPublicKey):
        alg = 'dsa'
        dsa_parameters = x509_public_key.parameters()
        p = dsa_parameters.parameter_numbers().p
        q = dsa_parameters.parameter_numbers().q
        g = dsa_parameters.parameter_numbers().g
        y = x509_public_key.public_numbers().y
        to_hash = f'{p}:{q}:{g}:{y}'
    elif isinstance(x509_public_key, ec.EllipticCurvePublicKey):
        alg = 'ec'
        to_hash = f'{x509_public_key.public_numbers().curve.name}:'
        to_hash = to_hash.encode('utf-8')
        # Untested, possibly wrong key size and fingerprint
        to_hash += data[25:]
    if to_hash:
        fingerprint = gen_sha256_hash(to_hash)
    # Edwards curve keys do not expose a key size.
    bit_size = getattr(x509_public_key, 'key_size', None)
    certlist.append(f'PublicKey Algorithm: {alg}')
    certlist.append(f'Bit Size: {bit_size}')
    certlist.append(f'Fingerprint: {fingerprint}')
    return certlist


def safe_cert_details(data):
    """Get certificate details, skipping the entry if it is malformed."""
    try:
        return get_cert_details(data)
    except Exception:
        logger.warning('Failed to parse a certificate, skipping it')
        return []


def safe_pub_key_details(data):
    """Get public key details, skipping the entry if it is malformed."""
    try:
        return get_pub_key_details(data)
    except Exception:
        logger.warning('Failed to parse a public key, skipping it')
        return []


# Always present in cert_data so callers never KeyError on missing schemes.
BASE_SIGNATURE_VERSIONS = ('v1', 'v2', 'v3', 'v4')


def base_signature_versions(default=False):
    """Return a fixed v1–v4 signature map."""
    return dict.fromkeys(BASE_SIGNATURE_VERSIONS, default)


def merge_signature_versions(base, updates):
    """Merge detected schemes into base without dropping required keys."""
    merged = dict(base)
    if updates:
        merged.update(updates)
    return merged


def get_signature_versions(checksum, app_path, tools_dir):
    """Get signature versions using apksigner.

    Always returns a dict with at least v1–v4. Never raises — callers rely on
    soft-fail + apksigtool/androguard fallbacks.
    """
    signatures = base_signature_versions(False)
    try:
        logger.info('Getting Signature Versions')
        apksigner = Path(tools_dir) / 'apksigner.jar'
        args = [
            *java_command(), '-Xmx1024M',
            '-Djava.library.path=', '-jar',
            apksigner.as_posix(),
            'verify', '--verbose', app_path,
        ]

        out = subprocess.check_output(
            args,
            stderr=subprocess.STDOUT,
            timeout=settings.BINARY_ANALYSIS_TIMEOUT)
        out = out.decode('utf-8', 'ignore')

        pattern = re.compile(
            r'^\s*Verified using\s+'        # Start of line and skip leading whitespace
            r'(?P<version>v\d+(?:\.\d+)?)'  # Capture version like v1, v2, v3.1
            r'\s+scheme\s+\(.*?\):\s+'      # Ignore the parenthetical description
            r'(?P<value>true|false)\s*$',   # Capture true/false at end of line
            re.IGNORECASE | re.MULTILINE,
        )

        found = {
            match.group('version'): match.group('value').lower() == 'true'
            for match in pattern.finditer(out)
        }
        signatures = merge_signature_versions(signatures, found)
    except Exception as exp:
        msg = 'Failed to get signature versions with apksigner'
        logger.error(msg)
        append_scan_status(checksum, msg, repr(exp))
    return signatures


def apksigtool_cert(checksum, apk_path, tools_dir):
    """Get Human readable certificate with apksigtool."""
    certlist = []
    certs = []
    pub_keys = []
    signed = False
    certs_no = 0
    min_sdk = None

    signature_versions = base_signature_versions(None)
    try:
        from apksigtool import (
            APKSignatureSchemeBlock,
            extract_v2_sig,
            parse_apk_signing_block,
        )
        from apksigcopier import (
            extract_meta,
        )

        meta = extract_meta(apk_path)
        sig_files = [x.filename for x, _ in meta]
        signature_versions['v1'] = bool(sig_files)

        try:
            _, sig_block = extract_v2_sig(apk_path)
            for pair in parse_apk_signing_block(sig_block).pairs:
                b = pair.value
                if isinstance(b, APKSignatureSchemeBlock):
                    signed = True
                    for signer in b.signers:
                        signature_versions['v2'] = b.is_v2()
                        signature_versions['v3'] = b.is_v3()
                        if b.is_v3():
                            min_sdk = signer.min_sdk
                        certs_no = len(signer.signed_data.certificates)
                        for cert in signer.signed_data.certificates:
                            certs.extend(
                                x
                                for x in safe_cert_details(cert.data)
                                if x not in certs
                            )

                        pub_keys.extend(
                            x
                            for x in safe_pub_key_details(
                                signer.public_key.data)
                            if x not in pub_keys
                        )
        except Exception:
            logger.warning('Failed to get signature versions with apksigtool')

        certlist.append('Binary is signed' if signed else 'Binary is not signed')

        if not signed:
            signature_versions = base_signature_versions(False)
        else:
            # Prefer apksigner; keep apksigtool results if apksigner finds nothing.
            apksigner_versions = get_signature_versions(
                checksum,
                apk_path,
                tools_dir,
            )
            if any(apksigner_versions.values()):
                signature_versions = merge_signature_versions(
                    base_signature_versions(False),
                    apksigner_versions,
                )
            else:
                logger.info(
                    'Keeping signature versions with apksigtool '
                    'since apksigner.jar could not find them')

        certlist.extend(
            f'{k} signature: {v}' for k, v in signature_versions.items())
        certlist.extend(certs)
        certlist.extend(pub_keys)
        certlist.append(f'Found {certs_no} unique certificates')
    except Exception as exp:
        msg = 'Failed to parse code signing certificate'
        logger.exception(msg)
        append_scan_status(checksum, msg, repr(exp))
        certlist.append('Missing certificate')

    return {
        'cert_data': '\n'.join(certlist),
        'signed': signed,
        **signature_versions,
        'min_sdk': min_sdk,
    }


def get_cert_data(checksum, a, app_path, tools_dir):
    """Get Human readable certificate."""
    certlist = []
    signed = a.is_signed() or False
    signature_versions = base_signature_versions(False)

    if signed:
        certlist.append('Binary is signed')
    else:
        certlist.append('Binary is not signed')
        certlist.append('Missing certificate')

    if signed:
        apksigner_versions = get_signature_versions(
            checksum,
            app_path,
            tools_dir,
        )
        if any(apksigner_versions.values()):
            signature_versions = merge_signature_versions(
                signature_versions,
                apksigner_versions,
            )
        else:
            # apksigner failed or found nothing — fall back to androguard.
            logger.info('Fetching signature versions with androguard')
            signature_versions = {
                'v1': a.is_signed_v1(),
                'v2': a.is_signed_v2(),
                'v3': a.is_signed_v3(),
                'v4': None,
            }

    certlist.extend(
        f'{k} signature: {v}' for k, v in signature_versions.items())
    certs = set()
    pkeys = set()
    try:
        certs = set(a.get_certificates_der_v3() + a.get_certificates_der_v2()
                    + [a.get_certificate_der(x)
                        for x in a.get_signature_names()])
        pkeys = set(a.get_public_keys_der_v3() + a.get_public_keys_der_v2())
    except Exception as exp:
        msg = 'Failed to extract certificates with androguard'
        logger.warning(msg)
        append_scan_status(checksum, msg, repr(exp))

    for cert in certs:
        certlist.extend(safe_cert_details(cert))

    for public_key in pkeys:
        certlist.extend(safe_pub_key_details(public_key))

    if len(certs) > 0:
        certlist.append(f'Found {len(certs)} unique certificates')

    return {
        'cert_data': '\n'.join(certlist),
        'signed': signed,
        **signature_versions,
        'min_sdk': None,
    }


def original_aab_path(app_dic):
    """Return the uploaded AAB path when this scan started from a bundle."""
    checksum = app_dic.get('md5') or ''
    app_dir = app_dic.get('app_dir') or ''
    if not checksum or not app_dir:
        return None
    raw_name = f'{checksum}.aab'
    candidate = Path(app_dir) / raw_name
    if not candidate.is_file():
        return None
    if not is_safe_path(app_dir, candidate, raw_name):
        return None
    return candidate


def _jarsigner_path():
    """Locate jarsigner next to the configured Java binary."""
    java_bin = Path(find_java_binary())
    candidate = java_bin.with_name('jarsigner')
    if candidate.is_file():
        return candidate.as_posix()
    return 'jarsigner'


def aab_jar_verified(checksum, aab_path):
    """Return True when jarsigner reports the AAB JAR signature verified."""
    try:
        completed = subprocess.run(
            [_jarsigner_path(), '-verify', Path(aab_path).as_posix()],
            capture_output=True,
            timeout=settings.BINARY_ANALYSIS_TIMEOUT,
            env=java_launcher_env(),
            check=False,
            text=True,
        )
    except Exception as exp:
        msg = 'Failed to verify AAB JAR signature'
        logger.warning(msg)
        append_scan_status(checksum, msg, repr(exp))
        return False
    output = f'{completed.stdout}\n{completed.stderr}'
    return 'jar verified' in output.lower()


def _aab_member_bytes(archive, name):
    """Read a small AAB zip member, skipping traversal and oversized entries."""
    if is_path_traversal(name):
        return b''
    try:
        info = archive.getinfo(name)
    except KeyError:
        return b''
    if info.file_size > AAB_META_READ_LIMIT:
        logger.warning('Skipping oversized AAB entry %s', name)
        return b''
    return archive.read(name)


def _aab_signature_names(archive):
    """Return META-INF JAR signature block names inside an AAB."""
    names = []
    for name in archive.namelist():
        normalized = name.replace('\\', '/')
        parts = normalized.split('/')
        if len(parts) != 2 or parts[0].upper() != 'META-INF':
            continue
        if parts[1].lower().endswith(AAB_SIGNATURE_SUFFIXES):
            names.append(name)
    return names


def _certs_from_pkcs7(blob):
    """Extract DER certificates from a JAR PKCS#7 signature block."""
    certs = []
    try:
        content_info = cms.ContentInfo.load(blob)
        if content_info['content_type'].native != 'signed_data':
            return certs
        bag = content_info['content']['certificates']
        if not bag:
            return certs
        for item in bag:
            if item.name == 'certificate':
                certs.append(item.chosen.dump())
    except Exception:
        logger.warning('Failed to parse an AAB signature block')
    return certs


def _public_key_der(cert_der):
    """Return SubjectPublicKeyInfo DER for a certificate."""
    cert = x509.load_der_x509_certificate(cert_der)
    return cert.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def aab_manifest_text(aab_path):
    """Read META-INF/MANIFEST.MF from the original AAB."""
    try:
        with zipfile.ZipFile(aab_path) as archive:
            for name in archive.namelist():
                if name.replace('\\', '/').upper() == 'META-INF/MANIFEST.MF':
                    data = _aab_member_bytes(archive, name)
                    return data.decode('utf-8', 'ignore')
    except Exception:
        logger.warning('Failed to read AAB manifest')
    return ''


def _unsigned_cert_data():
    """Certificate payload used when no signature is present."""
    signature_versions = base_signature_versions(False)
    certlist = ['Binary is not signed', 'Missing certificate']
    certlist.extend(
        f'{k} signature: {v}' for k, v in signature_versions.items())
    return {
        'cert_data': '\n'.join(certlist),
        'signed': False,
        **signature_versions,
        'min_sdk': None,
        'aab_jar': False,
    }


def aab_cert_data(checksum, aab_path):
    """Read JAR signing certificates from the original AAB.

    MobSF converts an AAB to an unsigned APK before APK analysis, so the
    converted package cannot answer whether the uploaded bundle was signed.
    """
    if not aab_jar_verified(checksum, aab_path):
        return _unsigned_cert_data()

    certs = []
    seen = set()
    try:
        with zipfile.ZipFile(aab_path) as archive:
            for name in _aab_signature_names(archive):
                blob = _aab_member_bytes(archive, name)
                for cert in _certs_from_pkcs7(blob):
                    if cert not in seen:
                        seen.add(cert)
                        certs.append(cert)
    except Exception as exp:
        msg = 'Failed to parse AAB code signing certificate'
        logger.exception(msg)
        append_scan_status(checksum, msg, repr(exp))
        return _unsigned_cert_data()

    if not certs:
        return _unsigned_cert_data()

    signature_versions = base_signature_versions(False)
    # AAB uses JAR signing, the same family as the APK v1 scheme.
    signature_versions['v1'] = True
    certlist = ['Binary is signed']
    certlist.extend(
        f'{k} signature: {v}' for k, v in signature_versions.items())
    for cert in certs:
        certlist.extend(safe_cert_details(cert))
        try:
            certlist.extend(safe_pub_key_details(_public_key_der(cert)))
        except Exception:
            logger.warning('Failed to parse an AAB public key, skipping it')
    certlist.append(f'Found {len(certs)} unique certificates')
    return {
        'cert_data': '\n'.join(certlist),
        'signed': True,
        **signature_versions,
        'min_sdk': None,
        'aab_jar': True,
    }


def prefer_original_aab_cert(app_dic, cert_data):
    """Use the original AAB signature when the converted APK is unsigned."""
    if cert_data.get('signed'):
        return cert_data
    aab_path = original_aab_path(app_dic)
    if not aab_path:
        return cert_data
    msg = 'Reading AAB JAR signature from original bundle'
    logger.info(msg)
    append_scan_status(app_dic['md5'], msg)
    return aab_cert_data(app_dic['md5'], aab_path)


def get_api_level(man_dict, cert_data):
    """Get the API level from the manifest or the signing block."""
    for min_sdk in (man_dict.get('min_sdk'), cert_data.get('min_sdk')):
        if not min_sdk:
            continue
        try:
            return int(min_sdk)
        except (TypeError, ValueError):
            logger.warning('Invalid minSdkVersion, ignoring it')
    # API level unknown
    return None


def cert_info(app_dic, man_dict):
    """Return certificate information."""
    try:
        msg = 'Reading Code Signing Certificate'
        logger.info(msg)
        append_scan_status(app_dic['md5'], msg)
        a = app_dic.get('androguard_apk')
        manifestfile = None
        manidat = ''
        files = []
        summary = {HIGH: 0, WARNING: 0, INFO: 0}

        if a:
            cert_data = get_cert_data(
                app_dic['md5'],
                a, app_dic['app_path'],
                app_dic['tools_dir'])
        else:
            logger.warning('androguard certificate parsing failed,'
                           ' switching to apksigtool')
            cert_data = apksigtool_cert(
                app_dic['md5'],
                app_dic['app_path'],
                app_dic['tools_dir'])

        # bundletool conversion drops the AAB JAR signature.
        cert_data = prefer_original_aab_cert(app_dic, cert_data)

        cert_path = os.path.join(app_dic['app_dir'], 'META-INF/')
        if os.path.exists(cert_path):
            files = [f for f in os.listdir(
                cert_path) if os.path.isfile(os.path.join(cert_path, f))]
        if 'MANIFEST.MF' in files:
            manifestfile = os.path.join(cert_path, 'MANIFEST.MF')
        if manifestfile:
            with open(manifestfile, 'r',
                      encoding='utf-8', errors='ignore') as manifile:
                manidat = manifile.read()
        if not manidat:
            aab_path = original_aab_path(app_dic)
            if aab_path:
                manidat = aab_manifest_text(aab_path)
        sha256_digest = bool(re.findall(r'SHA-256-Digest', manidat))
        findings = []
        if cert_data['signed']:
            summary[INFO] += 1
            findings.append((
                INFO,
                'Application is signed with a code '
                'signing certificate',
                'Signed Application'))
        else:
            summary[HIGH] += 1
            findings.append((
                HIGH,
                'Code signing certificate not found',
                'Missing Code Signing certificate'))

        api_level = get_api_level(man_dict, cert_data)

        # Janus applies to an installed APK. An AAB JAR signature is not the
        # signing scheme of APKs later generated from that bundle.
        if cert_data['v1'] and api_level and not cert_data.get('aab_jar'):
            status = HIGH
            summary[HIGH] += 1
            if ((cert_data['v2'] or cert_data['v3'] or cert_data.get('v3.1'))
                    and api_level < ANDROID_8_1_LEVEL):
                status = WARNING
                summary[HIGH] -= 1
                summary[WARNING] += 1
            findings.append((
                status,
                'Application is signed with v1 signature scheme, '
                'making it vulnerable to Janus vulnerability on '
                'Android 5.0-8.0, if signed only with v1 signature'
                ' scheme. Applications running on Android 5.0-7.0'
                ' signed with v1, and v2/v3 '
                'scheme is also vulnerable.',
                'Application vulnerable to Janus Vulnerability'))
        if re.findall(r'CN=Android Debug', cert_data['cert_data']):
            summary[HIGH] += 1
            findings.append((
                HIGH,
                'Application signed with a debug certificate. '
                'Production application must not be shipped '
                'with a debug certificate.',
                'Application signed with debug certificate'))
        if re.findall(r'Hash Algorithm: sha1', cert_data['cert_data']):
            status = HIGH
            summary[HIGH] += 1
            desc = (
                'Application is signed with SHA1withRSA. '
                'SHA1 hash algorithm is known to have '
                'collision issues.')
            title = 'Certificate algorithm vulnerable to hash collision'
            if sha256_digest:
                status = WARNING
                summary[HIGH] -= 1
                summary[WARNING] += 1
                desc += (
                    ' The manifest file indicates SHA256withRSA'
                    ' is in use.')
                title = ('Certificate algorithm might be '
                         'vulnerable to hash collision')
            findings.append((status, desc, title))
        if re.findall(r'Hash Algorithm: md5', cert_data['cert_data']):
            status = HIGH
            summary[HIGH] += 1
            desc = (
                'Application is signed with MD5. '
                'MD5 hash algorithm is known to have '
                'collision issues.')
            title = 'Certificate algorithm vulnerable to hash collision'
            findings.append((status, desc, title))
        return {
            'certificate_info': cert_data['cert_data'],
            'certificate_findings': findings,
            'certificate_summary': summary,
        }
    except Exception as exp:
        msg = 'Reading Code Signing Certificate'
        logger.exception(msg)
        append_scan_status(app_dic['md5'], msg, repr(exp))
        # Keep the shape consumers expect, even when analysis fails.
        return {
            'certificate_info': '',
            'certificate_findings': [],
            'certificate_summary': {},
        }
