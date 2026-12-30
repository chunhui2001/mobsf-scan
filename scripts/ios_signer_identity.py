#!/usr/bin/env python3
"""Read iOS IPA signer identity and resolve a matching Apple ID email.

The IPA stores team name and the certificate common name. The Apple ID email
is not inside the package; on macOS it can be recovered from a local Apple
Development / Distribution certificate that shares the same Team ID and UID.
"""

from __future__ import annotations

import plistlib
import re
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_CN_RE = re.compile(r"(?:^|,\s*)CN=([^,]+)")
_OU_RE = re.compile(r"(?:^|,\s*)OU=([A-Z0-9]{10})(?:,|$)")
_UID_RE = re.compile(r"(?:^|,\s*)UID=([A-Z0-9]+)(?:,|$)")
_DEV_ID_RE = re.compile(r"\(([A-Z0-9]{10})\)\s*$")
_TEAM_OU_RE = re.compile(r"Organizational Unit:\s*([A-Z0-9]{10})")
_USER_ID_RE = re.compile(r"User ID:\s*([A-Z0-9]+)")
_DN_CN_RE = re.compile(r"Common Name:\s*([^,]+)")
_CERT_PREFIXES = (
    "Apple Development:",
    "Apple Distribution:",
    "iPhone Developer:",
    "iPhone Distribution:",
)

CertLoader = Callable[[], list[dict[str, str]]]


def empty_signer_identity() -> dict[str, str | bool]:
    return {
        "signed": False,
        "authority": "",
        "apple_id": "",
        "team_name": "",
        "team_id": "",
        "uid": "",
    }


def _text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _parse_mobileprovision_bytes(raw: bytes) -> dict:
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        loaded = plistlib.loads(raw[start : end + len(b"</plist>")])
    except Exception:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _parse_cert_subject(subject: str) -> dict[str, str]:
    text = subject.strip()
    if text.lower().startswith("subject="):
        text = text.split("=", 1)[1].strip()
    cn_match = _CN_RE.search(text)
    ou_match = _OU_RE.search(text)
    uid_match = _UID_RE.search(text)
    authority = cn_match.group(1).strip() if cn_match else ""
    return {
        "subject": text,
        "authority": authority,
        "team_id": ou_match.group(1) if ou_match else "",
        "uid": uid_match.group(1) if uid_match else "",
        "developer_id": _developer_id(authority),
        "apple_id": _email_in(authority),
    }


def _developer_id(authority: str) -> str:
    match = _DEV_ID_RE.search(authority or "")
    return match.group(1) if match else ""


def _email_in(value: str) -> str:
    match = _EMAIL_RE.search(value or "")
    return match.group(0) if match else ""


def _openssl_subject(cert_bytes: bytes, inform: str) -> str:
    try:
        proc = subprocess.run(
            [
                "openssl",
                "x509",
                "-inform",
                inform,
                "-noout",
                "-subject",
                "-nameopt",
                "RFC2253",
            ],
            input=cert_bytes,
            capture_output=True,
            check=False,
        )
    except OSError:
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.decode("utf-8", "replace").strip()


def _parse_codesign_dump(text: str) -> dict[str, str]:
    parsed = {"authority": "", "team_id": ""}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Authority=") and not parsed["authority"]:
            authority = line.split("=", 1)[1].strip()
            if authority.startswith(_CERT_PREFIXES):
                parsed["authority"] = authority
        elif line.startswith("TeamIdentifier="):
            parsed["team_id"] = line.split("=", 1)[1].strip()
    return parsed


def _codesign_identity(binary: Path) -> dict[str, str]:
    try:
        proc = subprocess.run(
            ["codesign", "-dv", "--verbose=4", str(binary)],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return {"authority": "", "team_id": ""}
    return _parse_codesign_dump((proc.stdout or "") + (proc.stderr or ""))


def _payload_app_name(names: list[str]) -> str:
    for name in names:
        parts = name.replace("\\", "/").split("/")
        if len(parts) >= 2 and parts[0] == "Payload" and parts[1].endswith(".app"):
            return parts[1]
    return ""


def _read_zip_plist(archive: zipfile.ZipFile, member: str) -> dict:
    try:
        loaded = plistlib.loads(archive.read(member))
    except Exception:
        return {}
    return loaded if isinstance(loaded, dict) else {}


def extract_ipa_signer(ipa_path: Path) -> dict[str, str | bool]:
    """Return signer fields embedded in an IPA. Does not look up Apple ID."""
    info = empty_signer_identity()
    try:
        with zipfile.ZipFile(ipa_path) as archive:
            names = archive.namelist()
            app_name = _payload_app_name(names)
            if not app_name:
                return info
            prefix = f"Payload/{app_name}"
            provision_name = f"{prefix}/embedded.mobileprovision"
            info_name = f"{prefix}/Info.plist"
            signed = provision_name in names or any(
                name.startswith(f"{prefix}/_CodeSignature/") for name in names
            )
            team_name = ""
            team_id = ""
            uid = ""
            authority = ""
            if provision_name in names:
                profile = _parse_mobileprovision_bytes(archive.read(provision_name))
                team_name = _text(profile.get("TeamName"))
                team_ids = profile.get("TeamIdentifier")
                if isinstance(team_ids, (list, tuple)) and team_ids:
                    team_id = _text(team_ids[0])
                elif team_ids:
                    team_id = _text(team_ids)
                certs = profile.get("DeveloperCertificates")
                if isinstance(certs, (list, tuple)):
                    for cert_der in certs:
                        if not isinstance(cert_der, (bytes, bytearray)):
                            continue
                        parsed = _parse_cert_subject(
                            _openssl_subject(bytes(cert_der), "DER")
                        )
                        if parsed["authority"]:
                            authority = parsed["authority"]
                            uid = parsed["uid"] or uid
                            team_id = team_id or parsed["team_id"]
                            break
            executable = ""
            if info_name in names:
                executable = _text(_read_zip_plist(archive, info_name).get(
                    "CFBundleExecutable"
                ))
            if executable and Path(executable).name == executable:
                member = f"{prefix}/{executable}"
                if member in names:
                    with tempfile.TemporaryDirectory() as tmp:
                        binary = Path(tmp) / executable
                        binary.write_bytes(archive.read(member))
                        codesign = _codesign_identity(binary)
                        authority = codesign["authority"] or authority
                        team_id = team_id or codesign["team_id"]
                        if codesign["authority"] or codesign["team_id"]:
                            signed = True
    except (OSError, zipfile.BadZipFile):
        return empty_signer_identity()

    if not signed and not (authority or team_id or team_name):
        return info
    info["signed"] = True
    info["authority"] = authority
    info["team_name"] = team_name
    info["team_id"] = team_id
    info["uid"] = uid
    info["apple_id"] = _email_in(authority)
    return info


def _split_pems(blob: bytes) -> list[bytes]:
    return re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        blob,
        re.S,
    )


def load_local_apple_certificates() -> list[dict[str, str]]:
    """Return local Apple signing certificates from the macOS keychain."""
    pems: list[bytes] = []
    for common_name in ("Apple Development", "Apple Distribution",
                        "iPhone Developer", "iPhone Distribution"):
        try:
            proc = subprocess.run(
                ["security", "find-certificate", "-a", "-c", common_name, "-p"],
                capture_output=True,
                check=False,
            )
        except OSError:
            return []
        if proc.returncode == 0 and proc.stdout:
            pems.extend(_split_pems(proc.stdout))
    seen: set[str] = set()
    certs: list[dict[str, str]] = []
    for pem in pems:
        parsed = _parse_cert_subject(_openssl_subject(pem, "PEM"))
        key = parsed["subject"]
        if not parsed["authority"] or key in seen:
            continue
        seen.add(key)
        certs.append(parsed)
    return certs


def _cert_matches(identity: dict[str, str | bool], cert: dict[str, str]) -> bool:
    team_id = _text(identity.get("team_id"))
    uid = _text(identity.get("uid"))
    developer_id = _developer_id(_text(identity.get("authority")))
    if team_id and cert.get("team_id") and cert["team_id"] != team_id:
        return False
    if uid and cert.get("uid") and cert["uid"] != uid:
        return False
    if developer_id and cert.get("developer_id") and cert["developer_id"] != developer_id:
        return False
    if team_id and cert.get("team_id") == team_id:
        return True
    if uid and cert.get("uid") == uid:
        return True
    if developer_id and cert.get("developer_id") == developer_id:
        return True
    return False


def resolve_apple_id(
    identity: dict[str, str | bool],
    certificates: list[dict[str, str]] | None = None,
    loader: CertLoader | None = None,
) -> str:
    """Return the Apple ID email for a signed identity, if it can be resolved."""
    current = _email_in(_text(identity.get("authority")))
    if current:
        return current
    if not identity.get("signed"):
        return ""
    certs = certificates if certificates is not None else (loader or load_local_apple_certificates)()
    emails: list[str] = []
    for cert in certs:
        if not _cert_matches(identity, cert):
            continue
        email = cert.get("apple_id") or _email_in(cert.get("authority") or "")
        if email and email not in emails:
            emails.append(email)
    return emails[0] if emails else ""


def inspect_ipa_signer(
    ipa_path: Path,
    certificates: list[dict[str, str]] | None = None,
    loader: CertLoader | None = None,
) -> dict[str, str | bool]:
    """Inspect an IPA and fill Apple ID when a matching local cert exists."""
    info = extract_ipa_signer(ipa_path)
    if not info.get("signed"):
        return info
    info["apple_id"] = resolve_apple_id(info, certificates=certificates, loader=loader)
    return info


def parse_report_signer(code_signing: str) -> dict[str, str]:
    """Parse MobSF iOS code_signing text into authority / team fields."""
    parsed = {
        "authority": "",
        "team_name": "",
        "team_id": "",
        "uid": "",
        "signer": "",
    }
    if not code_signing:
        return parsed
    for raw_line in str(code_signing).splitlines():
        line = raw_line.strip()
        if line.startswith("Signer:"):
            parsed["signer"] = line.split(":", 1)[1].strip()
        elif line.startswith("Team Name:"):
            parsed["team_name"] = line.split(":", 1)[1].strip()
        elif line.startswith("Team ID:"):
            parsed["team_id"] = line.split(":", 1)[1].strip()
    signer = parsed["signer"]
    cn_match = _DN_CN_RE.search(signer)
    parsed["authority"] = cn_match.group(1).strip() if cn_match else signer
    uid_match = _USER_ID_RE.search(signer)
    if uid_match:
        parsed["uid"] = uid_match.group(1)
    if not parsed["team_id"]:
        ou_match = _TEAM_OU_RE.search(signer)
        if ou_match:
            parsed["team_id"] = ou_match.group(1)
    return parsed
