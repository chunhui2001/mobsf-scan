#!/usr/bin/env python3
"""Tests for host-side IPA signer identity and Apple ID lookup."""

from __future__ import annotations

import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from ios_signer_identity import (
    inspect_ipa_signer,
    parse_report_signer,
    resolve_apple_id,
)


SIGNED_REPORT = "\n".join((
    "Signer: User ID: 3L785CCHH8, Common Name: "
    "Apple Development: chunhui Zhang (57U9X95X2G), "
    "Organizational Unit: ZA4H8Z97BV, Organization: chunhui Zhang, "
    "Country: US",
    "Team Name: chunhui Zhang",
    "Team ID: ZA4H8Z97BV",
))

MATCHING_EMAIL_CERT = {
    "authority": "Apple Development: signer@example.com (57U9X95X2G)",
    "team_id": "ZA4H8Z97BV",
    "uid": "3L785CCHH8",
    "developer_id": "57U9X95X2G",
    "apple_id": "signer@example.com",
}
OTHER_TEAM_CERT = {
    "authority": "Apple Development: other@example.com (TJRPG4YGUV)",
    "team_id": "Y2N8B86PXV",
    "uid": "Y74RT49Q7B",
    "developer_id": "TJRPG4YGUV",
    "apple_id": "other@example.com",
}


def _provision_bytes() -> bytes:
    plist = {
        "TeamName": "chunhui Zhang",
        "TeamIdentifier": ["ZA4H8Z97BV"],
        "DeveloperCertificates": [],
    }
    xml = plistlib.dumps(plist)
    return b"cms-prefix" + xml + b"cms-suffix"


def _write_ipa(path: Path, signed: bool) -> None:
    info = {
        "CFBundleExecutable": "DemoApp",
        "CFBundleIdentifier": "com.example.demo",
    }
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("Payload/DemoApp.app/Info.plist", plistlib.dumps(info))
        archive.writestr("Payload/DemoApp.app/DemoApp", b"macho")
        if signed:
            archive.writestr(
                "Payload/DemoApp.app/embedded.mobileprovision",
                _provision_bytes(),
            )
            archive.writestr(
                "Payload/DemoApp.app/_CodeSignature/CodeResources",
                b"codesign",
            )


class IpaSignerIdentityTests(unittest.TestCase):

    def test_resolve_apple_id_matches_team_and_ignores_other_team(self):
        identity = {
            "signed": True,
            "authority": "Apple Development: chunhui Zhang (57U9X95X2G)",
            "team_id": "ZA4H8Z97BV",
            "uid": "3L785CCHH8",
        }
        apple_id = resolve_apple_id(
            identity,
            certificates=[OTHER_TEAM_CERT, MATCHING_EMAIL_CERT],
        )
        self.assertEqual(apple_id, "signer@example.com")

    def test_resolve_apple_id_uses_email_already_in_certificate_cn(self):
        identity = {
            "signed": True,
            "authority": "Apple Development: signer@example.com (57U9X95X2G)",
            "team_id": "ZA4H8Z97BV",
            "uid": "3L785CCHH8",
        }
        self.assertEqual(
            resolve_apple_id(identity, certificates=[OTHER_TEAM_CERT]),
            "signer@example.com",
        )

    def test_unsigned_ipa_has_no_signer_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "unsigned.ipa"
            _write_ipa(ipa, signed=False)
            with patch(
                    "ios_signer_identity._codesign_identity",
                    return_value={"authority": "", "team_id": ""}):
                info = inspect_ipa_signer(ipa, certificates=[MATCHING_EMAIL_CERT])
        self.assertFalse(info["signed"])
        self.assertEqual(info["authority"], "")
        self.assertEqual(info["apple_id"], "")
        self.assertEqual(info["team_name"], "")

    def test_signed_ipa_reads_team_and_resolves_apple_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            ipa = Path(tmp) / "signed.ipa"
            _write_ipa(ipa, signed=True)
            with patch(
                    "ios_signer_identity._codesign_identity",
                    return_value={
                        "authority": (
                            "Apple Development: chunhui Zhang (57U9X95X2G)"),
                        "team_id": "ZA4H8Z97BV",
                    }):
                info = inspect_ipa_signer(
                    ipa,
                    certificates=[OTHER_TEAM_CERT, MATCHING_EMAIL_CERT],
                )
        self.assertTrue(info["signed"])
        self.assertEqual(
            info["authority"],
            "Apple Development: chunhui Zhang (57U9X95X2G)",
        )
        self.assertEqual(info["team_name"], "chunhui Zhang")
        self.assertEqual(info["team_id"], "ZA4H8Z97BV")
        self.assertEqual(info["apple_id"], "signer@example.com")

    def test_parse_report_signer(self):
        parsed = parse_report_signer(SIGNED_REPORT)
        self.assertEqual(
            parsed["authority"],
            "Apple Development: chunhui Zhang (57U9X95X2G)",
        )
        self.assertEqual(parsed["team_name"], "chunhui Zhang")
        self.assertEqual(parsed["team_id"], "ZA4H8Z97BV")
        self.assertEqual(parsed["uid"], "3L785CCHH8")


if __name__ == "__main__":
    unittest.main()
