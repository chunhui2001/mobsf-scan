# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-27

First tagged release. Local MobSF 4.7.2 workstation for APK / AAB / IPA scanning.

### Added

- Makefile workflow: `init`, `build`, `up`, `scan`, `check`, `antispy`
- Vendored [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) 4.7.2 under `mobsf/` (no submodule)
- CLI scanner (`scripts/mobsf_scan.py`): REST upload, JSON / PDF / scorecard, advisory publish gate
- Extract check (`scripts/extract_check.sh`): bundles, source maps, keystores, grep, optional Gitleaks
- AntiSPY anti-capture checkup for APK, with a report tab
- Public install landing with QR codes and platform notes
- Signing tab for APK / AAB / IPA; AAB signatures read from the original bundle
- Expo metadata (runtime, channel, `build_info`) on scan list and install pages
- Live scan progress with elapsed time and size-based estimate
- Optional S3 / MinIO / RustFS backup and empty-DB restore
- Docker rebuild cache for JDK and JADX
- In-report guides: Frida Server, mobile packet capture, emulator, AOSP rooted images
- Project site and roadmap on [GitHub Pages](https://chunhui2001.github.io/mobsf-scan/)

### Notes

- The publish gate prints High count and AppSec score only. A successful scan exits `0`.
- Docker Compose in this tree still expects an external `br0` network; treat that as lab-specific until a later release.

[1.0.0]: https://github.com/chunhui2001/mobsf-scan/releases/tag/v1.0.0
