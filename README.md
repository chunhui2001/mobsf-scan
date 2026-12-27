# mobsf-scan

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/chunhui2001/mobsf-scan)](https://github.com/chunhui2001/mobsf-scan/releases/tag/v1.0.0)
[![MobSF](https://img.shields.io/badge/MobSF-4.7.2-1a73e8)](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
[![Pages](https://img.shields.io/badge/site-GitHub%20Pages-2088FF?logo=github)](https://chunhui2001.github.io/mobsf-scan/)

**English** | [中文](README.zh-CN.md)

Local, source-built [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) for scanning mobile installers — **APK / AAB / IPA** — with CLI reports, an unzip/secrets check, and extra report tabs for signing, install QR, and anti-capture (AntiSPY).

Clone once. No git submodule. Build the image from `mobsf/` and scan.

[Website & roadmap](https://chunhui2001.github.io/mobsf-scan/) · [User handbook (zh)](docs/用户手册.md) · [Changelog](CHANGELOG.md)

## Why

Upstream MobSF is the analysis engine. This repo is a **self-hosted workstation** around a vendored 4.7.2 tree:

- Docker image built from the sources in this repository (`mobsf-scan/mobsf:local`)
- One Makefile for init, build, up, scan, and extract check
- REST client that writes JSON, PDF, scorecard, and (for APK) AntiSPY output
- Report UI extras: public install QR, signing details, Frida / capture / emulator guides

It is not a replacement for MobSF. Analysis still runs inside the container.

## Features

- **Static scan** of `.apk`, `.aab`, `.ipa`, `.xapk`, `.apks`, `.zip`, `.appx`
- **Reports:** `report.json`, `scorecard.json`, `report.pdf` under `reports/{stem}-{hash8}/`
- **Extract check:** JS bundles, source maps, keystores, keyword grep, optional [Gitleaks](https://github.com/gitleaks/gitleaks)
- **AntiSPY** (APK): local anti-capture checkup, persisted to the web report
- **Signing tab:** APK / AAB / IPA certificates; AAB signatures read from the original bundle
- **Install landing:** QR share plus platform install notes
- **Optional object storage:** S3 / MinIO / RustFS backup and empty-DB restore
- **Advisory gate:** High count and AppSec score are printed; a successful scan still exits `0`

## Architecture

```text
APK / AAB / IPA
  ├─ make scan   → scripts/mobsf_scan.py  → MobSF REST API
  ├─ make check  → scripts/extract_check.sh  (unzip + grep + gitleaks)
  └─ make antispy → scripts/anti_spy_check.py  (APK only)

docker compose  builds  ./mobsf  →  mobsf-scan/mobsf:local
```

| Path | Role |
| --- | --- |
| `mobsf/` | MobSF 4.7.2 sources, vendored (not a submodule) |
| `docker-compose.yml` | Build and run the local image |
| `scripts/mobsf_scan.py` | Upload, scan, download reports, print scorecard |
| `scripts/extract_check.sh` | Offline unpack and secret hunt |
| `scripts/anti_spy_check.py` | APK anti-capture checkup |

## Quick start

Requires Docker, Python 3.9+, `make`, `curl`, `unzip`. First image build takes about 10–20 minutes.

```bash
git clone https://github.com/chunhui2001/mobsf-scan.git
cd mobsf-scan
make init          # write .env with a random API key
make build         # docker compose build from ./mobsf
make up            # wait until http://127.0.0.1:$MOBSF_PORT is up
                   # default login: mobsf / mobsf
make scan FILE=~/Downloads/app-release.apk
make check FILE=~/Downloads/app-release.ipa
```

Rescan with cache bypass:

```bash
make scan FILE=~/Downloads/app-release.aab ARGS=--rescan
```

AntiSPY only (APK):

```bash
make antispy FILE=~/Downloads/app-release.apk
```

## Usage

```text
python3 scripts/mobsf_scan.py FILE... [options]
```

| Option | Default | Notes |
| --- | --- | --- |
| `-o`, `--output` | `./reports` | Per-file subdirectory `{stem}-{hash8}` |
| `--server` | `MOBSF_URL` or `http://127.0.0.1:$MOBSF_PORT` | Running MobSF |
| `--max-high` | `MOBSF_MAX_HIGH` (`0`) | Advisory High-finding cap |
| `--min-score` | `MOBSF_MIN_SCORE` (`0`) | Advisory AppSec score floor |
| `--no-pdf` | | Skip PDF download |
| `--no-anti-spy` | | Skip AntiSPY (APK only) |
| `--rescan` | | Force re-scan |
| `--timeout` | `3600` | Seconds per HTTP call |

The publish gate is **advisory**. `--max-high` / `--min-score` (and the matching env vars) only change the printed line. Exit code `0` means the scan and report download succeeded.

Copy [`.env.example`](.env.example) via `make init`. Notable keys: `MOBSF_API_KEY`, `MOBSF_PORT`, `MOBSF_PUBLIC_DOMAIN`, `MOBSF_STORAGE_BACKEND`.

## Documentation

- [Website & roadmap](https://chunhui2001.github.io/mobsf-scan/)
- [User handbook (Chinese)](docs/用户手册.md)
- [Upstream MobSF docs](https://mobsf.github.io/docs/)

## Credits

Static and dynamic analysis is [Mobile Security Framework (MobSF)](https://github.com/MobSF/Mobile-Security-Framework-MobSF) 4.7.2, vendored under `mobsf/` and patched in this repository (signing tab, AntiSPY, public install, object storage, scan progress, in-report guides).

## License

[GNU General Public License v3.0](LICENSE). Required because this repository includes MobSF, which is GPL-3.0-only.
