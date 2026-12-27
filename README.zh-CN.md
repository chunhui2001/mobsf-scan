# mobsf-scan

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/chunhui2001/mobsf-scan)](https://github.com/chunhui2001/mobsf-scan/releases/tag/v1.0.0)
[![MobSF](https://img.shields.io/badge/MobSF-4.7.2-1a73e8)](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
[![Pages](https://img.shields.io/badge/site-GitHub%20Pages-2088FF?logo=github)](https://chunhui2001.github.io/mobsf-scan/)

[English](README.md) | **中文**

基于 [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) **源代码**本地构建的移动安装包（**APK / AAB / IPA**）安全扫描工具：CLI 出报告、解压密钥检查，以及签名、安装二维码、防抓包（AntiSPY）等报告页扩展。

普通 `git clone` 即可，无需 submodule。从 `mobsf/` 构建镜像后扫描。

[网站与路线图](https://chunhui2001.github.io/mobsf-scan/) · [用户手册](docs/用户手册.md) · [更新日志](CHANGELOG.md)

## 定位

上游 MobSF 是分析引擎。本仓库是围绕 **vendored 4.7.2 源码树** 的自托管工作台：

- 从本仓库源码构建 Docker 镜像 `mobsf-scan/mobsf:local`
- 一条 Makefile 覆盖初始化、构建、启动、扫描、解压检查
- REST 客户端写出 JSON、PDF、评分卡，APK 另出 AntiSPY
- 报告 UI：公开安装二维码、签名详情、Frida / 抓包 / 模拟器指南

它不是 MobSF 的替代品。分析仍在容器内完成。

## 特性

- **静态扫描** `.apk`、`.aab`、`.ipa`、`.xapk`、`.apks`、`.zip`、`.appx`
- **报告：** `report.json`、`scorecard.json`、`report.pdf`，目录 `reports/{stem}-{hash8}/`
- **解压检查：** JS Bundle、Source Map、密钥文件、关键字 grep、可选 [Gitleaks](https://github.com/gitleaks/gitleaks)
- **AntiSPY**（仅 APK）：本地防抓包体检，结果写入 Web 报告
- **签名页：** APK / AAB / IPA 证书；AAB 从原始 bundle 读签名
- **安装落地页：** 二维码分享 + 各平台安装说明
- **可选对象存储：** S3 / MinIO / RustFS 备份与空库恢复
- **提示性门禁：** 打印 High 数量与 AppSec 评分；扫描成功仍 **exit 0**

## 架构

```text
APK / AAB / IPA
  ├─ make scan    → scripts/mobsf_scan.py   → MobSF REST API
  ├─ make check   → scripts/extract_check.sh  （解压 + grep + gitleaks）
  └─ make antispy → scripts/anti_spy_check.py  （仅 APK）

docker compose  从  ./mobsf  构建  →  mobsf-scan/mobsf:local
```

| 路径 | 作用 |
| --- | --- |
| `mobsf/` | MobSF 4.7.2 源码（纳入本仓库，非 submodule） |
| `docker-compose.yml` | 构建并运行本地镜像 |
| `scripts/mobsf_scan.py` | 上传、扫描、下载报告、打印评分卡 |
| `scripts/extract_check.sh` | 离线解压与密钥排查 |
| `scripts/anti_spy_check.py` | APK 防抓包体检 |

## 快速开始

需要 Docker、Python 3.9+、`make`、`curl`、`unzip`。首次构建镜像约 10–20 分钟。

```bash
git clone https://github.com/chunhui2001/mobsf-scan.git
cd mobsf-scan
make init          # 生成 .env（含随机 API Key）
make build         # 从 ./mobsf 构建镜像
make up            # 等待 http://127.0.0.1:$MOBSF_PORT 就绪
                   # 默认登录：mobsf / mobsf
make scan FILE=~/Downloads/app-release.apk
make check FILE=~/Downloads/app-release.ipa
```

强制重扫：

```bash
make scan FILE=~/Downloads/app-release.aab ARGS=--rescan
```

仅做防抓包体检（APK）：

```bash
make antispy FILE=~/Downloads/app-release.apk
```

## 用法

```text
python3 scripts/mobsf_scan.py FILE... [options]
```

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `-o`, `--output` | `./reports` | 每文件子目录 `{stem}-{hash8}` |
| `--server` | `MOBSF_URL` 或 `http://127.0.0.1:$MOBSF_PORT` | 已启动的 MobSF |
| `--max-high` | `MOBSF_MAX_HIGH`（`0`） | High 数量参考上限（仅打印） |
| `--min-score` | `MOBSF_MIN_SCORE`（`0`） | 安全评分参考下限（仅打印） |
| `--no-pdf` | | 不下载 PDF |
| `--no-anti-spy` | | 跳过 AntiSPY（仅 APK） |
| `--rescan` | | 忽略缓存强制重扫 |
| `--timeout` | `3600` | 单次 HTTP 超时（秒） |

发布门禁是 **提示性的**。`--max-high` / `--min-score`（及对应环境变量）只改变打印行。退出码 `0` 表示扫描与报告下载成功。

用 `make init` 从 [`.env.example`](.env.example) 生成配置。常用项：`MOBSF_API_KEY`、`MOBSF_PORT`、`MOBSF_PUBLIC_DOMAIN`、`MOBSF_STORAGE_BACKEND`。

## 文档

- [网站与路线图](https://chunhui2001.github.io/mobsf-scan/)
- [用户手册](docs/用户手册.md)
- [上游 MobSF 文档](https://mobsf.github.io/docs/)

## 致谢

静态与动态分析来自 [Mobile Security Framework (MobSF)](https://github.com/MobSF/Mobile-Security-Framework-MobSF) 4.7.2，源码位于 `mobsf/`，本仓库另有本地补丁（签名页、AntiSPY、公开安装、对象存储、扫描进度、报告内指南）。

## 许可证

[GNU General Public License v3.0](LICENSE)。本仓库包含 MobSF（GPL-3.0-only），因此整体采用 GPLv3。
