# mobsf-scan

基于 [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) **源代码**本地构建的移动安装包（APK / AAB / IPA）安全扫描工具。

- `mobsf/`：MobSF 官方源代码（git submodule，`git submodule update --init` 获取，`make update` 更新）
- `docker-compose.yml`：从源代码构建镜像 `mobsf-scan/mobsf:local`，仅绑定 `127.0.0.1`
- `scripts/mobsf_scan.py`：REST API 扫描 + JSON/PDF/评分卡报告 + 发布门禁
- `scripts/extract_check.sh`：解压检查（Bundle、Source Map、密钥文件、关键字、Gitleaks）

## 快速开始

```bash
make init          # 生成 .env（含随机 API Key）
make build         # 从源代码构建镜像（首次约 10-20 分钟）
make up            # 启动并等待就绪 → http://127.0.0.1:8000 （mobsf / mobsf）
make scan FILE=~/Downloads/app-release.apk
make check FILE=~/Downloads/app-release.ipa
```

完整说明见 [docs/用户手册.md](docs/用户手册.md)。
