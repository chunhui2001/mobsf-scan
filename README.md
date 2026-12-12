# mobsf-scan

基于 [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF) **源代码**本地构建的移动安装包（APK / AAB / IPA）安全扫描工具。

- `mobsf/`：MobSF 源代码（本仓库直接纳入，普通 `git clone` 即可，无需 submodule）
- `docker-compose.yml`：从源代码构建镜像 `mobsf-scan/mobsf:local`
- `scripts/mobsf_scan.py`：REST API 扫描 + JSON/PDF/评分卡报告 + 发布门禁
- `scripts/extract_check.sh`：解压检查（Bundle、Source Map、密钥文件、关键字、Gitleaks）

## 快速开始

```bash
git clone <本仓库 URL> mobsf-scan
cd mobsf-scan
make init          # 生成 .env（含随机 API Key）
make build         # 从源代码构建镜像（首次约 10-20 分钟）
make up            # 启动并等待就绪 → http://127.0.0.1:$MOBSF_PORT （mobsf / mobsf）
make scan FILE=~/Downloads/app-release.apk
make check FILE=~/Downloads/app-release.ipa
```

完整说明见 [docs/用户手册.md](docs/用户手册.md)。
