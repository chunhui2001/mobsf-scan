SHELL := /bin/bash
-include .env
export
COMPOSE := docker compose
PY := python3
PY312 := /opt/homebrew/bin/python3.12
VENV := $(CURDIR)/mobsf/.venv
PYRIGHT_CFG := mobsf/pyrightconfig.json

.PHONY: help init build up down restart logs status android-emulators android-emulator-start android-install-apk scan antispy check clean venv venv-clean

help: ## 显示帮助
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS=":.*?## "}; {printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

init: ## 初始化 .env（自动生成 API Key）
	@if [ -f .env ]; then echo ".env 已存在"; else \
		sed "s/^MOBSF_API_KEY=.*/MOBSF_API_KEY=$$(openssl rand -hex 32)/" .env.example > .env && echo "已生成 .env"; fi

build: ## 从 MobSF 源代码构建镜像
	$(COMPOSE) build

up: ## 启动 MobSF 并等待就绪
	$(COMPOSE) up -d --force-recreate mobsf
	@echo "等待 MobSF 就绪..."; \
	for i in $$(seq 1 60); do \
		if curl -fs -o /dev/null http://127.0.0.1:$${MOBSF_PORT:-8000}/login/; then echo "MobSF 已就绪: http://127.0.0.1:$${MOBSF_PORT:-8000}"; exit 0; fi; \
		sleep 5; done; echo "启动超时，请执行 make logs 查看"; exit 1

down: ## 停止 MobSF
	$(COMPOSE) down

restart: down up ## 重启 MobSF

logs: ## 查看日志
	$(COMPOSE) logs -f --tail=200

status: ## 查看容器状态
	$(COMPOSE) ps

android-emulators: ## 列出本机 Android 模拟器
	emulator -list-avds

android-emulator-start: ## 启动指定 Android 模拟器: make android-emulator-start NAME=Pixel_10_Pro
	@#adb devices
	@#adb -s emulator-5554 emu kill
	@emulator -avd "Pixel_10a"

# 安装到当前 adb 默认设备
## 安装指定 APK 到模拟器: make android-install-apk APK=path/to/app.apk
android-install-apk:
	@test -n "$(APK)" || (echo "用法: make android-install-apk APK=path/to/app.apk" && exit 1)
	@adb install -r "$(APK)"

# make scan FILE=/Users/keesh/workspace/arko_app/arko_mobile/output/arko_mobile-1.0.0-11.aab ARGS=--rescan
# make scan FILE=/Users/keesh/workspace/arko_app/arko_mobile/output/arkomobile-unsigned.ipa ARGS=--rescan
# make check FILE=/Users/keesh/workspace/arko_app/arko_mobile/output/arkomobile-unsigned.ipa
# make scan FILE=/Users/keesh/workspace/arko_app/arko_mobile/output/app-release.apk
# make check FILE=/Users/keesh/workspace/arko_app/arko_mobile/output/app-release.apk
scan: ## 扫描安装包: make scan FILE=path/to/app.apk
	@test -n "$(FILE)" || (echo "用法: make scan FILE=app.apk" && exit 1)
	$(PY) scripts/mobsf_scan.py $(FILE) $(ARGS)

antispy: ## 仅做防抓包体检: make antispy FILE=path/to/app.apk
	@test -n "$(FILE)" || (echo "用法: make antispy FILE=app.apk" && exit 1)
	$(PY) scripts/anti_spy_check.py $(FILE)

check: ## 解压 + grep + Gitleaks: make check FILE=path/to/app.ipa
	@test -n "$(FILE)" || (echo "用法: make check FILE=app.ipa" && exit 1)
	scripts/extract_check.sh $(FILE)

clean: ## 删除本地报告与解压目录
	rm -rf reports work

install0: ## 安装 MobSF 本地依赖到 mobsf/.venv（供 Zed 解析导入，较慢）
	brew list libxmlsec1 >/dev/null 2>&1 || brew install libxmlsec1 pkg-config
	test -x $(VENV)/bin/python || $(PY312) -m venv $(VENV)
	$(VENV)/bin/pip install --upgrade pip poetry
	cd mobsf && POETRY_VIRTUALENVS_CREATE=false VIRTUAL_ENV=$(VENV) PATH=$(VENV)/bin:$$PATH \
		$(VENV)/bin/poetry install --only main --no-root
	printf '{\n  "venvPath": ".",\n  "venv": ".venv",\n  "typeCheckingMode": "off"\n}\n' > $(PYRIGHT_CFG)
	@echo "完成。请在 Zed 中执行 editor: restart language server"

venv-clean: ## 删除 mobsf/.venv，恢复为忽略 MobSF 源码诊断
	rm -rf $(VENV)
	printf '{\n  "ignore": ["."],\n  "typeCheckingMode": "off",\n  "reportMissingImports": "none",\n  "reportMissingModuleSource": "none"\n}\n' > $(PYRIGHT_CFG)
