#!/usr/bin/env bash
# 解压 APK / AAB / IPA，执行快速 grep 排查、Source Map 检查，以及（若已安装）Gitleaks 扫描。
# 用法: scripts/extract_check.sh <app.apk|app.aab|app.ipa> [输出目录]
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "用法: $0 <app.apk|app.aab|app.ipa> [输出目录]" >&2
  exit 1
fi

PKG="$1"
[[ -f "$PKG" ]] || { echo "[x] 文件不存在: $PKG" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="$(basename "$PKG")"
OUT="${2:-$ROOT/work/${NAME%.*}}"
EXTRACT="$OUT/extract"

rm -rf "$EXTRACT"
mkdir -p "$EXTRACT"
echo "[*] 解压 $NAME -> $EXTRACT"
unzip -qo "$PKG" -d "$EXTRACT"

echo
echo "== JS Bundle / Hermes =="
find "$EXTRACT" -type f \( -name '*.bundle' -o -name 'main.jsbundle' -o -name '*.hbc' \) | sed "s|$EXTRACT/||" || true

echo
echo "== Source Map（不应出现在发布包中） =="
MAPS="$(find "$EXTRACT" -type f \( -name '*.map' -o -iname '*.sourcemap' \) | sed "s|$EXTRACT/||")"
if [[ -n "$MAPS" ]]; then echo "$MAPS"; echo "[!] 发现 Source Map"; else echo "未发现"; fi

echo
echo "== 签名私钥（不应出现在发布包中） =="
KEYS="$(find "$EXTRACT" -type f \( -name '*.jks' -o -name '*.keystore' -o -name '*.p12' -o -name '*.pem' -o -name '*.key' \) | sed "s|$EXTRACT/||")"
if [[ -n "$KEYS" ]]; then echo "$KEYS"; echo "[!] 发现疑似密钥文件"; else echo "未发现"; fi

case "${NAME##*.}" in
  ipa)
    APP="$(find "$EXTRACT/Payload" -maxdepth 1 -name '*.app' -type d | head -1)"
    if [[ -n "$APP" ]]; then
      echo
      echo "== Info.plist 关键项 =="
      plutil -p "$APP/Info.plist" | grep -E 'NSAppTransportSecurity|NSAllowsArbitraryLoads|CFBundleURLSchemes|CFBundleIdentifier' -A3 || true
      echo
      echo "== Entitlements =="
      codesign -d --entitlements :- "$APP" 2>/dev/null || echo "（未签名或无法读取）"
    fi
    ;;
  apk)
    if command -v apkanalyzer >/dev/null; then
      echo
      echo "== Manifest 关键属性 =="
      apkanalyzer manifest print "$PKG" | grep -E 'debuggable|allowBackup|usesCleartextTraffic|exported="true"' || true
    fi
    ;;
esac

echo
echo "== 关键字 grep（初步排查，可能有误报/漏报） =="
GREP_OUT="$OUT/grep-hits.txt"
LC_ALL=C grep -RnaoiE \
  '[A-Za-z0-9_.-]*(api[_-]?key|secret|password|private[_-]?key|access[_-]?token|localhost|staging)[A-Za-z0-9_.:/=-]{0,40}|BEGIN (RSA |EC )?PRIVATE KEY|AKIA[0-9A-Z]{16}' \
  "$EXTRACT" | sed "s|$EXTRACT/||" > "$GREP_OUT" 2>/dev/null || true
echo "命中 $(wc -l < "$GREP_OUT" | tr -d ' ') 处，详见 $GREP_OUT"
echo "高频关键字 Top 15:"
cut -d: -f3- "$GREP_OUT" | sort | uniq -c | sort -rn | head -15

if command -v gitleaks >/dev/null; then
  echo
  echo "== Gitleaks =="
  gitleaks dir "$EXTRACT" --no-banner --redact \
    --report-format json --report-path "$OUT/gitleaks.json" --exit-code 0 || true
  echo "报告: $OUT/gitleaks.json"
else
  echo
  echo "[i] 未安装 gitleaks，跳过（brew install gitleaks）"
fi
