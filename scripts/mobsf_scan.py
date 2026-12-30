#!/usr/bin/env python3
"""通过 MobSF REST API 扫描 APK / AAB / IPA，输出 JSON / PDF / 评分卡，并执行发布门禁。

仅依赖 Python 3.9+ 标准库。
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.client import HTTPResponse
from pathlib import Path
from typing import cast, final

from anti_spy_check import AnalyzeResult
from ios_signer_identity import inspect_ipa_signer


def queued_scan_status(
    tasks: object, file_hash: str, task_id: str | None = None
) -> str | None:
    """Return 'ok', 'fail', or None while the queued scan is still running."""
    if not isinstance(tasks, list):
        return None
    for item in tasks:
        if not isinstance(item, dict):
            continue
        checksum = str(item.get("checksum") or "")
        tid = str(item.get("task_id") or "")
        if checksum != file_hash and (not task_id or tid != task_id):
            continue
        status = str(item.get("status") or "")
        app_name = str(item.get("app_name") or "")
        lowered = status.lower()
        if app_name == "Failed" or "fail" in lowered or status == "Scan Timeout":
            return "fail"
        if item.get("completed_at"):
            return "ok"
        return None
    return None

ROOT = Path(__file__).resolve().parent.parent
SUPPORTED = {".apk", ".aab", ".ipa", ".xapk", ".apks", ".zip", ".appx"}

JsonObj = dict[str, object]


def load_env(path: Path) -> None:
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        _ = os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def items(card: JsonObj, key: str) -> list[JsonObj]:
    value = card.get(key)
    if not isinstance(value, list):
        return []
    return [cast(JsonObj, v) for v in cast(list[object], value) if isinstance(v, dict)]


@final
class MobSF:
    def __init__(self, server: str, api_key: str, timeout: int) -> None:
        self.server: str = server.rstrip("/")
        self.api_key: str = api_key
        self.timeout: int = timeout

    def _request(
        self,
        endpoint: str,
        data: bytes,
        headers: dict[str, str],
    ) -> bytes:
        req = urllib.request.Request(
            f"{self.server}/api/v1/{endpoint}",
            data=data,
            headers={"Authorization": self.api_key, **headers},
            method="POST",
        )
        try:
            with cast(
                HTTPResponse, urllib.request.urlopen(req, timeout=self.timeout)
            ) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise SystemExit(f"[x] {endpoint} 失败: HTTP {exc.code} {detail}") from exc
        except urllib.error.URLError as exc:
            raise SystemExit(
                f"[x] 无法连接 MobSF ({self.server}): {exc.reason}\n"
                + "    请先执行 `make up` 并等待服务就绪"
            ) from exc

    def _form_raw(self, endpoint: str, fields: dict[str, str]) -> bytes:
        data = urllib.parse.urlencode(fields).encode()
        return self._request(
            endpoint, data, {"Content-Type": "application/x-www-form-urlencoded"}
        )

    def _form(self, endpoint: str, fields: dict[str, str]) -> JsonObj:
        return cast(JsonObj, json.loads(self._form_raw(endpoint, fields)))

    def upload(self, file_path: Path) -> JsonObj:
        boundary = uuid.uuid4().hex
        ctype = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        body = b"".join(
            [
                f"--{boundary}\r\n".encode(),
                (
                    'Content-Disposition: form-data; name="file"; '
                    + f'filename="{file_path.name}"\r\n'
                ).encode(),
                f"Content-Type: {ctype}\r\n\r\n".encode(),
                file_path.read_bytes(),
                f"\r\n--{boundary}--\r\n".encode(),
            ]
        )
        resp = self._request(
            "upload",
            body,
            {"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        return cast(JsonObj, json.loads(resp))

    def scan(self, file_hash: str, rescan: bool = False) -> JsonObj:
        fields = {"hash": file_hash}
        if rescan:
            fields["re_scan"] = "1"
        return self._form("scan", fields)

    def list_tasks(self) -> object:
        try:
            return json.loads(self._form_raw("tasks", {}))
        except (SystemExit, json.JSONDecodeError, urllib.error.HTTPError):
            return []

    def wait_for_task(
        self, file_hash: str, task_id: str | None, timeout: int
    ) -> None:
        deadline = time.monotonic() + max(timeout, 1)
        while time.monotonic() < deadline:
            state = queued_scan_status(self.list_tasks(), file_hash, task_id)
            if state == "ok":
                return
            if state == "fail":
                raise SystemExit(f"[x] 扫描失败 (hash={file_hash})")
            time.sleep(2)
        raise SystemExit(f"[x] 等待扫描超时 (hash={file_hash})")

    def report_json(self, file_hash: str) -> JsonObj:
        return self._form("report_json", {"hash": file_hash})

    def scorecard(self, file_hash: str) -> JsonObj:
        return self._form("scorecard", {"hash": file_hash})

    def pdf(self, file_hash: str) -> bytes:
        return self._form_raw("download_pdf", {"hash": file_hash})

    def save_anti_spy(self, file_hash: str, result: AnalyzeResult) -> None:
        """推送 AntiSPY 体检结果到 MobSF，供详情页 AntiSPY tab 展示。"""
        fields = {"hash": file_hash, "result": json.dumps(result, ensure_ascii=False)}
        _ = self._form("antispy/save", fields)

    def save_ios_signer(self, file_hash: str, result: dict[str, object]) -> None:
        """推送 IPA 签名身份到 MobSF，供扫描列表和 Signing 页展示。"""
        fields = {"hash": file_hash, "result": json.dumps(result, ensure_ascii=False)}
        _ = self._form("ios_signer/save", fields)


def print_ipa_signer(info: dict[str, object]) -> None:
    print("\n========== IPA 签名 ==========")
    print(f"证书身份: {info.get('authority') or '-'}")
    print(f"Apple ID: {info.get('apple_id') or '-'}")
    team_name = str(info.get("team_name") or "")
    team_id = str(info.get("team_id") or "")
    if team_name and team_id:
        print(f"Team:     {team_name} ({team_id})")
    else:
        print(f"Team:     {team_name or team_id or '-'}")
    print("================================")


def print_summary(card: JsonObj) -> None:
    print("\n========== MobSF 评分卡 ==========")
    print(f"应用:     {card.get('app_name') or card.get('file_name')}")
    print(f"安全评分: {card.get('security_score')}/100")
    for sev, label in (
        ("high", "High"),
        ("warning", "Medium"),
        ("info", "Info"),
        ("secure", "Secure"),
        ("hotspot", "Hotspot"),
    ):
        print(f"{label:<9} {len(items(card, sev))}")
    for item in items(card, "high"):
        print(f"  [HIGH] {item.get('title')}  ({item.get('section')})")
    print("==================================")


def run_anti_spy_check(apk_path: Path, out_dir: Path) -> AnalyzeResult | None:
    """运行防抓包体检（仅 APK）。返回体检结果，失败时返回 None。"""
    if apk_path.suffix.lower() != ".apk":
        return None
    script = Path(__file__).parent / "anti_spy_check.py"
    if not script.is_file():
        return None
    report_path = out_dir / "anti_spy_report.json"
    try:
        proc = subprocess.run(
            [sys.executable, str(script), str(apk_path), "-o", str(report_path), "--json"],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        if proc.returncode != 0:
            print(f"[!] 防抓包体检失败: {proc.stderr[:200]}", file=sys.stderr)
            return None
        result = cast(AnalyzeResult, json.loads(proc.stdout))
        print("\n========== 防抓包体检 ==========")
        print(f"防抓包评分: {result['score']}/{result['max_score']}")
        m = result['manifest']
        checks = [
            (m['debuggable'], '调试模式'),
            (m['allowBackup'], '允许备份'),
            (m['usesCleartextTraffic'], '明文交通'),
        ]
        for val, label in checks:
            icon = "✓" if val == "false" else "✗"
            print(f"  {icon} {label}: {val}")
        ns = result['netsec']
        if ns['found']:
            tu = "✗ 信任user证书[高危]" if ns['trust_user'] else "✓ 不信任user证书"
            print(f"  {tu}")
            pin = "✓" if ns['has_pin_set'] else "✗"
            print(f"  {pin} netsec pin-set: {'已配置' if ns['has_pin_set'] else '未配置'}")
        sp = result['ssl_pinning']
        print(f"  {'✓' if sp['detected'] else '✗'} SSL Pinning(DEX): {'已启用' if sp['detected'] else '未发现'}")
        ad = result['anti_detect']
        print(f"  {'✓' if ad['detected'] else '✗'} 反调试/反模拟器/反Root: {'已启用' if ad['detected'] else '未发现'}")
        pk = result['packer']
        so = result['so_files']
        has_protect = pk['detected'] or so['has_secure']
        print(f"  {'✓' if has_protect else '✗'} 加固/安全SDK: {'已启用' if has_protect else '未发现'}")
        obf = result['obfuscation']
        print(f"  {'✓' if obf['detected'] else '✗'} 代码混淆: {'已启用' if obf['detected'] else '未检测到'}")
        grabbing = result['grabbing']
        if grabbing['conclusion']:
            print(f"  抓包结论: {grabbing['conclusion']}")
        risks = result['risks']
        if risks:
            print("  风险项:")
            for r in risks:
                print(f"    ✗ {r}")
        suggestions = result['suggestions']
        if suggestions:
            print("  建议:")
            for s in suggestions:
                print(f"    ⚠ {s}")
        print("==================================")
        print(f"[*] 体检报告: {report_path}")
        return result
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError) as exc:
        print(f"[!] 防抓包体检异常: {exc}", file=sys.stderr)
        return None


class Args(argparse.Namespace):
    """argparse 仅在属性不存在时写入 default，因此默认值统一在此初始化。"""

    def __init__(self) -> None:
        super().__init__()
        self.files: list[Path] = []
        self.output: Path = ROOT / "reports"
        self.server: str = os.environ.get(
            "MOBSF_URL", f"http://127.0.0.1:{os.environ.get('MOBSF_PORT', '8000')}"
        )
        self.max_high: int = int(os.environ.get("MOBSF_MAX_HIGH", "0"))
        self.min_score: int = int(os.environ.get("MOBSF_MIN_SCORE", "0"))
        self.no_pdf: bool = False
        self.rescan: bool = False
        self.no_anti_spy: bool = False
        self.timeout: int = 3600


def parse_args() -> Args:
    args = Args()
    parser = argparse.ArgumentParser(description="MobSF 安装包安全扫描")
    _ = parser.add_argument("files", nargs="+", type=Path, help="APK / AAB / IPA 文件")
    _ = parser.add_argument(
        "-o", "--output", type=Path, help="报告输出目录（默认 ./reports）"
    )
    _ = parser.add_argument("--server", help=f"MobSF 地址（默认 {args.server}）")
    _ = parser.add_argument(
        "--max-high",
        type=int,
        help=f"High 数量参考上限，仅打印门禁结果不改退出码（默认 {args.max_high}）",
    )
    _ = parser.add_argument(
        "--min-score",
        type=int,
        help=f"安全评分参考下限，仅打印门禁结果不改退出码（默认 {args.min_score}）",
    )
    _ = parser.add_argument("--no-pdf", action="store_true", help="不下载 PDF 报告")
    _ = parser.add_argument(
        "--no-anti-spy", action="store_true", help="跳过防抓包体检（仅 APK 生效）"
    )
    _ = parser.add_argument(
        "--rescan", action="store_true", help="忽略缓存强制重新扫描"
    )
    _ = parser.add_argument(
        "--timeout", type=int, help=f"单次请求超时（秒，默认 {args.timeout}）"
    )
    return parser.parse_args(namespace=args)


def main() -> None:
    load_env(ROOT / ".env")
    args = parse_args()

    api_key = os.environ.get("MOBSF_API_KEY")
    if not api_key or api_key == "change-me":
        raise SystemExit("[x] 未设置 MOBSF_API_KEY（见 .env.example）")

    client = MobSF(args.server, api_key, args.timeout)
    print(f"[*] MobSF 服务: {client.server}")
    print("[*] 说明: 本脚本只调 REST API；上传与静态分析均在 MobSF 后端完成（默认本机 Docker，非公网）")
    print(f"[*] 本地报告输出目录: {args.output.resolve()}")
    for arg_path in args.files:
        file_path = arg_path.expanduser().resolve()
        if not file_path.is_file():
            raise SystemExit(f"[x] 文件不存在: {file_path}")
        if file_path.suffix.lower() not in SUPPORTED:
            raise SystemExit(f"[x] 不支持的文件类型: {file_path.suffix}")

        upload_url = f"{client.server}/api/v1/upload"
        scan_url = f"{client.server}/api/v1/scan"
        print(f"[*] 文件: {file_path}")
        print(f"[*] 上传 → {upload_url}（安装包进入 MobSF 数据卷，不发往外网）")
        up = client.upload(file_path)
        file_hash = str(up["hash"])
        scan_type = str(up.get("scan_type", ""))
        print(
            f"[*] 扫描 → {scan_url} "
            + f"(hash={file_hash}, type={scan_type}；分析在 MobSF 容器内执行)"
        )
        start = time.time()
        result = client.scan(file_hash, args.rescan)
        task_id = result.get("task_id") if isinstance(result, dict) else None
        if task_id:
            print(f"[*] 已入队 task_id={task_id}，等待 qcluster 完成")
            client.wait_for_task(file_hash, str(task_id), args.timeout)
        elif isinstance(result, dict) and result.get("message") and not (
            result.get("md5") or result.get("hash")
        ):
            raise SystemExit(f"[x] 未能开始扫描: {result.get('message')}")
        print(f"[*] 扫描完成，耗时 {time.time() - start:.0f}s")

        out_dir = args.output / f"{file_path.stem}-{file_hash[:8]}"
        out_dir.mkdir(parents=True, exist_ok=True)
        report = client.report_json(file_hash)
        _ = (out_dir / "report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        card = client.scorecard(file_hash)
        _ = (out_dir / "scorecard.json").write_text(
            json.dumps(card, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        if not args.no_pdf:
            _ = (out_dir / "report.pdf").write_bytes(client.pdf(file_hash))

        # 防抓包体检（仅 APK）并推送到 MobSF 供 AntiSPY tab 展示
        if not args.no_anti_spy:
            anti_spy_result = run_anti_spy_check(file_path, out_dir)
            if anti_spy_result is not None:
                try:
                    client.save_anti_spy(file_hash, anti_spy_result)
                    print("[*] AntiSPY 结果已推送到 MobSF（详情页 AntiSPY tab 可查看）")
                except SystemExit as exc:
                    print(f"[!] AntiSPY 推送失败: {exc}", file=sys.stderr)

        if file_path.suffix.lower() == ".ipa":
            try:
                signer = inspect_ipa_signer(file_path)
            except Exception as exc:
                print(f"[!] 读取 IPA 签名失败: {exc}", file=sys.stderr)
                signer = {}
            if signer.get("signed"):
                print_ipa_signer(signer)
                try:
                    client.save_ios_signer(file_hash, signer)
                    print("[*] IPA 签名身份已推送到 MobSF（扫描列表 / Signing 页可查看）")
                except SystemExit as exc:
                    print(f"[!] IPA 签名身份推送失败: {exc}", file=sys.stderr)

        print_summary(card)
        print(f"[*] 报告已拉取到本地: {out_dir}")
        route = "static_analyzer_ios" if scan_type == "ipa" else "static_analyzer"
        print(f"[*] MobSF Web 报告: {args.server}/{route}/{file_hash}/")

        high = len(items(card, "high"))
        score = int(str(card.get("security_score") or 0))
        if high > args.max_high or score < args.min_score:
            print(
                f"[!] 门禁未通过（仅提示，不改退出码）: High={high} (上限 {args.max_high}), "
                + f"评分={score} (下限 {args.min_score})"
            )
        else:
            print("[✓] 门禁通过")
    # 扫描与拉报告成功即退出 0；门禁结果看日志 / 报告，不据此失败。


if __name__ == "__main__":
    main()
