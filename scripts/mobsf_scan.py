#!/usr/bin/env python3
"""通过 MobSF REST API 扫描 APK / AAB / IPA，输出 JSON / PDF / 评分卡，并执行发布门禁。

仅依赖 Python 3.9+ 标准库。
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.client import HTTPResponse
from pathlib import Path
from typing import cast, final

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

    def report_json(self, file_hash: str) -> JsonObj:
        return self._form("report_json", {"hash": file_hash})

    def scorecard(self, file_hash: str) -> JsonObj:
        return self._form("scorecard", {"hash": file_hash})

    def pdf(self, file_hash: str) -> bytes:
        return self._form_raw("download_pdf", {"hash": file_hash})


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
        _ = client.scan(file_hash, args.rescan)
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
