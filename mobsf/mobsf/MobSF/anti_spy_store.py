# -*- coding: utf_8 -*-
"""AntiSPY 防抓包体检结果存储。

mobsf_scan.py 扫描 APK 后运行 anti_spy_check，通过 API 将结果推送到 MobSF，
这里按 MD5 将 JSON 持久化到 MOBSF_HOME/antispy/<md5>.json，
详情页渲染时读取并注入到 template context。
"""
import json
import logging
from pathlib import Path

from django.conf import settings

from mobsf.MobSF.utils import is_md5

logger = logging.getLogger(__name__)


def _result_dir() -> Path:
    """AntiSPY 结果目录（位于 MobSF 数据卷，随容器数据持久化）。"""
    result_dir = Path(settings.MOBSF_HOME) / 'antispy'
    result_dir.mkdir(parents=True, exist_ok=True)
    return result_dir


def _result_path(md5: str) -> Path:
    return _result_dir() / f'{md5}.json'


def save_anti_spy_result(md5: str, data: dict) -> bool:
    """保存 AntiSPY 检测结果。返回是否成功。"""
    if not is_md5(md5):
        logger.error('AntiSPY: Invalid MD5 %s', md5)
        return False
    try:
        path = _result_path(md5)
        tmp = path.with_suffix('.json.tmp')
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding='utf-8')
        tmp.replace(path)
        logger.info('AntiSPY: saved result for %s -> %s', md5, path)
        return True
    except Exception:
        logger.exception('AntiSPY: failed to save result for %s', md5)
        return False


def load_anti_spy_result(md5: str) -> dict | None:
    """读取 AntiSPY 检测结果，不存在时返回 None。"""
    if not is_md5(md5):
        return None
    try:
        path = _result_path(md5)
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data, dict) else None
    except Exception:
        logger.exception('AntiSPY: failed to load result for %s', md5)
        return None


def delete_anti_spy_result(md5: str) -> None:
    """删除 AntiSPY 检测结果（扫描删除时调用）。"""
    try:
        path = _result_path(md5)
        if path.is_file():
            path.unlink()
    except Exception:
        logger.exception('AntiSPY: failed to delete result for %s', md5)
