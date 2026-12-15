"""Object storage adapters and scan cache helpers."""
from mobsf.MobSF.storage.factory import get_storage
from mobsf.MobSF.storage.scan_cache import ScanCache, get_scan_cache

__all__ = [
    'ScanCache',
    'get_scan_cache',
    'get_storage',
]
