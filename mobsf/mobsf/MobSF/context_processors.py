"""Template context processors."""
from django.conf import settings
from django.core.cache import cache

from mobsf.MobSF.storage.factory import check_storage_status

_STORAGE_STATUS_CACHE_KEY = 'mobsf_object_storage_status'
_STORAGE_STATUS_TTL = 30


def public_domain(request):
    """Expose PUBLIC_DOMAIN for install QR / landing links."""
    return {
        'public_domain': getattr(settings, 'PUBLIC_DOMAIN', '') or '',
    }


def object_storage_status(request):
    """Expose object storage connectivity for the landing footer."""
    cached = cache.get(_STORAGE_STATUS_CACHE_KEY)
    if cached is not None:
        return {'object_storage': cached}
    status = check_storage_status()
    cache.set(_STORAGE_STATUS_CACHE_KEY, status, _STORAGE_STATUS_TTL)
    return {'object_storage': status}
