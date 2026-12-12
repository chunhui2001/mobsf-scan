"""Template context processors."""
from django.conf import settings


def public_domain(request):
    """Expose PUBLIC_DOMAIN for install QR / landing links."""
    return {
        'public_domain': getattr(settings, 'PUBLIC_DOMAIN', '') or '',
    }
