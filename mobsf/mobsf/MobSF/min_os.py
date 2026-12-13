"""Format Android / iOS minimum OS requirements for install pages."""

from __future__ import annotations

# Common API levels → marketing version. Unknown APIs fall back to "API N".
_ANDROID_API_VERSION = {
    21: '5.0',
    22: '5.1',
    23: '6.0',
    24: '7.0',
    25: '7.1',
    26: '8.0',
    27: '8.1',
    28: '9',
    29: '10',
    30: '11',
    31: '12',
    32: '12L',
    33: '13',
    34: '14',
    35: '15',
    36: '16',
}


def android_min_label(min_sdk) -> str:
    """Human-readable Android minimum, e.g. 'Android 10 (API 29)'."""
    if min_sdk is None:
        return ''
    text = str(min_sdk).strip()
    if not text:
        return ''
    try:
        api = int(text)
    except ValueError:
        return f'Android API {text}'
    name = _ANDROID_API_VERSION.get(api)
    if name:
        return f'Android {name} (API {api})'
    return f'Android API {api}'


def ios_min_label(min_os_version) -> str:
    """Human-readable iOS minimum, e.g. 'iOS 16.4'."""
    if min_os_version is None:
        return ''
    text = str(min_os_version).strip()
    if not text:
        return ''
    if text.lower().startswith('ios'):
        return text
    return f'iOS {text}'


def format_min_os_requirement(
    *,
    platform: str = '',
    min_sdk: str = '',
    min_os_version: str = '',
) -> str:
    """Return a single display string for the package's minimum OS."""
    plat = (platform or '').lower()
    if plat == 'android':
        return android_min_label(min_sdk)
    if plat == 'ios':
        return ios_min_label(min_os_version)
    return android_min_label(min_sdk) or ios_min_label(min_os_version)
