"""
Lab-scoped credentials for the Traefik ForwardAuth check.

The main app's session and CSRF cookies are host-only and never reach lab
subdomains. Instead, start_lab hands the owner a short-lived signed launch
token for one lab host; /auth/verify/ exchanges it for a host-only cookie
that is only valid for that same host.
"""

import re

from django.contrib.auth import get_user_model
from django.core import signing

LAB_TOKEN_PARAM = "pygoat_lab_token"
LAB_COOKIE_NAME = "pygoat_lab_auth"
LAB_TOKEN_MAX_AGE = 120
LAB_COOKIE_MAX_AGE = 8 * 60 * 60

_TOKEN_SALT = "pygoat.lab.launch-token"
_COOKIE_SALT = "pygoat.lab.auth-cookie"

LAB_HOST_RE = re.compile(r"lab-u(?P<user_id>[0-9]+)-(?P<lab>[a-z0-9_-]+)")


def _sign(user, host, salt):
    return signing.dumps(
        {"u": user.pk, "h": host.lower(), "a": user.get_session_auth_hash()},
        salt=salt,
        compress=True,
    )


def _unsign(value, host, salt, max_age):
    """Return the active user a credential was issued to for `host`, or None."""
    if not value:
        return None
    try:
        data = signing.loads(value, salt=salt, max_age=max_age)
    except signing.BadSignature:
        return None
    if not isinstance(data, dict) or data.get("h") != host.lower():
        return None
    user = get_user_model().objects.filter(pk=data.get("u"), is_active=True).first()
    if user is None or data.get("a") != user.get_session_auth_hash():
        return None
    return user


def make_launch_token(user, host):
    return _sign(user, host, _TOKEN_SALT)


def make_lab_cookie(user, host):
    return _sign(user, host, _COOKIE_SALT)


def user_from_launch_token(token, host):
    return _unsign(token, host, _TOKEN_SALT, LAB_TOKEN_MAX_AGE)


def user_from_lab_cookie(value, host):
    return _unsign(value, host, _COOKIE_SALT, LAB_COOKIE_MAX_AGE)
