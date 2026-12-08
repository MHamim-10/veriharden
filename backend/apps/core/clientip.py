"""Client IP for rate limiting and audit logs.

Behind reverse proxies the socket address is the proxy's. Set
TRUSTED_PROXY_COUNT to the number of proxies you control in front of the app;
the client address is then read from that position in X-Forwarded-For, which
callers cannot forge from the right-hand side.
"""

from __future__ import annotations

import hashlib
import hmac

from django.conf import settings


def client_ip(request) -> str:
    remote = request.META.get("REMOTE_ADDR", "") or ""
    hops = settings.TRUSTED_PROXY_COUNT
    if hops <= 0:
        return remote
    chain = [part.strip() for part in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",") if part.strip()]
    if len(chain) >= hops:
        return chain[-hops]
    return chain[0] if chain else remote


def ip_hash(request) -> str:
    """Keyed hash so stored values cannot be reversed by brute force."""
    value = client_ip(request)
    if not value:
        return ""
    return hmac.new(settings.SECRET_KEY.encode(), value.encode(), hashlib.sha256).hexdigest()[:32]
