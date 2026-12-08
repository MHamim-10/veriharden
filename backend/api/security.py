"""Session authentication and CSRF enforcement for the API.

Django Ninja marks its views CSRF-exempt, so CSRF is enforced here explicitly
with Django's own CsrfViewMiddleware logic: token cookie + X-CSRFToken header,
plus Origin/Referer checks against CSRF_TRUSTED_ORIGINS.
"""

from __future__ import annotations

from django.middleware.csrf import CsrfViewMiddleware

from .errors import ApiProblem

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


def enforce_csrf(request) -> None:
    if request.method in SAFE_METHODS:
        return
    checker = CsrfViewMiddleware(lambda req: None)
    rejection = checker.process_view(request, None, (), {})
    if rejection is not None:
        raise ApiProblem(403, "csrf_failed", "Security check failed", "Refresh the page and try again.")


class SessionAuth:
    """Ninja auth callable: an active, signed-in user. CSRF on unsafe methods."""

    def __call__(self, request):
        user = getattr(request, "user", None)
        if user is None or not user.is_authenticated or not user.is_active:
            return None
        enforce_csrf(request)
        return user


session_auth = SessionAuth()
