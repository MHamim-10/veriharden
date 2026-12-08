from __future__ import annotations

import re
import uuid

from django.http import JsonResponse

_REQUEST_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")


class HealthCheckMiddleware:
    """Answer the liveness probe before host validation and the database, so the
    hosting platform's health checks work whatever Host header they send."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path == "/api/v1/health" and request.method in ("GET", "HEAD"):
            return JsonResponse({"status": "ok"})
        return self.get_response(request)


class RequestIdMiddleware:
    """Attach a request id to every request and response, for support and logs."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get("HTTP_X_REQUEST_ID", "")
        request.request_id = incoming if _REQUEST_ID.match(incoming) else uuid.uuid4().hex[:16]
        response = self.get_response(request)
        response["X-Request-ID"] = request.request_id
        return response
