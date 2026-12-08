"""Uniform error responses: RFC 9457 problem details, never stack traces."""

from __future__ import annotations

import json
import logging

from django.http import Http404, HttpResponse
from ninja.errors import AuthenticationError, HttpError
from ninja.errors import ValidationError as NinjaValidationError

from apps.core.ratelimit import RateLimitExceeded

log = logging.getLogger("veriharden.api")

_STATUS_CODES = {
    400: ("bad_request", "Bad request"),
    401: ("not_authenticated", "Sign in to continue"),
    403: ("forbidden", "Not allowed"),
    404: ("not_found", "Not found"),
    405: ("method_not_allowed", "Method not allowed"),
    409: ("conflict", "Conflict"),
    422: ("validation_error", "Some fields are invalid"),
    429: ("rate_limited", "Too many requests"),
}


class ApiProblem(Exception):
    """Raise from views or services to return a problem response."""

    def __init__(self, status: int, code: str, title: str, detail: str = "", *, headers: dict | None = None, **extra):
        super().__init__(title)
        self.status = status
        self.code = code
        self.title = title
        self.detail = detail
        self.headers = headers or {}
        self.extra = extra


def problem_response(request, status: int, code: str, title: str, detail: str = "", headers: dict | None = None, **extra) -> HttpResponse:
    body = {
        "type": f"urn:veriharden:problem:{code}",
        "title": title,
        "status": status,
        "code": code,
        "detail": detail,
        "request_id": getattr(request, "request_id", None),
        **extra,
    }
    response = HttpResponse(json.dumps(body, default=str), status=status, content_type="application/problem+json")
    for key, value in (headers or {}).items():
        response[key] = str(value)
    return response


def register_exception_handlers(api) -> None:
    @api.exception_handler(ApiProblem)
    def _problem(request, exc: ApiProblem):
        return problem_response(request, exc.status, exc.code, exc.title, exc.detail, exc.headers, **exc.extra)

    @api.exception_handler(RateLimitExceeded)
    def _rate_limited(request, exc: RateLimitExceeded):
        return problem_response(
            request,
            429,
            "rate_limited",
            "Too many attempts",
            f"Please wait {exc.retry_after} seconds and try again.",
            {"Retry-After": exc.retry_after},
            retry_after=exc.retry_after,
        )

    @api.exception_handler(NinjaValidationError)
    def _validation(request, exc: NinjaValidationError):
        errors = []
        for error in getattr(exc, "errors", []) or []:
            loc = [str(part) for part in error.get("loc", []) if part not in ("body", "payload")]
            errors.append({"field": ".".join(loc), "message": str(error.get("msg", "Invalid value"))})
        return problem_response(request, 422, "validation_error", "Some fields are invalid", "Check the highlighted fields.", errors=errors)

    @api.exception_handler(AuthenticationError)
    def _unauthenticated(request, exc):
        return problem_response(request, 401, "not_authenticated", "Sign in to continue")

    @api.exception_handler(HttpError)
    def _http_error(request, exc: HttpError):
        status = getattr(exc, "status_code", 400)
        code, title = _STATUS_CODES.get(status, ("error", "Request failed"))
        return problem_response(request, status, code, title, str(exc) if status < 500 else "")

    @api.exception_handler(Http404)
    def _not_found(request, exc):
        return problem_response(request, 404, "not_found", "Not found")

    @api.exception_handler(Exception)
    def _unexpected(request, exc):
        log.exception("Unhandled API error (request_id=%s)", getattr(request, "request_id", None))
        return problem_response(
            request, 500, "internal_error", "Something went wrong", "The error has been logged. Please try again."
        )
