"""Outgoing account emails.

Production sends through Brevo's HTTP API (free hosting blocks SMTP ports).
Without BREVO_API_KEY, Django's configured email backend is used: printed to
the console in development and captured in memory by the test runner.
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

from django.conf import settings
from django.core.mail import send_mail

from .tokens import email_verification_token, encode_uid, password_reset_token

log = logging.getLogger("veriharden.email")
BREVO_ENDPOINT = "https://api.brevo.com/v3/smtp/email"


def send_email(to: str, subject: str, text: str) -> bool:
    if settings.BREVO_API_KEY:
        payload = {
            "sender": {"email": settings.EMAIL_FROM_ADDRESS, "name": settings.EMAIL_FROM_NAME},
            "to": [{"email": to}],
            "subject": subject,
            "textContent": text,
        }
        request = urllib.request.Request(  # noqa: S310 - fixed https URL
            BREVO_ENDPOINT,
            data=json.dumps(payload).encode("utf-8"),
            headers={"api-key": settings.BREVO_API_KEY, "content-type": "application/json", "accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
                ok = 200 <= response.status < 300
        except urllib.error.HTTPError as exc:
            # Brevo explains rejections in a small JSON body ({"code", "message"}),
            # e.g. an unrecognised server IP or an unverified sender. Log it so the
            # cause is visible in the hosting logs; it never contains the API key.
            detail = ""
            try:
                body = json.loads(exc.read(2048) or b"{}")
                detail = f"{body.get('code', '')}: {str(body.get('message', ''))[:200]}"
            except (ValueError, OSError, AttributeError):
                pass
            log.error("Email send rejected by Brevo (HTTP %s) %s", exc.code, detail)
            return False
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            log.error("Email send failed via Brevo (%s)", exc.__class__.__name__)
            return False
        if not ok:
            log.error("Email send rejected by Brevo")
        return ok
    try:
        send_mail(subject, text, settings.DEFAULT_FROM_EMAIL, [to], fail_silently=False)
        return True
    except Exception as exc:  # noqa: BLE001 - email failure must not break the request
        log.error("Email send failed (%s)", exc.__class__.__name__)
        return False


def send_verification_email(user) -> bool:
    link = f"{settings.FRONTEND_ORIGIN}/verify-email?uid={encode_uid(user)}&token={email_verification_token.make_token(user)}"
    text = (
        "Welcome to VeriHarden.\n\n"
        "Confirm your email address by opening this link (valid for 2 hours):\n\n"
        f"{link}\n\n"
        "If you did not create an account, you can ignore this email."
    )
    return send_email(user.email, "Confirm your VeriHarden email address", text)


def send_password_reset_email(user) -> bool:
    link = f"{settings.FRONTEND_ORIGIN}/reset-password?uid={encode_uid(user)}&token={password_reset_token.make_token(user)}"
    text = (
        "Someone asked to reset the password for your VeriHarden account.\n\n"
        "Choose a new password here (valid for 2 hours, single use):\n\n"
        f"{link}\n\n"
        "If this wasn't you, ignore this email: your password has not changed."
    )
    return send_email(user.email, "Reset your VeriHarden password", text)
