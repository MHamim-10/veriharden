"""Authentication endpoints: /api/v1/auth/..."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.hashers import make_password
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.middleware.csrf import get_token
from django.utils import timezone
from ninja import Field, Router, Schema
from pydantic import ConfigDict

from api.errors import ApiProblem
from api.security import enforce_csrf, session_auth
from apps.audit.services import log_event
from apps.core import ratelimit
from apps.core.clientip import client_ip

from .emails import send_password_reset_email, send_verification_email
from .models import User, normalize_email_address
from .tokens import email_verification_token, password_reset_token, user_from_uid

router = Router(tags=["auth"])


class StrictIn(Schema):
    model_config = ConfigDict(extra="forbid")


class CredentialsIn(StrictIn):
    email: str = Field(max_length=254)
    password: str = Field(max_length=256)


class EmailIn(StrictIn):
    email: str = Field(max_length=254)


class UidTokenIn(StrictIn):
    uid: str = Field(max_length=64)
    token: str = Field(max_length=128)


class ResetConfirmIn(UidTokenIn):
    new_password: str = Field(max_length=256)


class ChangePasswordIn(StrictIn):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class PasswordIn(StrictIn):
    password: str = Field(max_length=256)


class UserOut(Schema):
    id: UUID
    email: str
    email_verified: bool
    date_joined: datetime


class MessageOut(Schema):
    detail: str


class CsrfOut(Schema):
    csrf_token: str


def _user_out(user: User) -> dict:
    return {"id": user.id, "email": user.email, "email_verified": user.email_verified, "date_joined": user.date_joined}


def _clean_email(raw: str) -> str:
    email = normalize_email_address(raw)
    try:
        validate_email(email)
    except DjangoValidationError:
        raise ApiProblem(422, "invalid_email", "Enter a valid email address.", errors=[{"field": "email", "message": "Enter a valid email address."}]) from None
    return email


def _check_password_strength(password: str, user: User) -> None:
    try:
        validate_password(password, user=user)
    except DjangoValidationError as exc:
        messages = list(exc.messages)
        raise ApiProblem(
            422,
            "weak_password",
            "Choose a stronger password",
            " ".join(messages),
            errors=[{"field": "password", "message": m} for m in messages],
        ) from None


@router.get("/csrf", response=CsrfOut, auth=None)
def csrf_token(request):
    """Sets the CSRF cookie. The frontend sends its value back in X-CSRFToken."""
    return {"csrf_token": get_token(request)}


@router.post("/register", response={202: MessageOut}, auth=None)
def register(request, payload: CredentialsIn):
    enforce_csrf(request)
    ratelimit.hit("register:ip", client_ip(request), limit=10, window=3600)
    email = _clean_email(payload.email)
    _check_password_strength(payload.password, User(email=email))
    message = {"detail": "Check your inbox for a link to confirm your email address."}
    if User.objects.filter(email=email).exists():
        make_password(payload.password)  # same work either way, so timing does not reveal accounts
        log_event("account.register_existing_email", request=request)
        return 202, message
    try:
        with transaction.atomic():
            user = User.objects.create_user(email=email, password=payload.password)
    except IntegrityError:
        return 202, message
    send_verification_email(user)
    log_event("account.register", user=user, request=request, target=user)
    return 202, message


@router.post("/verify-email", response=MessageOut, auth=None)
def verify_email(request, payload: UidTokenIn):
    enforce_csrf(request)
    ratelimit.hit("verify:ip", client_ip(request), limit=30, window=3600)
    user = user_from_uid(payload.uid)
    if user is None or not email_verification_token.check_token(user, payload.token):
        raise ApiProblem(400, "invalid_link", "This link is invalid or has expired.", "Sign in and request a new verification email.")
    user.email_verified_at = timezone.now()
    user.save(update_fields=["email_verified_at"])
    log_event("account.email_verified", user=user, request=request, target=user)
    return {"detail": "Your email address is confirmed."}


@router.post("/resend-verification", response=MessageOut, auth=session_auth)
def resend_verification(request):
    user = request.auth
    if user.email_verified:
        return {"detail": "Your email address is already confirmed."}
    ratelimit.hit("verify:resend", str(user.pk), limit=3, window=3600)
    send_verification_email(user)
    return {"detail": "We sent a new confirmation link."}


@router.post("/login", response=UserOut, auth=None)
def login_view(request, payload: CredentialsIn):
    enforce_csrf(request)
    email = normalize_email_address(payload.email)
    ip = client_ip(request)
    ratelimit.check("login:email", email, limit=5, window=900)
    ratelimit.check("login:ip", ip, limit=30, window=900)
    user = authenticate(request, username=email, password=payload.password)
    if user is None:
        ratelimit.record("login:email", email)
        ratelimit.record("login:ip", ip)
        log_event("auth.login_failed", request=request)
        raise ApiProblem(401, "invalid_credentials", "Email or password is incorrect.")
    login(request, user)  # rotates the session key and the CSRF token
    log_event("auth.login", user=user, request=request)
    return _user_out(user)


@router.post("/logout", response=MessageOut, auth=session_auth)
def logout_view(request):
    user = request.auth
    logout(request)
    log_event("auth.logout", user=user, request=request)
    return {"detail": "Signed out."}


@router.get("/me", response=UserOut, auth=session_auth)
def me(request):
    return _user_out(request.auth)


@router.post("/password-reset/request", response={202: MessageOut}, auth=None)
def password_reset_request(request, payload: EmailIn):
    enforce_csrf(request)
    email = normalize_email_address(payload.email)
    ratelimit.hit("reset:ip", client_ip(request), limit=10, window=3600)
    ratelimit.hit("reset:email", email, limit=3, window=3600)
    user = User.objects.filter(email=email, is_active=True).first()
    if user is not None:
        send_password_reset_email(user)
        log_event("account.password_reset_requested", user=user, request=request)
    return 202, {"detail": "If an account exists for that address, we sent a reset link."}


@router.post("/password-reset/confirm", response=MessageOut, auth=None)
def password_reset_confirm(request, payload: ResetConfirmIn):
    enforce_csrf(request)
    ratelimit.hit("reset-confirm:ip", client_ip(request), limit=20, window=3600)
    user = user_from_uid(payload.uid)
    if user is None or not password_reset_token.check_token(user, payload.token):
        raise ApiProblem(400, "invalid_link", "This link is invalid or has expired.", "Request a new password reset email.")
    _check_password_strength(payload.new_password, user)
    user.set_password(payload.new_password)
    fields = ["password"]
    if user.email_verified_at is None:
        user.email_verified_at = timezone.now()  # the link proved control of the inbox
        fields.append("email_verified_at")
    user.save(update_fields=fields)  # changing the password signs out every existing session
    log_event("account.password_reset", user=user, request=request)
    return {"detail": "Your password has been changed. Sign in with the new password."}


@router.post("/change-password", response=MessageOut, auth=session_auth)
def change_password(request, payload: ChangePasswordIn):
    user = request.auth
    ratelimit.hit("change-password:user", str(user.pk), limit=10, window=3600)
    if not user.check_password(payload.current_password):
        raise ApiProblem(400, "wrong_password", "Your current password is incorrect.")
    _check_password_strength(payload.new_password, user)
    user.set_password(payload.new_password)
    user.save(update_fields=["password"])
    update_session_auth_hash(request, user)  # keep this session, end the others
    log_event("account.password_changed", user=user, request=request)
    return {"detail": "Password changed. Other sessions have been signed out."}


@router.post("/account/delete", response=MessageOut, auth=session_auth)
def delete_account(request, payload: PasswordIn):
    user = request.auth
    if not user.check_password(payload.password):
        raise ApiProblem(400, "wrong_password", "Your password is incorrect.")
    log_event("account.deleted", user=user, request=request)
    logout(request)
    user.delete()
    return {"detail": "Your account and all its data have been deleted."}
