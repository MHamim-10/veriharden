import re

import pytest
from django.core import mail

from apps.accounts.models import User
from tests.conftest import PASSWORD, Api

pytestmark = pytest.mark.django_db


def _link_parts(body: str) -> tuple[str, str]:
    match = re.search(r"uid=([^&\s]+)&token=(\S+)", body)
    assert match, body
    return match.group(1), match.group(2)


def test_health_endpoints(anonymous):
    assert anonymous.get("/health").json() == {"status": "ok"}
    assert anonymous.get("/health/ready").json() == {"status": "ok"}


def test_unauthenticated_requests_get_problem_details(anonymous):
    response = anonymous.get("/domains")
    assert response.status_code == 401
    assert response["Content-Type"] == "application/problem+json"
    body = response.json()
    assert body["code"] == "not_authenticated"
    assert "request_id" in body and "Traceback" not in response.content.decode()


def test_register_verify_login_logout(anonymous):
    response = anonymous.post("/auth/register", {"email": "  New.User@Example.com ", "password": PASSWORD})
    assert response.status_code == 202
    user = User.objects.get(email="new.user@example.com")
    assert not user.email_verified
    assert user.password != PASSWORD  # hashed

    assert len(mail.outbox) == 1
    uid, token = _link_parts(mail.outbox[0].body)
    assert anonymous.post("/auth/verify-email", {"uid": uid, "token": token}).status_code == 200
    user.refresh_from_db()
    assert user.email_verified
    # single use: the token covers the verification state
    assert anonymous.post("/auth/verify-email", {"uid": uid, "token": token}).status_code == 400

    login = anonymous.post("/auth/login", {"email": "NEW.USER@example.com", "password": PASSWORD})
    assert login.status_code == 200 and login.json()["email"] == "new.user@example.com"
    assert anonymous.get("/auth/me").json()["email_verified"] is True
    assert anonymous.post("/auth/logout").status_code == 200
    assert anonymous.get("/auth/me").status_code == 401


def test_register_does_not_reveal_existing_accounts(anonymous, user):
    response = anonymous.post("/auth/register", {"email": user.email, "password": PASSWORD})
    assert response.status_code == 202
    assert User.objects.filter(email=user.email).count() == 1
    assert len(mail.outbox) == 0


@pytest.mark.parametrize("password", ["short", "123456789012345", "Abc-12"])
def test_weak_passwords_rejected(anonymous, password):
    response = anonymous.post("/auth/register", {"email": "x@example.com", "password": password})
    assert response.status_code == 422
    assert response.json()["code"] == "weak_password"
    assert not User.objects.filter(email="x@example.com").exists()


def test_invalid_email_and_unknown_fields_rejected(anonymous):
    assert anonymous.post("/auth/register", {"email": "not-an-email", "password": PASSWORD}).status_code == 422
    assert anonymous.post("/auth/register", {"email": "a@example.com", "password": PASSWORD, "is_staff": True}).status_code == 422


def test_login_failures_are_generic_and_rate_limited(anonymous, user):
    for _ in range(5):
        response = anonymous.post("/auth/login", {"email": user.email, "password": "wrong-password-123"})
        assert response.status_code == 401
        assert response.json()["code"] == "invalid_credentials"
    locked = anonymous.post("/auth/login", {"email": user.email, "password": PASSWORD})
    assert locked.status_code == 429
    assert int(locked["Retry-After"]) > 0
    unknown = Api().post("/auth/login", {"email": "nobody@example.com", "password": "whatever-123456"})
    assert unknown.json()["code"] == "invalid_credentials"


def test_password_reset_signs_out_other_sessions(user):
    signed_in = Api(user)
    assert signed_in.get("/auth/me").status_code == 200

    anonymous = Api()
    assert anonymous.post("/auth/password-reset/request", {"email": user.email}).status_code == 202
    assert anonymous.post("/auth/password-reset/request", {"email": "nobody@example.com"}).status_code == 202
    assert len(mail.outbox) == 1
    uid, token = _link_parts(mail.outbox[0].body)
    new_password = "An-Entirely-New-Passphrase-42"
    assert anonymous.post("/auth/password-reset/confirm", {"uid": uid, "token": token, "new_password": new_password}).status_code == 200
    # the link is single use, and the old session no longer works
    assert anonymous.post("/auth/password-reset/confirm", {"uid": uid, "token": token, "new_password": new_password + "x"}).status_code == 400
    assert signed_in.get("/auth/me").status_code == 401
    assert Api().post("/auth/login", {"email": user.email, "password": new_password}).status_code == 200


def test_change_password_requires_current_password(as_user):
    wrong = as_user.post("/auth/change-password", {"current_password": "nope-nope-nope", "new_password": "Another-Long-Passphrase-7"})
    assert wrong.status_code == 400
    ok = as_user.post("/auth/change-password", {"current_password": PASSWORD, "new_password": "Another-Long-Passphrase-7"})
    assert ok.status_code == 200
    assert as_user.get("/auth/me").status_code == 200  # this session survives


def test_delete_account_removes_everything(as_user, user, verified_domain):
    assert as_user.post("/auth/account/delete", {"password": "wrong"}).status_code == 400
    assert as_user.post("/auth/account/delete", {"password": PASSWORD}).status_code == 200
    assert not User.objects.filter(pk=user.pk).exists()
    from apps.domains.models import Domain

    assert not Domain.objects.filter(pk=verified_domain.pk).exists()


def test_csrf_is_enforced_for_cookie_sessions(user):
    strict = Api(enforce_csrf_checks=True)
    blocked = strict.post("/auth/login", {"email": user.email, "password": PASSWORD})
    assert blocked.status_code == 403 and blocked.json()["code"] == "csrf_failed"

    token = strict.get("/auth/csrf").json()["csrf_token"]
    ok = strict.post("/auth/login", {"email": user.email, "password": PASSWORD}, HTTP_X_CSRFTOKEN=token)
    assert ok.status_code == 200

    # Signed-in state-changing requests need the (rotated) token too.
    no_token = strict.post("/domains", {"hostname": "example.org", "authorization_confirmed": True})
    assert no_token.status_code == 403
    fresh = strict.client.cookies["vh_csrf"].value
    with_token = strict.post("/domains", {"hostname": "example.org", "authorization_confirmed": True}, HTTP_X_CSRFTOKEN=fresh)
    assert with_token.status_code == 201
