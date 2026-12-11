"""Settings for the automated tests.

Tests never touch the development or production database: they use SQLite
unless TEST_DATABASE_URL points at a disposable Postgres (as in CI).
"""

import os

from .env import database_from_url
from .settings import *  # noqa: F403
from .settings import BASE_DIR

_test_database_url = os.environ.get("TEST_DATABASE_URL", "").strip()
if _test_database_url:
    DATABASES = {"default": database_from_url(_test_database_url)}
else:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": BASE_DIR / "test.sqlite3"}}

PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]  # speed only; never in production
EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
BREVO_API_KEY = ""
REPUTATION_KEYS = {"SAFE_BROWSING": "", "VIRUSTOTAL": "", "URLHAUS": ""}
VERIFICATION_HMAC_KEY = "test-verification-key"
FRONTEND_ORIGIN = "http://localhost:3000"
