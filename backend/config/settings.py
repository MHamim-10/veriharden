"""Django settings for VeriHarden.

DJANGO_ENV selects the mode:
  development (default) - DEBUG on, SQLite unless DATABASE_URL is set, emails printed to the console
  production            - strict: every secret must come from the environment
The Docker image sets DJANGO_ENV=production.
"""

from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured

from .env import database_from_url, env_bool, env_int, env_list, load_env_file

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
REPO_ROOT = BASE_DIR.parent

ENVIRONMENT = os.environ.get("DJANGO_ENV", "development").strip().lower()
if ENVIRONMENT not in ("development", "production"):
    raise ImproperlyConfigured("DJANGO_ENV must be 'development' or 'production'.")
IS_PRODUCTION = ENVIRONMENT == "production"

if not IS_PRODUCTION:
    load_env_file(REPO_ROOT / ".env")
    load_env_file(BASE_DIR / ".env")


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ImproperlyConfigured(f"{name} must be set in production.")
    return value


DEBUG = env_bool("DJANGO_DEBUG", default=not IS_PRODUCTION)
if IS_PRODUCTION and DEBUG:
    raise ImproperlyConfigured("DJANGO_DEBUG must be false in production.")

if IS_PRODUCTION:
    SECRET_KEY = _required("DJANGO_SECRET_KEY")
    VERIFICATION_HMAC_KEY = _required("VERIFICATION_HMAC_KEY")
    FRONTEND_ORIGIN = _required("FRONTEND_ORIGIN").rstrip("/")
    ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", [])
    if not ALLOWED_HOSTS:
        raise ImproperlyConfigured("DJANGO_ALLOWED_HOSTS must be set in production.")
    # Requests arrive through the frontend's /api rewrite; accept its host name too.
    _frontend_host = urlsplit(FRONTEND_ORIGIN).hostname
    if _frontend_host and _frontend_host not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(_frontend_host)
else:
    SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY") or "dev-only-insecure-secret-key-do-not-use-in-production"  # noqa: S105
    VERIFICATION_HMAC_KEY = os.environ.get("VERIFICATION_HMAC_KEY") or "dev-only-insecure-verification-key"
    FRONTEND_ORIGIN = (os.environ.get("FRONTEND_ORIGIN") or "http://localhost:3000").rstrip("/")
    ALLOWED_HOSTS = env_list("DJANGO_ALLOWED_HOSTS", ["localhost", "127.0.0.1", "testserver"])

CSRF_TRUSTED_ORIGINS = [FRONTEND_ORIGIN, *env_list("EXTRA_CSRF_TRUSTED_ORIGINS", [])]

INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "apps.core",
    "apps.accounts",
    "apps.audit",
    "apps.domains",
    "apps.scans",
    "apps.sharing",
    "apps.threats",
]

MIDDLEWARE = [
    "apps.core.middleware.HealthCheckMiddleware",
    "apps.core.middleware.RequestIdMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
APPEND_SLASH = False

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": []},
    }
]

_database_url = os.environ.get("DATABASE_URL", "").strip()
if _database_url:
    DATABASES = {"default": database_from_url(_database_url)}
elif IS_PRODUCTION:
    raise ImproperlyConfigured("DATABASE_URL must be set in production.")
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
            "OPTIONS": {"timeout": 20},
        }
    }

AUTH_USER_MODEL = "accounts.User"
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
]
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]
# Password-reset and email-verification links expire after 2 hours.
PASSWORD_RESET_TIMEOUT = 2 * 60 * 60

# Sessions and CSRF. The browser reaches the API through the frontend's /api
# rewrite, so both cookies are first-party on the frontend's host.
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_AGE = 7 * 24 * 60 * 60
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = IS_PRODUCTION
SESSION_COOKIE_NAME = "__Host-vh_session" if IS_PRODUCTION else "vh_session"
CSRF_COOKIE_NAME = "__Host-vh_csrf" if IS_PRODUCTION else "vh_csrf"
CSRF_COOKIE_SECURE = IS_PRODUCTION
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_HTTPONLY = False  # the frontend reads it and echoes it in X-CSRFToken

# Transport and browser security headers for API responses.
if IS_PRODUCTION:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    SECURE_SSL_REDIRECT = True
    SECURE_REDIRECT_EXEMPT = [r"^api/v1/health"]
    # No includeSubDomains/preload: the API is reached through a hosting
    # provider's shared domain that we do not own.
    SECURE_HSTS_SECONDS = 31536000
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Email: Brevo's HTTP API in production (free hosting blocks SMTP ports);
# printed to the console in development; captured in memory by the test runner.
BREVO_API_KEY = os.environ.get("BREVO_API_KEY", "").strip()
EMAIL_FROM_ADDRESS = os.environ.get("EMAIL_FROM_ADDRESS", "no-reply@example.com").strip()
EMAIL_FROM_NAME = os.environ.get("EMAIL_FROM_NAME", "VeriHarden").strip()
DEFAULT_FROM_EMAIL = EMAIL_FROM_ADDRESS
EMAIL_BACKEND = "django.core.mail.backends.console.EmailBackend"

# Scanner and product limits.
SCANNER_DNS_RESOLVERS = env_list("SCANNER_DNS_RESOLVERS", ["1.1.1.1", "8.8.8.8", "9.9.9.9"])
# Number of trusted reverse proxies in front of the app (for client IPs in rate limits).
TRUSTED_PROXY_COUNT = env_int("TRUSTED_PROXY_COUNT", 0)
# Threat watch: public feeds fetched by the worker every FEED_REFRESH_SECONDS.
THREAT_FEEDS = [
    {
        "id": "kev",
        "kind": "kev",
        "name": "CISA Known Exploited Vulnerabilities",
        "home": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "urls": [
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ],
    },
    {
        "id": "cisa-advisories",
        "kind": "rss",
        "section": "advisories",
        "name": "CISA alerts and advisories",
        "home": "https://www.cisa.gov/news-events/cybersecurity-advisories",
        "urls": ["https://www.cisa.gov/cybersecurity-advisories/all.xml"],
    },
    {
        "id": "bleepingcomputer",
        "kind": "rss",
        "name": "BleepingComputer",
        "home": "https://www.bleepingcomputer.com/",
        "urls": ["https://www.bleepingcomputer.com/feed/"],
    },
    {
        "id": "thehackernews",
        "kind": "rss",
        "name": "The Hacker News",
        "home": "https://thehackernews.com/",
        "urls": ["https://feeds.feedburner.com/TheHackersNews"],
    },
]

# Optional third-party reputation lookups. Each one is skipped when its key is empty.
REPUTATION_KEYS = {
    "SAFE_BROWSING": os.environ.get("SAFE_BROWSING_API_KEY", "").strip(),
    "VIRUSTOTAL": os.environ.get("VIRUSTOTAL_API_KEY", "").strip(),
    "URLHAUS": os.environ.get("URLHAUS_AUTH_KEY", "").strip(),
}

VERIHARDEN = {
    "MAX_DOMAINS_PER_USER": env_int("MAX_DOMAINS_PER_USER", 20),
    "SCANS_PER_USER_PER_DAY": env_int("SCANS_PER_USER_PER_DAY", 10),
    "SCAN_COOLDOWN_SECONDS": env_int("SCAN_COOLDOWN_SECONDS", 600),
    "CHALLENGE_TTL_DAYS": 7,
    "WORKER_POLL_SECONDS": 2,
    "SCAN_LEASE_SECONDS": 300,
    "SCAN_MAX_ATTEMPTS": 2,
    # Scheduled monitoring: the worker looks for due domains this often.
    "SCHEDULED_SCANS_ENABLED": env_bool("SCHEDULED_SCANS_ENABLED", default=True),
    "SCHEDULE_CHECK_SECONDS": 60,
    "SCHEDULED_SCANS_PER_CHECK": 20,
    "FEED_REFRESH_SECONDS": env_int("FEED_REFRESH_SECONDS", 3 * 3600),
}

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": "INFO"},
    "loggers": {"django.request": {"level": "WARNING"}},
}
