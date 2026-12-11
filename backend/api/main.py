"""The versioned API: /api/v1/.

Every endpoint requires a signed-in session unless it explicitly says
``auth=None``. Interactive docs are only served when DEBUG is on.
"""

from django.conf import settings
from ninja import NinjaAPI

from apps.accounts.api import router as auth_router
from apps.domains.api import router as domains_router
from apps.scans.api import router as scans_router
from apps.sharing.api import public_router as shared_router
from apps.sharing.api import router as shares_router
from apps.threats.api import router as threats_router

from .errors import register_exception_handlers
from .misc import router as misc_router
from .security import session_auth

api = NinjaAPI(
    title="VeriHarden API",
    version="1.0.0",
    urls_namespace="api_v1",
    auth=session_auth,
    docs_url="/docs" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
)
register_exception_handlers(api)

api.add_router("/auth", auth_router)
api.add_router("/domains", domains_router)
api.add_router("/scans", scans_router)
api.add_router("/shares", shares_router)
api.add_router("/shared", shared_router)
api.add_router("/threats", threats_router)
api.add_router("/", misc_router)
