from __future__ import annotations

import logging

from apps.core.clientip import ip_hash

from .models import AuditLog

log = logging.getLogger("veriharden.audit")


def log_event(action: str, *, user=None, request=None, target=None, **metadata) -> AuditLog:
    """Record an action. Never pass secrets, passwords, tokens or cookie values."""
    entry = AuditLog.objects.create(
        user=user if (user is not None and getattr(user, "pk", None)) else None,
        action=action,
        target_type=target.__class__.__name__.lower() if target is not None else "",
        target_id=str(target.pk) if target is not None else "",
        ip_hash=ip_hash(request) if request is not None else "",
        metadata=metadata,
    )
    log.info("audit action=%s user=%s target=%s:%s", action, getattr(user, "pk", None), entry.target_type, entry.target_id)
    return entry
