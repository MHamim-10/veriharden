"""Everything a scan needs from its environment, in one object.

Production code uses :meth:`ScanContext.production`. Tests build their own
context with a fake resolver, local ports and a test certificate authority.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .dns import DnsPythonResolver, Resolver
from .policy import AddressPolicy

if TYPE_CHECKING:
    from ..reputation import ReputationConfig, Transport

DEFAULT_USER_AGENT = (
    "VeriHarden/0.3 (+https://github.com/MHamim-10/veriharden; "
    "passive security configuration check)"
)
DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class Deadline:
    """A point in time that work must finish by (monotonic clock)."""

    def __init__(self, seconds: float, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._end = clock() + seconds

    def remaining(self) -> float:
        return max(0.0, self._end - self._clock())

    @property
    def expired(self) -> bool:
        return self.remaining() <= 0.0

    def child(self, seconds: float) -> Deadline:
        """A deadline that ends after ``seconds`` or when this one does, whichever is first."""
        child = Deadline.__new__(Deadline)
        child._clock = self._clock
        child._end = min(self._end, self._clock() + seconds)
        return child


@dataclass(frozen=True)
class Timeouts:
    connect: float = 5.0
    read: float = 10.0
    request: float = 20.0
    dns: float = 5.0
    scan: float = 90.0


@dataclass(frozen=True)
class ScanContext:
    resolver: Resolver
    policy: AddressPolicy = field(default_factory=AddressPolicy)
    timeouts: Timeouts = field(default_factory=Timeouts)
    http_port: int = 80
    https_port: int = 443
    ca_file: str | None = None  # None: the operating system's trust store
    user_agent: str = DEFAULT_USER_AGENT
    max_header_bytes: int = 64 * 1024
    max_redirects: int = 5
    # Third-party reputation lookups (optional API keys) and their HTTP transport.
    reputation: ReputationConfig | None = None
    reputation_transport: Transport | None = None

    @classmethod
    def production(cls, nameservers: Sequence[str] = DEFAULT_RESOLVERS, reputation: ReputationConfig | None = None) -> ScanContext:
        return cls(resolver=DnsPythonResolver(nameservers), reputation=reputation)
