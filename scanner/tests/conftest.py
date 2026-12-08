from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from support import Authority, make_authority  # noqa: E402

from veriharden_scanner.net.context import ScanContext, Timeouts  # noqa: E402
from veriharden_scanner.net.policy import AddressPolicy  # noqa: E402


@pytest.fixture(scope="session")
def pki_dir(tmp_path_factory) -> Path:
    return tmp_path_factory.mktemp("pki")


@pytest.fixture(scope="session")
def authority(pki_dir: Path) -> Authority:
    return make_authority(pki_dir)


@pytest.fixture
def fast_timeouts() -> Timeouts:
    # connect is generous because Windows takes ~2 s to report a refused local connection
    return Timeouts(connect=5.0, read=1.0, request=8.0, dns=1.0, scan=30.0)


@pytest.fixture
def make_context(authority: Authority, fast_timeouts: Timeouts):
    """Build a test ScanContext pointing at local servers."""

    def build(resolver=None, *, http_port: int = 1, https_port: int = 1, timeouts: Timeouts | None = None, **extra) -> ScanContext:
        return ScanContext(
            resolver=resolver,
            policy=AddressPolicy.for_tests_allow_loopback(),
            timeouts=timeouts or fast_timeouts,
            http_port=http_port,
            https_port=https_port,
            ca_file=str(authority.path),
            **extra,
        )

    return build
