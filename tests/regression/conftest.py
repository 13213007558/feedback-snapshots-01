from __future__ import annotations

import pytest


@pytest.fixture
def anyio_backend() -> str:
    # The exercise environment only provides the asyncio backend.
    return "asyncio"
