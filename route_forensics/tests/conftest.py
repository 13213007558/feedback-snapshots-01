import pytest

from route_forensics import ApprovalLedger, collect_findings, create_app
from route_forensics.audit import build_lookup_index


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def findings(app):
    return collect_findings(app)


@pytest.fixture
def index(findings):
    return build_lookup_index(findings)


@pytest.fixture
def ledger():
    return ApprovalLedger()
