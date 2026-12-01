"""Unit tests for the in-memory transport and unchanged CLI exit semantics."""

from __future__ import annotations

import pathlib
import tempfile

import pytest

from lib.runner import invoke_cli
from lib.transport import (
    LM_V1,
    LM_V2,
    MAIN_RULE_URL,
    SUB_RULE_URL,
    InMemoryTransport,
    sha256_hex,
)

HERE = pathlib.Path(__file__).resolve().parent.parent
RULES = HERE / "rules"
INSTANCES = HERE / "instances"

V1 = "shared-name-rule-v1"
V2 = "shared-name-rule-v2"


@pytest.fixture()
def payloads():
    return {
        "main": (RULES / "main-rule.json").read_bytes(),
        V1: (RULES / "shared-name-rule-v1.json").read_bytes(),
        V2: (RULES / "shared-name-rule-v2.json").read_bytes(),
    }


def test_transport_serves_scripted_versions_and_logs_hashes(payloads):
    transport = InMemoryTransport(
        payloads["main"],
        {V1: payloads[V1], V2: payloads[V2]},
        [(V1, LM_V1), (V2, LM_V1)],
    )

    first = transport.get(SUB_RULE_URL, stream=True)
    second = transport.get(SUB_RULE_URL)

    assert first.content == payloads[V1]
    assert second.content == payloads[V2]
    # Same URL, different bytes, but identical revalidation date.
    assert first.headers["last-modified"] == second.headers["last-modified"] == LM_V1
    assert transport.request_log[0].sha256 == sha256_hex(payloads[V1])
    assert transport.request_log[1].sha256 == sha256_hex(payloads[V2])


def test_transport_headers_are_case_insensitive(payloads):
    transport = InMemoryTransport(
        payloads["main"], {V1: payloads[V1]}, [(V1, LM_V2)]
    )
    response = transport.get(SUB_RULE_URL)
    # check-jsonschema reads the lowercase key.
    assert response.headers["last-modified"] == LM_V2


def test_transport_rejects_unknown_url(payloads):
    transport = InMemoryTransport(payloads["main"], {V1: payloads[V1]}, [(V1, LM_V1)])
    with pytest.raises(Exception):
        transport.get("https://rules.invalid/nope.json")


def test_main_rule_bytes_are_immutable_across_requests(payloads):
    transport = InMemoryTransport(
        payloads["main"],
        {V1: payloads[V1], V2: payloads[V2]},
        [(V1, LM_V1), (V2, LM_V2)],
    )
    transport.get(SUB_RULE_URL)
    transport.get(SUB_RULE_URL)
    main_responses = [
        transport.get(MAIN_RULE_URL),
        transport.get(MAIN_RULE_URL),
    ]
    assert all(response.content == payloads["main"] for response in main_responses)


def test_cli_exit_zero_when_both_files_pass(payloads):
    cache_root = pathlib.Path(tempfile.mkdtemp())
    transport = InMemoryTransport(
        payloads["main"],
        {V1: payloads[V1], V2: payloads[V2]},
        [(V1, LM_V1), (V1, LM_V1)],
    )
    call = invoke_cli(
        transport,
        cache_root,
        [INSTANCES / "record-a.json", INSTANCES / "record-b.json"],
        "text",
    )
    assert call.exit_code == 0


def test_cli_exit_one_when_one_file_fails(payloads):
    cache_root = pathlib.Path(tempfile.mkdtemp())
    transport = InMemoryTransport(
        payloads["main"],
        {V1: payloads[V1], V2: payloads[V2]},
        [(V2, LM_V2), (V2, LM_V2)],
    )
    call = invoke_cli(
        transport,
        cache_root,
        [INSTANCES / "record-a.json", INSTANCES / "record-b.json"],
        "text",
    )
    assert call.exit_code == 1
    assert "record-b.json" in call.stdout
    assert "record-a.json" not in call.stdout
