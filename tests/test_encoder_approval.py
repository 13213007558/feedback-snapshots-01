"""Acceptance tests for the encoder approval used by outbound log formats."""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import json
import logging

## Installed
import pytest

## Application
import pythonjsonlogger
from pythonjsonlogger.core import EncoderApproval, UNSET
from pythonjsonlogger.exception import EncoderApprovalError
from pythonjsonlogger.json import JsonEncoder, JsonFormatter


### SETUP
### ============================================================================
RECORD_MESSAGE = "ordinary record"


def make_record() -> logging.LogRecord:
    """A plain record with no extra fields."""
    return logging.LogRecord("fixture", logging.INFO, "x", 1, RECORD_MESSAGE, None, None)


class RecordingSerializer:
    """A serializer double that records every real call and its arguments."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.calls: list[tuple[dict, dict]] = []
        self.available = True

    def __call__(self, log_data: dict, **kwargs):
        self.calls.append((log_data, kwargs))
        return json.dumps({"encoder": self.name, "message": log_data["message"]})

    def is_available(self) -> bool:
        return self.available


### TESTS
### ============================================================================
def test_approved_standard_json_encoder_receives_real_arguments():
    serializer = RecordingSerializer("approved-json")
    formatter = JsonFormatter(
        json_serializer=serializer, encoder_approval=EncoderApproval("json", label="egress")
    )

    output = formatter.format(make_record())

    assert json.loads(output) == {"encoder": "approved-json", "message": RECORD_MESSAGE}
    assert len(serializer.calls) == 1
    log_data, arguments = serializer.calls[0]
    assert log_data["message"] == RECORD_MESSAGE
    assert arguments == {
        "default": None,
        "cls": JsonEncoder,
        "indent": None,
        "ensure_ascii": True,
    }
    return


def test_approval_prescribes_encoder_arguments():
    serializer = RecordingSerializer("prescribed")
    approval = EncoderApproval(
        "json",
        serializer=serializer,
        encoder=None,
        default=None,
        indent=4,
        ensure_ascii=False,
        serializer_kwargs={"approved_option": "on"},
    )
    formatter = JsonFormatter(
        json_serializer=lambda *args, **kwargs: "legacy",
        json_indent=1,
        encoder_approval=approval,
    )

    formatter.format(make_record())

    arguments = serializer.calls[0][1]
    assert arguments == {
        "default": None,
        "cls": None,
        "indent": 4,
        "ensure_ascii": False,
        "approved_option": "on",
    }
    return


def test_unapproved_backend_does_not_inherit_internal_encoder():
    """An approval for a missing backend refuses instead of using the formatter."""
    serializer = RecordingSerializer("legacy-cls")
    formatter = JsonFormatter(json_serializer=serializer)

    approval = EncoderApproval("orjson")
    with pytest.raises(EncoderApprovalError) as error:
        formatter.set_encoder_approval(approval)

    assert "orjson" in str(error.value)
    assert serializer.calls == []
    assert formatter.get_encoder_approval() is None
    return


def test_temporary_unavailability_refuses_without_calling_encoder():
    approved = RecordingSerializer("approved")
    retired = RecordingSerializer("retired")
    approved.available = True
    retired.available = True

    approval = EncoderApproval(
        "json", serializer=approved, available=lambda: approved.is_available()
    )
    formatter = JsonFormatter(json_serializer=retired, encoder_approval=approval)

    assert formatter.format(make_record()) == json.dumps(
        {"encoder": "approved", "message": RECORD_MESSAGE}
    )
    assert len(approved.calls) == 1
    assert len(retired.calls) == 0

    # Temporarily disable the approved encoder mid-stream.
    approved.available = False
    with pytest.raises(EncoderApprovalError):
        formatter.format(make_record())

    # The rejection must not fall back to the internal serializer.
    assert len(approved.calls) == 1
    assert len(retired.calls) == 0

    # Enabling it again resumes using the approved encoder.
    approved.available = True
    formatter.format(make_record())
    assert len(approved.calls) == 2
    return


def test_two_handlers_keep_their_own_encoder_choices():
    outbound = RecordingSerializer("outbound")
    internal = RecordingSerializer("internal")

    public = JsonFormatter(
        json_serializer=outbound, encoder_approval=EncoderApproval("json", label="public")
    )
    archive = JsonFormatter(json_serializer=internal)

    assert json.loads(public.format(make_record()))["encoder"] == "outbound"
    assert json.loads(archive.format(make_record()))["encoder"] == "internal"
    assert len(outbound.calls) == 1
    assert len(internal.calls) == 1
    return


def test_legacy_formatter_without_policy_is_unchanged():
    formatter = JsonFormatter()

    assert formatter.get_encoder_approval() is None
    assert json.loads(formatter.format(make_record())) == {"message": RECORD_MESSAGE}
    assert formatter.json_encoder is JsonEncoder
    return


def test_set_encoder_approval_none_restores_formatter_selection():
    approved = RecordingSerializer("approved")
    legacy = RecordingSerializer("legacy")
    formatter = JsonFormatter(
        json_serializer=legacy, encoder_approval=EncoderApproval("json", serializer=approved)
    )

    assert json.loads(formatter.format(make_record()))["encoder"] == "approved"
    formatter.set_encoder_approval(None)
    assert json.loads(formatter.format(make_record()))["encoder"] == "legacy"
    assert len(approved.calls) == 1
    assert len(legacy.calls) == 1
    return


def test_approval_is_checked_by_construction():
    serializer = RecordingSerializer("approved")
    with pytest.raises(EncoderApprovalError):
        JsonFormatter(
            encoder_approval=EncoderApproval(
                "json", serializer=serializer, available=lambda: False
            )
        )
    assert serializer.calls == []
    return


def test_unset_inherits_but_explicit_none_prescribes():
    serializer = RecordingSerializer("args")
    formatter = JsonFormatter(
        json_default=lambda obj: None,
        json_indent=2,
        json_serializer=serializer,
    )
    approval = EncoderApproval("json", serializer=serializer, indent=UNSET, ensure_ascii=None)
    formatter.set_encoder_approval(approval)

    formatter.format(make_record())

    arguments = serializer.calls[0][1]
    assert arguments["indent"] == 2
    assert arguments["ensure_ascii"] is None
    return


@pytest.mark.parametrize("backend", ["orjson", "msgspec"])
def test_optional_backend_approval_uses_installed_package(backend: str):
    available = getattr(pythonjsonlogger, f"{backend.upper()}_AVAILABLE")
    if not available:
        pytest.skip(f"{backend} is not installed in this environment")
    module = __import__(f"pythonjsonlogger.{backend}", fromlist=["serialize_log_data"])
    formatter = JsonFormatter(encoder_approval=EncoderApproval(backend))
    assert json.loads(formatter.format(make_record())) == {"message": RECORD_MESSAGE}
    assert formatter.get_encoder_approval() is not None
    assert formatter.get_encoder_approval().serializer is module.serialize_log_data
    return
