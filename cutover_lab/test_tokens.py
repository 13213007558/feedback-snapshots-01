"""Pure unit tests for the continuation-token binding and classification."""
import time

import pytest

from cutover_lab.tokens import (
    REASON_BAD_SIGNATURE,
    REASON_BINDING_MISMATCH,
    REASON_MALFORMED,
    Continuation,
    TokenError,
    ViewBinding,
    decode_token,
    encode_token,
)

SECRET = b"unit-secret"


def _binding(gen="old", sysid="SYS-OLD"):
    return ViewBinding(
        view_id="V1", generation=gen, system_identifier=sysid, db_oid="16384",
        snapshot_id="00000002-00000002-1",
    )


def _token(**over):
    cont = Continuation(
        binding=_binding(**over.pop("binding_kw", {})),
        last_sort_key=7, last_id=1234, rows_delivered=1024, batch_no=2,
        stream_id="st_unit", issued_at=time.time(),
    )
    return encode_token(cont, SECRET)


def test_roundtrip_and_boundary():
    cont = decode_token(_token(), SECRET)
    assert cont.boundary() == (7, 1234)
    assert cont.rows_delivered == 1024
    assert cont.binding.view_id == "V1"


def test_cross_generation_rejected():
    with pytest.raises(TokenError) as exc:
        decode_token(_token(), SECRET, expected_generation="new", expected_system_identifier="SYS-NEW")
    assert exc.value.reason == REASON_BINDING_MISMATCH


def test_cross_cluster_same_generation_rejected():
    with pytest.raises(TokenError) as exc:
        decode_token(_token(), SECRET, expected_generation="old", expected_system_identifier="OTHER")
    assert exc.value.reason == REASON_BINDING_MISMATCH


def test_tampered_signature_rejected():
    tok = _token()
    with pytest.raises(TokenError) as exc:
        decode_token(tok[:-5] + "ZZZZZ", SECRET)
    assert exc.value.reason == REASON_BAD_SIGNATURE


@pytest.mark.parametrize("bad", ["garbage", "CLT1.two.parts.extra", "CLT1.@@@.sig", ""])
def test_malformed_rejected(bad):
    with pytest.raises(TokenError) as exc:
        decode_token(bad, SECRET)
    assert exc.value.reason in (REASON_MALFORMED, REASON_BAD_SIGNATURE)


def test_wrong_secret_rejected():
    with pytest.raises(TokenError) as exc:
        decode_token(_token(), b"different-secret")
    assert exc.value.reason == REASON_BAD_SIGNATURE
