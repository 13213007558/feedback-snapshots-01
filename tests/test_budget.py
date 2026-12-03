from __future__ import annotations

import io

import pytest

from dissect.cstruct import cstruct
from dissect.cstruct.budget import BUDGET_CONTEXT_KEY, BudgetExceeded, ReadBudget, coerce_budget
from dissect.cstruct.exception import ReadError

NESTED_DEF = """
struct inner {
    uint16 a;
    uint16 b;
};
struct outer {
    uint8  x;
    inner  n;
    uint32 y;
};
"""

# x (1) + inner.a (1) + inner.b (1) + y (1) = 4 leaf field reads
DATA = b"\x2a\x01\x00\x02\x00\x03\x00\x00\x00"


@pytest.fixture(params=[True, False], ids=["compiled", "interpreted"])
def nested_cs(request: pytest.FixtureRequest) -> cstruct:
    return cstruct().load(NESTED_DEF, compiled=request.param)


def test_budget_does_not_change_default_path(nested_cs: cstruct) -> None:
    full = nested_cs.outer(DATA)

    assert nested_cs.outer.read(io.BytesIO(DATA), budget=None) == full
    assert nested_cs.outer.read(io.BytesIO(DATA), budget=ReadBudget(None)) == full
    assert nested_cs.outer.read(io.BytesIO(DATA), budget=100) == full
    assert bytes(nested_cs.outer(io.BytesIO(DATA))) == DATA


def test_budget_marks_successful_and_stopped_state(nested_cs: cstruct) -> None:
    with pytest.raises(BudgetExceeded) as exc:
        nested_cs.outer.read(io.BytesIO(DATA), budget=2)

    error = exc.value
    partial = error.partial

    assert isinstance(error, ReadError)
    assert partial.__partial__ is True
    # The stopped field and its following fields are identifiable defaults
    assert partial.y == 0

    if nested_cs.outer.__compiled__:
        # The compiled reader charges a whole packed block atomically, so it stops before reading the block.
        # The charge that didn't fit is not applied, leaving the budget reusable after rewinding.
        assert error.field_name == "x"
        assert partial.x == 0
        assert error.budget.used == 0
        assert error.budget.remaining == 2
    else:
        # The interpreted reader charges per field and got through x before stopping inside the nested struct
        assert error.field_name == "n"
        assert partial.x == 0x2A
        assert error.budget.used == 2
        assert error.budget.remaining == 0


def test_budget_exhaustion_leaves_stream_at_stopped_field(nested_cs: cstruct) -> None:
    stream = io.BytesIO(DATA)
    with pytest.raises(BudgetExceeded) as exc:
        nested_cs.outer.read(stream, budget=1)

    assert stream.tell() == exc.value.stream_offset


def test_resume_read_completes_the_record(nested_cs: cstruct) -> None:
    full = nested_cs.outer(DATA)
    stream = io.BytesIO(DATA)

    with pytest.raises(BudgetExceeded) as exc:
        nested_cs.outer.read(stream, budget=2)

    resumed = nested_cs.outer.resume_read(exc.value.partial, stream)
    assert resumed == full
    assert bytes(resumed) == DATA
    assert getattr(resumed, "__partial__", False) is False


def test_resume_with_fresh_budget_can_stop_again(nested_cs: cstruct) -> None:
    stream = io.BytesIO(DATA)

    with pytest.raises(BudgetExceeded) as first:
        nested_cs.outer.read(stream, budget=1)

    partial = first.value.partial
    with pytest.raises(BudgetExceeded) as second:
        nested_cs.outer.resume_read(partial, stream, budget=1)

    # The same parser instance is reused and keeps making progress
    assert second.value.stream_offset >= first.value.stream_offset
    completed = nested_cs.outer.resume_read(second.value.partial, stream)
    assert bytes(completed) == DATA


def test_stepwise_resume_one_field_at_a_time(nested_cs: cstruct) -> None:
    stream = io.BytesIO(DATA)
    partial = None
    stops = 0

    while True:
        try:
            if partial is None:
                obj = nested_cs.outer.read(stream, budget=1)
            else:
                obj = nested_cs.outer.resume_read(partial, stream, budget=1)
            break
        except BudgetExceeded as exc:
            stops += 1
            partial = exc.partial

    assert stops >= 1
    assert bytes(obj) == DATA


def test_parser_is_reusable_after_budgeted_read(nested_cs: cstruct) -> None:
    with pytest.raises(BudgetExceeded):
        nested_cs.outer.read(io.BytesIO(DATA), budget=1)

    # A normal read on the same parser still works and is not affected by the earlier budget
    assert nested_cs.outer(io.BytesIO(DATA)) == nested_cs.outer(DATA)


def test_budget_is_shared_with_nested_structures() -> None:
    cs = cstruct().load(NESTED_DEF, compiled=False)

    with pytest.raises(BudgetExceeded) as exc:
        cs.outer.read(io.BytesIO(DATA), budget=2)

    # x consumed one unit, the nested inner stopped at its first field with the second unit
    partial = exc.value.partial
    assert exc.value.field_name == "n"
    assert partial.n.__partial__ is True
    assert partial.n.__stopped_field__ == "a"

    # Resuming walks through the nested partial first, then the rest of the parent
    stream = io.BytesIO(DATA)
    with pytest.raises(BudgetExceeded):
        cs.outer.read(stream, budget=2)
    completed = cs.outer.resume_read(exc.value.partial, stream)
    assert bytes(completed) == DATA


def test_coerce_budget_validation() -> None:
    assert coerce_budget(None) is None
    budget = ReadBudget(3)
    assert coerce_budget(budget) is budget
    assert coerce_budget(5).limit == 5

    with pytest.raises(ValueError):
        coerce_budget(-1)
    for invalid in ("3", 1.5, True):
        with pytest.raises(TypeError):
            coerce_budget(invalid)


def test_budget_context_key_is_not_a_field_name() -> None:
    # The key travels through read contexts but can never be a valid C identifier used by a field or expression
    assert not BUDGET_CONTEXT_KEY.isidentifier()
    assert BUDGET_CONTEXT_KEY not in {"x", "n", "y"}


def test_cannot_resume_a_non_partial_structure(nested_cs: cstruct) -> None:
    complete = nested_cs.outer(DATA)
    with pytest.raises(ValueError):
        nested_cs.outer.resume_read(complete, io.BytesIO(DATA))


def test_resuming_in_the_middle_of_a_bit_field_group_is_rejected() -> None:
    cs = cstruct().load(
        "struct bits { uint8 a; uint8 b : 4; uint8 c : 4; };",
        compiled=False,
    )
    # Stop at the first bit field, then try to resume directly on the second one
    stream = io.BytesIO(b"\x01\x02\x03")
    with pytest.raises(BudgetExceeded) as exc:
        cs.bits.read(stream, budget=2)

    partial = exc.value.partial
    # Force the resume to start at field c, which shares b's storage unit
    partial.__stopped_field__ = "c"
    with pytest.raises(ReadError, match="bit field"):
        cs.bits.resume_read(partial, stream)


def test_union_budget_is_charged() -> None:
    for compiled in (False, True):
        cs = cstruct().load("union big { uint32 a; uint32 b; uint32 c; };", compiled=compiled)
        stream = io.BytesIO(b"\x01\x00\x00\x00")
        with pytest.raises(BudgetExceeded) as exc:
            cs.big.read(stream, budget=1)
        assert exc.value.partial.__partial__ is True

        # A budget that covers every union member reads the union completely
        assert cs.big.read(io.BytesIO(b"\x01\x00\x00\x00"), budget=3).a == 1


def test_aligned_structure_resumes_at_the_right_offset() -> None:
    cs = cstruct()
    cs.load("struct al { uint8 a; uint32 b; };", align=True)
    data = b"\x01\x00\x00\x00\x02\x00\x00\x00"

    stream = io.BytesIO(data)
    with pytest.raises(BudgetExceeded) as exc:
        cs.al.read(stream, budget=1)

    completed = cs.al.resume_read(exc.value.partial, stream)
    assert completed == cs.al(data)
    assert bytes(completed) == data


def test_eof_field_can_be_resumed() -> None:
    cs = cstruct().load("struct eof_s { uint8 n; char rest[EOF]; };", compiled=False)
    data = b"\x05hello"

    stream = io.BytesIO(data)
    with pytest.raises(BudgetExceeded) as exc:
        cs.eof_s.read(stream, budget=1)
    assert exc.value.field_name == "rest"

    completed = cs.eof_s.resume_read(exc.value.partial, stream)
    assert completed.rest == b"hello"

