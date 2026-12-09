import builtins
import io
import sys
import time

import pytest

from loguru import logger
from loguru._better_exceptions import (
    DEFAULT_MAX_EXCEPTIONS,
    MAX_COMPACT_IDENTITIES,
    ExceptionFormatter,
)


def make_chain(depth, *, root_biz="BIZ-ROOT", middle_biz=None):
    """Build a linear ``__cause__`` chain with layer/business tags in messages."""
    try:
        raise RuntimeError("[db] biz_no=%s layer=database: root failure" % root_biz)
    except RuntimeError as root:
        current = root

    for index in range(depth):
        layer = ("db", "repo", "service", "api", "batch")[index % 5]
        if middle_biz is not None and index == depth // 2:
            biz = middle_biz
        else:
            biz = "BIZ-%05d" % (index % 100000)

        try:
            raise RuntimeError(
                "[%s] biz_no=%s layer-step=%d: wrapped failure" % (layer, biz, index)
            ) from current
        except RuntimeError as error:
            current = error

    return current


def format_chain(chain, **kwargs):
    formatter = ExceptionFormatter(colorize=False, diagnose=True, **kwargs)
    return "".join(formatter.format_exception(type(chain), chain, chain.__traceback__))


def test_default_budget_is_generous_for_ordinary_chains():
    assert DEFAULT_MAX_EXCEPTIONS == 64
    chain = make_chain(6)
    output = format_chain(chain)

    # Ordinary chains keep the full upstream rendering: every node message and
    # every cause transition is present, with no budget boundary inserted.
    assert "Loguru exception-chain boundary" not in output
    assert output.count("The above exception was the direct cause") == 6
    assert "[db] biz_no=BIZ-ROOT layer=database" in output
    assert "layer-step=5" in output


def test_small_chain_logged_through_logger_keeps_layer_attribution():
    written = []

    def sink(message):
        written.append(str(message))

    handler_id = logger.add(
        sink,
        format="{level} biz={extra[biz_no]} message={message}",
        colorize=False,
        diagnose=True,
    )

    try:
        chain = make_chain(4, root_biz="BIZ-LOOKUP-007")
        try:
            raise chain
        except RuntimeError:
            logger.bind(biz_no="BIZ-LOOKUP-007").exception("business request failed")
    finally:
        logger.remove(handler_id)

    output = "".join(written)

    # The bound business number is part of the record line for the request.
    assert "ERROR biz=BIZ-LOOKUP-007 message=business request failed" in output
    # The complete chain lets an operator locate the failing layer by number.
    assert "[db] biz_no=BIZ-LOOKUP-007 layer=database" in output
    assert "[api] biz_no=BIZ-00003 layer-step=3" in output
    assert "The above exception was the direct cause" in output
    assert "Loguru exception-chain boundary" not in output


def test_long_chain_is_bounded_with_explicit_boundary():
    chain = make_chain(400)
    started = time.perf_counter()
    output = format_chain(chain, max_exceptions=64)
    elapsed = time.perf_counter() - started

    assert "Loguru exception-chain boundary (max_exceptions=64)" in output
    assert "The chain contains 401 linked exceptions" in output
    assert "32 deepest and 32 outermost nodes" in output
    assert "337 middle associations" in output
    assert "end of Loguru exception-chain boundary" in output

    # The report must stay in a controllable diagnostic space regardless of
    # the underlying chain size.
    assert len(output) < 200_000
    assert elapsed < 2.0

    # Attribution at both ends is retained in full sections.
    assert "[db] biz_no=BIZ-ROOT layer=database" in output
    assert "layer-step=399" in output

    # Middle nodes survive as compact, greppable one-line identities.
    assert "RuntimeError: [repo] biz_no=BIZ-00031" in output


def test_default_budget_handles_very_deep_chain_without_recursion_error():
    chain = make_chain(2000)
    output = format_chain(chain)

    assert "Loguru exception-chain boundary" in output
    assert "end of Loguru exception-chain boundary" in output
    assert len(output) < 120_000
    # The outermost business-layer node is always represented.
    assert "layer-step=1999" in output


def test_compact_summary_caps_identity_lines():
    chain = make_chain(500)
    output = format_chain(chain, max_exceptions=8)

    boundary = output[output.find("  -- Loguru exception-chain boundary") :]
    compact_lines = [line for line in boundary.splitlines() if line.lstrip().startswith("[")]
    assert len(compact_lines) <= MAX_COMPACT_IDENTITIES
    assert "more middle association" in output


def test_middle_business_number_remains_searchable_in_compact_digest():
    target = "BIZ-TARGET-42"
    chain = make_chain(40, middle_biz=target)
    output = format_chain(chain, max_exceptions=8)

    assert target in output
    assert "Loguru exception-chain boundary" in output


def test_max_exceptions_none_renders_full_chain():
    chain = make_chain(10)
    output = format_chain(chain, max_exceptions=None)

    assert "Loguru exception-chain boundary" not in output
    assert output.count("The above exception was the direct cause") == 10
    for index in range(10):
        assert "layer-step=%d" % index in output


@pytest.mark.parametrize("value", [0, -1, 1.5, "64", True, False])
def test_invalid_max_exceptions_rejected(value):
    with pytest.raises(ValueError, match="Invalid max_exceptions"):
        ExceptionFormatter(max_exceptions=value)


def test_logger_add_and_configure_accept_max_exceptions():
    buffer = io.StringIO()
    handler_id = logger.add(buffer, format="{message}", colorize=False, max_exceptions=4)

    chain = make_chain(20)
    try:
        raise chain
    except RuntimeError:
        logger.exception("storm")

    output = buffer.getvalue()
    assert "Loguru exception-chain boundary (max_exceptions=4)" in output
    logger.remove(handler_id)

    buffer2 = io.StringIO()
    logger.configure(
        handlers=[dict(sink=buffer2, format="{message}", colorize=False, max_exceptions=3)]
    )
    chain = make_chain(12)
    try:
        raise chain
    except RuntimeError:
        logger.exception("storm configure")

    assert "max_exceptions=3" in buffer2.getvalue()
    logger.remove()


def test_fast_exception_only_keeps_notes_and_syntax_error_lines():
    formatter = ExceptionFormatter(colorize=False, diagnose=False)

    noted = ValueError("with note")
    noted.add_note("first note")
    noted.add_note("second note")
    output = "".join(formatter.format_exception(type(noted), noted, noted.__traceback__))
    assert "ValueError: with note" in output
    assert "first note" in output
    assert "second note" in output

    syntax = SyntaxError("bad syntax", ("example.py", 1, 2, "bad line"))
    output = "".join(formatter.format_exception(type(syntax), syntax, syntax.__traceback__))
    assert "SyntaxError: bad syntax" in output
    assert "bad line" in output


@pytest.mark.skipif(sys.version_info < (3, 11), reason="ExceptionGroup requires Python 3.11+")
def test_wide_exception_group_stays_bounded_and_fast():
    exception_group_cls = builtins.ExceptionGroup
    children = [
        RuntimeError("[batch] biz_no=BIZ-GROUP-%05d layer=batch: item failed" % index)
        for index in range(2000)
    ]
    group = exception_group_cls("batch aggregation failed", children)
    formatter = ExceptionFormatter(colorize=False, diagnose=True)

    started = time.perf_counter()
    output = "".join(formatter.format_exception(type(group), group, group.__traceback__))
    elapsed = time.perf_counter() - started

    # The built-in group width cap keeps the report small and explicit.
    assert "and 1985 more exceptions" in output
    assert "BIZ-GROUP-00000" in output
    assert len(output) < 60_000
    assert elapsed < 1.0
