import copy
import io
import pickle

import pytest

import logbook

from .utils import capturing_stderr_context, make_fake_mail_handler


def test_custom_logger(activation_strategy, logger):
    client_ip = "127.0.0.1"

    class CustomLogger(logbook.Logger):
        def process_record(self, record):
            record.extra["ip"] = client_ip

    custom_log = CustomLogger("awesome logger")
    fmt = (
        "[{record.level_name}] {record.channel}: {record.message} [{record.extra[ip]}]"
    )
    handler = logbook.TestHandler(format_string=fmt)
    assert handler.format_string == fmt

    with activation_strategy(handler):
        custom_log.warning("Too many sounds")
        logger.warning('"Music" playing')

    assert handler.formatted_records == [
        "[WARNING] awesome logger: Too many sounds [127.0.0.1]",
        '[WARNING] testlogger: "Music" playing []',
    ]


def test_dispatch_audit_reports_real_handlers(activation_strategy):
    """Two handlers with the same name: one filters, one writes and bubbles.
    A failing handler follows the existing error policy. The receipts name
    the handlers that really took part and how dispatch continued."""

    class NamedTestHandler(logbook.TestHandler):
        def __init__(self, name, **kwargs):
            logbook.TestHandler.__init__(self, **kwargs)
            self.name = name

    class FailingHandler(NamedTestHandler):
        def emit(self, record):
            raise OSError("sink is full")

    audit = logbook.DispatchAudit()
    sink = NamedTestHandler("sink", bubble=False)
    logger = logbook.Logger("forensic")

    with audit, sink.applicationbound():
        filtered = NamedTestHandler("same", filter=lambda record, handler: False)
        with filtered:
            writer = NamedTestHandler("same", bubble=True)
            with writer:
                logger.warning("first")
            # The short scope is gone again.
            logger.warning("second")

        failing = FailingHandler("outlet", bubble=True)
        with logbook.Flags(errors="silent"):
            with failing:
                logger.warning("third")

    receipts = audit.receipts
    record_ids = [r.record_id for r in receipts]
    assert len(set(record_ids)) == 3
    assert [record_ids[i] for i in (0, 1, 2, 3, 4)] == [record_ids[0]] * 5
    assert [record_ids[i] for i in (5, 6, 7)] == [record_ids[5]] * 3
    assert [record_ids[i] for i in (8, 9, 10, 11)] == [record_ids[8]] * 4

    # The handlers share a name but not an identity.
    assert {r.handler_name for r in receipts} == {"same", "sink", "outlet"}
    same = [r for r in receipts if r.handler_name == "same"]
    assert len({r.handler_id for r in same}) == 2

    phases = [r.phase for r in receipts]
    assert phases == [
        "attempted",
        "bubbled",
        "filtered",
        "attempted",
        "stopped",
        "filtered",
        "attempted",
        "stopped",
        "attempted",
        "failed",
        "attempted",
        "stopped",
    ]

    # Only the handlers that were written to kept the records, and the
    # observations match that exactly.
    assert [r.message for r in writer.records] == ["first"]
    assert [r.message for r in sink.records] == ["first", "second", "third"]
    assert [r.message for r in filtered.records] == []
    assert [r.message for r in failing.records] == []

    # The failed emit in the short scope continued past the failure to the
    # application handler, as the error policy does without an audit.
    failed = next(r for r in receipts if r.phase == "failed")
    assert failed.error == "OSError"
    assert failed.bubble is True
    assert failed.written is False

    # Nothing in the receipts is message text.
    for receipt in receipts:
        assert "first" not in repr(receipt)
        assert "second" not in repr(receipt)
        assert "third" not in repr(receipt)


def test_dispatch_audit_names_and_indexes_are_stable():
    audit = logbook.DispatchAudit()
    handler = logbook.TestHandler()
    logger = logbook.Logger("forensic")

    with audit:
        logger.handlers.append(handler)
        try:
            logger.warning("one")
            logger.warning("two")
        finally:
            logger.handlers.remove(handler)

    ours = [
        r
        for r in audit.receipts
        if r.handler_type == "TestHandler" and r.phase == "attempted"
    ]
    first, second = ours
    assert first.handler_id == second.handler_id
    assert first.handler_index == second.handler_index == 0
    assert first.record_id != second.record_id
    assert first.scope == "dispatcher"
    assert first.handler_type == "TestHandler"


def test_dispatch_audit_reports_ineligible_and_blackhole(activation_strategy):
    audit = logbook.DispatchAudit()
    logger = logbook.Logger("forensic")

    with audit, activation_strategy(logbook.NullHandler(level=logbook.ERROR)):
        logger.warning("skipped")

    ours = [r for r in audit.receipts if r.handler_type == "NullHandler"]
    assert [r.phase for r in ours] == ["ineligible"]
    assert ours[0].written is False

    audit.clear()
    with audit, activation_strategy(logbook.NullHandler()):
        logger.warning("stopped")
    ours = [r for r in audit.receipts if r.handler_type == "NullHandler"]
    assert [r.phase for r in ours] == ["blackholed"]
    assert ours[0].written is False


def test_dispatch_audit_callback_failure_does_not_change_writes():
    def broken_callback(receipt):
        raise RuntimeError("audit sink is down")

    audit = logbook.DispatchAudit(broken_callback)
    sink = logbook.TestHandler()

    with audit, sink:
        logbook.Logger("forensic").warning("kept")

    assert [r.message for r in sink.records] == ["kept"]
    assert [r.phase for r in audit.receipts] == ["attempted", "stopped"]


def test_dispatch_audit_records_write_failure_that_reraises(activation_strategy):
    class ErroringHandler(logbook.Handler):
        def emit(self, record):
            raise OSError(28, "disk full")

    audit = logbook.DispatchAudit()
    logger = logbook.Logger("forensic")

    with audit, logbook.Flags(errors="raise"):
        with pytest.raises(OSError), activation_strategy(ErroringHandler()):
            logger.warning("kept")

    attempted, failed = audit.receipts
    assert attempted.phase == "attempted"
    assert failed.phase == "failed"
    assert failed.error == "OSError"
    assert failed.written is False
    assert failed.bubble is False


def test_dispatch_audit_does_not_change_dispatch():
    """The same calls land in the same handlers with and without an audit."""
    sink_a = logbook.TestHandler()
    sink_b = logbook.TestHandler()

    with sink_a.applicationbound():
        inner_a = logbook.TestHandler(bubble=True)
        with inner_a:
            logbook.Logger("a").warning("one")
            logbook.Logger("a").warning("two")

    with sink_b.applicationbound():
        inner_b = logbook.TestHandler(bubble=True)
        with logbook.DispatchAudit(), inner_b:
            logbook.Logger("a").warning("one")
            logbook.Logger("a").warning("two")

    assert [r.message for r in sink_a.records] == [r.message for r in sink_b.records]
    assert [r.message for r in inner_a.records] == [r.message for r in inner_b.records]


def test_dispatch_audit_is_not_part_of_records():
    audit = logbook.DispatchAudit()
    with audit, logbook.TestHandler() as handler:
        record = logbook.LogRecord("forensic", logbook.WARNING, "message")
        logbook.dispatch_record(record)

    assert record.to_dict() == logbook.LogRecord.from_dict(record.to_dict()).to_dict()
    assert not hasattr(record, "audit")
    assert handler.records


def test_custom_handling(activation_strategy, logger):
    class MyTestHandler(logbook.TestHandler):
        def handle(self, record):
            if record.extra.get("flag") != "testing":
                return False
            return logbook.TestHandler.handle(self, record)

    # Check metaclass (== cls.__class__)
    assert logbook.Handler.__class__ == logbook.handlers._HandlerType

    class MyLogger(logbook.Logger):
        def process_record(self, record):
            logbook.Logger.process_record(self, record)
            record.extra["flag"] = "testing"

    log = MyLogger()
    handler = MyTestHandler()
    with capturing_stderr_context() as captured:
        with activation_strategy(handler):
            log.warning("From my logger")
            logger.warning("From another logger")
        assert handler.has_warning("From my logger")
        assert "From another logger" in captured.getvalue()


def test_nested_setups(activation_strategy):
    with capturing_stderr_context() as captured:
        logger = logbook.Logger("App")
        test_handler = logbook.TestHandler(level="WARNING")
        mail_handler = make_fake_mail_handler(bubble=True)

        handlers = logbook.NestedSetup(
            [logbook.NullHandler(), test_handler, mail_handler]
        )

        with activation_strategy(handlers):
            logger.warning("This is a warning")
            logger.error("This is also a mail")
            try:
                1 / 0  # noqa: B018
            except Exception:
                logger.exception()
        logger.warning("And here we go straight back to stderr")

        assert test_handler.has_warning("This is a warning")
        assert test_handler.has_error("This is also a mail")
        assert len(mail_handler.mails) == 2
        assert "This is also a mail" in mail_handler.mails[0][2]
        assert "1 / 0" in mail_handler.mails[1][2]
        assert "And here we go straight back to stderr" in captured.getvalue()

        with activation_strategy(handlers):
            logger.warning("threadbound warning")

        handlers.push_application()
        try:
            logger.warning("applicationbound warning")
        finally:
            handlers.pop_application()


def test_filtering(activation_strategy):
    logger1 = logbook.Logger("Logger1")
    logger2 = logbook.Logger("Logger2")
    handler = logbook.TestHandler()
    outer_handler = logbook.TestHandler()

    def only_1(record, handler):
        return record.dispatcher is logger1

    handler.filter = only_1

    with activation_strategy(outer_handler):
        with activation_strategy(handler):
            logger1.warning("foo")
            logger2.warning("bar")

    assert handler.has_warning("foo", channel="Logger1")
    assert not handler.has_warning("bar", channel="Logger2")
    assert not outer_handler.has_warning("foo", channel="Logger1")
    assert outer_handler.has_warning("bar", channel="Logger2")


def test_different_context_pushing(activation_strategy):
    h1 = logbook.TestHandler(level=logbook.DEBUG)
    h2 = logbook.TestHandler(level=logbook.INFO)
    h3 = logbook.TestHandler(level=logbook.WARNING)
    logger = logbook.Logger("Testing")

    with activation_strategy(h1):
        with activation_strategy(h2):
            with activation_strategy(h3):
                logger.warning("Wuuu")
                logger.info("still awesome")
                logger.debug("puzzled")

    assert h1.has_debug("puzzled")
    assert h2.has_info("still awesome")
    assert h3.has_warning("Wuuu")
    for handler in h1, h2, h3:
        assert len(handler.records) == 1


def test_default_handlers(logger):
    with capturing_stderr_context() as stream:
        logger.warning("Aha!")
        captured = stream.getvalue()
    assert "WARNING: testlogger: Aha!" in captured


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_handler_pickle(protocol, logger):
    handler = pickle.loads(
        pickle.dumps(logbook.TestHandler(level=logbook.WARNING), protocol)
    )
    with handler:
        logger.info("Not handled")
        logger.warning("Handled")
    assert handler.formatted_records == ["[WARNING] testlogger: Handled"]


@pytest.mark.parametrize("clone", [copy.copy, copy.deepcopy])
def test_handler_copy(clone, logger):
    handler = clone(logbook.TestHandler(level=logbook.WARNING))
    with handler:
        logger.info("Not handled")
        logger.warning("Handled")
    assert handler.formatted_records == ["[WARNING] testlogger: Handled"]


def test_stream_handler_leaves_stack_when_close_fails():
    class FailingFlush(io.StringIO):
        def flush(self):
            raise OSError("flush failed")

    handler = logbook.StreamHandler(FailingFlush())
    try:
        with pytest.raises(OSError, match="flush failed"), handler:
            pass
        assert handler not in logbook.Handler.stack_manager.iter_context_objects()
    finally:
        if handler in logbook.Handler.stack_manager.iter_context_objects():
            handler.pop_context()


def test_contextbound_keeps_handler_open(tmp_path, logger):
    """A handler bound for each request stays open between requests. Closed, a
    handler in mode "w" would refuse the second record."""
    path = tmp_path / "app.log"
    handler = logbook.FileHandler(path, mode="w", format_string="{record.message}")
    with logbook.Flags(errors="raise"):
        with handler.contextbound():
            logger.warning("first")
        with handler.contextbound():
            logger.warning("second")
    handler.close()
    assert path.read_text() == "first\nsecond\n"


@pytest.mark.filterwarnings("error:The encoding argument")
def test_file_handler_encoding_does_not_warn(tmp_path, logger):
    filename = tmp_path / "events.log"
    handler = logbook.FileHandler(
        filename, encoding="latin-1", format_string="{record.message}"
    )
    with handler:
        logger.warning("café")
    assert filename.read_text(encoding="latin-1") == "café\n"
