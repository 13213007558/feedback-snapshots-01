import json
import os
from datetime import datetime, timezone
from inspect import getsourcelines
from threading import Barrier, Thread, get_ident
from types import SimpleNamespace

import pytest

import logbook
from logbook import base

from .utils import require_module

__file_without_pyc__ = __file__
if __file_without_pyc__.endswith(".pyc"):
    __file_without_pyc__ = __file_without_pyc__[:-1]


@pytest.fixture
def fixed_clock():
    """Set the clock Logbook reads for code that does not pass a time."""
    original = base._datetime_factory

    def set_clock(when):
        base._datetime_factory = lambda: when

    yield set_clock
    base._datetime_factory = original


def _checkout_site_one(logger):
    logger.warning("Checkout failed")


def _checkout_site_two(logger):
    logger.warning("Checkout failed")


def _call_site(function):
    lines, first_lineno = getsourcelines(function)
    warning_line = next(
        first_lineno + offset
        for offset, line in enumerate(lines)
        if "logger.warning" in line
    )
    return (__file_without_pyc__, warning_line, function.__name__)


_SITE_ONE = _call_site(_checkout_site_one)
_SITE_TWO = _call_site(_checkout_site_two)


def _tickets_for_app(db, app_id):
    return [ticket for ticket in db.get_tickets() if ticket.app_id == app_id]


def _ticket_ids_by_app(db, app_ids):
    """Shared result: only registered application IDs and ticket IDs."""
    return {
        app_id: sorted(ticket.ticket_id for ticket in _tickets_for_app(db, app_id))
        for app_id in app_ids
    }


def _ticket_for_call(db, app_id, call_site):
    filename, lineno, func_name = call_site
    matches = [
        ticket
        for ticket in _tickets_for_app(db, app_id)
        if ticket.location == f"{filename}:{lineno}"
    ]
    assert len(matches) == 1
    ticket = matches[0]
    assert ticket.channel == "checkout"
    return ticket


def _occurrences_for_ticket(db, ticket_id):
    from sqlalchemy import select

    with db.engine.begin() as conn:
        rows = conn.execute(
            select(db.occurrences).where(db.occurrences.c.ticket_id == ticket_id)
        ).all()
    return rows


@pytest.fixture
def ticketing_scenario(tmp_path, fixed_clock):
    from logbook.ticketing import TicketingHandler

    uri = "sqlite:///" + str(tmp_path / "tickets.db")
    app_a = TicketingHandler(uri, app_id="app-a")
    app_b = TicketingHandler(uri, app_id="app-b")
    logger = logbook.Logger("checkout")

    fixed_clock(datetime(2024, 1, 2, 3, 4, 5))
    with app_a:
        _checkout_site_one(logger)
        fixed_clock(datetime(2024, 1, 2, 4, 5, 6))
        _checkout_site_two(logger)

    fixed_clock(datetime(2024, 1, 2, 5, 6, 7))
    with app_b:
        _checkout_site_one(logger)

    yield SimpleNamespace(
        uri=uri,
        app_a=app_a,
        app_b=app_b,
        logger=logger,
        app_ids=("app-a", "app-b"),
    )

    for handler in (app_a, app_b):
        handler.close()

    for handler in (app_a, app_b):
        handler.db.engine.dispose()


@require_module("sqlalchemy")
def test_ticketing_partitions_apps_and_records_call_sites(ticketing_scenario):
    scenario = ticketing_scenario
    db = scenario.app_a.db
    app_a_tickets = _tickets_for_app(db, "app-a")
    app_b_tickets = _tickets_for_app(db, "app-b")

    ticket_a_one = _ticket_for_call(db, "app-a", _SITE_ONE)
    ticket_a_two = _ticket_for_call(db, "app-a", _SITE_TWO)
    ticket_b_one = _ticket_for_call(db, "app-b", _SITE_ONE)

    assert len(app_a_tickets) == 2
    assert len(app_b_tickets) == 1
    assert {ticket.app_id for ticket in db.get_tickets()} == {"app-a", "app-b"}
    assert {ticket_a_one.ticket_id, ticket_a_two.ticket_id, ticket_b_one.ticket_id} == {
        ticket.ticket_id for ticket in db.get_tickets()
    }

    assert _SITE_ONE != _SITE_TWO
    assert ticket_a_one.ticket_id != ticket_a_two.ticket_id
    assert ticket_a_one.ticket_id != ticket_b_one.ticket_id
    assert ticket_a_one.location == ticket_b_one.location
    assert ticket_a_one.location != ticket_a_two.location

    for ticket, expected_app, expected_time in (
        (ticket_a_one, "app-a", datetime(2024, 1, 2, 3, 4, 5)),
        (ticket_a_two, "app-a", datetime(2024, 1, 2, 4, 5, 6)),
        (ticket_b_one, "app-b", datetime(2024, 1, 2, 5, 6, 7)),
    ):
        assert ticket.app_id == expected_app
        assert ticket.occurrence_count == 1
        assert ticket.last_occurrence_time == expected_time
        [occurrence] = ticket.get_occurrences()
        assert occurrence.message == "Checkout failed"
        [row] = _occurrences_for_ticket(db, ticket.ticket_id)
        assert row.app_id == expected_app
        assert row.time == expected_time

    for call_site, ticket in (
        (_SITE_ONE, ticket_a_one),
        (_SITE_TWO, ticket_a_two),
        (_SITE_ONE, ticket_b_one),
    ):
        filename, lineno, func_name = call_site
        [occurrence] = ticket.get_occurrences()
        assert occurrence.func_name == func_name
        assert occurrence.filename == filename
        assert occurrence.lineno == lineno
        assert occurrence.channel == "checkout"
        [row] = _occurrences_for_ticket(db, ticket.ticket_id)
        assert json.loads(row.data)["func_name"] == func_name
        assert json.loads(row.data)["filename"] == filename
        assert json.loads(row.data)["lineno"] == lineno

    assert _ticket_ids_by_app(db, scenario.app_ids) == {
        "app-a": sorted([ticket_a_one.ticket_id, ticket_a_two.ticket_id]),
        "app-b": [ticket_b_one.ticket_id],
    }


@require_module("sqlalchemy")
def test_ticketing_backfills_earlier_occurrence_and_reopens(
    ticketing_scenario, fixed_clock
):
    from logbook.ticketing import TicketingHandler

    scenario = ticketing_scenario
    db = scenario.app_a.db
    ticket_a_one = _ticket_for_call(db, "app-a", _SITE_ONE)
    ticket_a_two = _ticket_for_call(db, "app-a", _SITE_TWO)
    ticket_b_one = _ticket_for_call(db, "app-b", _SITE_ONE)
    initial_ticket_ids = _ticket_ids_by_app(db, scenario.app_ids)

    fixed_clock(datetime(2024, 1, 1, 3, 4, 5))
    with scenario.app_a:
        _checkout_site_one(scenario.logger)

    ticket_a_one = _ticket_for_call(db, "app-a", _SITE_ONE)
    ticket_a_two = _ticket_for_call(db, "app-a", _SITE_TWO)
    ticket_b_one = _ticket_for_call(db, "app-b", _SITE_ONE)

    assert _ticket_ids_by_app(db, scenario.app_ids) == initial_ticket_ids
    assert ticket_a_one.occurrence_count == 2
    assert ticket_a_one.last_occurrence_time == datetime(2024, 1, 2, 3, 4, 5)
    assert ticket_a_two.occurrence_count == 1
    assert ticket_b_one.occurrence_count == 1

    occurrences = ticket_a_one.get_occurrences(order_by="time")
    assert [occurrence.time for occurrence in occurrences] == [
        datetime(2024, 1, 1, 3, 4, 5),
        datetime(2024, 1, 2, 3, 4, 5),
    ]
    assert {occurrence.func_name for occurrence in occurrences} == {
        "_checkout_site_one"
    }
    rows = _occurrences_for_ticket(db, ticket_a_one.ticket_id)
    assert len(rows) == 2
    assert {row.app_id for row in rows} == {"app-a"}

    scenario.app_a.close()
    scenario.app_a.db.engine.dispose()
    scenario.app_b.close()
    scenario.app_b.db.engine.dispose()

    reopened_a = TicketingHandler(scenario.uri, app_id="app-a")
    reopened_b = TicketingHandler(scenario.uri, app_id="app-b")
    try:
        shared_ids = _ticket_ids_by_app(reopened_a.db, scenario.app_ids)
        assert shared_ids == initial_ticket_ids
        assert _ticket_ids_by_app(reopened_b.db, scenario.app_ids) == shared_ids

        reopened_ticket = reopened_a.db.get_ticket(ticket_a_one.ticket_id)
        assert reopened_ticket.app_id == "app-a"
        assert reopened_ticket.occurrence_count == 2
        assert reopened_ticket.last_occurrence_time == datetime(2024, 1, 2, 3, 4, 5)
        reopened_occurrences = reopened_ticket.get_occurrences(order_by="time")
        assert [occurrence.time for occurrence in reopened_occurrences] == [
            datetime(2024, 1, 1, 3, 4, 5),
            datetime(2024, 1, 2, 3, 4, 5),
        ]
        assert {occurrence.func_name for occurrence in reopened_occurrences} == {
            "_checkout_site_one"
        }

        reopened_ticket_a_two = reopened_a.db.get_ticket(ticket_a_two.ticket_id)
        assert reopened_ticket_a_two.occurrence_count == 1
        assert reopened_ticket_a_two.last_occurrence_time == datetime(
            2024, 1, 2, 4, 5, 6
        )

        reopened_ticket_b_one = reopened_b.db.get_ticket(ticket_b_one.ticket_id)
        assert reopened_ticket_b_one.app_id == "app-b"
        assert reopened_ticket_b_one.occurrence_count == 1
        assert reopened_ticket_b_one.last_occurrence_time == datetime(
            2024, 1, 2, 5, 6, 7
        )
        assert [
            row.app_id
            for row in _occurrences_for_ticket(reopened_b.db, ticket_b_one.ticket_id)
        ] == ["app-b"]
    finally:
        reopened_a.close()
        reopened_a.db.engine.dispose()
        reopened_b.close()
        reopened_b.db.engine.dispose()


@require_module("sqlalchemy")
def test_basic_ticketing(logger):
    from time import sleep

    from logbook.ticketing import TicketingHandler

    with TicketingHandler("sqlite:///") as handler:
        for x in range(5):
            logger.warning("A warning")
            sleep(0.2)
            logger.info("An error")
            sleep(0.2)
            if x < 2:
                try:
                    1 / 0  # noqa: B018
                except Exception:
                    logger.exception()

    assert handler.db.count_tickets() == 3
    tickets = handler.db.get_tickets()
    assert len(tickets) == 3
    assert tickets[0].level == logbook.INFO
    assert tickets[1].level == logbook.WARNING
    assert tickets[2].level == logbook.ERROR
    assert tickets[0].occurrence_count == 5
    assert tickets[1].occurrence_count == 5
    assert tickets[2].occurrence_count == 2
    assert tickets[0].last_occurrence.level == logbook.INFO

    tickets[0].solve()
    assert tickets[0].solved
    tickets[0].delete()

    ticket = handler.db.get_ticket(tickets[1].ticket_id)
    assert ticket == tickets[1]

    occurrences = handler.db.get_occurrences(tickets[2].ticket_id, order_by="time")
    assert len(occurrences) == 2
    record = occurrences[0]
    assert __file_without_pyc__ in record.filename
    assert record.func_name == "test_basic_ticketing"
    assert record.level == logbook.ERROR
    assert record.thread == get_ident()
    assert record.process == os.getpid()
    assert record.channel == "testlogger"
    assert "1 / 0" in record.formatted_exception


@require_module("sqlalchemy")
def test_engine_ticketing():
    from sqlalchemy import create_engine

    from logbook.ticketing import TicketingHandler

    engine = create_engine("sqlite:///")
    try:
        handler = TicketingHandler(engine)
        assert handler.db.engine is engine
        record = logbook.LogRecord("test", logbook.WARNING, "engine")
        record.heavy_init()
        handler.emit(record)
        [ticket] = handler.db.get_tickets()
        assert ticket.last_occurrence.message == "engine"
    finally:
        engine.dispose()


@require_module("sqlalchemy")
def test_concurrent_ticket_creation(tmp_path):
    """Two writers can both find no ticket for a new call site. The one whose
    insert then fails must record its occurrence on the other's ticket.
    """
    from sqlalchemy import create_engine, event

    from logbook.ticketing import TicketingHandler

    engine = create_engine("sqlite:///" + str(tmp_path / "tickets.db"))
    handler = TicketingHandler(engine)
    barrier = Barrier(2, timeout=10)

    @event.listens_for(engine, "before_cursor_execute")
    def before_cursor_execute(conn, cursor, statement, *args):
        if statement.startswith("INSERT INTO logbook_tickets"):
            barrier.wait()

    def emit(message):
        record = logbook.LogRecord("test", logbook.WARNING, message)
        record.heavy_init()
        handler.emit(record)

    threads = [Thread(target=emit, args=(message,)) for message in ("1", "2")]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        [ticket] = handler.db.get_tickets()
        assert ticket.occurrence_count == 2
        messages = {occurrence.message for occurrence in ticket.get_occurrences()}
        assert messages == {"1", "2"}
    finally:
        engine.dispose()


@require_module("sqlalchemy")
def test_ticket_insert_unrelated_integrity_error():
    from sqlalchemy import Index
    from sqlalchemy.exc import IntegrityError

    from logbook.ticketing import TicketingHandler

    handler = TicketingHandler("sqlite:///")
    try:
        tickets = handler.db.tickets
        Index("unique_channel", tickets.c.channel, unique=True).create(
            handler.db.engine
        )
        warning = logbook.LogRecord("test", logbook.WARNING, "first")
        warning.heavy_init()
        handler.emit(warning)
        error = logbook.LogRecord("test", logbook.ERROR, "second")
        error.heavy_init()
        with pytest.raises(IntegrityError):
            handler.emit(error)
    finally:
        handler.close()
        handler.db.engine.dispose()


@require_module("sqlalchemy")
def test_ticket_keeps_latest_occurrence_time():
    """A record can reach the database after a later one for the same ticket,
    for example from a slower process or through a queue.
    """
    from logbook.ticketing import TicketingHandler

    handler = TicketingHandler("sqlite:///")
    try:
        for occurrence_time in (datetime(2020, 1, 2), datetime(2020, 1, 1)):
            record = logbook.LogRecord("test", logbook.WARNING, "message")
            record.heavy_init()
            record.time = occurrence_time
            handler.emit(record)

        [ticket] = handler.db.get_tickets()
        assert ticket.last_occurrence_time == datetime(2020, 1, 2)
    finally:
        handler.close()
        handler.db.engine.dispose()


@pytest.fixture
def couchdb_backend():
    from logbook.more import CouchDBBackend

    class JSONDatabase:
        def __init__(self):
            self.documents = []

        def save(self, document):
            # Like the real client: documents must be JSON, and save() adds
            # _id and _rev to the dict it is given.
            self.documents.append(json.loads(json.dumps(document)))
            document.setdefault("_id", "ticket-id")
            document["_rev"] = str(len(self.documents))
            return document["_id"], document["_rev"]

    database = JSONDatabase()

    class Backend(CouchDBBackend):
        def setup_backend(self):
            self.database = database

    return Backend, database


def test_couchdb_stores_json_safe_processed_record(couchdb_backend):
    from logbook.ticketing import TicketingHandler

    backend, database = couchdb_backend
    handler = TicketingHandler("http://example.invalid/", backend=backend)
    record = logbook.LogRecord(
        "test",
        logbook.WARNING,
        "message",
        extra={
            "nested": {"when": datetime(2020, 1, 2, 3, 4, 5, 123456)},
            "values": (None, object(), 42),
        },
    )
    record.heavy_init()
    handler.emit(record)

    stored = database.documents[0]
    assert stored["extra"]["nested"]["when"] == "2020-01-02T03:04:05.123456Z"
    assert stored["extra"]["values"] == [None, None, 42]


def test_couchdb_process_record_hook(couchdb_backend):
    from logbook.ticketing import TicketingHandler

    backend, database = couchdb_backend

    class ProcessedHandler(TicketingHandler):
        def process_record(self, record, hash):
            data = super().process_record(record, hash)
            data["processed_marker"] = {"source": "application"}
            self.processed = data
            return data

    handler = ProcessedHandler("http://example.invalid/", backend=backend)
    record = logbook.LogRecord("test", logbook.WARNING, "message")
    record.heavy_init()
    handler.emit(record)

    assert database.documents[0] == json.loads(json.dumps(handler.processed))
    assert "_id" not in handler.processed
    assert "_rev" not in handler.processed


def test_couchdb_stores_record_time_in_utc(couchdb_backend, record_time):
    from logbook.ticketing import TicketingHandler

    backend, database = couchdb_backend
    handler = TicketingHandler("http://example.invalid/", backend=backend)
    record = logbook.LogRecord("test", logbook.WARNING, "event")
    record.heavy_init()
    record.time = record_time(datetime(2020, 1, 2, 3, 4, 5, 17, tzinfo=timezone.utc))
    handler.emit(record)

    assert database.documents[0]["time"] == "2020-01-02T03:04:05.000017Z"
