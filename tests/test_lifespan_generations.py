from __future__ import annotations

import pytest

from uvicorn.config import Config
from uvicorn.lifespan.control import parse_lifespan_command
from uvicorn.lifespan.generations import (
    DEFAULT_KEEP_GENERATIONS,
    GenerationRegistry,
    GenerationState,
    registry_of,
)


def test_install_state_is_a_generation_mapping():
    registry = GenerationRegistry()
    state = registry.install({"foo": 1})
    assert isinstance(state, GenerationState)
    assert registry.generation_of(state) if hasattr(registry, "generation_of") else state.generation == 0
    assert registry.active_generation == 0
    # Historical in-place mutation keeps working: the mapping is the same object.
    state["bar"] = 2
    assert registry.state["bar"] == 2
    assert registry.snapshot()["live_generations"][0]["leases"] == 0


def test_acquire_pins_the_active_generation():
    registry = GenerationRegistry()
    registry.install({"flag": "old"})
    old_lease = registry.acquire()
    assert old_lease.scope_state() == {"flag": "old"}

    registry.switch({"flag": "new"})
    assert old_lease.scope_state() == {"flag": "old"}
    new_lease = registry.acquire()
    assert new_lease.scope_state() == {"flag": "new"}

    old_lease.release()
    new_lease.release()
    assert registry.snapshot()["live_generations"][0]["generation"] == 0


def test_rollback_restores_recently_retired_generation_without_recreating_it():
    registry = GenerationRegistry()
    registry.install({"flag": "edge"})
    registry.switch({"flag": "origin"})
    restored = registry.rollback()
    assert restored == {"flag": "edge", "generation": restored.generation} or dict(restored) == {"flag": "edge"}
    assert registry.state["flag"] == "edge"
    active = registry.snapshot()["active_generation"]
    assert active == 0


def test_retention_keeps_only_the_active_plus_keep_idle_generations():
    registry = GenerationRegistry(keep=1)
    registry.install({"n": 0})
    for index in range(1, 6):
        registry.switch({"n": index})
    snapshots = registry.snapshot()
    assert len(snapshots["live_generations"]) == 1 + 1
    # The active generation is the newest, with the previous one kept for rollback.
    assert snapshots["active_generation"] == 5
    assert [entry["generation"] for entry in snapshots["live_generations"]] == [4, 5]


def test_default_retention_is_two_transitional_generations():
    registry = GenerationRegistry()
    assert registry.keep == DEFAULT_KEEP_GENERATIONS == 2
    registry.install({"n": 0})
    for index in range(1, 6):
        registry.switch({"n": index})
    snapshots = registry.snapshot()
    assert snapshots["active_generation"] == 5
    assert [entry["generation"] for entry in snapshots["live_generations"]] == [3, 4, 5]


def test_retired_generation_stays_alive_while_leased():
    registry = GenerationRegistry(keep=1)
    registry.install({"n": 0})
    lease = registry.acquire()
    registry.switch({"n": 1})
    registry.switch({"n": 2})
    registry.switch({"n": 3})
    # Generation 0 is over the idle cap but cannot be dropped while leased.
    numbers = [entry["generation"] for entry in registry.snapshot()["live_generations"]]
    assert 0 in numbers
    assert lease.scope_state() == {"n": 0}
    lease.release()
    # It becomes idle and is then evicted once it is the oldest retired one.
    registry.switch({"n": 4})
    numbers = [entry["generation"] for entry in registry.snapshot()["live_generations"]]
    assert 0 not in numbers


def test_close_callback_runs_at_release_point():
    released: list[dict[str, object]] = []
    registry = GenerationRegistry(keep=0)
    registry.install({"n": 0})
    registry.switch({"n": 1}, close=released.append)
    assert released == []  # still the active generation
    registry.switch({"n": 2})
    assert dict(released[0]) == {"n": 1}


def test_install_does_not_alias_the_previously_published_mapping():
    registry = GenerationRegistry()
    state = registry.install({"a": [1]})
    registry.switch(state)
    assert registry.active_generation == 1
    assert registry.state["a"] == [1]
    # Mutating the old mapping must not change the new generation's copy of
    # the top-level dict (nested resources are expected to be shared).
    state["a"] = [2]
    assert registry.state["a"] == [1]


@pytest.mark.parametrize(
    "raw, expected",
    [
        (
            'switch {"feature": "on"}',
            {"action": "switch", "state": {"feature": "on"}, "keep": None, "replace": False},
        ),
        (
            '{"feature": "off"}',
            {"action": "switch", "state": {"feature": "off"}, "keep": None, "replace": False},
        ),
        (
            'switch {"keep": 3, "state": {"a": 1}}',
            {"action": "switch", "keep": 3, "state": {"a": 1}, "replace": False},
        ),
        (
            'switch {"replace": true, "state": {"a": 1}}',
            {"action": "switch", "keep": None, "state": {"a": 1}, "replace": True},
        ),
        ("rollback", {"action": "rollback", "generation": None}),
        ("withdraw 2", {"action": "rollback", "generation": 2}),
        ("", None),
        ("# operator note", None),
    ],
)
def test_parse_lifespan_command(raw, expected):
    assert parse_lifespan_command(raw) == expected


@pytest.mark.parametrize("raw", ["bogus", 'switch {"state": []}', 'switch {"keep": -1, "state": {}}', "switch {"])
def test_parse_lifespan_command_rejects_bad_input(raw):
    with pytest.raises(ValueError):
        parse_lifespan_command(raw)


def test_server_switch_and_rollback_in_one_process():
    async def app(scope, receive, send):  # pragma: no cover - never called
        pass

    config = Config(app=app, lifespan="off")
    config.load()
    from uvicorn.server import Server

    server = Server(config)
    server.lifespan = config.lifespan_class(config)
    server.server_state.generations = server.lifespan.generations
    server.lifespan.state["flag"] = "edge"

    snapshot = server.switch_lifespan_state({"flag": "origin"})
    assert snapshot["active_generation"] == 1
    assert server.lifespan.state["flag"] == "origin"

    snapshot = server.rollback_lifespan_state()
    assert snapshot["active_generation"] == 0
    assert server.lifespan.state["flag"] == "edge"

    server.lifespan.generations.close_all()


def test_registry_of_state():
    registry = GenerationRegistry()
    state = registry.install({})
    assert registry_of(state) is registry
    plain = GenerationState()
    assert registry_of(plain) is None
