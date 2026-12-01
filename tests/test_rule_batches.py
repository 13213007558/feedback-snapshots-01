"""Conversions keep the rules generation they started with."""

from typing import Union

import pytest
from attrs import define

from cattrs import BaseConverter, Converter
from cattrs.errors import ClassValidationError

CONVERTERS = [BaseConverter, Converter]


@define
class Leaf:
    x: int
    y: int


@define
class Item:
    name: str
    leaf: Leaf


@define
class Batch:
    first: Item
    second: Item
    third: Item


@define
class Inner:
    a: int


@define
class Outer:
    inner: Inner


@define
class A:
    i: int


@define
class B:
    s: str


def make_batch() -> Batch:
    return Batch(
        Item("a", Leaf(1, 2)),
        Item("b", Leaf(3, 4)),
        Item("c", Leaf(5, 6)),
    )


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_unstructure_update_in_first_hook_keeps_generation(converter_cls):
    """A rule update in the first hook leaves the rest of the batch alone."""
    converter = converter_cls()
    converter.register_unstructure_hook(int, lambda v: f"old{v}")
    calls = []

    def name_hook(value):
        calls.append(value)
        if len(calls) == 1:
            converter.register_unstructure_hook(int, lambda v: f"new{v}")
        return value.upper()

    converter.register_unstructure_hook(str, name_hook)

    first = converter.unstructure(make_batch())
    expected_old = {
        "first": {"name": "A", "leaf": {"x": "old1", "y": "old2"}},
        "second": {"name": "B", "leaf": {"x": "old3", "y": "old4"}},
        "third": {"name": "C", "leaf": {"x": "old5", "y": "old6"}},
    }
    assert first == expected_old
    assert calls == ["a", "b", "c"]

    # The update was committed, so the next batch uses the new rules.
    assert converter.unstructure(make_batch()) == {
        "first": {"name": "A", "leaf": {"x": "new1", "y": "new2"}},
        "second": {"name": "B", "leaf": {"x": "new3", "y": "new4"}},
        "third": {"name": "C", "leaf": {"x": "new5", "y": "new6"}},
    }


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_structure_update_in_first_hook_keeps_generation(converter_cls):
    """A structure rule update in the first hook doesn't touch the batch."""
    converter = converter_cls()
    converter.register_structure_hook(int, lambda v, _: v + 100)
    calls = []

    def name_hook(value, _):
        calls.append(value)
        if len(calls) == 1:
            converter.register_structure_hook(int, lambda v, _: v + 200)
        return value

    converter.register_structure_hook(str, name_hook)

    raw = {
        "first": {"name": "a", "leaf": {"x": 1, "y": 2}},
        "second": {"name": "b", "leaf": {"x": 3, "y": 4}},
        "third": {"name": "c", "leaf": {"x": 5, "y": 6}},
    }
    assert converter.structure(raw, Batch) == Batch(
        Item("a", Leaf(101, 102)),
        Item("b", Leaf(103, 104)),
        Item("c", Leaf(105, 106)),
    )
    assert calls == ["a", "b", "c"]

    assert converter.structure(raw, Batch) == Batch(
        Item("a", Leaf(201, 202)),
        Item("b", Leaf(203, 204)),
        Item("c", Leaf(205, 206)),
    )


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_generated_hook_is_not_regenerated_with_new_rules(converter_cls):
    """Already generated nested hooks keep their handlers."""
    converter = converter_cls()
    converter.register_unstructure_hook(int, lambda v: f"old{v}")

    # Warm the generated hook for the nesting class.
    assert converter.unstructure(make_batch())["first"]["leaf"] == {
        "x": "old1",
        "y": "old2",
    }

    converter.register_unstructure_hook(int, lambda v: f"new{v}")
    assert converter.unstructure(make_batch())["first"]["leaf"] == {
        "x": "new1",
        "y": "new2",
    }


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_update_during_structure_does_not_leak_into_unstructure(converter_cls):
    """Structuring and unstructuring keep separate registries and caches."""
    converter = converter_cls()
    converter.register_unstructure_hook(int, lambda v: f"old{v}")

    def name_hook(value, _):
        converter.register_unstructure_hook(int, lambda v: f"new{v}")
        return value.upper()

    converter.register_structure_hook(str, name_hook)
    raw = {
        "first": {"name": "a", "leaf": {"x": 1, "y": 2}},
        "second": {"name": "b", "leaf": {"x": 3, "y": 4}},
        "third": {"name": "c", "leaf": {"x": 5, "y": 6}},
    }
    assert converter.structure(raw, Batch) == Batch(
        Item("A", Leaf(1, 2)),
        Item("B", Leaf(3, 4)),
        Item("C", Leaf(5, 6)),
    )

    assert converter.unstructure(make_batch()) == {
        "first": {"name": "a", "leaf": {"x": "new1", "y": "new2"}},
        "second": {"name": "b", "leaf": {"x": "new3", "y": "new4"}},
        "third": {"name": "c", "leaf": {"x": "new5", "y": "new6"}},
    }


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_union_hook_update_in_first_hook_keeps_generation(converter_cls):
    """Union structure hooks are pinned by the running conversion as well."""
    converter = converter_cls()
    converter.register_structure_hook(Union[A, B], lambda v, _: A(v["i"]))
    calls = []

    def name_hook(value, _):
        calls.append(value)
        if len(calls) == 1:
            converter.register_structure_hook(Union[A, B], lambda v, _: A(v["i"] + 10))
        return value

    converter.register_structure_hook(str, name_hook)

    @define
    class Wrapper:
        inner: Item
        other: Union[A, B]

    raw = {
        "inner": {"name": "x", "leaf": {"x": 1, "y": 2}},
        "other": {"i": 2},
    }
    assert converter.structure(raw, Wrapper).other == A(2)
    assert converter.structure(raw, Wrapper).other == A(12)


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_copied_converter_has_its_own_rules_generation(converter_cls):
    """A copy started before an update doesn't see the update."""
    converter = converter_cls()
    converter.register_unstructure_hook(int, lambda v: f"old{v}")
    batch_converter = converter.copy()

    converter.register_unstructure_hook(int, lambda v: f"new{v}")

    assert batch_converter.unstructure(make_batch())["first"]["leaf"] == {
        "x": "old1",
        "y": "old2",
    }
    assert converter.unstructure(make_batch())["first"]["leaf"] == {
        "x": "new1",
        "y": "new2",
    }


@pytest.mark.parametrize("converter_cls", CONVERTERS)
def test_rules_snapshot_batches_multiple_calls(converter_cls):
    """An explicit batch can span more than one conversion call."""
    converter = converter_cls()
    converter.register_unstructure_hook(int, lambda v: f"old{v}")

    with converter.rules_snapshot():
        converter.register_unstructure_hook(int, lambda v: f"new{v}")
        assert converter.unstructure(make_batch())["first"]["leaf"] == {
            "x": "old1",
            "y": "old2",
        }
        assert converter.unstructure(make_batch())["first"]["leaf"] == {
            "x": "old1",
            "y": "old2",
        }

    assert converter.unstructure(make_batch())["first"]["leaf"] == {
        "x": "new1",
        "y": "new2",
    }


def test_validation_errors_still_carry_the_pinned_rules():
    """Errors raised inside a batch don't change the rules used before them."""
    converter = Converter()
    converter.register_unstructure_hook(int, lambda v: v + 1)

    @define
    class Failing:
        a: int
        b: int

    calls = []

    def failing_hook(value, _):
        calls.append(value)
        converter.register_structure_hook(int, lambda v, _: v + 10)
        raise ValueError("boom")

    converter.register_structure_hook(str, failing_hook)

    @define
    class Holder:
        first: str
        rest: Failing

    with pytest.raises(ClassValidationError):
        converter.structure({"first": "x", "rest": {"a": 1, "b": 2}}, Holder)

    assert calls == ["x"]
    assert converter.structure({"a": 1, "b": 2}, Failing) == Failing(11, 12)
