import os
import time
from pathlib import Path

import pytest
from jsonschema_path.handlers.file import FilePathHandler

from openapi_spec_validator.validation import BatchValidator
from openapi_spec_validator.validation import MeteredFileStore
from openapi_spec_validator.validation.exceptions import (
    ReadBudgetExceededError,
)


class CountingOpener:
    """File opener that records every real filesystem read."""

    def __init__(self) -> None:
        self.opened: list[str] = []
        self._inner = FilePathHandler()

    def __call__(self, uri: str):
        self.opened.append(uri)
        return self._inner(uri)


SHARED_DEFINITION = """\
type: object
properties:
  id:
    type: integer
"""

ENTRY_TEMPLATE = """\
openapi: "3.0.0"
info:
  title: {title}
  version: "1.0.0"
paths:
  /things:
    get:
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                $ref: "{shared_ref}"
        '400':
          description: bad
          content:
            application/json:
              schema:
                $ref: "local.yaml"
"""


@pytest.fixture
def batch_tree(tmp_path: Path) -> Path:
    """Two entry specs sharing one definition, each with a same-named local.

    Layout::

        shared/common.yaml
        a/openapi.yaml  -> ../shared/common.yaml + a/local.yaml
        b/openapi.yaml  -> ../shared/common.yaml + b/local.yaml
    """
    shared = tmp_path / "shared"
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    for directory in (shared, dir_a, dir_b):
        directory.mkdir()

    (shared / "common.yaml").write_text(SHARED_DEFINITION)
    (dir_a / "openapi.yaml").write_text(
        ENTRY_TEMPLATE.format(title="A", shared_ref="../shared/common.yaml")
    )
    (dir_b / "openapi.yaml").write_text(
        ENTRY_TEMPLATE.format(title="B", shared_ref="../shared/common.yaml")
    )
    (dir_a / "local.yaml").write_text(
        "type: object\nproperties:\n  code:\n    type: string\n"
    )
    (dir_b / "local.yaml").write_text(
        "type: object\nproperties:\n  code:\n    type: integer\n"
    )
    return tmp_path


def _entry(root: Path, name: str) -> str:
    return str(root / name / "openapi.yaml")


def _short(uri: str, root: Path) -> str:
    return uri.replace(root.as_uri() + "/", "")


def test_distinct_files_opened_once_with_generous_budget(
    batch_tree: Path,
) -> None:
    opener = CountingOpener()
    validator = BatchValidator(budget=100, opener=opener)

    result = validator.validate_many(
        [_entry(batch_tree, "a"), _entry(batch_tree, "b")]
    )

    opened = [_short(uri, batch_tree) for uri in opener.opened]
    assert opened == [
        "a/openapi.yaml",
        "shared/common.yaml",
        "a/local.yaml",
        "b/openapi.yaml",
        "b/local.yaml",
    ]
    # shared/common.yaml is read only once despite being referenced twice
    assert opened.count("shared/common.yaml") == 1
    assert result.open_count == 5
    assert result.valid is True
    assert all(item.valid for item in result.results)


def test_tight_budget_fails_only_triggering_spec(batch_tree: Path) -> None:
    opener = CountingOpener()
    validator = BatchValidator(budget=4, opener=opener)

    result = validator.validate_many(
        [_entry(batch_tree, "a"), _entry(batch_tree, "b")]
    )

    # budget allows the shared definition (and A's local) to be fully read
    assert result.open_count == 4
    assert result.remaining == 0
    opened = [_short(uri, batch_tree) for uri in opener.opened]
    assert "b/local.yaml" not in opened

    result_a, result_b = result.results
    # A does not depend on the unread local and still validates
    assert result_a.valid is True
    # B is the spec whose next read (b/local.yaml) would exceed the budget
    assert result_b.valid is False
    assert isinstance(result_b.error, ReadBudgetExceededError)
    assert result_b.error_uri is not None
    assert _short(result_b.error_uri, batch_tree) == "b/local.yaml"
    assert result.valid is False


def test_each_batch_is_independent(batch_tree: Path) -> None:
    first = BatchValidator(budget=100, opener=CountingOpener())
    first_result = first.validate_many(
        [_entry(batch_tree, "a"), _entry(batch_tree, "b")]
    )
    assert first_result.open_count == 5

    # a brand new validator re-reads everything; nothing carries over
    second_opener = CountingOpener()
    second = BatchValidator(budget=4, opener=second_opener)
    second_result = second.validate_many(
        [_entry(batch_tree, "a"), _entry(batch_tree, "b")]
    )

    assert len(second_opener.opened) == 4
    assert second_result.open_count == 4
    assert second_result.remaining == 0
    assert second_result.results[0].valid is True
    assert isinstance(second_result.results[1].error, ReadBudgetExceededError)


def test_changed_file_is_not_served_from_cache(
    batch_tree: Path,
) -> None:
    shared_file = batch_tree / "shared" / "common.yaml"
    uri = shared_file.as_uri()
    opener = CountingOpener()
    store = MeteredFileStore(budget=10, opener=opener)

    store.read(uri)
    store.read(uri)  # unchanged -> served from cache, no new open
    assert len(opener.opened) == 1
    assert store.open_count == 1

    new_payload = (
        "type: object\n"
        "properties:\n"
        "  id:\n"
        "    type: string\n"
        "  extra:\n"
        "    type: number\n"
    )
    shared_file.write_text(new_payload)
    time.sleep(0.02)
    os.utime(shared_file, None)

    store.read(uri)  # changed -> cache must not be proof of a current read
    assert len(opener.opened) == 2
    assert store.open_count == 2


def test_same_size_change_still_invalidates_cache(
    batch_tree: Path,
) -> None:
    shared_file = batch_tree / "shared" / "common.yaml"
    uri = shared_file.as_uri()
    first_payload = "type: object\nproperties:\n  id:\n    type: intAAAA\n"
    second_payload = "type: object\nproperties:\n  id:\n    type: strBBBB\n"
    assert len(first_payload.encode()) == len(second_payload.encode())

    opener = CountingOpener()
    store = MeteredFileStore(budget=10, opener=opener)

    shared_file.write_text(first_payload)
    time.sleep(0.05)
    store.read(uri)

    shared_file.write_text(second_payload)
    time.sleep(0.05)
    store.read(uri)

    assert len(opener.opened) == 2


def test_negative_budget_is_rejected() -> None:
    with pytest.raises(ValueError):
        BatchValidator(budget=-1)
