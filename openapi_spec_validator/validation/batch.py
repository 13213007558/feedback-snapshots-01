"""Batch validation of multiple OpenAPI specs on a shared read budget.

The batch runner keeps the *real* read cost (the number of times a file is
actually opened) bounded:

* a single :class:`MeteredFileStore` is shared by every spec in a batch, so a
  definition referenced through different relative paths is read only once and
  reused by the other specs;
* every reuse is still verified against the file's current state, so a cached
  copy can never stand in for a read once the file content changed;
* the read budget is shared across the batch, but a budget failure is reported
  only for the spec that triggered the offending read;
* a fresh runner (new store, budget and counters) is used for the next batch,
  so batches never share cached documents, counters or budget.
"""

from collections.abc import Callable
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from os import path
from pathlib import Path
from pathlib import PurePath
from urllib.parse import unquote
from urllib.parse import urlsplit

from jsonschema_path import SchemaPath
from jsonschema_path.handlers.file import FilePathHandler
from jsonschema_path.typing import Schema

from openapi_spec_validator.settings import OpenAPISpecValidatorSettings
from openapi_spec_validator.validation.exceptions import (
    ReadBudgetExceededError,
)
from openapi_spec_validator.validation.types import SpecValidatorType

FileUri = str
FileOpener = Callable[[FileUri], Schema]


@dataclass(frozen=True)
class _Fingerprint:
    """Content-independent state used to detect a changed file."""

    mtime_ns: int
    size: int


@dataclass
class _CacheEntry:
    fingerprint: _Fingerprint
    contents: Schema


class MeteredFileStore:
    """A per-batch, freshness-checked, budget-metered file reader.

    ``open_count`` counts only the reads that hit the filesystem. Serving a
    request from the cache does not increment it and does not consume budget.
    """

    def __init__(
        self,
        budget: int,
        opener: FileOpener | None = None,
    ) -> None:
        if budget < 0:
            raise ValueError("budget must be >= 0")
        self.budget = budget
        self.remaining = budget
        self.open_count = 0
        self._opener: FileOpener = opener or FilePathHandler()
        self._cache: dict[FileUri, _CacheEntry] = {}

    def read(self, uri: FileUri) -> Schema:
        fingerprint = self._fingerprint(uri)
        entry = self._cache.get(uri)
        if entry is not None and entry.fingerprint == fingerprint:
            return entry.contents

        if self.remaining <= 0:
            raise ReadBudgetExceededError(uri, self.remaining)

        contents = self._opener(uri)
        self.remaining -= 1
        self.open_count += 1
        self._cache[uri] = _CacheEntry(fingerprint, contents)
        return contents

    def as_handler(self) -> dict[str, FileOpener]:
        """Handler mapping accepted by ``SchemaPath``/``SpecValidator``."""
        return {"file": self.read}

    @staticmethod
    def _fingerprint(uri: FileUri) -> _Fingerprint:
        stat = Path(_uri_to_path(uri)).stat()
        return _Fingerprint(stat.st_mtime_ns, stat.st_size)


def _uri_to_path(uri: FileUri) -> str:
    return unquote(urlsplit(uri).path)


@dataclass
class SpecResult:
    """Outcome of validating one entry spec within a batch."""

    filename: str
    valid: bool
    error: Exception | None = None
    error_uri: str | None = None


@dataclass
class BatchResult:
    """Aggregate outcome of a single independent validation batch."""

    results: list[SpecResult] = field(default_factory=list)
    open_count: int = 0
    remaining: int = 0

    @property
    def valid(self) -> bool:
        return all(result.valid for result in self.results)


def _find_budget_error(exc: BaseException) -> ReadBudgetExceededError | None:
    """Return the budget error wrapped by a resolver failure, if any.

    A reference resolved through the resolver is reported as
    ``Unresolvable``/``Unretrievable``; walk the chain to recover the
    originating budget failure so it stays attributed to this spec.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ReadBudgetExceededError):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


class BatchValidator:
    """Validate many specs together while sharing one read budget."""

    def __init__(
        self,
        budget: int,
        opener: FileOpener | None = None,
    ) -> None:
        self._store = MeteredFileStore(budget, opener=opener)

    def validate_many(
        self,
        filenames: Sequence[str | PurePath],
        cls: SpecValidatorType | None = None,
    ) -> BatchResult:
        result = BatchResult()
        for filename in filenames:
            spec_result = self._validate_one(str(filename), cls)
            result.results.append(spec_result)
        result.open_count = self._store.open_count
        result.remaining = self._store.remaining
        return result

    def _validate_one(
        self,
        filename: str,
        cls: SpecValidatorType | None,
    ) -> SpecResult:
        try:
            spec, base_uri = self._read_entry(filename)
            validator_cls = cls or self._detect_validator_cls(spec)
            settings = OpenAPISpecValidatorSettings()
            schema_path = SchemaPath.from_dict(
                spec,
                base_uri=base_uri,
                handlers=self._store.as_handler(),
                resolved_cache_maxsize=settings.resolved_cache_maxsize,
            )
            validator = validator_cls(schema_path)
            errors = list(validator.iter_errors())
        except ReadBudgetExceededError as exc:
            return SpecResult(
                filename=filename,
                valid=False,
                error=exc,
                error_uri=exc.uri,
            )
        except Exception as exc:
            budget_error = _find_budget_error(exc)
            if budget_error is not None:
                return SpecResult(
                    filename=filename,
                    valid=False,
                    error=budget_error,
                    error_uri=budget_error.uri,
                )
            return SpecResult(filename=filename, valid=False, error=exc)

        if errors:
            return SpecResult(
                filename=filename,
                valid=False,
                error=errors[0],
            )
        return SpecResult(filename=filename, valid=True)

    @staticmethod
    def _detect_validator_cls(spec: Schema) -> SpecValidatorType:
        # Imported lazily to avoid a package-level import cycle
        # (validation -> batch -> shortcuts -> validation).
        from openapi_spec_validator.shortcuts import get_validator_cls

        return get_validator_cls(spec)

    def _read_entry(self, filename: str) -> tuple[Schema, str]:
        if not path.isfile(filename):
            raise OSError(f"No such file: {filename}")
        absolute = path.abspath(filename)
        uri = Path(absolute).as_uri()
        spec = self._store.read(uri)
        return spec, uri
