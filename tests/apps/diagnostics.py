"""Shared diagnostics helpers for schema-scoping regression tests."""

from __future__ import annotations

import marshmallow as ma

from webargs import fields


class ScopedSchema(ma.Schema):
    """Schema whose instances record the data they loaded.

    Each instance appends to its own ``diagnostics`` list and to the shared
    class-level ``records`` list. The latter makes it possible to inspect the
    full handoff history after both requests have completed.
    """

    first = fields.Int()
    second = fields.Int()

    records: list[dict] = []

    def __init__(self, *args, diagnostics=None, **kwargs):
        self.diagnostics = diagnostics if diagnostics is not None else []
        super().__init__(*args, **kwargs)

    @ma.post_load
    def record_diagnostics(self, data, **kwargs):
        record = {"schema_id": id(self), "data": dict(data)}
        self.diagnostics.append(record)
        type(self).records.append(record)
        return data
