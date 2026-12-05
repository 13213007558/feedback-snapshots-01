"""Two small SQLite tables for the deferred-report field-authorization scenario.

``ReportAuthor`` is the report subject.  ``sensitive_note`` is the column whose
publish permission is revoked between SQL preview and real submission.
``ReportBook`` is the related table reached through ``prefetch_related("books")``
and the ``Sum("books__pages")`` annotation (a cross-table join).
"""

from __future__ import annotations

from tortoise import fields
from tortoise.models import Model


class ReportAuthor(Model):
    id = fields.IntField(primary_key=True)
    name = fields.CharField(max_length=100)
    email = fields.CharField(max_length=200)
    sensitive_note = fields.CharField(max_length=200, default="")

    books: fields.ReverseRelation[ReportBook]

    class Meta:
        table = "report_author"
        app = "reportguard"

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return f"ReportAuthor(id={self.pk}, name={self.name!r})"


class ReportBook(Model):
    id = fields.IntField(primary_key=True)
    title = fields.CharField(max_length=200)
    pages = fields.IntField(default=0)
    author = fields.ForeignKeyField(
        "reportguard.ReportAuthor",
        related_name="books",
        on_delete=fields.CASCADE,
    )

    class Meta:
        table = "report_book"
        app = "reportguard"

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return f"ReportBook(id={self.pk}, title={self.title!r})"
