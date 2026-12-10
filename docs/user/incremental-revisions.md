# Incremental revisions and interrupted writes

A PDF archive can keep its history by appending a *revision* instead of
rewriting the file.  Each revision ends with its own cross-reference section,
`startxref` pointer and `%%EOF` marker.  pypdf reads the newest complete
revision for normal access, but keeps the older revisions available through
`PdfReader.revision_report()` and `PdfReader.get_object_in_revision()`.

```python
from pypdf import PdfReader

with PdfReader("archive.pdf") as reader:
    report = reader.revision_report()

    for revision in report.revisions:
        print(
            revision.number,
            revision.page_count,
            dict(revision.attachments),
        )

    if not report.is_complete:
        tail = report.incomplete[0]
        print(
            "interrupted revision",
            tail.number,
            "at byte",
            tail.failure_offset,
            tail.reason,
        )
```

## Three states of an object

`RevisionReport.object_status(number, generation)` distinguishes them:

| Status | Meaning |
| --- | --- |
| `CURRENT` | The newest complete revision defines the object. |
| `CURRENT_WITH_INCOMPLETE_UPDATE` | The newest complete revision defines it, and the interrupted tail contains another definition of the same object number. The complete definition is still the current one. |
| `SUPERSEDED` | Only older complete revisions define it; use `get_object_in_revision()` to read that old view. |
| `DELETED` | A complete revision marked it free. `get_object()` returns a null object. |
| `INCOMPLETE` | The object number only occurs in the interrupted tail. |
| `MISSING` | No revision defines it. |

`RevisionReport.explicitly_deleted` lists the object numbers and generations
that a complete revision freed.  `RevisionReport.superseded` lists definitions
that only older revisions still contain, and
`RevisionReport.incomplete_objects` lists object numbers that only the
interrupted write mentions.

## Interrupted writes

A write that stops before the new revision's `%%EOF` is reported as
`report.incomplete`.  Its `failure_offset` is the first byte that belongs to the
interrupted revision and is computed while the file is read, so querying other
objects first does not move it.  The definitions of that revision never become
the current view: `get_object()` keeps resolving the newest complete revision.

The page count and attachment digests are available lazily on every
`Revision`.  Reading the summary of one revision therefore does not require
holding the attachments of all revisions in memory.

## Query order

The report is computed from the parsed revisions, not from the objects that
happen to be cached.  Calling `get_object()` or reading an attachment before
`revision_report()` does not change the reported failure offset, the list of
incomplete objects or the status of an object.  `get_object()` always resolves
the newest complete revision; `get_object_in_revision()` is the only way to
read a superseded definition.
