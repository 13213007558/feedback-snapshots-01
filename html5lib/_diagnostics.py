"""Shared diagnostics for document transcoding jobs.

This module gives a transcoding service two views of the same diagnostic
stream:

* a *restricted* view (:class:`DiagnosticRecord`) that is safe to report back
  to the user.  It only carries stable category codes, machine generated
  counters and the processing step the job reached.  Node text and local file
  system paths are never copied into it;
* an *internal* view (:class:`InternalWarning`) that keeps the complete
  :class:`warnings.WarningMessage`, including the original message, for
  in-house troubleshooting only.

Two warning families are kept apart:

* :data:`TREE_TRAVERSAL` - warnings emitted while walking or coercing the
  parsed tree (for example ``DataLossWarning`` from the XML infoset filter);
* :data:`ENCODING_UNREPRESENTABLE` - warnings emitted because a character
  cannot be represented directly in the requested output encoding.

A job that stops early while reading its input in chunks is marked
:data:`INCOMPLETE`, so callers can tell a partial result apart from a fully
processed document.
"""

from __future__ import absolute_import, division, unicode_literals

import warnings

from .constants import DataLossWarning

# Warning families exposed in the restricted representation.
TREE_TRAVERSAL = "tree-traversal"
ENCODING_UNREPRESENTABLE = "encoding-unrepresentable"

# Completion states reported to callers.
COMPLETE = "complete"
INCOMPLETE = "incomplete"

# Ordered processing steps a transcoding job moves through.  The index doubles
# as a numeric progress value that is safe to show to end users.
STEPS = ("queued", "reading", "parsing", "tree-traversal",
         "serializing", "finished")

# Warnings emitted by the infoset/tree coercion layer.  Anything else carrying
# a DataLossWarning during serialization is treated as an encoding problem.
_TREE_WARNING_CATEGORIES = frozenset([
    "Attributes cannot begin with xmlns",
    "Attributes cannot be in the xml namespace",
    "Comments cannot contain adjacent dashes",
    "Comments cannot end in a dash",
    "Text cannot contain U+000C",
    "Coercing non-XML pubid",
    "Pubid cannot contain single quote",
])


def _is_tree_warning(message):
    """Return True for warnings produced while traversing or coercing the tree."""
    text = str(message)
    if text.startswith("Coercing non-XML name:"):
        return True
    return text in _TREE_WARNING_CATEGORIES


def classify_warning(warning):
    """Map a :class:`Warning` instance to one of the public category codes."""
    if isinstance(warning.message, DataLossWarning) and \
            _is_tree_warning(warning.message):
        return TREE_TRAVERSAL
    return ENCODING_UNREPRESENTABLE


class DiagnosticRecord(object):
    """Restricted, user-facing representation of a single warning.

    The node text that triggered the warning and any local path information
    are deliberately absent.  Instances are plain value objects whose public
    attributes are limited to the fields documented below.
    """

    __slots__ = ("sequence", "category", "step", "warning_class")

    def __init__(self, sequence, category, step, warning_class):
        self.sequence = sequence
        self.category = category
        self.step = step
        self.warning_class = warning_class

    def as_dict(self):
        """Return a mapping suitable for serialization to API responses."""
        return {
            "sequence": self.sequence,
            "category": self.category,
            "step": self.step,
            "warning_class": self.warning_class,
        }

    def __repr__(self):
        return "DiagnosticRecord(sequence=%r, category=%r, step=%r)" % (
            self.sequence, self.category, self.step)

    def __eq__(self, other):
        if not isinstance(other, DiagnosticRecord):
            return NotImplemented
        return self.as_dict() == other.as_dict()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result


class InternalWarning(object):
    """Full internal record kept for troubleshooting.

    Unlike :class:`DiagnosticRecord`, this retains the complete warning
    message, including node text.  It must never be handed to end users.
    """

    __slots__ = ("sequence", "category", "step", "message")

    def __init__(self, sequence, category, step, message):
        self.sequence = sequence
        self.category = category
        self.step = step
        self.message = message

    @property
    def text(self):
        return str(self.message)

    def __repr__(self):
        return "InternalWarning(sequence=%r, category=%r, step=%r, text=%r)" % (
            self.sequence, self.category, self.step, self.text)


class DiagnosticCollector(object):
    """Collect warnings for one transcoding job and expose both diagnostic views.

    Each job gets its own collector instance, so diagnostic state cannot leak
    between documents.  Use it as a context manager around the parsing and
    serialization calls that should be observed::

        with collector.at_step("serializing"):
            ...

    or call :meth:`record` directly from a custom ``warnings`` handler.
    """

    def __init__(self, document_id):
        self.document_id = document_id
        self._step = STEPS[0]
        self._state = INCOMPLETE
        self._next_sequence = 0
        self._public = []
        self._internal = []

    @property
    def step(self):
        """Name of the processing step the job has reached."""
        return self._step

    @property
    def progress(self):
        """Zero-based index of the current step in :data:`STEPS`."""
        return STEPS.index(self._step)

    @property
    def state(self):
        """:data:`COMPLETE` or :data:`INCOMPLETE`."""
        return self._state

    def mark_complete(self):
        self._state = COMPLETE
        self._step = "finished"

    def mark_incomplete(self):
        """Record that chunked reading stopped before the input was exhausted."""
        self._state = INCOMPLETE

    def at_step(self, step):
        if step not in STEPS:
            raise ValueError("Unknown diagnostic step: %r" % (step,))
        self._step = step
        return _StepContext(self, step)

    def record(self, warning):
        """Record one :class:`warnings.WarningMessage`."""
        category = classify_warning(warning)
        sequence = self._next_sequence
        self._next_sequence += 1
        self._public.append(DiagnosticRecord(
            sequence=sequence,
            category=category,
            step=self._step,
            warning_class=type(warning.message).__name__,
        ))
        self._internal.append(InternalWarning(
            sequence=sequence,
            category=category,
            step=self._step,
            message=warning.message,
        ))
        return sequence

    def public_records(self):
        """Restricted records safe to return to the caller of the service."""
        return list(self._public)

    def internal_warnings(self):
        """Full warnings, including node text, for internal investigation."""
        return list(self._internal)

    def counts_by_category(self):
        counts = {TREE_TRAVERSAL: 0, ENCODING_UNREPRESENTABLE: 0}
        for record in self._public:
            counts[record.category] += 1
        return counts

    def snapshot(self):
        """Restricted summary describing how far the job got."""
        return {
            "document_id": self.document_id,
            "state": self._state,
            "step": self._step,
            "progress": self.progress,
            "counts": self.counts_by_category(),
            "records": [record.as_dict() for record in self._public],
        }


class _StepContext(object):
    """Context manager marking the active step while its body runs."""

    def __init__(self, collector, step):
        self._collector = collector
        self._step = step

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class WarningCapture(object):
    """Context manager routing warnings into a :class:`DiagnosticCollector`."""

    def __init__(self, collector):
        self._collector = collector
        self._ctx = None

    def __enter__(self):
        self._ctx = warnings.catch_warnings(record=True)
        caught = self._ctx.__enter__()
        warnings.simplefilter("always")
        self._caught = caught
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        for warning in self._caught:
            self._collector.record(warning)
        return self._ctx.__exit__(exc_type, exc_value, traceback)
