"""Tiny inheritance hierarchy used by the checker regression tests.

The classes deliberately keep no security state of their own: every
permission lives in ZCML (or in the equivalent programmatic declarations),
so the same objects can be driven through both configuration paths.
"""


class SubObject:
    """A child object reached indirectly through a guarded parent."""

    def who(self):
        return 'sub-object'


class ProtectedBase:
    """Parent class carrying its own, independently declared checker."""

    def __init__(self):
        self.title = 'initial'
        self.child = SubObject()

    def ping(self):
        return 'pong'


class ProtectedChild(ProtectedBase):
    """Subclass with local declarations that differ from its parent."""

    def local(self):
        return 'local'
