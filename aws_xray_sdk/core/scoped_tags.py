"""Lifecycle-bounded collection tags for asynchronous work.

A registered scoped tag is inherited by background tasks spawned while the
owning request is alive, exactly like the trace segment. Unlike the segment
the tag carries an explicit lifecycle: when the owning request ends (including
cancellation) the tag is closed through a shared registry. Every descendant
task, no matter how deeply nested or how late it starts, consults that same
registry, so a closed tag can no longer be read even though the task-local
copies still reference it.

Closing a tag never touches trace entities. Subsegments already opened keep
their original parent relationship and close normally, and other requests that
registered a tag under the same name keep their own independently registered
tag.
"""
import logging

from .exceptions.exceptions import ScopedTagNotFoundException

log = logging.getLogger(__name__)

STORAGE_KEY = 'scoped_tags'


class ScopedTag:
    """A named collection value with an explicit, revocable lifecycle."""

    def __init__(self, name, value, registry):
        self.name = name
        self.value = value
        self._registry = registry
        self._closed = False

    @property
    def closed(self):
        return self._closed

    def read(self):
        """Return the carried value while the tag is alive.

        Raises ``ScopedTagNotFoundException`` once the owning lifecycle ended.
        """
        if self._closed:
            raise ScopedTagNotFoundException(
                'scoped tag %r is closed because its owning lifecycle ended' % self.name
            )
        return self.value

    def close(self):
        """Revoke the tag. Idempotent and shared by every inheriting task."""
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._registry.close_tag(self.name)


class ScopedTagRegistry:
    """Task-local storage for scoped tags.

    The registry stores one mapping per task through ``TaskLocalStorage``.
    The ``async_context`` task factory shallow-copies that mapping for child
    tasks, so the live ``ScopedTag`` objects are shared across the whole task
    tree. Closing a tag therefore revokes it for every descendant instead of
    only for the task that happens to run the cleanup.
    """

    def __init__(self, loop=None):
        # Imported lazily so that importing this module never requires a
        # running event loop.
        from .async_context import TaskLocalStorage

        self._local = TaskLocalStorage(loop=loop)

    def register_tag(self, name, value):
        """Register a tag under the current task and return a handle.

        A previously registered live tag under the same name is replaced.
        """
        tags = self._ensure_storage()
        tag = ScopedTag(name, value, self)
        tags[name] = tag
        return tag

    def get_tag(self, name):
        """Return the live tag registered under ``name`` in this task chain."""
        tags = getattr(self._local, STORAGE_KEY, None)
        if not tags or name not in tags:
            raise ScopedTagNotFoundException(
                'no registered scoped tag named %r' % name
            )

        tag = tags[name]
        if tag.closed:
            raise ScopedTagNotFoundException(
                'scoped tag %r is closed because its owning lifecycle ended' % name
            )
        return tag

    def read_tag(self, name):
        """Convenience accessor returning the carried value directly."""
        return self.get_tag(name).read()

    def is_tag_open(self, name):
        """Whether a readable (registered and not closed) tag exists."""
        try:
            self.get_tag(name)
        except ScopedTagNotFoundException:
            return False
        return True

    def close_tag(self, name):
        """Close the tag for every task that inherited it.

        Only the shared tag object is revoked. Task-local storage and trace
        entities are left untouched so in-flight subsegments finish normally.
        Closing an already closed tag is a no-op so that cleanup (including
        cancellation unwinding) stays idempotent.
        """
        tags = getattr(self._local, STORAGE_KEY, None)
        tag = tags.get(name) if tags else None
        if tag is None:
            raise ScopedTagNotFoundException(
                'no registered scoped tag named %r' % name
            )
        tag.close()
        return tag

    def clear(self):
        """Detach the whole tag map from the current task.

        This only changes the current task's local pointer; shared tags remain
        readable (or stay closed) for sibling and descendant tasks that
        inherited their own pointer.
        """
        self._local.clear()

    def _ensure_storage(self):
        tags = getattr(self._local, STORAGE_KEY, None)
        if tags is None:
            tags = {}
            setattr(self._local, STORAGE_KEY, tags)
        return tags
