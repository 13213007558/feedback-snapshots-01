from .exceptions.exceptions import ScopedTagNotFoundException


class AsyncScopedTagContextManager:
    """Async context manager that bounds a scoped tag to a lifecycle.

    The tag is registered on entry and closed on exit, including when the
    owning coroutine is cancelled. Trace entities are not modified, so
    subsegments opened before the tag closes keep their parent relationship
    and can end normally.
    """

    def __init__(self, recorder, name, value):
        self.name = name
        self.value = value
        self.recorder = recorder
        self.tag = None

    async def __aenter__(self):
        self.tag = self.recorder.register_scoped_tag(self.name, self.value)
        return self.tag

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        # The tag may already be gone if the task's local storage was detached.
        # Closing through the shared registry is what revokes it for descendants.
        try:
            self.recorder.close_scoped_tag(self.name)
        except ScopedTagNotFoundException:
            pass
        return False
