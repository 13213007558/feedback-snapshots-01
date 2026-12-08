"""Persistent domain objects used by the retention-archive tests.

These classes live in an importable module so that subprocesses that
reopen a FileStorage can unpickle the records written by another process.
"""

from persistent import Persistent


class Mergeable(Persistent):
    """A simple object whose disjoint attribute edits can be merged.

    Two transactions editing *different* attributes of the same object
    therefore don't produce a hard conflict; the three-way merge keeps
    the edits made after the transaction being undone.
    """

    def __init__(self, **state):
        self.__dict__.update(state)

    def _p_resolveConflict(self, old_state, saved_state, new_state):
        merged = dict(new_state)
        for key, value in saved_state.items():
            # Values changed after the transaction being undone (i.e.
            # present in saved but not equal to old) must survive.
            if key not in old_state or old_state[key] != value:
                merged[key] = value
        return merged

    def snapshot(self):
        # Accessing attributes activates ghosts, so this returns the
        # materialized state regardless of persistence ghost status.
        return {key: getattr(self, key) for key in self.__dict__.keys()}


class Holder(Persistent):
    """Stable container.

    It is written once during setup and never touched by the business
    transactions, so undoing a business transaction cannot roll the
    object graph topology back.
    """

    def __init__(self):
        self.a = Mergeable(created=1)
        self.b = Mergeable(created=1)
        self.shared = Mergeable(created=1)
