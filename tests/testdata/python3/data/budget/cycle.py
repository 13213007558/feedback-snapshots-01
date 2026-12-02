"""An attribute that loops back to itself.

``Loop.left`` asks for ``Loop.right`` and ``Loop.right`` asks for
``Loop.left`` again, so inference re-enters the declaration it started from.
It must stop at the repeat instead of recursing forever.
"""


class Loop:
    """Two properties that only differ in which one is entered first."""

    @property
    def left(self):
        return self.right

    @property
    def right(self):
        return self.left


CYCLE = Loop().left
