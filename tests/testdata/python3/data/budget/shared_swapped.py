"""The shared-inference fixture with its branches declared in reverse order.

Same graph as :mod:`budget.shared`, only the declaration order of the two
classes is swapped.  Work charged for inference must not depend on that order.
"""

from budget.shared_leaf import LEAF_VALUE, ROOT_VALUE


class Leaf:
    """A shared node reached from both branches."""

    result = LEAF_VALUE + ROOT_VALUE


class Right:
    """The branch that used to be declared second."""

    value = Leaf.result + 2


class Left:
    """The branch that used to be declared first."""

    value = Leaf.result + 1


def combine() -> int:
    return Left.value + Right.value


BOTH = combine()
