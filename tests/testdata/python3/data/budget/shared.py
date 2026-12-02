"""Two independent branches that meet at one shared leaf attribute.

``Left.value`` and ``Right.value`` both read ``Leaf.result`` and then combine
it with a local constant, so a request that infers both reaches the same
registered attribute twice along different branches.
"""

from budget.shared_leaf import LEAF_VALUE, ROOT_VALUE


class Leaf:
    """A shared node reached from both branches."""

    result = LEAF_VALUE + ROOT_VALUE


class Left:
    """One branch to the shared ``Leaf.result`` attribute."""

    value = Leaf.result + 1


class Right:
    """Another branch to the shared ``Leaf.result`` attribute."""

    value = Leaf.result + 2


def combine() -> int:
    return Left.value + Right.value


BOTH = combine()

PAIR = (Left.value, Right.value)
