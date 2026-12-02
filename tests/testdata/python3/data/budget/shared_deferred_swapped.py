"""The deferred shared fixture with its branches declared in reverse order.

Same graph as :mod:`budget.shared_deferred`; only the declaration order of
``Left`` and ``Right`` is swapped, so the first branch visited differs.
"""

from budget.shared_leaf import LEAF_VALUE, ROOT_VALUE


class Leaf:
    result = LEAF_VALUE + ROOT_VALUE


class Right:
    value = Leaf.result + 2


class Left:
    value = Leaf.result + 1


COMBINED = Left.value + Right.value
