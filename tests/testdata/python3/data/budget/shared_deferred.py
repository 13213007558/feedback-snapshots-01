"""The shared fixture where the two branches share an eagerly built class.

``Left`` and ``Right`` are plain class attributes, so building them already
evaluates ``Leaf.result`` once.  A single later request still walks both
branches and must reach the registered ``Leaf.result`` result from cache.
"""

from budget.shared_leaf import LEAF_VALUE, ROOT_VALUE


class Leaf:
    result = LEAF_VALUE + ROOT_VALUE


class Left:
    value = Leaf.result + 1


class Right:
    value = Leaf.result + 2


COMBINED = Left.value + Right.value
