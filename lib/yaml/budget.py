
__all__ = ['NodeBudget', 'NodeBudgetError',
        'budgeted_safe_load', 'budgeted_safe_load_all']

from .error import MarkedYAMLError


class NodeBudgetError(MarkedYAMLError):
    """Raised when a node budget is exhausted while composing a document.

    The error distinguishes the two independently tracked counters:
    ``reference`` means a logical reference could not be charged, while
    ``node`` means a freshly parsed node could not be created. ``step``
    therefore reports exactly which stage of composition stopped.
    """

    def __init__(self, kind, used, limit, mark):
        self.kind = kind
        self.used = used
        self.limit = limit
        self.step = kind
        problem = "node budget exceeded at %r step: used %d of limit %d" \
                % (kind, used, limit)
        super().__init__(context="while composing a YAML document",
                context_mark=None, problem=problem, problem_mark=mark,
                note=None)


class NodeBudget:
    """Per-document accounting for safe YAML composition.

    Two counters are kept separate so that shared (anchored/aliased)
    configuration stays cheap:

    * ``nodes`` counts the distinct node objects actually parsed. An alias
      reuses an existing node, so it never increments this counter.
    * ``references`` counts every logical node reference, including each
      alias that points back at an already parsed node.

    Limits are optional; ``None`` (the default) leaves a counter
    unrestricted, preserving the historical behavior of the loaders.

    The counters are reset for every document, so reading several documents
    from one stream (or reusing a budget object across loaders) never lets
    one document's spending reduce the quota available to the next.
    """

    def __init__(self, node_limit=None, reference_limit=None):
        self.node_limit = self._validate(node_limit, "node_limit")
        self.reference_limit = self._validate(reference_limit,
                "reference_limit")
        self.nodes = 0
        self.references = 0

    @staticmethod
    def _validate(value, name):
        if value is None:
            return None
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError("%s must be a non-negative integer or None"
                    % name)
        return value

    def reset(self):
        self.nodes = 0
        self.references = 0

    def charge_reference(self, mark):
        self.references += 1
        if self.reference_limit is not None \
                and self.references > self.reference_limit:
            raise NodeBudgetError("reference", self.references,
                    self.reference_limit, mark)

    def charge_node(self, mark):
        self.nodes += 1
        if self.node_limit is not None and self.nodes > self.node_limit:
            raise NodeBudgetError("node", self.nodes, self.node_limit, mark)

    @property
    def nodes_remaining(self):
        if self.node_limit is None:
            return None
        return max(0, self.node_limit - self.nodes)

    @property
    def references_remaining(self):
        if self.reference_limit is None:
            return None
        return max(0, self.reference_limit - self.references)

    def __repr__(self):
        return "NodeBudget(nodes=%d/%s, references=%d/%s)" \
                % (self.nodes, self.node_limit,
                        self.references, self.reference_limit)


def budgeted_safe_load(stream, node_budget=None, node_limit=None,
        reference_limit=None):
    """Safely load the first document while enforcing a node budget."""
    from .loader import BudgetedSafeLoader
    loader = BudgetedSafeLoader(stream, node_budget=node_budget,
            node_limit=node_limit, reference_limit=reference_limit)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def budgeted_safe_load_all(stream, node_budget=None, node_limit=None,
        reference_limit=None):
    """Safely load every document, resetting the budget per document."""
    from .loader import BudgetedSafeLoader
    loader = BudgetedSafeLoader(stream, node_budget=node_budget,
            node_limit=node_limit, reference_limit=reference_limit)
    try:
        while loader.check_data():
            yield loader.get_data()
    finally:
        loader.dispose()
