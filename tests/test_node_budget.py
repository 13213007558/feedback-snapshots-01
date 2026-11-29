import pytest

import yaml
from yaml import NodeBudget, BudgetedSafeLoader, NodeBudgetError


# A small shared-settings document: one anchored mapping referenced twice.
SHARED_DOC = """
base: &base
  host: localhost
  port: 8080
a: *base
b: *base
"""

# Equally small but fully self-contained (no anchors/aliases) nesting.
NESTED_DOC = """
outer:
  inner:
    leaf: 1
  sibling: 2
"""

SHARED_NODES = 9
SHARED_REFERENCES = 11
NESTED_NODES = 9
NESTED_REFERENCES = 9


def compose_with_budget(source, budget):
    loader = BudgetedSafeLoader(source, node_budget=budget)
    try:
        root = loader.get_single_node()
    finally:
        loader.dispose()
    return root


def load_with_budget(source, budget):
    loader = BudgetedSafeLoader(source, node_budget=budget)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


def test_shared_nodes_count_identity_distinct_from_references():
    budget = NodeBudget()
    root = compose_with_budget(SHARED_DOC, budget)

    # The aliases resolve back to the very same MappingNode object.
    values = [value for key, value in root.value]
    base_node, a_node, b_node = values
    assert a_node is base_node
    assert b_node is base_node

    # Distinct parsed nodes stay cheap: the two aliases add references only.
    assert budget.nodes == SHARED_NODES
    assert budget.references == SHARED_REFERENCES
    assert budget.references - budget.nodes == 2

    # The sharing survives construction as identical Python objects too.
    data = load_with_budget(SHARED_DOC, NodeBudget())
    assert data["a"] is data["base"]
    assert data["b"] is data["base"]


def test_normal_nesting_counts_each_node_as_one_reference():
    budget = NodeBudget()
    compose_with_budget(NESTED_DOC, budget)

    # Without aliases every reference materializes its own node, so the two
    # counters move in lockstep.
    assert budget.nodes == NESTED_NODES
    assert budget.references == NESTED_REFERENCES
    assert budget.nodes == budget.references


def test_budget_resets_between_documents_in_one_stream():
    budget = NodeBudget()
    loader = BudgetedSafeLoader(SHARED_DOC + "---\n" + NESTED_DOC,
            node_budget=budget)
    snapshots = []
    try:
        while loader.check_node():
            loader.get_node()
            snapshots.append((budget.nodes, budget.references))
    finally:
        loader.dispose()

    # The second document starts from a full allowance; nothing carries over.
    assert snapshots == [
        (SHARED_NODES, SHARED_REFERENCES),
        (NESTED_NODES, NESTED_REFERENCES),
    ]


def test_budget_resets_when_reused_across_separate_loaders():
    budget = NodeBudget()
    load_with_budget(SHARED_DOC, budget)
    assert (budget.nodes, budget.references) == \
            (SHARED_NODES, SHARED_REFERENCES)

    load_with_budget(NESTED_DOC, budget)
    assert (budget.nodes, budget.references) == \
            (NESTED_NODES, NESTED_REFERENCES)


def test_reference_limit_reports_the_reference_step():
    budget = NodeBudget(reference_limit=SHARED_REFERENCES - 1)
    with pytest.raises(NodeBudgetError) as excinfo:
        load_with_budget(SHARED_DOC, budget)

    error = excinfo.value
    assert isinstance(error, yaml.YAMLError)
    assert error.step == "reference"
    assert error.kind == "reference"
    assert error.used == SHARED_REFERENCES
    assert error.limit == SHARED_REFERENCES - 1
    assert error.problem_mark is not None
    assert "reference" in str(error)


def test_node_limit_reports_the_node_step():
    budget = NodeBudget(node_limit=NESTED_NODES - 1)
    with pytest.raises(NodeBudgetError) as excinfo:
        load_with_budget(NESTED_DOC, budget)

    error = excinfo.value
    assert error.step == "node"
    assert error.used == NESTED_NODES
    assert error.limit == NESTED_NODES - 1
    assert "node" in str(error)


def test_reference_breach_while_node_headroom_remains():
    # The shared document spends only 9 nodes but 11 references, so a tight
    # reference limit trips even though the node limit is never approached.
    budget = NodeBudget(node_limit=50, reference_limit=SHARED_REFERENCES - 1)
    with pytest.raises(NodeBudgetError) as excinfo:
        load_with_budget(SHARED_DOC, budget)

    assert excinfo.value.step == "reference"
    assert budget.nodes == SHARED_NODES
    assert budget.nodes_remaining == 50 - SHARED_NODES


def test_exact_limit_is_accepted_and_leaves_no_headroom():
    budget = NodeBudget(node_limit=NESTED_NODES,
            reference_limit=NESTED_REFERENCES)
    load_with_budget(NESTED_DOC, budget)

    assert budget.nodes_remaining == 0
    assert budget.references_remaining == 0


def test_unlimited_budget_matches_safe_loader_and_has_none_headroom():
    budget = NodeBudget()
    data = load_with_budget(SHARED_DOC, budget)

    assert data == yaml.safe_load(SHARED_DOC)
    assert budget.nodes_remaining is None
    assert budget.references_remaining is None


def test_budgeted_loader_without_explicit_budget_loads_normally():
    assert BudgetedSafeLoader(SHARED_DOC).get_single_data() == \
            yaml.safe_load(SHARED_DOC)


def test_helper_functions_enforce_and_reset_budget():
    budget = NodeBudget(node_limit=20, reference_limit=20)
    documents = list(yaml.budgeted_safe_load_all(
            SHARED_DOC + "---\n" + NESTED_DOC, node_budget=budget))

    assert documents[0] == yaml.safe_load(SHARED_DOC)
    assert documents[1] == yaml.safe_load(NESTED_DOC)
    # After the loop the counters reflect only the final document.
    assert (budget.nodes, budget.references) == \
            (NESTED_NODES, NESTED_REFERENCES)

    assert yaml.budgeted_safe_load("k: v") == {"k": "v"}


@pytest.mark.parametrize("bad_limit", [-1, "3", 1.5, True])
def test_invalid_limits_are_rejected(bad_limit):
    with pytest.raises(ValueError):
        NodeBudget(node_limit=bad_limit)
    with pytest.raises(ValueError):
        NodeBudget(reference_limit=bad_limit)


def test_constructor_kwargs_equivalent_to_shared_budget():
    from_kwargs = NodeBudget(node_limit=99, reference_limit=99)
    loader = BudgetedSafeLoader(NESTED_DOC, node_budget=from_kwargs)
    try:
        loader.get_single_data()
    finally:
        loader.dispose()
    assert (from_kwargs.nodes, from_kwargs.references) == \
            (NESTED_NODES, NESTED_REFERENCES)
