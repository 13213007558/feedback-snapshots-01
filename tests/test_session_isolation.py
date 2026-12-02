# Licensed under the LGPL: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html
# For details: https://github.com/pylint-dev/astroid/blob/main/LICENSE
# Copyright (c) https://github.com/pylint-dev/astroid/blob/main/CONTRIBUTORS.txt

"""Session-scoped manager state and transform propagation.

Two analysis sessions scan same-named, circularly imported modules living in
different project roots. Each session gets a private module cache and a
private ``TransformVisitor``; the manager that builds a module is carried on
the root node and used when its imports are resolved, so plugin selection and
cached trees propagate from source construction through dependency
resolution. A session can swap its own transform registry while an inference
triggered by a transform is still in flight; other sessions and the global
``AstroidManager`` / public registration entry never observe the marker.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from astroid import MANAGER, nodes
from astroid.brain import brain_re
from astroid.builder import AstroidBuilder
from astroid.interpreter._import import spec
from astroid.manager import AstroidManager
from astroid.transforms import TransformVisitor

CYCLE_A_SOURCE = """\
from cycle_b import b_entry

PROJECT = "{project}"
A_BASE = {a_base}

def a_entry():
    return b_entry()

A_RESULT = a_entry()
"""

CYCLE_B_SOURCE = """\
from cycle_a import A_BASE

B_BASE = {b_base}

def b_entry():
    return B_BASE + A_BASE
"""


@contextmanager
def project_on_path(project: Path) -> Iterator[None]:
    """Put *project* on ``sys.path`` and reset spec-resolution caches.

    A scanner wires each analysis session's project root onto the import
    path. The global ``_find_spec`` lru cache is keyed without the current
    ``sys.path`` when no explicit path is given, so same-named modules from
    another session must not be reused while switching roots.
    """
    project_path = str(project)
    while project_path in sys.path:
        sys.path.remove(project_path)
    sys.path.insert(0, project_path)
    spec._find_spec.cache_clear()
    for finder in spec._SPEC_FINDERS:
        finder.find_module.cache_clear()
    try:
        yield
    finally:
        try:
            sys.path.remove(project_path)
        except ValueError:
            pass
        spec._find_spec.cache_clear()
        for finder in spec._SPEC_FINDERS:
            finder.find_module.cache_clear()


def write_circular_project(
    root: Path, *, project: str, a_base: int, b_base: int
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "cycle_a.py").write_text(
        CYCLE_A_SOURCE.format(project=project, a_base=a_base), encoding="utf-8"
    )
    (root / "cycle_b.py").write_text(
        CYCLE_B_SOURCE.format(b_base=b_base), encoding="utf-8"
    )


class Marker:
    """A transform that only records calls and tags nodes with a marker."""

    def __init__(
        self,
        tag: str,
        calls: list[tuple],
        *,
        trigger: bool = False,
        on_trigger=None,
    ) -> None:
        self.tag = tag
        self.calls = calls
        self.trigger = trigger
        self.on_trigger = on_trigger

    def __call__(self, node: nodes.NodeNG) -> None:
        self.calls.append(
            (
                self.tag,
                type(node).__name__,
                getattr(node, "name", None),
                node.lineno,
                node.root().name,
                str(node.root().file),
            )
        )
        node.session_marker = self.tag
        if (
            self.trigger
            and isinstance(node, nodes.Name)
            and node.name == "A_BASE"
            and node.root().name == "cycle_b"
            and self.on_trigger is not None
        ):
            self.on_trigger(node)


class _VisitorManagerAdapter:
    """Expose a TransformVisitor through the subset of the manager API
    that brain ``register`` functions use."""

    def __init__(self, visitor: TransformVisitor) -> None:
        self._visitor = visitor

    @property
    def register_transform(self):
        return self._visitor.register_transform


def test_new_session_has_private_state_but_borg_default_is_shared() -> None:
    default_manager = AstroidManager()
    assert default_manager._brain is AstroidManager.brain

    session = AstroidManager.new_session()
    assert session._brain is not AstroidManager.brain
    assert session.astroid_cache is session._brain["astroid_cache"]
    assert session._mod_file_cache is session._brain["_mod_file_cache"]
    assert session._transform is session._brain["_transform"]
    assert session.astroid_cache == {}
    assert sum(len(entries) for entries in session._transform.transforms.values()) == 0

    other = AstroidManager.new_session()
    assert session.astroid_cache is not other.astroid_cache
    assert session._transform is not other._transform

    # Session option changes stay inside the session's private brain.
    session.max_inferable_values = 7
    assert session.max_inferable_values == 7
    assert session._brain["max_inferable_values"] == 7
    assert other.max_inferable_values != 7


def test_new_session_plugin_selection_variants() -> None:
    all_brains = AstroidManager.new_session(register_brains=True)
    assert len(all_brains._transform.transforms) > 5
    assert any(
        func.__name__ == "transform"
        for entries in all_brains._transform.transforms.values()
        for func, _predicate in entries
    )

    selected = AstroidManager.new_session(register_brains=("brain_re",))
    assert len(selected._transform.transforms[nodes.Module]) == 1
    assert len(selected._transform.transforms[nodes.Call]) == 1

    # A single module name string is accepted as well.
    by_string = AstroidManager.new_session(register_brains="brain_re")
    assert len(by_string._transform.transforms[nodes.Module]) == 1
    assert len(by_string._transform.transforms[nodes.Call]) == 1

    empty = AstroidManager.new_session(register_brains=())
    assert sum(len(entries) for entries in empty._transform.transforms.values()) == 0

    # The global registration entry always carries the full built-in set,
    # while the session selected only brain_re.
    global_module_transforms = MANAGER._transform.transforms[nodes.Module]
    assert len(global_module_transforms) > len(
        selected._transform.transforms[nodes.Module]
    )


def test_session_transform_registration_and_visitor_swap_are_scoped() -> None:
    session = AstroidManager.new_session()
    other = AstroidManager.new_session()
    calls: list[tuple] = []
    marker = Marker("scoped-marker", calls)

    session.register_transform(nodes.Name, marker)
    session_entries = session._transform.transforms[nodes.Name]
    assert any(func is marker for func, _predicate in session_entries)
    assert all(
        func is not marker
        for entries in other._transform.transforms.values()
        for func, _predicate in entries
    )
    assert all(
        func is not marker
        for entries in MANAGER._transform.transforms.values()
        for func, _predicate in entries
    )

    replacement = TransformVisitor()
    replacement.register_transform(nodes.FunctionDef, Marker("replacement", calls))
    session.replace_transform_visitor(replacement)
    assert session._transform is replacement
    assert session._brain["_transform"] is replacement
    assert other._transform is not replacement
    assert MANAGER._transform is not replacement


def test_session_resolves_dependencies_through_its_own_manager(
    tmp_path: Path,
) -> None:
    project = tmp_path / "simple_project"
    project.mkdir()
    (project / "dep.py").write_text("DEP_VALUE = 42\n", encoding="utf-8")
    (project / "root.py").write_text(
        "from dep import DEP_VALUE\nROOT_VALUE = DEP_VALUE + 1\n",
        encoding="utf-8",
    )

    session = AstroidManager.new_session()
    with project_on_path(project):
        root = session.ast_from_file(str(project / "root.py"), "root")
        inferred = next(root.igetattr("ROOT_VALUE"))

    assert isinstance(inferred, nodes.Const)
    assert inferred.value == 43
    dependency = session.astroid_cache["dep"]
    assert dependency.file == str(project / "dep.py")
    assert dependency._astroid_manager is session
    assert root._astroid_manager is session


def test_bare_module_without_manager_falls_back_to_global_manager() -> None:
    bare_module = nodes.Module("bare_session_probe")
    assert bare_module._astroid_manager is None
    imported = bare_module.import_module("os")
    assert imported.name == "os"
    assert imported._astroid_manager is not None


def test_session_clear_cache_refreshes_only_session_state() -> None:
    session = AstroidManager.new_session()
    calls: list[int] = []

    def record_transform(_module: nodes.Module) -> None:
        calls.append(1)

    session.register_transform(nodes.Module, record_transform)
    assert session._transform.transforms[nodes.Module]

    session.clear_cache()

    assert session.astroid_cache == {}
    # clear_cache resets the same visitor's registry and re-registers the
    # built-in brains on this session; the ad-hoc transform is gone.
    assert session._transform is session._brain["_transform"]
    module_transforms = session._transform.transforms[nodes.Module]
    assert len(module_transforms) > 0
    assert record_transform not in [func for func, _p in module_transforms]


def test_interleaved_sessions_mid_inference_plugin_swap(
    tmp_path: Path,
) -> None:
    project_alpha = tmp_path / "project_alpha"
    project_beta = tmp_path / "project_beta"
    write_circular_project(project_alpha, project="alpha", a_base=100, b_base=200)
    write_circular_project(project_beta, project="beta", a_base=1000, b_base=2000)

    events: list[str] = []
    calls_v1: list[tuple] = []
    calls_v2: list[tuple] = []
    swap_state = {"inference_active": False, "swap_observed_active": None}

    # Session A: private state with one selected built-in extension.
    # Session B: no extension and no marker (the unextended tree).
    session_a = AstroidManager.new_session(register_brains=("brain_re",))
    session_b = AstroidManager.new_session()

    def swap_plugin_state(_trigger_node: nodes.NodeNG) -> None:
        events.append("trigger-v1")
        events.append("swap-begin")
        swap_state["swap_observed_active"] = swap_state["inference_active"]
        visitor_v2 = TransformVisitor()
        visitor_v2.register_transform(nodes.FunctionDef, Marker("marker-v2", calls_v2))
        # Re-select one built-in extension on the replacement visitor.
        brain_re.register(_VisitorManagerAdapter(visitor_v2))
        session_a.replace_transform_visitor(visitor_v2)
        events.append("swap-done")

    marker_v1 = Marker(
        "marker-v1", calls_v1, trigger=True, on_trigger=swap_plugin_state
    )
    session_a.register_transform(nodes.Name, marker_v1)

    # Interleave construction of the two same-named roots.
    root_a = session_a.ast_from_file(str(project_alpha / "cycle_a.py"), "cycle_a")
    root_b = session_b.ast_from_file(str(project_beta / "cycle_a.py"), "cycle_a")

    assert root_a.file == str(project_alpha / "cycle_a.py")
    assert root_b.file == str(project_beta / "cycle_a.py")
    assert root_a._astroid_manager is session_a
    assert root_b._astroid_manager is session_b

    a_name_nodes = list(root_a.nodes_of_class(nodes.Name))
    assert a_name_nodes
    assert all(
        getattr(node, "session_marker", None) == "marker-v1" for node in a_name_nodes
    )
    assert all(
        not hasattr(node, "session_marker")
        for node in root_b.nodes_of_class(nodes.NodeNG)
    )

    # Drive A's circular inference with A's project path active. The
    # dependency build runs the marker, which swaps A's registry while the
    # inference call is still on the stack.
    with project_on_path(project_alpha):
        inference_a = root_a.igetattr("A_RESULT")
        swap_state["inference_active"] = True
        result_a = next(inference_a)
        swap_state["inference_active"] = False
        list(inference_a)

    assert isinstance(result_a, nodes.Const)
    assert result_a.value == 300
    assert swap_state["swap_observed_active"] is True
    assert events == ["trigger-v1", "swap-begin", "swap-done"]

    cycle_b_a = session_a.astroid_cache["cycle_b"]
    cycle_a_a = session_a.astroid_cache["cycle_a"]
    assert cycle_b_a.file == str(project_alpha / "cycle_b.py")
    assert cycle_a_a.file == str(project_alpha / "cycle_a.py")
    assert cycle_b_a._astroid_manager is session_a

    # The in-flight transform pass used V1: every Name in the cached
    # cycle_b tree carries the v1 marker, including the trigger node.
    trigger_name = next(
        node for node in cycle_b_a.nodes_of_class(nodes.Name) if node.name == "A_BASE"
    )
    assert trigger_name.session_marker == "marker-v1"
    assert not hasattr(cycle_b_a["b_entry"], "session_marker")
    cycle_b_v1_calls = [call for call in calls_v1 if call[4] == "cycle_b"]
    assert any(
        call[2] == "A_BASE" and call[5] == str(project_alpha / "cycle_b.py")
        for call in cycle_b_v1_calls
    )
    # The marker was invoked for the expected Name nodes of both modules.
    assert {call[2] for call in calls_v1 if call[4] == "cycle_a"} == {
        "b_entry",
        "a_entry",
    }

    # The swapped-in selection is active for subsequent construction through
    # the same session and its transform is actually called.
    rebuilt_cycle_b = AstroidBuilder(session_a).file_build(
        str(project_alpha / "cycle_b.py"), "cycle_b"
    )
    assert rebuilt_cycle_b._astroid_manager is session_a
    assert rebuilt_cycle_b["b_entry"].session_marker == "marker-v2"
    assert calls_v2 == [
        (
            "marker-v2",
            "FunctionDef",
            "b_entry",
            rebuilt_cycle_b["b_entry"].lineno,
            "cycle_b",
            str(project_alpha / "cycle_b.py"),
        )
    ]
    v2_module_transforms = session_a._transform.transforms[nodes.Module]
    assert any(
        getattr(func, "__name__", "") == "transform"
        for func, _predicate in v2_module_transforms
    )
    assert len(session_a._transform.transforms[nodes.Call]) == 1

    # Session B resolves its own circular pair and never observes A's marker.
    with project_on_path(project_beta):
        inference_b = root_b.igetattr("A_RESULT")
        result_b = next(inference_b)
        list(inference_b)

    assert isinstance(result_b, nodes.Const)
    assert result_b.value == 3000
    cycle_b_b = session_b.astroid_cache["cycle_b"]
    assert cycle_b_b.file == str(project_beta / "cycle_b.py")
    assert cycle_b_b._astroid_manager is session_b
    assert all(
        not hasattr(node, "session_marker")
        for node in cycle_b_b.nodes_of_class(nodes.NodeNG)
    )
    assert all(
        all(getattr(func, "__name__", "") != "marker" for func, _predicate in entries)
        for entries in session_b._transform.transforms.values()
    )

    # Session caches and visitors are distinct; the default hot cache and
    # the global public registration never saw the session marker.
    assert session_a.astroid_cache is not session_b.astroid_cache
    assert session_a._transform is not session_b._transform
    assert "cycle_a" not in AstroidManager.brain["astroid_cache"]
    assert "cycle_b" not in AstroidManager.brain["astroid_cache"]
    global_functions = [
        func
        for entries in MANAGER._transform.transforms.values()
        for func, _predicate in entries
    ]
    assert marker_v1 not in global_functions
    assert not any(
        getattr(func, "__name__", "").startswith("marker") for func in global_functions
    )

    # The original public registration entry still drives the global manager.
    probe_calls: list[str] = []

    def probe_transform(node: nodes.Module) -> None:
        probe_calls.append(type(node).__name__)

    MANAGER.register_transform(nodes.Module, probe_transform)
    try:
        global_tree = AstroidManager().ast_from_string(
            "public_probe_value = 7", "public_probe_session_isolation"
        )
        assert "Module" in probe_calls
        assert global_tree.body[0].value.value == 7
    finally:
        MANAGER.unregister_transform(nodes.Module, probe_transform)
    assert probe_transform not in [
        func
        for entries in MANAGER._transform.transforms.values()
        for func, _predicate in entries
    ]


def test_default_hot_cache_does_not_serve_session_marker(
    tmp_path: Path,
) -> None:
    """A same-named module built through the global/default manager after a
    marked session build must come from the default cache/source unmarked."""
    project = tmp_path / "shared_name_project"
    write_circular_project(project, project="default", a_base=5, b_base=7)

    session = AstroidManager.new_session()
    session_calls: list[tuple] = []
    session.register_transform(nodes.Name, Marker("session-only-marker", session_calls))
    marked_root = session.ast_from_file(str(project / "cycle_a.py"), "cycle_a")
    assert any(
        getattr(node, "session_marker", None) == "session-only-marker"
        for node in marked_root.nodes_of_class(nodes.Name)
    )

    # The default Borg manager has no marker registered and its hot cache
    # does not contain the session's same-named modules.
    assert "cycle_a" not in AstroidManager.brain["astroid_cache"]
    with project_on_path(project):
        default_root = AstroidManager().ast_from_file(
            str(project / "cycle_a.py"), "cycle_a"
        )
        assert default_root is not marked_root
        assert all(
            not hasattr(node, "session_marker")
            for node in default_root.nodes_of_class(nodes.NodeNG)
        )
        inferred = next(default_root.igetattr("A_RESULT"))
        assert isinstance(inferred, nodes.Const)
        assert inferred.value == 12  # 5 + 7

    # Keep the global hot cache clean for the rest of the test process.
    for name in ("cycle_a", "cycle_b"):
        AstroidManager.brain["astroid_cache"].pop(name, None)
        AstroidManager.brain["_mod_file_cache"].pop((name, None), None)
    spec._find_spec.cache_clear()
