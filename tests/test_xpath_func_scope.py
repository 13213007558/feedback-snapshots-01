from __future__ import annotations

from typing import Any

import pytest
from lxml import etree

from parsel import Selector
from parsel.xpathfuncs import XPathFuncRegistration, XPathFuncScope, set_xpathfunc

SALES_HTML = """
<html><body><ul>
  <li class="row" data-amount="1200">Northwind</li>
  <li class="row" data-amount="80">Contoso</li>
  <li class="row" data-amount="5000">Fabrikam</li>
</ul></body></html>
"""

RISK_HTML = """
<html><body><ul>
  <li class="row ok" data-score="92">Alpha</li>
  <li class="row warn" data-score="40">Beta</li>
  <li class="row ok" data-score="78">Gamma</li>
</ul></body></html>
"""

DEPT_QUERY = "//li[dept_accept()]/text()"
SALES_NAMES = ["Northwind", "Fabrikam"]
RISK_NAMES = ["Alpha", "Gamma"]


def sales_rule(context: Any) -> bool:
    return float(context.context_node.get("data-amount", "0")) >= 1000


def sales_rule_strict(context: Any) -> bool:
    return float(context.context_node.get("data-amount", "0")) >= 4000


def risk_rule(context: Any) -> bool:
    return int(context.context_node.get("data-score", "0")) >= 70


def global_xpath_func_names() -> list[str]:
    return [
        name.decode("utf-8") if isinstance(name, bytes) else str(name)
        for name, _func in etree.FunctionNamespace(None).items()
    ]


def test_xpathfunc_scope_is_lazily_created_and_shared() -> None:
    selector = Selector(text="<p/>")
    scope = selector.xpathfunc_scope()
    assert isinstance(scope, XPathFuncScope)
    assert selector.xpathfunc_scope() is scope
    assert selector.xpath_scope() is scope
    assert len(scope) == 0
    assert list(scope) == []


def test_scoped_function_is_used_by_its_selector() -> None:
    selector = Selector(text=SALES_HTML)
    scope = selector.xpathfunc_scope()
    scope.register("dept_accept", sales_rule)
    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert "dept_accept" in scope


def test_same_name_two_scopes_are_isolated_and_interleavable() -> None:
    sales = Selector(text=SALES_HTML)
    risk = Selector(text=RISK_HTML)
    sales.xpathfunc_scope().register("dept_accept", sales_rule)
    risk.xpathfunc_scope().register("dept_accept", risk_rule)

    assert sales.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES
    assert sales.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert sales.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES


def test_scoped_function_is_not_registered_process_global() -> None:
    name = "scoped_only_probe"
    assert name not in global_xpath_func_names()

    selector = Selector(text="<p/>")
    selector.register_xpathfunc(name, lambda context: True)

    assert name not in global_xpath_func_names()
    fresh = Selector(text="<p/>")
    with pytest.raises(ValueError, match="Unregistered function"):
        fresh.xpath(f"{name}()")


def test_scoped_function_receives_context_and_xpath_arguments() -> None:
    def tagged(context: Any, label: str) -> bool:
        return bool(context.context_node.get("data-tag") == label)

    selector = Selector(text="<ul><li data-tag='a'>A</li><li data-tag='b'>B</li></ul>")
    selector.register_xpathfunc("tagged", tagged)
    assert selector.xpath('//li[tagged("a")]/text()').getall() == ["A"]
    assert selector.xpath('//li[tagged("b")]/text()').getall() == ["B"]
    assert selector.xpath('//li[tagged("c")]/text()').getall() == []


def test_scope_propagates_to_xpath_and_css_derived_selectors() -> None:
    selector = Selector(text=SALES_HTML)
    scope = selector.xpathfunc_scope()
    scope.register("dept_accept", sales_rule)

    rows = selector.xpath("//li")
    assert rows[0].xpathfunc_scope() is scope
    assert rows.xpath("self::node()[dept_accept()]/text()").getall() == SALES_NAMES

    chained = selector.xpath("//li").xpath("self::node()[dept_accept()]")
    assert chained.xpath("text()").getall() == SALES_NAMES

    css_rows = selector.css("li.row")
    assert css_rows[0].xpathfunc_scope() is scope
    assert css_rows.xpath("self::node()[dept_accept()]/text()").getall() == SALES_NAMES


def test_scope_close_removes_function_from_selector_and_derived_results() -> None:
    selector = Selector(text=SALES_HTML)
    scope = selector.xpathfunc_scope()
    scope.register("dept_accept", sales_rule)
    rows = selector.xpath("//li")

    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    scope.close()
    assert len(scope) == 0

    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)
    with pytest.raises(ValueError, match="Unregistered function"):
        rows.xpath("self::node()[dept_accept()]")


def test_registration_handle_unregister_and_context_manager() -> None:
    selector = Selector(text=SALES_HTML)
    handle = selector.register_xpathfunc("dept_accept", sales_rule)
    assert isinstance(handle, XPathFuncRegistration)
    assert handle.name == "dept_accept"
    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES

    handle.unregister()
    handle.unregister()  # idempotent
    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)

    with selector.register_xpathfunc("dept_accept", sales_rule) as active:
        assert isinstance(active, XPathFuncRegistration)
        assert active.name == "dept_accept"
        assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)


def test_stale_registration_handle_does_not_remove_replacement() -> None:
    selector = Selector(text=SALES_HTML)
    scope = selector.xpathfunc_scope()
    first = scope.register("dept_accept", lambda context: "old")
    second = scope.register("dept_accept", sales_rule)

    first.unregister()
    assert "dept_accept" in scope
    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES

    second.unregister()
    assert "dept_accept" not in scope
    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)


def test_scope_of_one_selector_does_not_affect_another() -> None:
    sales = Selector(text=SALES_HTML)
    risk = Selector(text=RISK_HTML)
    sales.register_xpathfunc("shared_name", sales_rule)

    with pytest.raises(ValueError, match="Unregistered function"):
        risk.xpath("//li[shared_name()]/text()")

    risk.register_xpathfunc("shared_name", risk_rule)
    assert sales.xpath("//li[shared_name()]/text()").getall() == SALES_NAMES
    assert risk.xpath("//li[shared_name()]/text()").getall() == RISK_NAMES


def test_builtin_css_class_matching_and_has_class_keep_working_in_scope() -> None:
    selector = Selector(text=RISK_HTML)
    scope = selector.xpathfunc_scope()
    scope.register("dept_accept", risk_rule)

    assert selector.css("li.ok").xpath("text()").getall() == RISK_NAMES
    assert selector.css("li.ok::text").getall() == RISK_NAMES
    assert selector.xpath('//li[has-class("ok")]/text()').getall() == RISK_NAMES
    assert selector.xpath('//li[has-class("warn")]/text()').getall() == ["Beta"]

    scope.close()
    assert selector.css("li.ok::text").getall() == RISK_NAMES
    assert selector.xpath('//li[has-class("ok")]/text()').getall() == RISK_NAMES


def test_scope_can_start_another_registration_window_after_close() -> None:
    selector = Selector(text=SALES_HTML)
    scope = selector.xpathfunc_scope()

    first = scope.register("dept_accept", sales_rule)
    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    first.unregister()

    scope.register("dept_accept", sales_rule_strict)
    assert selector.xpath(DEPT_QUERY).getall() == ["Fabrikam"]
    scope.close()
    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)

    with selector.xpath_extensions({"dept_accept": sales_rule}):
        assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    with pytest.raises(ValueError, match="Unregistered function"):
        selector.xpath(DEPT_QUERY)


def test_xpath_extensions_restores_previous_registration_on_exit() -> None:
    selector = Selector(text=SALES_HTML)
    selector.register_xpathfunc("dept_accept", sales_rule)

    with selector.xpath_extensions(dept_accept=lambda context: False):
        assert selector.xpath(DEPT_QUERY).getall() == []
    assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES


def test_register_validates_name_and_callable() -> None:
    scope = XPathFuncScope()
    with pytest.raises(ValueError, match="non-empty string"):
        scope.register("", sales_rule)
    with pytest.raises(TypeError, match="callable"):
        scope.register("not_callable", 42)  # type: ignore[arg-type]


def test_scoped_registration_rejects_global_name_collision() -> None:
    name = "scoped_collision_probe"
    set_xpathfunc(name, lambda context: "global")
    try:
        selector = Selector(text="<p/>")
        with pytest.raises(ValueError, match="process-global XPath function namespace"):
            selector.register_xpathfunc(name, sales_rule)
        assert name not in selector.xpathfunc_scope()
    finally:
        set_xpathfunc(name, None)
    assert name not in global_xpath_func_names()
    # Once the global registration is removed, the same scoped name works.
    selector = Selector(text=SALES_HTML)
    selector.register_xpathfunc(name, sales_rule)
    assert selector.xpath(f"//li[{name}()]/text()").getall() == SALES_NAMES


def test_repeated_windows_in_long_running_process_keep_global_namespace_clean() -> None:
    names_before = global_xpath_func_names()
    for _ in range(25):
        selector = Selector(text=SALES_HTML)
        with selector.xpath_extensions({"dept_accept": sales_rule}):
            assert selector.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert global_xpath_func_names() == names_before
    assert "dept_accept" not in global_xpath_func_names()


def test_two_departments_interleaved_then_one_scope_exits() -> None:
    """The exact reporting-process scenario from the task description."""
    sales = Selector(text=SALES_HTML)
    risk = Selector(text=RISK_HTML)
    sales_scope = sales.xpathfunc_scope()
    risk_scope = risk.xpathfunc_scope()
    sales_scope.register("dept_accept", sales_rule)
    risk_scope.register("dept_accept", risk_rule)

    # Interleaved calls over two independent documents.
    assert sales.xpath(DEPT_QUERY).getall() == SALES_NAMES
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES
    assert sales.css("li.row::text").getall() == [
        "Northwind",
        "Contoso",
        "Fabrikam",
    ]
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES
    assert sales.xpath(DEPT_QUERY).getall() == SALES_NAMES

    # Sales' approval window ends.
    sales_scope.close()
    with pytest.raises(ValueError, match="Unregistered function"):
        sales.xpath(DEPT_QUERY)

    # Risk's scoped calls and built-in CSS class matching both survive.
    assert risk.xpath(DEPT_QUERY).getall() == RISK_NAMES
    assert risk.css("li.ok::text").getall() == RISK_NAMES
    assert sales.css("li.row::text").getall() == [
        "Northwind",
        "Contoso",
        "Fabrikam",
    ]
    assert risk.xpath('//li[has-class("ok")]/text()').getall() == RISK_NAMES

    risk_scope.close()
    with pytest.raises(ValueError, match="Unregistered function"):
        risk.xpath(DEPT_QUERY)

    # Only Parsel's built-in global extension remains registered.
    assert global_xpath_func_names() == ["has-class"]
