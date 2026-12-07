"""Two departments, one long-running report process, one shared XPath name.

This local example simulates a long-running reporting process in which the
sales department and the risk department both need an XPath predicate named
``dept_accept``. Their approval rules differ and their registration windows
are independent.

Each department owns a normal small HTML document and a
:class:`~parsel.Selector`. A :class:`~parsel.xpathfuncs.XPathFuncScope`
attached to that selector registers the same function name under a different
implementation. The scope is propagated to every selector derived through
:meth:`~parsel.Selector.xpath` and :meth:`~parsel.Selector.css`, and it is
passed to lxml as per-evaluator ``extensions``: the functions are never
written to the process-global XPath function namespace.

The script interleaves calls from both departments, closes the sales scope
first, and checks that the risk department's calls and the built-in CSS class
matching keep working. It also prints the process-global function namespace
before and after to show that no global registration is needed.

Run from the repository root with the project virtual environment::

    .venv/bin/python examples/scoped_xpath_funcs.py
"""

from __future__ import annotations

from typing import Any

from lxml import etree

from parsel import Selector
from parsel.csstranslator import css2xpath

FUNC_NAME = "dept_accept"
# Identical XPath text for both departments; only the scoped implementation
# of ``dept_accept`` differs.
APPROVED_NAMES_QUERY = "//li[dept_accept()]/span[@class='customer']/text()"

SALES_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>销售部周报</title>
</head>
<body>
  <h1>销售部 · 客户审批</h1>
  <ul id="sales-list" class="report-list">
    <li class="row" data-amount="1200"><span class="customer">Northwind</span></li>
    <li class="row" data-amount="80"><span class="customer">Contoso</span></li>
    <li class="row" data-amount="5000"><span class="customer">Fabrikam</span></li>
  </ul>
  <p class="footnote">金额单位：元，审批阈值 1000</p>
</body>
</html>
"""

RISK_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>风控部周报</title>
</head>
<body>
  <h1>风控部 · 准入审批</h1>
  <ul id="risk-list" class="report-list">
    <li class="row ok" data-score="92"><span class="customer">Alpha</span></li>
    <li class="row warn" data-score="40"><span class="customer">Beta</span></li>
    <li class="row ok" data-score="78"><span class="customer">Gamma</span></li>
  </ul>
  <p class="footnote">信用评分 0-100，准入阈值 70</p>
</body>
</html>
"""


def sales_rule(context: Any) -> bool:
    """Sales approval: deal amount is at least 1000."""
    amount = float(context.context_node.get("data-amount", "0"))
    return amount >= 1000


def sales_rule_strict(context: Any) -> bool:
    """Sales new window: stricter threshold of 4000."""
    amount = float(context.context_node.get("data-amount", "0"))
    return amount >= 4000


def risk_rule(context: Any) -> bool:
    """Risk approval: credit score is at least 70."""
    score = int(context.context_node.get("data-score", "0"))
    return score >= 70


def global_xpath_funcs() -> list[str]:
    """Return the names currently in lxml's process-global default namespace."""
    namespace = etree.FunctionNamespace(None)
    return sorted(
        name.decode("utf-8") if isinstance(name, bytes) else str(name)
        for name, _func in namespace.items()
    )


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def expect_unregistered(selector: Selector, query: str) -> str:
    """Run ``query`` and return the concise error when the function is absent."""
    try:
        selector.xpath(query)
    except ValueError as exc:
        return str(exc).split(" in ")[0]
    raise AssertionError(f"expected {query!r} to fail with an unregistered function")


def main() -> int:
    print("Parsel 作用域 XPath 扩展示例：两个部门、同名函数、独立登记窗口")
    print(f"进程全局 XPath 函数命名空间（import parsel 后）: {global_xpath_funcs()}")
    assert global_xpath_funcs() == ["has-class"]

    sales = Selector(text=SALES_HTML)
    risk = Selector(text=RISK_HTML)
    print(f"销售文档标题: {sales.css('h1::text').get()}")
    print(f"风控文档标题: {risk.css('h1::text').get()}")

    section("1. 登记前：同名函数对任何选择器都还不可用")
    for department, selector in (("销售", sales), ("风控", risk)):
        message = expect_unregistered(selector, APPROVED_NAMES_QUERY)
        print(f"[{department}] 未登记即调用，按预期失败: {message}")

    section("2. 销售部开启自己的扩展范围，登记 dept_accept（金额 >= 1000）")
    sales_scope = sales.xpathfunc_scope()
    sales_registration = sales_scope.register(FUNC_NAME, sales_rule)
    print(f"销售范围: {sales_scope}")
    print(f"登记句柄: {sales_registration}")

    section("3. 风控部开启另一个独立范围，登记同名 dept_accept（评分 >= 70）")
    risk_scope = risk.xpathfunc_scope()
    risk_scope.register(FUNC_NAME, risk_rule)
    print(f"风控范围: {risk_scope}")
    print(f"两个范围同时活动时，进程全局命名空间仍只有内置函数: {global_xpath_funcs()}")
    assert FUNC_NAME not in global_xpath_funcs()

    section("4. 两份文档交错调用：相同 XPath 文本，各自命中各自的规则")
    sales_first = sales.xpath(APPROVED_NAMES_QUERY).getall()
    risk_first = risk.xpath(APPROVED_NAMES_QUERY).getall()
    print(f"[销售] dept_accept 命中: {sales_first}")
    print(f"[风控] dept_accept 命中: {risk_first}")
    assert sales_first == ["Northwind", "Fabrikam"]
    assert risk_first == ["Alpha", "Gamma"]

    print("[交错] 风控再次调用:", risk.xpath(APPROVED_NAMES_QUERY).getall())
    print("[交错] 销售再次调用:", sales.xpath(APPROVED_NAMES_QUERY).getall())
    assert risk.xpath(APPROVED_NAMES_QUERY).getall() == ["Alpha", "Gamma"]
    assert sales.xpath(APPROVED_NAMES_QUERY).getall() == ["Northwind", "Fabrikam"]

    section("5. 派生选择结果同样受自己的范围约束")
    sales_rows = sales.xpath("//li[contains(@class, 'row')]")
    sales_from_derived = sales_rows.xpath(
        "self::node()[dept_accept()]/span[@class='customer']/text()"
    ).getall()
    print(f"[销售] 从派生的 <li> 列表再次调用同名函数: {sales_from_derived}")
    assert sales_from_derived == ["Northwind", "Fabrikam"]
    risk_css_rows = risk.css("li.row")
    risk_from_css_derived = risk_css_rows.xpath(
        "self::node()[dept_accept()]/span[@class='customer']/text()"
    ).getall()
    print(f"[风控] 经 CSS 派生出的 <li> 列表再调用: {risk_from_css_derived}")
    assert risk_from_css_derived == ["Alpha", "Gamma"]

    section("6. 内置 CSS 类名匹配与内置 has-class 不受部门登记影响")
    print(f"CSS 翻译 li.ok .customer -> {css2xpath('li.ok .customer')}")
    print(
        f"[CSS] 风控 css('li.ok .customer::text'): {risk.css('li.ok .customer::text').getall()}"
    )
    print(
        f"[CSS] 销售 css('li.row .customer::text'): {sales.css('li.row .customer::text').getall()}"
    )
    assert risk.css("li.ok .customer::text").getall() == ["Alpha", "Gamma"]
    assert sales.css("li.row .customer::text").getall() == [
        "Northwind",
        "Contoso",
        "Fabrikam",
    ]
    print(
        "[内置] 作用域内直接调用全局内置 has-class('ok'):",
        risk.xpath('//li[has-class("ok")]/span[@class="customer"]/text()').getall(),
    )
    assert risk.xpath(
        '//li[has-class("ok")]/span[@class="customer"]/text()'
    ).getall() == ["Alpha", "Gamma"]

    section("7. 销售部登记窗口结束：显式退出销售范围")
    sales_scope.close()
    print("已调用 sales_scope.close()，销售范围当前函数:", list(sales_scope))
    print(
        "[销售] 退出后调用按预期失败:", expect_unregistered(sales, APPROVED_NAMES_QUERY)
    )
    try:
        sales_rows.xpath("self::node()[dept_accept()]")
    except ValueError as exc:
        print(f"[销售] 派生选择结果上的调用同样失效: {str(exc).split(' in ')[0]}")
    else:
        raise AssertionError("销售派生结果在范围退出后不应再可用同名函数")

    section("8. 销售退出后，风控调用与双方内置 CSS 类名匹配继续可用")
    print(f"[风控] dept_accept 仍命中: {risk.xpath(APPROVED_NAMES_QUERY).getall()}")
    assert risk.xpath(APPROVED_NAMES_QUERY).getall() == ["Alpha", "Gamma"]
    print(f"[CSS] 风控 li.ok: {risk.css('li.ok .customer::text').getall()}")
    print(
        f"[CSS] 销售 li.row（CSS 不依赖部门扩展）: {sales.css('li.row .customer::text').getall()}"
    )
    assert risk.css("li.ok .customer::text").getall() == ["Alpha", "Gamma"]
    assert sales.css("li.row .customer::text").getall() == [
        "Northwind",
        "Contoso",
        "Fabrikam",
    ]
    print(
        "[内置] 销售文档 has-class('row'):",
        sales.xpath('//li[has-class("row")]/span[@class="customer"]/text()').getall(),
    )
    assert sales.xpath(
        '//li[has-class("row")]/span[@class="customer"]/text()'
    ).getall() == ["Northwind", "Contoso", "Fabrikam"]

    section("9. 长期进程复用：销售部开第二个窗口，换更严规则；单句柄也可单独退出")
    with sales.xpath_extensions({FUNC_NAME: sales_rule_strict}) as new_scope:
        strict_hits = sales.xpath(APPROVED_NAMES_QUERY).getall()
        print(
            f"[销售·新窗口] 阈值 4000 命中: {strict_hits}；范围函数: {sorted(new_scope)}"
        )
        assert strict_hits == ["Fabrikam"]
    try:
        sales.xpath(APPROVED_NAMES_QUERY)
    except ValueError:
        print("[销售] xpath_extensions 块结束后，本块登记已退出，调用按预期失败")
    else:
        raise AssertionError("xpath_extensions 块退出后函数不应残留")

    extra_handle = risk_scope.register("risk_only", lambda context: True)
    print(f"[风控] 额外登记句柄: {extra_handle}")
    extra_handle.unregister()
    assert "risk_only" not in risk_scope
    risk_after_handle = risk.xpath(APPROVED_NAMES_QUERY).getall()
    print(
        "[风控] 单条登记通过句柄 unregister() 退出，部门主函数不受影响:",
        risk_after_handle,
    )
    assert risk_after_handle == ["Alpha", "Gamma"]

    section("10. 风控部窗口结束；核对进程全局登记")
    risk_scope.close()
    print(
        "[风控] 退出后调用按预期失败:", expect_unregistered(risk, APPROVED_NAMES_QUERY)
    )

    print(f"\n最终进程全局 XPath 函数命名空间: {global_xpath_funcs()}")
    assert global_xpath_funcs() == ["has-class"]
    assert FUNC_NAME not in global_xpath_funcs()
    print(
        "结论：两个部门的同名 dept_accept 全部通过 Selector 作用域的 lxml "
        "extensions 生效，\n"
        "      全程没有调用 set_xpathfunc、没有写入进程全局登记；"
        "内置 has-class 与 CSS 类名匹配由 Parsel\n"
        "      导入时的全局内置登记和 CSS->XPath 内置翻译提供，"
        "在部门范围登记/退出过程中始终可用。"
    )
    print("\n示例运行完成，所有断言通过。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
