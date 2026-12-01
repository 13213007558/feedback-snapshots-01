"""Tests for the per-render template lookup scope hook.

A single ``Template.render(scope_lookup=...)`` pins the
:class:`~mako.lookup.TemplateCollection` used by every resolution in
that render -- runtime-variable includes (including nested includes),
the inheritance chain and ``<%namespace>`` files -- even when the entry
template itself has no lookup or belongs to another one.
"""

import pytest

from mako import exceptions
from mako.lookup import TemplateLookup
from mako.template import Template


PAGE_SOURCE = """\
<%inherit file="base.mako"/>
<%namespace file="widgets.mako" name="w"/>
PAGE ${w.badge()} include=${fragment}
<%include file="${fragment}"/>
"""

FRAG_SOURCE = "FRAG-${label}<%include file='inner.mako'/>"
INNER_SOURCE = "INNER-${label}"
BASE_SOURCE = "BASE-${label}[${self.body()}]"
WIDGET_SOURCE = '<%def name="badge()">WIDGET-${label}</%def>'


def _build_scope(label):
    lookup = TemplateLookup()
    lookup.put_string("base.mako", BASE_SOURCE.replace("${label}", label))
    lookup.put_string("widgets.mako", WIDGET_SOURCE.replace("${label}", label))
    lookup.put_string(
        "frag.mako", FRAG_SOURCE.replace("${label}", label)
    )
    lookup.put_string(
        "inner.mako", INNER_SOURCE.replace("${label}", label)
    )
    return lookup


def test_render_scope_drives_inherit_namespace_and_dynamic_include():
    scope_a = _build_scope("A")
    scope_b = _build_scope("B")

    # Entry template is a bare string template with NO lookup at all.
    entry = Template(PAGE_SOURCE)
    assert entry.lookup is None

    out_a = entry.render(fragment="frag.mako", scope_lookup=scope_a)
    assert "BASE-A" in out_a
    assert "WIDGET-A" in out_a
    assert "FRAG-A" in out_a
    assert "INNER-A" in out_a  # nested include follows the same scope
    assert "B-" not in out_a

    out_b = entry.render(fragment="frag.mako", scope_lookup=scope_b)
    assert "BASE-B" in out_b
    assert "WIDGET-B" in out_b
    assert "FRAG-B" in out_b
    assert "INNER-B" in out_b
    assert "A-" not in out_b


def test_render_scope_overrides_entry_template_lookup():
    scope_a = _build_scope("A")
    scope_b = _build_scope("B")

    # Entry belongs to scope B ...
    entry_b = Template(PAGE_SOURCE, lookup=scope_b)

    # ... but an explicit per-render scope A wins for every level.
    out = entry_b.render(fragment="frag.mako", scope_lookup=scope_a)
    assert "BASE-A" in out and "WIDGET-A" in out
    assert "FRAG-A" in out and "INNER-A" in out
    assert "B-" not in out

    # Without an explicit scope the template's own lookup is used,
    # preserving the historical behavior.
    out_default = entry_b.render(fragment="frag.mako")
    assert "BASE-B" in out_default and "FRAG-B" in out_default
    assert "A-" not in out_default


def test_render_without_any_lookup_still_raises():
    entry = Template(PAGE_SOURCE)
    with pytest.raises(exceptions.TemplateLookupException):
        entry.render(fragment="frag.mako")


def test_scope_is_copied_into_include_context():
    """The scope must survive Context copies made by includes and
    inheritance (``_copy`` / ``_clean_inheritance_tokens``)."""
    scope = _build_scope("S")
    entry = Template(PAGE_SOURCE)
    out = entry.render(fragment="frag.mako", scope_lookup=scope)
    # The nested include chain (frag -> inner) only works if the scope
    # propagates through the cleaned/copied contexts.
    assert "INNER-S" in out
