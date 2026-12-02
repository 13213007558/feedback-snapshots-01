import re

import pytest
from django.forms import formset_factory

from crispy_forms.diagnostics import DiagnosticScope
from crispy_forms.helper import FormHelper
from crispy_forms.layout import Fieldset, Layout
from crispy_forms.utils import render_crispy_form

from .forms import DiagnosticsForm

REQUIRED_MESSAGE = "This field is required."
INVALID_EMAIL_MESSAGE = "Enter a valid email address."


def bound_form():
    return DiagnosticsForm(data={"full_name": "", "email": "not-an-email"})


def bound_formset():
    """
    A bound formset with two ordinary validation errors: sub-form 0 misses
    a required field, sub-form 2 has an invalid email. Sub-form 1 is valid.
    """
    formset_class = formset_factory(DiagnosticsForm, extra=3)
    return formset_class(
        data={
            "form-TOTAL_FORMS": "3",
            "form-INITIAL_FORMS": "0",
            "form-MIN_NUM_FORMS": "0",
            "form-MAX_NUM_FORMS": "1000",
            "form-0-full_name": "",
            "form-0-email": "alice@example.com",
            "form-1-full_name": "Bob",
            "form-1-email": "bob@example.com",
            "form-2-full_name": "Carol",
            "form-2-email": "not-an-email",
        }
    )


def formset_helper():
    helper = FormHelper()
    helper.layout = Layout(Fieldset("Item {{ forloop.counter }}", "full_name", "email"))
    return helper


def fieldset_blocks(html):
    """Maps each fieldset's legend text to the fieldset's HTML."""
    blocks = {}
    for match in re.finditer(r"<fieldset.*?</fieldset>", html, flags=re.DOTALL):
        block = match.group(0)
        legend = re.search(r"<legend[^>]*>(.*?)</legend>", block, flags=re.DOTALL)
        if legend:
            blocks[legend.group(1).strip()] = block
    return blocks


def has_error_token(html, token):
    """True if `token` appears as the text content of an HTML element."""
    return re.search(r">\s*%s\s*<" % re.escape(token), html) is not None


def test_full_scope_renders_verbatim_errors():
    form = bound_form()
    html = render_crispy_form(form, diagnostic_scope=DiagnosticScope.FULL)
    assert REQUIRED_MESSAGE in html
    assert INVALID_EMAIL_MESSAGE in html


def test_public_scope_hides_messages_and_shows_categories():
    form = bound_form()
    html = render_crispy_form(form, diagnostic_scope=DiagnosticScope.PUBLIC)
    assert REQUIRED_MESSAGE not in html
    assert INVALID_EMAIL_MESSAGE not in html
    assert has_error_token(html, "required")
    assert has_error_token(html, "invalid")


def test_public_scope_formset_errors_belong_to_correct_subform():
    formset = bound_formset()
    html = render_crispy_form(formset, formset_helper(), diagnostic_scope=DiagnosticScope.PUBLIC)

    assert REQUIRED_MESSAGE not in html
    assert INVALID_EMAIL_MESSAGE not in html

    blocks = fieldset_blocks(html)
    assert has_error_token(blocks["Item 1"], "required")
    assert not has_error_token(blocks["Item 1"], "invalid")
    assert not has_error_token(blocks["Item 2"], "required")
    assert not has_error_token(blocks["Item 2"], "invalid")
    assert has_error_token(blocks["Item 3"], "invalid")
    assert not has_error_token(blocks["Item 3"], "required")


def test_public_scope_does_not_rewrite_bound_object():
    formset = bound_formset()
    render_crispy_form(formset, formset_helper(), diagnostic_scope=DiagnosticScope.PUBLIC)

    # The original errors are read back from the same bound object, unchanged.
    assert formset.forms[0].errors["full_name"] == [REQUIRED_MESSAGE]
    assert formset.forms[1].errors == {}
    assert formset.forms[2].errors["email"] == [INVALID_EMAIL_MESSAGE]

    # The same bound object still renders full errors for the admin scope.
    html = render_crispy_form(formset, formset_helper(), diagnostic_scope=DiagnosticScope.FULL)
    assert REQUIRED_MESSAGE in html
    assert INVALID_EMAIL_MESSAGE in html


def test_form_public_scope_does_not_rewrite_bound_object():
    form = bound_form()
    render_crispy_form(form, diagnostic_scope=DiagnosticScope.PUBLIC)
    assert form.errors["full_name"] == [REQUIRED_MESSAGE]
    assert form.errors["email"] == [INVALID_EMAIL_MESSAGE]


def test_unknown_diagnostic_scope_raises():
    with pytest.raises(ValueError, match="diagnostic_scope"):
        render_crispy_form(bound_form(), diagnostic_scope="everything")
