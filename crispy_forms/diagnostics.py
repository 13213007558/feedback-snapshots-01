"""
Diagnostic scopes for rendering bound forms and formsets.

Two audiences render the same invalid, bound object:

* ``DiagnosticScope.FULL`` - e.g. an administrator re-reviewing the
  submission. Validation errors are rendered verbatim.
* ``DiagnosticScope.PUBLIC`` - e.g. a public confirmation page. The bound
  object is wrapped in a read-only view whose error output is reduced to
  the error position (which form in the formset, which field) and the
  business error category. The original messages never reach the
  template.

The bound form/formset is never mutated, so the same instance can be
rendered in both scopes.
"""

from django.forms.formsets import BaseFormSet
from django.forms.utils import ErrorDict, ErrorList


class DiagnosticScope:
    FULL = "full"
    PUBLIC = "public"

    values = (FULL, PUBLIC)


#: Category used when a validation error carries no explicit code.
DEFAULT_ERROR_CATEGORY = "invalid"


def error_category(error):
    """
    Returns the business category of a validation error.

    The category is the error's ``code`` (e.g. ``"required"``,
    ``"invalid"``), which is safe to expose publicly, unlike the error
    message which may contain internal detail or user data.
    """
    code = getattr(error, "code", None)
    return code or DEFAULT_ERROR_CATEGORY


def redact_error_list(errors):
    """
    Returns an ``ErrorList`` where each message is replaced by its
    business category. Position information (which field/form the list
    belongs to) is preserved by the caller.
    """
    # Iterating an ErrorList yields plain message strings; `as_data()`
    # yields the underlying ValidationError objects carrying the codes.
    as_data = getattr(errors, "as_data", None)
    if as_data is not None:
        errors = as_data()
    return ErrorList([error_category(error) for error in errors])


def redact_error_dict(errors):
    """
    Returns an ``ErrorDict`` keyed by the original field names (the error
    position) with every message reduced to its business category.
    """
    return ErrorDict({name: redact_error_list(error_list) for name, error_list in errors.items()})


class PublicBoundFieldView:
    """
    Read-only view of a ``BoundField`` that redacts its errors.

    Every attribute except ``errors`` is delegated to the wrapped bound
    field, so template packs render labels, widgets and values as usual.
    """

    def __init__(self, bound_field):
        self._bound_field = bound_field

    @property
    def errors(self):
        return redact_error_list(self._bound_field.errors)

    def __getattr__(self, name):
        return getattr(self._bound_field, name)

    def __str__(self):
        return str(self._bound_field)


class PublicFormView:
    """
    Read-only view of a bound ``Form`` that redacts all error output.

    Field access and iteration yield :class:`PublicBoundFieldView`
    objects, so error messages cannot leak through bound fields either.
    """

    def __init__(self, form):
        self._form = form

    @property
    def errors(self):
        return redact_error_dict(self._form.errors)

    def non_field_errors(self):
        return redact_error_list(self._form.non_field_errors())

    def hidden_fields(self):
        return [PublicBoundFieldView(bound_field) for bound_field in self._form.hidden_fields()]

    def visible_fields(self):
        return [PublicBoundFieldView(bound_field) for bound_field in self._form.visible_fields()]

    def __getitem__(self, name):
        return PublicBoundFieldView(self._form[name])

    def __iter__(self):
        for bound_field in self._form:
            yield PublicBoundFieldView(bound_field)

    def __getattr__(self, name):
        return getattr(self._form, name)


class PublicFormSetView:
    """
    Read-only view of a bound ``BaseFormSet`` that redacts all error
    output. Iterating or indexing yields :class:`PublicFormView` objects,
    so each error stays attached to the position of its sub-form.
    """

    # Marker checked by the {% crispy %} node alongside isinstance(BaseFormSet).
    crispy_is_formset = True

    def __init__(self, formset):
        self._formset = formset
        self._forms = None

    @property
    def forms(self):
        # Cached so that attributes set during rendering (e.g. `form_html`
        # by the {% crispy %} node) stay visible to the template, which
        # accesses `formset.forms` again.
        if self._forms is None:
            self._forms = [PublicFormView(form) for form in self._formset.forms]
        return self._forms

    def non_form_errors(self):
        return redact_error_list(self._formset.non_form_errors())

    def __getitem__(self, index):
        return self.forms[index]

    def __iter__(self):
        return iter(self.forms)

    def __len__(self):
        return len(self._formset)

    def __getattr__(self, name):
        return getattr(self._formset, name)


def as_diagnostic_scope(form_or_formset, diagnostic_scope):
    """
    Returns the object to render for the given diagnostic scope.

    ``DiagnosticScope.FULL`` returns the bound object unchanged;
    ``DiagnosticScope.PUBLIC`` returns a redacting read-only view of it.
    """
    if diagnostic_scope == DiagnosticScope.FULL:
        return form_or_formset
    if diagnostic_scope == DiagnosticScope.PUBLIC:
        if isinstance(form_or_formset, BaseFormSet):
            return PublicFormSetView(form_or_formset)
        return PublicFormView(form_or_formset)
    raise ValueError(
        "diagnostic_scope must be one of %r, got %r." % (DiagnosticScope.values, diagnostic_scope)
    )
