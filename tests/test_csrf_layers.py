"""Regression coverage for apps that mix blueprint-level CSRF exemptions
with form-level CSRF validation.

The test app models a legacy layout:

* the ``legacy`` blueprint is exempt from the global ``CSRFProtect`` hook,
  but its settings view still uses a ``FlaskForm`` with CSRF enabled;
* the ``reports`` blueprint and the app-level ``/login`` and ``/admin``
  entries are not exempt;
* ``/login`` must keep rendering its form.

Every request records which validator ran, whether the view and the real
business action started, and which ``CSRFError`` callback fired. A form
rejection and a global rejection both return HTTP 400, so the audit is what
lets the tests tell the two layers apart.
"""

import pytest
from flask import Blueprint
from flask import g
from flask import render_template_string
from flask import request
from wtforms import StringField
from wtforms import ValidationError

from flask_wtf import FlaskForm
from flask_wtf.csrf import _FlaskFormCSRF
from flask_wtf.csrf import CSRFError
from flask_wtf.csrf import CSRFProtect
from flask_wtf.csrf import generate_csrf

GLOBAL_VALIDATOR = "global:CSRFProtect.protect"
GLOBAL_EXEMPT_SKIP = "global:exempt-skip"
GLOBAL_ERROR_CALLBACK = "global:CSRFError"
FORM_VALIDATOR = "form:_FlaskFormCSRF.validate_csrf_token"
FORM_SHORT_CIRCUIT = "form:short-circuit"


class Audit:
    """Per-test record of CSRF checks, callbacks, and business actions."""

    def __init__(self):
        self.reset()

    def record_business(self, entry, **payload):
        self.business_calls += 1
        self.business_actions.append({"entry": entry, **payload})

    def reset(self):
        self.validator_calls = []
        self.view_calls = []
        self.business_calls = 0
        self.business_actions = []
        self.form_validations = 0
        self.form_rejections = 0
        self.form_short_circuits = 0
        self.form_errors = []
        self.global_checks = 0
        self.global_exempt_skips = 0
        self.global_rejections = 0
        self.error_callbacks = 0
        self.error_reasons = []

    def snapshot(self):
        return {
            "validator_calls": list(self.validator_calls),
            "view_calls": list(self.view_calls),
            "business_calls": self.business_calls,
            "business_actions": list(self.business_actions),
            "form_validations": self.form_validations,
            "form_rejections": self.form_rejections,
            "form_short_circuits": self.form_short_circuits,
            "form_errors": list(self.form_errors),
            "global_checks": self.global_checks,
            "global_exempt_skips": self.global_exempt_skips,
            "global_rejections": self.global_rejections,
            "error_callbacks": self.error_callbacks,
            "error_reasons": list(self.error_reasons),
        }


class RecordingCSRFProtect(CSRFProtect):
    def __init__(self, audit, app=None):
        self.audit = audit
        super().__init__(app)

    def protect(self, apply_exemptions=False):
        self.audit.global_checks += 1
        self.audit.validator_calls.append(GLOBAL_VALIDATOR)

        if apply_exemptions and request.endpoint and self._is_exempt():
            self.audit.global_exempt_skips += 1
            self.audit.validator_calls.append(GLOBAL_EXEMPT_SKIP)

        return super().protect(apply_exemptions=apply_exemptions)


@pytest.fixture
def audit():
    return Audit()


@pytest.fixture
def app(app, audit):
    csrf = RecordingCSRFProtect(audit)
    csrf.init_app(app)

    class RecordingFormCSRF(_FlaskFormCSRF):
        def validate_csrf_token(self, form, field):
            audit.form_validations += 1
            audit.validator_calls.append(FORM_VALIDATOR)

            if g.get("csrf_valid", False):
                audit.form_short_circuits += 1
                audit.validator_calls.append(FORM_SHORT_CIRCUIT)

            try:
                super().validate_csrf_token(form, field)
            except ValidationError as e:
                audit.form_rejections += 1
                audit.form_errors.append(str(e))
                raise

    class SettingsForm(FlaskForm):
        class Meta:
            csrf_class = RecordingFormCSRF

        value = StringField()

    class LoginForm(FlaskForm):
        class Meta:
            csrf_class = RecordingFormCSRF

        username = StringField()

    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        audit.global_rejections += 1
        audit.error_callbacks += 1
        audit.error_reasons.append(e.description)
        audit.validator_calls.append(GLOBAL_ERROR_CALLBACK)
        return f"global rejection: {e.description}", 400

    def settings_view(entry):
        audit.view_calls.append(entry)
        form = SettingsForm()

        if request.method == "GET":
            return render_template_string("{{ form.hidden_tag() }}", form=form)

        if form.validate_on_submit():
            audit.record_business(entry, value=form.value.data)
            return f"{entry}: saved"

        error = form.csrf_token.errors[0]
        return f"{entry}: form rejection: {error}", 400

    legacy = Blueprint("legacy", __name__, url_prefix="/legacy")
    csrf.exempt(legacy)

    @legacy.route("/settings", methods=["GET", "POST"])
    def legacy_settings():
        return settings_view("legacy")

    reports = Blueprint("reports", __name__, url_prefix="/reports")

    @reports.route("/settings", methods=["GET", "POST"])
    def reports_settings():
        return settings_view("reports")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        audit.view_calls.append("login")
        form = LoginForm()

        if request.method == "GET":
            return render_template_string(
                "<h1>Sign in</h1>{{ form.hidden_tag() }}{{ form.username() }}",
                form=form,
            )

        if form.validate_on_submit():
            audit.record_business("login", username=form.username.data)
            return "login: signed in"

        error = form.csrf_token.errors[0]
        return f"login: form rejection: {error}", 400

    @app.route("/admin/save", methods=["POST"])
    def admin_save():
        audit.view_calls.append("admin")
        audit.record_business("admin")
        return "admin: saved"

    @app.after_request
    def add_csrf_header(response):
        response.headers["X-CSRF-Token"] = generate_csrf()
        return response

    app.register_blueprint(legacy)
    app.register_blueprint(reports)
    return app


def rejection_layer(snapshot):
    """Return the layer that rejected the request, if any."""

    if snapshot["global_rejections"]:
        return "global"

    if snapshot["form_rejections"]:
        return "form"

    return None


def assert_form_layer_rejection(response, snapshot):
    """Assert the request was stopped by the form validator only."""

    assert response.status_code == 400
    assert response.get_data(as_text=True) == (
        "legacy: form rejection: The CSRF token is missing."
    )
    assert rejection_layer(snapshot) == "form"
    assert snapshot["view_calls"] == ["legacy"]
    assert snapshot["business_calls"] == 0
    assert snapshot["business_actions"] == []
    assert snapshot["form_validations"] == 1
    assert snapshot["form_rejections"] == 1
    assert snapshot["form_errors"] == ["The CSRF token is missing."]
    assert snapshot["form_short_circuits"] == 0
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 1
    assert snapshot["global_rejections"] == 0
    assert snapshot["error_callbacks"] == 0
    assert snapshot["error_reasons"] == []
    assert snapshot["validator_calls"] == [
        GLOBAL_VALIDATOR,
        GLOBAL_EXEMPT_SKIP,
        FORM_VALIDATOR,
    ]


def assert_global_layer_rejection(response, snapshot):
    """Assert the request was stopped before the view by CSRFProtect."""

    assert response.status_code == 400
    assert response.get_data(as_text=True) == (
        "global rejection: The CSRF token is missing."
    )
    assert rejection_layer(snapshot) == "global"
    assert snapshot["view_calls"] == []
    assert snapshot["business_calls"] == 0
    assert snapshot["business_actions"] == []
    assert snapshot["form_validations"] == 0
    assert snapshot["form_rejections"] == 0
    assert snapshot["form_short_circuits"] == 0
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 0
    assert snapshot["global_rejections"] == 1
    assert snapshot["error_callbacks"] == 1
    assert snapshot["error_reasons"] == ["The CSRF token is missing."]
    assert snapshot["validator_calls"] == [
        GLOBAL_VALIDATOR,
        GLOBAL_ERROR_CALLBACK,
    ]


def test_two_missing_token_submissions_share_400_but_different_layers(client, audit):
    response_form = client.post("/legacy/settings", data={"value": "new"})
    form_snapshot = audit.snapshot()
    audit.reset()

    response_global = client.post("/reports/settings", data={"value": "new"})
    global_snapshot = audit.snapshot()

    assert response_form.status_code == response_global.status_code == 400
    assert "The CSRF token is missing." in response_form.get_data(as_text=True)
    assert "The CSRF token is missing." in response_global.get_data(as_text=True)

    assert_form_layer_rejection(response_form, form_snapshot)
    assert_global_layer_rejection(response_global, global_snapshot)


def test_valid_token_control_reaches_business_exactly_once(client, audit):
    token = client.get("/legacy/settings").headers["X-CSRF-Token"]
    audit.reset()

    response = client.post(
        "/legacy/settings",
        data={"csrf_token": token, "value": "new"},
    )
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert response.get_data(as_text=True) == "legacy: saved"
    assert rejection_layer(snapshot) is None
    assert snapshot["view_calls"] == ["legacy"]
    assert snapshot["business_calls"] == 1
    assert snapshot["business_actions"] == [{"entry": "legacy", "value": "new"}]
    assert snapshot["form_validations"] == 1
    assert snapshot["form_rejections"] == 0
    assert snapshot["form_short_circuits"] == 0
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 1
    assert snapshot["global_rejections"] == 0
    assert snapshot["error_callbacks"] == 0
    assert snapshot["validator_calls"] == [
        GLOBAL_VALIDATOR,
        GLOBAL_EXEMPT_SKIP,
        FORM_VALIDATOR,
    ]


def test_valid_token_on_protected_blueprint_short_circuits_form(client, audit):
    token = client.get("/reports/settings").headers["X-CSRF-Token"]
    audit.reset()

    response = client.post(
        "/reports/settings",
        data={"csrf_token": token, "value": "new"},
    )
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert response.get_data(as_text=True) == "reports: saved"
    assert rejection_layer(snapshot) is None
    assert snapshot["view_calls"] == ["reports"]
    assert snapshot["business_calls"] == 1
    assert snapshot["form_validations"] == 1
    assert snapshot["form_short_circuits"] == 1
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 0
    assert snapshot["error_callbacks"] == 0
    assert snapshot["validator_calls"] == [
        GLOBAL_VALIDATOR,
        FORM_VALIDATOR,
        FORM_SHORT_CIRCUIT,
    ]


def test_login_get_and_valid_post_control(client, audit):
    page = client.get("/login")
    token = page.headers["X-CSRF-Token"]

    assert page.status_code == 200
    assert audit.business_calls == 0
    assert audit.form_rejections == 0
    assert audit.error_callbacks == 0

    audit.reset()
    response = client.post(
        "/login",
        data={"csrf_token": token, "username": "user"},
    )
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert response.get_data(as_text=True) == "login: signed in"
    assert rejection_layer(snapshot) is None
    assert snapshot["view_calls"] == ["login"]
    assert snapshot["business_calls"] == 1
    assert snapshot["business_actions"] == [{"entry": "login", "username": "user"}]
    assert snapshot["form_validations"] == 1
    assert snapshot["form_short_circuits"] == 1
    assert snapshot["global_exempt_skips"] == 0
    assert snapshot["error_callbacks"] == 0


def test_login_page_still_renders(client, audit):
    response = client.get("/login")
    text = response.get_data(as_text=True)

    assert response.status_code == 200
    assert "<h1>Sign in</h1>" in text
    assert 'name="csrf_token"' in text
    assert audit.view_calls == ["login"]
    assert audit.business_calls == 0
    assert audit.form_validations == 0
    assert audit.form_rejections == 0
    assert audit.global_rejections == 0
    assert audit.error_callbacks == 0


def test_exemption_does_not_leak_to_login(client, audit):
    response = client.post("/login", data={"username": "user"})
    snapshot = audit.snapshot()

    assert_global_layer_rejection(response, snapshot)
    assert snapshot["global_exempt_skips"] == 0


def test_exemption_is_scoped_to_declared_blueprint(client, audit):
    response = client.post("/admin/save")
    snapshot = audit.snapshot()

    assert_global_layer_rejection(response, snapshot)
    assert snapshot["global_exempt_skips"] == 0

    token = client.get("/login").headers["X-CSRF-Token"]
    audit.reset()
    response = client.post("/admin/save", headers={"X-CSRFToken": token})
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert response.get_data(as_text=True) == "admin: saved"
    assert rejection_layer(snapshot) is None
    assert snapshot["view_calls"] == ["admin"]
    assert snapshot["business_calls"] == 1
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 0
    assert snapshot["error_callbacks"] == 0


def test_regression_fails_when_form_layer_is_skipped(client, audit, monkeypatch):
    # Simulate an upgrade that leaves FlaskForm CSRF enabled but neuters
    # the underlying token check.
    monkeypatch.setattr("flask_wtf.csrf.validate_csrf", lambda *args, **kwargs: None)

    response = client.post("/legacy/settings", data={"value": "escaped"})
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert snapshot["view_calls"] == ["legacy"]
    assert snapshot["form_validations"] == 1
    assert snapshot["form_rejections"] == 0
    assert snapshot["business_calls"] == 1
    assert snapshot["business_actions"] == [{"entry": "legacy", "value": "escaped"}]
    assert snapshot["error_callbacks"] == 0

    with pytest.raises(AssertionError):
        assert_form_layer_rejection(response, snapshot)


def test_regression_fails_when_global_layer_is_skipped(client, audit, app):
    # Simulate an upgrade that disables the default global check while the
    # form layer keeps running.
    app.config["WTF_CSRF_CHECK_DEFAULT"] = False

    response = client.post("/reports/settings", data={"value": "new"})
    snapshot = audit.snapshot()

    assert response.status_code == 400
    assert snapshot["global_checks"] == 0
    assert snapshot["view_calls"] == ["reports"]
    assert snapshot["form_rejections"] == 1
    assert snapshot["business_calls"] == 0
    assert snapshot["error_callbacks"] == 0
    assert rejection_layer(snapshot) == "form"

    with pytest.raises(AssertionError):
        assert_global_layer_rejection(response, snapshot)


def test_regression_fails_when_exemption_scope_expands(client, audit, monkeypatch):
    # Simulate an upgrade that over-applies the legacy blueprint exemption
    # to every endpoint.
    monkeypatch.setattr(RecordingCSRFProtect, "_is_exempt", lambda self: True)

    response = client.post("/admin/save")
    snapshot = audit.snapshot()

    assert response.status_code == 200
    assert snapshot["global_checks"] == 1
    assert snapshot["global_exempt_skips"] == 1
    assert snapshot["view_calls"] == ["admin"]
    assert snapshot["business_calls"] == 1
    assert snapshot["error_callbacks"] == 0

    with pytest.raises(AssertionError):
        assert_global_layer_rejection(response, snapshot)
