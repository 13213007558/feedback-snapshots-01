from pathlib import Path

import pytest
from django import forms
from django.forms import formset_factory
from django.template import Context, Template, TemplateDoesNotExist, TemplateSyntaxError
from django.template.loaders.filesystem import Loader as FilesystemLoader
from django.test import override_settings

from crispy_forms.helper import FormHelper
from crispy_forms.layout import Field, Layout
from crispy_forms.utils import render_crispy_form

PACKS_ROOT = Path(__file__).resolve().parent / "template_packs"
SITE_TWO_ALPHA_ROOT = PACKS_ROOT / "site_two_alpha" / "templates"
PACK_DIRS = [str(PACKS_ROOT / pack / "templates") for pack in ("alpha", "beta", "gamma")]


class ApprovalForm(forms.Form):
    name = forms.CharField()


FormSet = formset_factory(ApprovalForm, extra=1)


class RecordingLoader(FilesystemLoader):
    """A real filesystem loader that records every path it is asked to load."""

    def __init__(self, engine):
        super().__init__(engine)
        self.load_attempts = []

    def get_template_sources(self, template_name):
        for origin in super().get_template_sources(template_name):
            self.load_attempts.append((template_name, origin.name))
            yield origin


def render_with_recorder(body, context):
    template = Template(body)
    loader = template.engine.template_loaders[0]
    loader.load_attempts = []
    html = template.render(Context(context))
    return html, list(loader.load_attempts)


def attempted(attempts):
    return [name for name, _ in attempts]


SITE_TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": PACK_DIRS,
        "APP_DIRS": False,
        "OPTIONS": {"loaders": ["tests.test_template_pack_approval.RecordingLoader"]},
    }
]


@pytest.mark.django_db
def test_default_formset_then_explicit_form_uses_only_rendered_packs():
    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha", "beta"),
        TEMPLATES=SITE_TEMPLATES,
    ):
        helper = FormHelper()
        helper.layout = Layout(Field("name"))

        # First render uses the site's default pack (alpha); the tag does not
        # name a pack explicitly.
        formset_html, formset_attempts = render_with_recorder(
            "{% load crispy_forms_tags %}{% crispy formset helper %}",
            {"formset": FormSet(), "helper": helper},
        )

        assert 'data-template-pack="alpha" data-template-kind="formset"' in formset_html
        assert "ALPHA-FORMSET" in formset_html
        assert "BETA-FORMSET" not in formset_html
        assert "alpha/whole_uni_formset.html" in attempted(formset_attempts)
        assert "alpha/field.html" in attempted(formset_attempts)
        assert not any(name.startswith("beta/") for name in attempted(formset_attempts))

        form_html, form_attempts = render_with_recorder(
            "{% load crispy_forms_tags %}{% crispy form helper 'beta' %}",
            {"form": ApprovalForm(), "helper": helper},
        )

        assert 'data-template-pack="beta" data-template-kind="form"' in form_html
        assert "BETA-FORM" in form_html
        assert "ALPHA-FORM" not in form_html
        # The field template is chosen by the same explicit entry point.
        assert 'data-template-pack="beta" data-template-kind="field"' in form_html
        assert "BETA-FIELD" in form_html
        assert "ALPHA-FIELD" not in form_html
        assert "beta/whole_uni_form.html" in attempted(form_attempts)
        assert "beta/field.html" in attempted(form_attempts)
        assert not any(name.startswith("alpha/") for name in attempted(form_attempts))

        # A tag-argument-only audit would claim beta rendered during the
        # formset call. The final HTML and real attempts are the source of truth.
        assert "BETA-FORMSET" not in formset_html
        assert "BETA-FIELD" not in formset_html


@pytest.mark.django_db
def test_explicit_pack_missing_child_uses_allowed_pack_fallback():
    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha", "gamma"),
        TEMPLATES=SITE_TEMPLATES,
    ):
        helper = FormHelper()
        helper.layout = Layout(Field("name"))

        # gamma owns field.html and whole_uni_formset.html but has no
        # whole_uni_form.html. Rendering a form through gamma must fall back
        # to alpha's shell.
        form_html, attempts = render_with_recorder(
            "{% load crispy_forms_tags %}{% crispy form helper 'gamma' %}",
            {"form": ApprovalForm(), "helper": helper},
        )

        assert 'data-template-pack="alpha" data-template-kind="form"' in form_html
        assert "ALPHA-FORM" in form_html
        assert "GAMMA-FORM" not in form_html
        # The real loader tried gamma first, then approved alpha supplied it.
        assert "gamma/whole_uni_form.html" in attempted(attempts)
        assert "alpha/whole_uni_form.html" in attempted(attempts)
        # The field template still comes from the explicitly selected pack.
        assert "GAMMA-FIELD" in form_html
        assert "gamma/field.html" in attempted(attempts)


@pytest.mark.django_db
def test_unapproved_pack_cannot_supply_fallback():
    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha",),
        TEMPLATES=SITE_TEMPLATES,
    ):
        helper = FormHelper()
        helper.layout = Layout(Field("name"))

        with pytest.raises(TemplateSyntaxError) as excinfo:
            render_with_recorder(
                "{% load crispy_forms_tags %}{% crispy form helper 'gamma' %}",
                {"form": ApprovalForm(), "helper": helper},
            )

        # gamma is not approved, so the tag entry point refuses it before any
        # template is loaded. "A gamma template exists" is not approval.
        assert "('alpha',)" in str(excinfo.value)


@pytest.mark.django_db
def test_first_site_cache_does_not_authorize_second_site():
    # Both sites declare and approve the same pack name, "alpha", with the
    # same relative template paths. Site one serves alpha content; site two
    # serves different content under the same paths.
    site_one = [str(PACKS_ROOT / "alpha" / "templates")]
    site_two = [str(SITE_TWO_ALPHA_ROOT)]

    def templates_for(dirs):
        return [
            {
                "BACKEND": "django.template.backends.django.DjangoTemplates",
                "DIRS": dirs,
                "APP_DIRS": False,
                "OPTIONS": {"loaders": ["django.template.loaders.filesystem.Loader"]},
            }
        ]

    # Both sites share the exact same helper object.
    helper = FormHelper()
    helper.layout = Layout(Field("name"))

    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha",),
        TEMPLATES=templates_for(site_one),
    ):
        first_html = render_crispy_form(form=ApprovalForm(), helper=helper, context={})

        assert "ALPHA-FORM" in first_html

        # The repeatedly rendered site-one path stays on its approved pack.
        again_html = render_crispy_form(form=ApprovalForm(), helper=helper, context={})
        assert "ALPHA-FORM" in again_html

    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha",),
        TEMPLATES=templates_for(site_two),
    ):
        # Site two also requests "alpha", but its real loader serves different
        # content at the same relative paths. Any alpha template object cached
        # during site one must not be served as if site two's loader had
        # provided it.
        second_html = render_crispy_form(form=ApprovalForm(), helper=helper, context={})

        # Site two's own alpha-path content is what must render; site one's
        # cached "ALPHA-FORM" / "ALPHA-FIELD" objects must not be reused.
        assert "SITE2-FORM" in second_html
        assert "SITE2-FIELD" in second_html
        assert "ALPHA-FORM" not in second_html
        assert "ALPHA-FIELD" not in second_html


@pytest.mark.django_db
def test_explicit_tag_pack_wins_over_shared_helper_pack():
    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha", "beta"),
        TEMPLATES=SITE_TEMPLATES,
    ):
        helper = FormHelper()
        helper.template_pack = "alpha"
        helper.layout = Layout(Field("name"))

        html, _ = render_with_recorder(
            "{% load crispy_forms_tags %}{% crispy form helper 'beta' %}",
            {"form": ApprovalForm(), "helper": helper},
        )

        assert "BETA-FORM" in html
        assert "ALPHA-FORM" not in html
        assert "BETA-FIELD" in html
        assert "ALPHA-FIELD" not in html


@pytest.mark.django_db
def test_two_formset_tags_with_different_entry_packs_do_not_share_field_output():
    with override_settings(
        CRISPY_TEMPLATE_PACK="alpha",
        CRISPY_ALLOWED_TEMPLATE_PACKS=("alpha", "beta"),
        TEMPLATES=SITE_TEMPLATES,
    ):
        helper = FormHelper()
        helper.layout = Layout(Field("name"))
        formset = FormSet()

        body = (
            "{% load crispy_forms_tags %}"
            "{% crispy formset helper 'alpha' %}"
            "{% crispy formset helper 'beta' %}"
        )
        html, attempts = render_with_recorder(body, {"formset": formset, "helper": helper})

        assert "ALPHA-FORMSET" in html
        assert "BETA-FORMSET" in html
        assert "ALPHA-FIELD" in html
        assert "BETA-FIELD" in html
        # Both renders went through their own approved pack's field template.
        assert "alpha/field.html" in attempted(attempts)
        assert "beta/field.html" in attempted(attempts)
