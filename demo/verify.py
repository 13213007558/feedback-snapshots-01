"""
Renders the shared ServerManagedForm on two pages, each passing an explicit
field permit (helper.fields), and checks the final HTML and the bound data.

Run from the repository root:

    .venv/bin/python demo/verify.py
"""

import os
import sys

import django

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "demo.settings")
django.setup()

from django.template.loader import get_template  # noqa: E402

from crispy_forms.layout import Layout  # noqa: E402
from tests.forms import ServerManagedForm  # noqa: E402

PERMIT = ["name", "email", "token"]  # `tenant` stays server-only

failures = []


def check(label, condition):
    print("%s %s" % ("PASS" if condition else "FAIL", label))
    if not condition:
        failures.append(label)


# Page A: the hidden `token` field reaches the renderer through the layout.
form_a = ServerManagedForm()
form_a.helper.layout = Layout("name", "email", "token", "tenant")
form_a.helper.fields = PERMIT
html_a = get_template("field_permit/page_explicit.html").render({"form": form_a})

# Page B: the same hidden `token` field reaches the renderer through the
# helper's automatic rendering of hidden fields.
form_b = ServerManagedForm()
form_b.helper.layout = Layout("name", "email")
form_b.helper.render_hidden_fields = True
form_b.helper.fields = PERMIT
html_b = get_template("field_permit/page_auto.html").render({"form": form_b})

print("--- Page A (layout lists the hidden field) ---")
print(html_a)
print("--- Page B (helper auto-completes the hidden field) ---")
print(html_b)

for page, html in (("A", html_a), ("B", html_b)):
    check("page %s renders permitted visible field" % page, 'name="name"' in html)
    check("page %s renders permitted hidden field" % page, 'name="token"' in html)
    check("page %s hides non-permitted hidden field" % page, 'name="tenant"' not in html)

# The permit only restricts rendering: business code still gets the full form.
bound = ServerManagedForm(data={"name": "Ada", "email": "ada@example.com", "token": "tok-123", "tenant": "acme"})
bound.helper.layout = Layout("name", "email", "token")
bound.helper.fields = PERMIT
bound_html = get_template("field_permit/page_explicit.html").render({"form": bound})

check("bound form hides non-permitted hidden field", 'name="tenant"' not in bound_html)
check("bound form is valid", bound.is_valid())
if bound.is_valid():
    print("cleaned_data:", bound.cleaned_data)
    check("cleaned_data keeps permitted hidden value", bound.cleaned_data["token"] == "tok-123")
    check("cleaned_data keeps non-permitted hidden value", bound.cleaned_data["tenant"] == "acme")

if failures:
    sys.exit("%d check(s) failed" % len(failures))
print("All checks passed.")
