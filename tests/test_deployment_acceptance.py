"""
End-to-end release acceptance for Swagger UI deployments with different entry
points. The same DRF service serves an internal Swagger UI and a partner UI
mounted under a different deployment prefix (``SCRIPT_NAME``). Both the regular
page (init script embedded in the HTML response) and the split page (init
script fetched separately) must always point at the schema, auth configuration
and oauth2 redirect that belong to the entry point actually requested.

The assertions drive the real request chain through Django's test client and
parse the returned HTML instead of comparing isolated HTML strings. The script
address discovered in the HTML is then requested itself and its initialization
configuration plus the schema it references are fetched and verified.

The two deployments live in separate urlconf modules that intentionally reuse
the same route names and relative paths; only their deployment prefix and the
wired configuration differ.
"""
import json
import re
from html.parser import HTMLParser
from unittest import mock

import pytest
import yaml
from django.test import override_settings
from django.urls import set_script_prefix
from rest_framework.test import APIClient

from tests._deployment_routes import (
    INTERNAL_OAUTH_REDIRECT, INTERNAL_PREFIX, PARTNER_OAUTH_REDIRECT, PARTNER_PREFIX,
)

INTERNAL_URLCONF = 'tests._deployment_internal'
PARTNER_URLCONF = 'tests._deployment_partner'

SCHEMA_ROUTE = '/schema/'
SWAGGER_ROUTE = '/schema/swagger-ui/'
SPLIT_ROUTE = '/schema/swagger-split/'
OAUTH_REDIRECT_ROUTE = '/schema/swagger-ui/oauth2-redirect.html'


class _ScriptTagParser(HTMLParser):
    """Collect external script src values and inline script bodies."""

    def __init__(self):
        super().__init__()
        self.script_srcs = []
        self.inline_scripts = []
        self._in_inline = False
        self._body = []

    def handle_starttag(self, tag, attrs):
        if tag != 'script':
            return
        if dict(attrs).get('src'):
            self.script_srcs.append(dict(attrs)['src'])
            self._in_inline = False
        else:
            self._in_inline = True
            self._body = []

    def handle_data(self, data):
        if self._in_inline:
            self._body.append(data)

    def handle_endtag(self, tag):
        if tag == 'script' and self._in_inline:
            self.inline_scripts.append(''.join(self._body))
            self._in_inline = False


def _parse_html(html):
    parser = _ScriptTagParser()
    parser.feed(html)
    return parser


def _extract_literal(script, declaration):
    """Extract the JSON literal assigned to ``const <declaration> = ...;``."""
    match = re.search(
        r'const ' + re.escape(declaration) + r' = (\{.*?\}|\[.*?\]);',
        script,
        flags=re.DOTALL,
    )
    assert match, f'declaration {declaration!r} not found in init script'
    return json.loads(match.group(1))


def _extract_schema_url(script):
    match = re.search(r'url: "(.*?)",', script, flags=re.DOTALL)
    assert match, 'SwaggerUIBundle url not found in init script'
    # the template renders the URL through escapejs, so decode the JS string
    # escapes (e.g. -, =, &) back into plain characters
    return json.loads(f'"{match.group(1)}"')


def _extract_oauth2_redirect(script):
    match = re.search(r'ui\.initOAuth\((\{.*?\})\);', script, flags=re.DOTALL)
    assert match, 'ui.initOAuth call not found in init script'
    return json.loads(match.group(1))['oauth2RedirectUrl']


class DeploymentClient:
    """
    Emulate a real WSGI deployment mounted under ``script_name`` with its own
    route table. The production WSGI handler sets the script prefix and resolves
    against the deployment's urlconf before handling a request; the Django test
    client does neither itself, so both are driven together to reproduce the
    actual request chain without starting a browser or server.

    ``url`` is the deployment-absolute URL (including the prefix) as the
    browser would request it. The WSGI server splits that into ``SCRIPT_NAME``
    and ``PATH_INFO``; the test client is fed the two pieces separately.
    """

    def __init__(self, script_name, urlconf):
        self.script_name = script_name
        self.urlconf = urlconf
        self.client = APIClient()

    def get(self, url, **extra):
        if self.script_name:
            assert url.startswith(self.script_name + '/'), (
                f'url {url!r} does not belong to deployment {self.script_name!r}'
            )
            path_info = url[len(self.script_name):]
        else:
            path_info = url
        with override_settings(ROOT_URLCONF=self.urlconf):
            set_script_prefix((self.script_name or '') + '/')
            try:
                return self.client.get(path_info, SCRIPT_NAME=self.script_name, **extra)
            finally:
                set_script_prefix('/')

    def get_absolute(self, url, **extra):
        return self.get(url, **extra)


def _assert_entry_point(
    deployment, ui_route, split, expected_auth_name, expected_redirect
):
    """Walk the full browser request chain for one deployed entry point."""
    ui_path = deployment.script_name + ui_route
    expected_schema_path = deployment.script_name + SCHEMA_ROUTE

    # 1. the document the partner/employee actually opens
    document = deployment.get(ui_path)
    assert document.status_code == 200
    assert document['Content-Type'].startswith('text/html')

    parser = _parse_html(document.content.decode())
    if split:
        # the HTML must not embed the initialization itself, but point at the
        # separate script that is responsible for it
        assert not parser.inline_scripts
        assert len(parser.script_srcs) == 3
        script_url = parser.script_srcs[-1]
        assert script_url.startswith(ui_path)
        assert 'script=' in script_url

        # 2. request the real initialization script address from the HTML
        script_response = deployment.get_absolute(script_url)
        assert script_response.status_code == 200
        assert script_response['Content-Type'] == 'application/javascript'
        init_script = script_response.content.decode()
    else:
        # regular page generates the initialization inline within the response
        assert len(parser.script_srcs) == 2
        assert len(parser.inline_scripts) == 1
        init_script = parser.inline_scripts[0]

    # 3. the init config must request this entry point's own schema
    schema_url = _extract_schema_url(init_script)
    assert schema_url.startswith(expected_schema_path)

    schema_response = deployment.get_absolute(schema_url)
    assert schema_response.status_code == 200
    schema = yaml.load(schema_response.content, Loader=yaml.SafeLoader)

    # 4. the actually delivered schema only advertises this deployment's auth
    security_schemes = schema['components']['securitySchemes']
    assert list(security_schemes) == [expected_auth_name]

    auth_names = _extract_literal(init_script, 'schemaAuthNames')
    assert auth_names == [expected_auth_name]

    # 5. the oauth2 redirect destination baked into the entry point config
    assert _extract_oauth2_redirect(init_script) == expected_redirect

    return schema, schema_url


@mock.patch('drf_spectacular.settings.spectacular_settings.SERVE_PUBLIC', False)
@pytest.mark.urls(INTERNAL_URLCONF)
def test_regular_and_split_entry_points_track_their_deployment(no_warnings):
    internal = DeploymentClient(INTERNAL_PREFIX, INTERNAL_URLCONF)
    partner = DeploymentClient(PARTNER_PREFIX, PARTNER_URLCONF)

    # internal deployment is exercised first so any internal generation result
    # is cached before the partner deployment is touched.
    internal_schema, internal_schema_url = _assert_entry_point(
        internal,
        ui_route=SWAGGER_ROUTE,
        split=False,
        expected_auth_name='internalSessionAuth',
        expected_redirect=INTERNAL_OAUTH_REDIRECT,
    )
    _assert_entry_point(
        internal,
        ui_route=SPLIT_ROUTE,
        split=True,
        expected_auth_name='internalSessionAuth',
        expected_redirect=INTERNAL_OAUTH_REDIRECT,
    )

    # same relative routes, but reached through a different deployment prefix
    partner_schema, partner_schema_url = _assert_entry_point(
        partner,
        ui_route=SWAGGER_ROUTE,
        split=False,
        expected_auth_name='partnerApiKeyAuth',
        expected_redirect=PARTNER_OAUTH_REDIRECT,
    )
    _assert_entry_point(
        partner,
        ui_route=SPLIT_ROUTE,
        split=True,
        expected_auth_name='partnerApiKeyAuth',
        expected_redirect=PARTNER_OAUTH_REDIRECT,
    )

    # the schema documents themselves describe different APIs
    assert set(internal_schema['paths']) == {'/internal/pi/'}
    assert set(partner_schema['paths']) == {'/partner/pi/'}

    # an identical HTML body would not be sufficient: the requested URLs must
    # stay inside the deployment and never reach into the other entry point.
    assert internal_schema_url == INTERNAL_PREFIX + SCHEMA_ROUTE
    assert partner_schema_url == PARTNER_PREFIX + SCHEMA_ROUTE
    assert internal_schema_url != partner_schema_url


@mock.patch('drf_spectacular.settings.spectacular_settings.SERVE_PUBLIC', False)
@pytest.mark.urls(INTERNAL_URLCONF)
def test_internal_caching_does_not_override_partner_configuration(no_warnings):
    internal = DeploymentClient(INTERNAL_PREFIX, INTERNAL_URLCONF)
    partner = DeploymentClient(PARTNER_PREFIX, PARTNER_URLCONF)

    # warm every internal code path (incl. lru_cached mock requests) first
    internal.get(SWAGGER_ROUTE)
    internal.get(SPLIT_ROUTE)
    internal.get(SPLIT_ROUTE + '?script=')
    internal_schema = yaml.load(
        internal.get(SCHEMA_ROUTE).content, Loader=yaml.SafeLoader
    )
    assert list(internal_schema['components']['securitySchemes']) == ['internalSessionAuth']

    # the partner deployment must still render its own configuration even
    # though identical relative routes were generated for the internal one.
    partner_html = partner.get(PARTNER_PREFIX + SPLIT_ROUTE)
    parser = _parse_html(partner_html.content.decode())
    script_url = parser.script_srcs[-1]
    assert script_url.startswith(PARTNER_PREFIX + SPLIT_ROUTE)

    partner_script = partner.get_absolute(script_url).content.decode()
    assert _extract_schema_url(partner_script) == PARTNER_PREFIX + SCHEMA_ROUTE
    assert _extract_literal(partner_script, 'schemaAuthNames') == ['partnerApiKeyAuth']
    assert _extract_oauth2_redirect(partner_script) == PARTNER_OAUTH_REDIRECT

    partner_schema = yaml.load(
        partner.get(PARTNER_PREFIX + SCHEMA_ROUTE).content, Loader=yaml.SafeLoader
    )
    assert list(partner_schema['components']['securitySchemes']) == ['partnerApiKeyAuth']
    assert set(partner_schema['paths']) == {'/partner/pi/'}


def test_oauth_redirect_endpoint_tracks_its_deployment(no_warnings):
    query = 'code=partner-code&state=partner-state'
    for prefix, urlconf in (
        (INTERNAL_PREFIX, INTERNAL_URLCONF),
        (PARTNER_PREFIX, PARTNER_URLCONF),
    ):
        deployment = DeploymentClient(prefix, urlconf)
        response = deployment.get(prefix + OAUTH_REDIRECT_ROUTE + '?' + query)

        assert response.status_code == 302
        location = response.headers['Location']
        assert location.startswith(
            '/static/drf_spectacular_sidecar/swagger-ui-dist/oauth2-redirect.html'
        )
        assert location.endswith('?' + query)
