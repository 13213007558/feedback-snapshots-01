"""
Shared construction helpers for the multi-deployment Swagger release acceptance
tests. The internal and partner deployments each get their own urlconf module
(:mod:`tests._deployment_internal` and :mod:`tests._deployment_partner`) so the
same relative route names can coexist without colliding, exactly like separate
WSGI deployments mounted under different ``SCRIPT_NAME`` prefixes.
"""
from django.urls import path
from rest_framework.authentication import BaseAuthentication
from rest_framework.decorators import api_view
from rest_framework.response import Response

from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from drf_spectacular.views import (
    SpectacularAPIView, SpectacularSwaggerOauthRedirectView,
    SpectacularSwaggerSplitView, SpectacularSwaggerView,
)

INTERNAL_PREFIX = ''
PARTNER_PREFIX = '/partner-gateway'

INTERNAL_OAUTH_REDIRECT = 'https://identity.internal.example.com/oauth2-redirect.html'
PARTNER_OAUTH_REDIRECT = 'https://partner.example.com/docs/oauth2-redirect.html'


class InternalSessionAuthentication(BaseAuthentication):
    def authenticate(self, request):
        return None


class PartnerApiKeyAuthentication(BaseAuthentication):
    def authenticate(self, request):
        return None


class InternalSessionAuthExtension(OpenApiAuthenticationExtension):
    target_class = InternalSessionAuthentication
    name = 'internalSessionAuth'

    def get_security_definition(self, auto_schema):
        return {'type': 'apiKey', 'in': 'cookie', 'name': 'sessionid'}


class PartnerApiKeyAuthExtension(OpenApiAuthenticationExtension):
    target_class = PartnerApiKeyAuthentication
    name = 'partnerApiKeyAuth'

    def get_security_definition(self, auto_schema):
        return {'type': 'apiKey', 'in': 'header', 'name': 'X-Partner-Key'}


@extend_schema(responses=OpenApiTypes.FLOAT)
@api_view(http_method_names=['GET'])
def internal_pi(request):
    return Response(3.1415)


@extend_schema(responses=OpenApiTypes.STR)
@api_view(http_method_names=['GET'])
def partner_pi(request):
    return Response('partner')


# the generated schema derives its security schemes from the API views' own
# authenticators, so give each deployment a distinct authenticator on purpose
internal_pi.cls.authentication_classes = [InternalSessionAuthentication]
partner_pi.cls.authentication_classes = [PartnerApiKeyAuthentication]


def build_internal_routes():
    return [
        path('schema/', SpectacularAPIView.as_view(
            urlconf=[path('internal/pi/', internal_pi)],
            authentication_classes=[InternalSessionAuthentication],
        ), name='schema'),
        path('schema/swagger-ui/', SpectacularSwaggerView.as_view(
            url='/schema/',
            authentication_classes=[InternalSessionAuthentication],
            custom_settings={
                'SWAGGER_UI_OAUTH2_CONFIG': {'oauth2RedirectUrl': INTERNAL_OAUTH_REDIRECT},
            },
        ), name='swagger-ui'),
        path('schema/swagger-split/', SpectacularSwaggerSplitView.as_view(
            url='/schema/',
            authentication_classes=[InternalSessionAuthentication],
            custom_settings={
                'SWAGGER_UI_OAUTH2_CONFIG': {'oauth2RedirectUrl': INTERNAL_OAUTH_REDIRECT},
            },
        ), name='swagger-split'),
        path('schema/swagger-ui/oauth2-redirect.html',
             SpectacularSwaggerOauthRedirectView.as_view(), name='swagger-oauth-redirect'),
    ]


def build_partner_routes():
    return [
        path('schema/', SpectacularAPIView.as_view(
            urlconf=[path('partner/pi/', partner_pi)],
            authentication_classes=[PartnerApiKeyAuthentication],
        ), name='schema'),
        path('schema/swagger-ui/', SpectacularSwaggerView.as_view(
            url='/schema/',
            authentication_classes=[PartnerApiKeyAuthentication],
            custom_settings={
                'SWAGGER_UI_OAUTH2_CONFIG': {'oauth2RedirectUrl': PARTNER_OAUTH_REDIRECT},
            },
        ), name='swagger-ui'),
        path('schema/swagger-split/', SpectacularSwaggerSplitView.as_view(
            url='/schema/',
            authentication_classes=[PartnerApiKeyAuthentication],
            custom_settings={
                'SWAGGER_UI_OAUTH2_CONFIG': {'oauth2RedirectUrl': PARTNER_OAUTH_REDIRECT},
            },
        ), name='swagger-split'),
        path('schema/swagger-ui/oauth2-redirect.html',
             SpectacularSwaggerOauthRedirectView.as_view(), name='swagger-oauth-redirect'),
    ]
