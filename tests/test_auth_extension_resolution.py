import pytest
from django.urls import path
from rest_framework import permissions
from rest_framework.authentication import BaseAuthentication
from rest_framework.views import APIView

from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.generators import SchemaGenerator
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from drf_spectacular.validation import validate_schema


@pytest.fixture(autouse=True)
def restore_auth_extension_registry():
    """ extension classes stay registered globally; undo per-test registrations """
    registry = OpenApiAuthenticationExtension._registry
    before = list(registry)
    yield
    registry[:] = before


def generate_with_registry(route, view_cls):
    generator = SchemaGenerator(patterns=[path(route, view_cls.as_view())])
    schema = generator.get_schema(request=None, public=True)
    validate_schema(schema)
    return generator, schema


def make_auth(name):
    return type(name, (BaseAuthentication,), {
        'authenticate': lambda self, request: None,
    })


def scheme(auth_cls, name, priority, header_name, calls, match_subclasses=False):
    return type(
        f'SchemeFor{auth_cls.__name__}',
        (OpenApiAuthenticationExtension,),
        {
            'target_class': auth_cls,
            'match_subclasses': match_subclasses,
            'name': name,
            'priority': priority,
            'get_security_definition': lambda self, auto_schema: (
                calls.append((self.__class__.__name__, self.target.__class__.__name__))
                or {'type': 'apiKey', 'in': 'header', 'name': header_name}
            ),
        },
    )


def test_single_auth_parent_match_vs_direct_subclass(no_warnings):
    """ One authenticator can be claimed by a parent extension (match_subclasses)
    and by an extension registered directly for the subclass. Priority decides;
    the exact subclass registration does not automatically win.
    """
    calls = []
    ParentAuth = make_auth('ParentAuth')
    ChildAuth = type('ChildAuth', (ParentAuth,), {})

    ParentScheme = scheme(ParentAuth, 'parentScheme', 1, 'X-Parent', calls, True)
    ChildScheme = scheme(ChildAuth, 'childScheme', 0, 'X-Child', calls)

    class SingleAuthView(APIView):
        authentication_classes = [ChildAuth]
        permission_classes = [permissions.IsAuthenticated]

        @extend_schema(responses=OpenApiTypes.INT)
        def get(self, request):
            pass  # pragma: no cover

    generator, schema = generate_with_registry('/single', SingleAuthView)
    operation = schema['paths']['/single']['get']
    assert calls == [('SchemeForParentAuth', 'ChildAuth')]
    assert operation['security'] == [{'parentScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'parentScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Parent'}
    }
    # component identity records the view's authenticator, not the matched target
    component = generator.registry._components[('parentScheme', 'securitySchemes')]
    assert component.object is ChildAuth
    # the directly matched extension never ran, so its definition is unproven
    assert all(call[0] != 'SchemeForChildAuth' for call in calls)

    ParentScheme.priority, ChildScheme.priority = 0, 1
    calls.clear()
    generator, schema = generate_with_registry('/single', SingleAuthView)
    operation = schema['paths']['/single']['get']
    assert calls == [('SchemeForChildAuth', 'ChildAuth')]
    assert operation['security'] == [{'childScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'childScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Child'}
    }
    assert generator.registry._components[('childScheme', 'securitySchemes')].object is ChildAuth


def test_combined_auth_parent_and_direct_match(no_warnings):
    """ Each authenticator is resolved on its own. Swapping priorities of the
    overlapping extensions only changes the ChildAuth resolution; OtherAuth keeps
    its own extension. Requirements follow authentication_classes order.
    """
    calls = []
    ParentAuth = make_auth('ParentAuth')
    ChildAuth = type('ChildAuth', (ParentAuth,), {})
    OtherAuth = make_auth('OtherAuth')

    ParentScheme = scheme(ParentAuth, 'parentScheme', 1, 'X-Parent', calls, True)
    ChildScheme = scheme(ChildAuth, 'childScheme', 0, 'X-Child', calls)
    OtherScheme = scheme(OtherAuth, 'otherScheme', 0, 'X-Other', calls)

    class ComboView(APIView):
        authentication_classes = [ChildAuth, OtherAuth]
        permission_classes = [permissions.IsAuthenticated]

        @extend_schema(responses=OpenApiTypes.INT)
        def get(self, request):
            pass  # pragma: no cover

    generator, schema = generate_with_registry('/combo', ComboView)
    operation = schema['paths']['/combo']['get']
    assert calls == [
        ('SchemeForParentAuth', 'ChildAuth'),
        ('SchemeForOtherAuth', 'OtherAuth'),
    ]
    assert operation['security'] == [{'parentScheme': []}, {'otherScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'otherScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Other'},
        'parentScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Parent'},
    }
    assert generator.registry._components[('parentScheme', 'securitySchemes')].object \
        is ChildAuth
    assert generator.registry._components[('otherScheme', 'securitySchemes')].object \
        is OtherAuth

    ParentScheme.priority, ChildScheme.priority = 0, 1
    calls.clear()
    generator, schema = generate_with_registry('/combo', ComboView)
    operation = schema['paths']['/combo']['get']
    assert calls == [
        ('SchemeForChildAuth', 'ChildAuth'),
        ('SchemeForOtherAuth', 'OtherAuth'),
    ]
    assert operation['security'] == [{'childScheme': []}, {'otherScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'childScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Child'},
        'otherScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Other'},
    }
    assert generator.registry._components[('childScheme', 'securitySchemes')].object \
        is ChildAuth
    assert generator.registry._components[('otherScheme', 'securitySchemes')].object \
        is OtherAuth


def test_same_scheme_name_does_not_prove_identity(capsys):
    """ Two distinct authenticators may expose extensions with the same scheme name.
    The operation repeats one indistinguishable name. Only the first definition
    reaches components; the second is dropped. Swapping extension priorities
    changes nothing because both candidates are exact matches for separate classes.
    """
    calls = []
    AuthA = make_auth('AuthA')
    AuthB = make_auth('AuthB')

    SchemeA = scheme(AuthA, 'dupScheme', 1, 'X-A', calls)
    SchemeB = scheme(AuthB, 'dupScheme', 0, 'X-B', calls)

    class ComboView(APIView):
        authentication_classes = [AuthA, AuthB]
        permission_classes = [permissions.IsAuthenticated]

        @extend_schema(responses=OpenApiTypes.INT)
        def get(self, request):
            pass  # pragma: no cover

    generator, schema = generate_with_registry('/dup', ComboView)
    operation = schema['paths']['/dup']['get']
    assert calls == [('SchemeForAuthA', 'AuthA'), ('SchemeForAuthB', 'AuthB')]
    assert operation['security'] == [{'dupScheme': []}, {'dupScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'dupScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-A'}
    }
    component = generator.registry._components[('dupScheme', 'securitySchemes')]
    assert component.object is AuthA
    assert 'identical names "dupScheme"' in capsys.readouterr().err

    SchemeA.priority, SchemeB.priority = 0, 1
    calls.clear()
    generator, schema = generate_with_registry('/dup', ComboView)
    operation = schema['paths']['/dup']['get']
    assert calls == [('SchemeForAuthA', 'AuthA'), ('SchemeForAuthB', 'AuthB')]
    # unchanged operation despite the swap: the name alone cannot be attributed
    assert operation['security'] == [{'dupScheme': []}, {'dupScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'dupScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-A'}
    }
    assert generator.registry._components[('dupScheme', 'securitySchemes')].object is AuthA
    assert 'identical names "dupScheme"' in capsys.readouterr().err


def test_unchanged_scheme_name_can_hide_swapped_extension(no_warnings):
    """ The audit scenario: two extensions expose the same scheme name for the same
    authenticator. Priority decides which extension runs. The operation's security
    name is byte-identical before and after the swap, while the registered scheme
    definition changes. Eligibility of the losing candidate and its definition
    cannot be proven from the schema.
    """
    calls = []
    ParentAuth = make_auth('ParentAuth')
    ChildAuth = type('ChildAuth', (ParentAuth,), {})

    ParentScheme = scheme(ParentAuth, 'sharedScheme', 1, 'X-Parent', calls, True)
    ChildScheme = scheme(ChildAuth, 'sharedScheme', 0, 'X-Child', calls)

    class SingleAuthView(APIView):
        authentication_classes = [ChildAuth]
        permission_classes = [permissions.IsAuthenticated]

        @extend_schema(responses=OpenApiTypes.INT)
        def get(self, request):
            pass  # pragma: no cover

    generator, schema = generate_with_registry('/shared', SingleAuthView)
    operation = schema['paths']['/shared']['get']
    assert calls == [('SchemeForParentAuth', 'ChildAuth')]
    assert operation['security'] == [{'sharedScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'sharedScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Parent'}
    }
    component = generator.registry._components[('sharedScheme', 'securitySchemes')]
    assert component.object is ChildAuth
    assert all(call[0] != 'SchemeForChildAuth' for call in calls)

    ParentScheme.priority, ChildScheme.priority = 0, 1
    calls.clear()
    generator, schema = generate_with_registry('/shared', SingleAuthView)
    operation = schema['paths']['/shared']['get']
    assert calls == [('SchemeForChildAuth', 'ChildAuth')]
    # identical security requirement; only the component definition reveals the swap
    assert operation['security'] == [{'sharedScheme': []}]
    assert schema['components']['securitySchemes'] == {
        'sharedScheme': {'type': 'apiKey', 'in': 'header', 'name': 'X-Child'}
    }
    assert generator.registry._components[('sharedScheme', 'securitySchemes')].object \
        is ChildAuth
