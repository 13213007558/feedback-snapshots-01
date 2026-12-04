from unittest import mock

from django.urls import path
from rest_framework import serializers
from rest_framework.views import APIView

from drf_spectacular.operation_identity import (
    build_operation_inventory, check_inventory_compatibility, client_operation_names,
)
from drf_spectacular.utils import OpenApiCallback, OpenApiResponse, extend_schema
from tests import generate_schema


class PingSerializer(serializers.Serializer):
    message = serializers.CharField()


#: derive the API version from the first path segment (/v1/ping/ -> v1)
def version_from_path(path, method, operation):
    return path.strip('/').split('/')[0]


def make_patterns(title):
    """ two minimal versions and one local callback, all sharing one title """
    class PingV1View(APIView):
        @extend_schema(
            summary=title,
            operation_id='ping_v1',
            request=PingSerializer,
            responses={200: PingSerializer},
            callbacks=[
                OpenApiCallback(
                    name='PingEvent',
                    path='{$request.body#/callbackUrl}',
                    decorator=extend_schema(
                        summary=title,  # same human-readable title as the operations
                        request=PingSerializer,
                        responses={200: OpenApiResponse(description='event acknowledged')},
                    ),
                ),
            ],
        )
        def post(self, request):
            pass  # pragma: no cover

    class PingV2View(APIView):
        @extend_schema(
            summary=title,
            operation_id='ping_v2',
            request=PingSerializer,
            responses={200: PingSerializer},
        )
        def post(self, request):
            pass  # pragma: no cover

    return [
        path('v1/ping/', PingV1View.as_view()),
        path('v2/ping/', PingV2View.as_view()),
    ]


def filter_v2_endpoints(endpoints, **kwargs):
    """ preprocessing hook: drop one whole version from the document """
    return [e for e in endpoints if not e[0].lstrip('/').startswith('v2/')]


def make_callback_operation_id_hook(operation_id):
    """ postprocessing hook: set the operationId of a callback declaration
    that is detached from the request path """
    def hook(result, **kwargs):
        callback = result['paths']['/v1/ping/']['post']['callbacks']['PingEvent']
        callback['{$request.body#/callbackUrl}']['post']['operationId'] = operation_id
        return result
    return hook


def build_schema(title='Ping', filter_v2=False, callback_operation_id='ping_callback'):
    with mock.patch(
        'drf_spectacular.settings.spectacular_settings.PREPROCESSING_HOOKS',
        [filter_v2_endpoints] if filter_v2 else [],
    ), mock.patch(
        'drf_spectacular.settings.spectacular_settings.POSTPROCESSING_HOOKS',
        [make_callback_operation_id_hook(callback_operation_id)],
    ):
        return generate_schema(None, patterns=make_patterns(title))


def build_inventory(schema):
    return build_operation_inventory(schema, version=version_from_path)


def collect_refs(node):
    refs = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == '$ref' and isinstance(value, str):
                refs.add(value)
            else:
                refs |= collect_refs(value)
    elif isinstance(node, list):
        for item in node:
            refs |= collect_refs(item)
    return refs


def resolve_ref(schema, ref):
    assert ref.startswith('#/')
    node = schema
    for part in ref[2:].split('/'):
        node = node[part]
    return node


def collect_titles(schema):
    titles = set()
    for path_item in schema['paths'].values():
        for operation in path_item.values():
            titles.add(operation.get('summary'))
            for expressions in operation.get('callbacks', {}).values():
                for callback_path_item in expressions.values():
                    for callback_operation in callback_path_item.values():
                        titles.add(callback_operation.get('summary'))
    return titles


def test_operation_identity_inventory_baseline(no_warnings):
    schema = build_schema()

    # document covers both versions and the local callback
    assert set(schema['paths']) == {'/v1/ping/', '/v2/ping/'}
    callback = schema['paths']['/v1/ping/']['post']['callbacks']['PingEvent']
    assert callback['{$request.body#/callbackUrl}']['post']['operationId'] == 'ping_callback'
    # all local refs resolve to actual targets
    for ref in collect_refs(schema):
        assert resolve_ref(schema, ref) is not None

    inventory = build_inventory(schema)
    assert set(inventory) == {
        ('v1', 'POST /v1/ping/'),
        ('v2', 'POST /v2/ping/'),
        ('v1', 'POST /v1/ping/ -> callback PingEvent {$request.body#/callbackUrl} POST'),
    }
    assert inventory['v1', 'POST /v1/ping/'].kind == 'operation'
    callback_identity = inventory[
        'v1', 'POST /v1/ping/ -> callback PingEvent {$request.body#/callbackUrl} POST'
    ]
    assert callback_identity.kind == 'callback'
    assert callback_identity.operation_id == 'ping_callback'

    # operation names a client generator would create
    assert client_operation_names(inventory) == ['ping_callback', 'ping_v1', 'ping_v2']


def test_preprocessing_version_filter_is_breaking(no_warnings):
    schema_before = build_schema()
    schema_after = build_schema(filter_v2=True)

    # the v2 document surface is gone
    assert set(schema_after['paths']) == {'/v1/ping/'}
    assert collect_refs(schema_after) <= collect_refs(schema_before)
    # titles alone would suggest nothing changed
    assert collect_titles(schema_after) == collect_titles(schema_before) == {'Ping'}

    diff = check_inventory_compatibility(
        build_inventory(schema_before), build_inventory(schema_after)
    )
    assert not diff.is_compatible
    assert not diff.renamed
    assert [i.operation_id for i in diff.removed] == ['ping_v2']
    assert diff.removed[0].version == 'v2'
    assert client_operation_names(build_inventory(schema_after)) == ['ping_callback', 'ping_v1']


def test_postprocessing_callback_operation_id_rename_is_breaking(no_warnings):
    schema_before = build_schema()
    schema_after = build_schema(callback_operation_id='ping_callback_renamed')

    # document structure and referenced targets are untouched
    assert set(schema_after['paths']) == set(schema_before['paths'])
    assert collect_refs(schema_after) == collect_refs(schema_before)
    # every title stayed the same, so a title-based comparison sees no change
    assert collect_titles(schema_after) == collect_titles(schema_before) == {'Ping'}

    diff = check_inventory_compatibility(
        build_inventory(schema_before), build_inventory(schema_after)
    )
    assert not diff.is_compatible
    assert not diff.removed
    assert len(diff.renamed) == 1
    before, after = diff.renamed[0]
    assert before.kind == after.kind == 'callback'
    assert before.location == after.location
    assert (before.operation_id, after.operation_id) == ('ping_callback', 'ping_callback_renamed')
    # the client loses its generated method name even though nothing else moved
    assert client_operation_names(build_inventory(schema_after)) == [
        'ping_callback_renamed', 'ping_v1', 'ping_v2'
    ]


def test_title_only_change_is_compatible_control(no_warnings):
    schema_before = build_schema()
    schema_after = build_schema(title='Ping renamed')

    # only the human-readable titles moved
    assert collect_titles(schema_before) == {'Ping'}
    assert collect_titles(schema_after) == {'Ping renamed'}
    assert collect_refs(schema_after) == collect_refs(schema_before)

    inventory_before = build_inventory(schema_before)
    inventory_after = build_inventory(schema_after)
    assert inventory_before == inventory_after

    diff = check_inventory_compatibility(inventory_before, inventory_after)
    assert diff.is_compatible
    assert not diff.removed and not diff.renamed and not diff.added
    assert client_operation_names(inventory_after) == ['ping_callback', 'ping_v1', 'ping_v2']


def test_identical_titles_do_not_mask_actual_changes(no_warnings):
    schema_before = build_schema()
    schema_after = build_schema(filter_v2=True, callback_operation_id='ping_callback_renamed')

    # final titles are identical, yet both breaking changes must surface
    assert collect_titles(schema_after) == collect_titles(schema_before) == {'Ping'}

    diff = check_inventory_compatibility(
        build_inventory(schema_before), build_inventory(schema_after)
    )
    assert not diff.is_compatible
    assert [i.operation_id for i in diff.removed] == ['ping_v2']
    assert [(b.operation_id, a.operation_id) for b, a in diff.renamed] == [
        ('ping_callback', 'ping_callback_renamed')
    ]
