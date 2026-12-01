"""
Stable naming contract for generated validators delivered as Python modules.

Covers the FB-20261202-WORK-57051 acceptance scenario: two local rule documents
with same-named definitions under different base URIs, cross-document refs,
one shared recursive definition, order-swapped deliveries saved and imported
independently, and behaviour identical to ordinary ``compile``.
"""

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from fastjsonschema import JsonSchemaValueException, compile, compile_to_module, compile_to_code
from fastjsonschema.naming import FunctionNameContract, entry_identifier, scope_identifier

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFY_SCRIPT = REPO_ROOT / 'scripts' / 'verify_stable_module_contract.py'


def test_legacy_scope_identifier_preserves_bare_root_name():
    # Schemas without a base URI must keep generating the historical `validate`
    # root so `exec(compile_to_code(schema)); ns['validate']` keeps working.
    assert scope_identifier('') == 'validate'
    assert scope_identifier('file:///tmp/rules_a.json') == (
        'validate_file____tmp_rules_a_json'
    )
    assert scope_identifier('file:///tmp/rules_a.json#/definitions/Kind') == (
        'validate_file____tmp_rules_a_json__definitions_kind'
    )


def test_name_contract_is_deterministic_and_order_independent():
    uris = [
        'file:///docs/rules_a.json#/definitions/Kind',
        'file:///docs/rules_b.json#/definitions/Kind',
        'file:///docs/shared_tree.json#/definitions/TreeNode',
    ]
    contract_one = FunctionNameContract()
    names_one = {uri: contract_one.name_for_uri(uri) for uri in uris}

    contract_two = FunctionNameContract()
    for uri in reversed(uris):
        contract_two.name_for_uri(uri)

    assert names_one == {uri: contract_two.name_for_uri(uri) for uri in uris}
    # Same local name under different bases -> different stable functions.
    assert names_one[uris[0]] != names_one[uris[1]]
    assert len(set(names_one.values())) == 3


def test_name_contract_disambiguates_lossy_slug_collision_with_digest():
    dash_uri = 'file:///rules/a-b.json#/definitions/Kind'
    under_uri = 'file:///rules/a_b.json#/definitions/Kind'

    contract = FunctionNameContract()
    first = contract.name_for_uri(dash_uri)
    second = contract.name_for_uri(under_uri)
    assert first == 'validate_file____rules_a_b_json__definitions_kind'
    assert second != first
    assert second.startswith(first + '__')

    # The same allocation sequence always yields the same contract names.
    repeat = FunctionNameContract()
    assert repeat.name_for_uri(dash_uri) == first
    assert repeat.name_for_uri(under_uri) == second

    # Every URI keeps one stable name inside a contract.
    assert contract.name_for_uri(dash_uri) == first
    assert contract.name_for_uri(under_uri) == second


def test_entry_identifier_is_valid_and_stable():
    assert entry_identifier('rules_a') == 'validate_rules_a'
    assert entry_identifier('RULE B') == 'validate_rule_b'
    assert entry_identifier('') == 'validate_entry'


def test_colliding_uri_slugs_still_compile_and_generate_distinct_functions():
    doc_dash = {
        '$id': 'file:///rules/a-b.json',
        'definitions': {'Kind': {'type': 'string', 'enum': ['dash']}},
    }
    doc_under = {
        '$id': 'file:///rules/a_b.json',
        'definitions': {'Kind': {'type': 'integer', 'minimum': 0}},
    }
    documents = {
        'file:///rules/a-b.json': doc_dash,
        'file:///rules/a_b.json': doc_under,
    }
    root = {
        'type': 'object',
        'properties': {
            'dash': {'$ref': 'file:///rules/a-b.json#/definitions/Kind'},
            'under': {'$ref': 'file:///rules/a_b.json#/definitions/Kind'},
        },
        'required': ['dash', 'under'],
    }

    def file_handler(uri):
        return documents[uri.split('#', 1)[0]]

    validator = compile(root, handlers={'file': file_handler})
    assert validator({'dash': 'dash', 'under': 3}) == {'dash': 'dash', 'under': 3}
    with pytest.raises(JsonSchemaValueException):
        validator({'dash': 'other', 'under': 3})
    with pytest.raises(JsonSchemaValueException):
        validator({'dash': 'dash', 'under': 'nope'})

    code = compile_to_code(root, handlers={'file': file_handler})
    tree = ast.parse(code)
    kind_defs = [
        node.name for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and 'definitions_kind' in node.name
    ]
    assert len(kind_defs) == 2
    assert len(set(kind_defs)) == 2
    # The lossy-slug collision is resolved with a stable digest suffix.
    suffixed = [name for name in kind_defs if '__' in name.rsplit('definitions_kind', 1)[1]]
    assert len(suffixed) == 1

    namespace = {}
    exec(code, namespace)
    assert namespace['validate']({'dash': 'dash', 'under': 3}) == {'dash': 'dash', 'under': 3}


def _write_scenario_docs(docs_dir: Path) -> dict[str, dict]:
    base = docs_dir.resolve().as_uri() + '/'
    shared = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + 'shared_tree.json',
        'definitions': {
            'TreeNode': {
                'type': 'object',
                'properties': {
                    'name': {'type': 'string', 'minLength': 1},
                    'children': {'type': 'array', 'items': {'$ref': '#/definitions/TreeNode'}},
                },
                'required': ['name'],
            }
        },
    }
    rules_a = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + 'rules_a.json',
        'type': 'object',
        'definitions': {'Kind': {'type': 'string', 'enum': ['alpha', 'omega']}},
        'properties': {
            'kind': {'$ref': '#/definitions/Kind'},
            'peer_kind': {'$ref': 'rules_b.json#/definitions/Kind'},
            'tree': {'$ref': 'shared_tree.json#/definitions/TreeNode'},
        },
        'required': ['kind', 'peer_kind', 'tree'],
        'additionalProperties': False,
    }
    rules_b = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + 'rules_b.json',
        'type': 'object',
        'definitions': {'Kind': {'type': 'integer', 'minimum': 1, 'maximum': 9}},
        'properties': {
            'kind': {'$ref': '#/definitions/Kind'},
            'peer_kind': {'$ref': 'rules_a.json#/definitions/Kind'},
            'tree': {'$ref': 'shared_tree.json#/definitions/TreeNode'},
        },
        'required': ['kind', 'peer_kind', 'tree'],
        'additionalProperties': False,
    }
    docs = {
        base + 'shared_tree.json': shared,
        base + 'rules_a.json': rules_a,
        base + 'rules_b.json': rules_b,
    }
    docs_dir.mkdir(parents=True, exist_ok=True)
    for uri, doc in docs.items():
        (docs_dir / Path(uri).name).write_text(json.dumps(doc), encoding='utf-8')
    return docs


def test_compile_to_module_order_independent_source_and_references(tmp_path):
    docs = _write_scenario_docs(tmp_path / 'docs')
    uri_a = next(u for u in docs if u.endswith('rules_a.json'))
    uri_b = next(u for u in docs if u.endswith('rules_b.json'))
    uri_s = next(u for u in docs if u.endswith('shared_tree.json'))
    doc_a, doc_b, doc_s = docs[uri_a], docs[uri_b], docs[uri_s]

    source_first = compile_to_module(
        {'rules_a': doc_a, 'rules_b': doc_b},
        documents={uri_a: doc_a, uri_b: doc_b, uri_s: doc_s},
    )
    source_swapped = compile_to_module(
        {'rules_b': doc_b, 'rules_a': doc_a},
        documents={uri_s: doc_s, uri_b: doc_b, uri_a: doc_a},
    )
    assert source_first == source_swapped

    module_path = tmp_path / 'bundle.py'
    module_path.write_text(source_first, encoding='utf-8')
    spec = importlib.util.spec_from_file_location('bundle_under_test', module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert set(module.VALIDATORS) == {'rules_a', 'rules_b'}
    assert module.VALIDATORS['rules_a'].__name__ == 'validate_rules_a'
    assert module.VALIDATORS['rules_b'].__name__ == 'validate_rules_b'

    valid_a = {'kind': 'alpha', 'peer_kind': 7, 'tree': {'name': 'r', 'children': [{'name': 'c'}]}}
    valid_b = {'kind': 5, 'peer_kind': 'omega', 'tree': {'name': 'r', 'children': [{'name': 'c'}]}}
    assert module.VALIDATORS['rules_a'](valid_a) == valid_a
    assert module.VALIDATORS['rules_b'](valid_b) == valid_b

    with pytest.raises(JsonSchemaValueException):
        module.VALIDATORS['rules_a']({'kind': 'beta', 'peer_kind': 7, 'tree': {'name': 'r'}})
    with pytest.raises(JsonSchemaValueException):
        module.VALIDATORS['rules_a']({'kind': 'alpha', 'peer_kind': 10, 'tree': {'name': 'r'}})
    with pytest.raises(JsonSchemaValueException):
        module.VALIDATORS['rules_b']({'kind': 'alpha', 'peer_kind': 'omega', 'tree': {'name': 'r'}})
    with pytest.raises(JsonSchemaValueException):
        module.VALIDATORS['rules_b']({'kind': 5, 'peer_kind': 'beta', 'tree': {'name': 'r'}})
    with pytest.raises(JsonSchemaValueException):
        module.VALIDATORS['rules_a'](
            {'kind': 'alpha', 'peer_kind': 7, 'tree': {'name': 'r', 'children': [{'name': ''}]}}
        )

    shared_name = scope_identifier(uri_s + '#/definitions/TreeNode')
    kind_a_name = scope_identifier(uri_a + '#/definitions/Kind')
    kind_b_name = scope_identifier(uri_b + '#/definitions/Kind')
    tree = ast.parse(source_first)
    defs = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    assert defs.count(shared_name) == 1
    assert defs.count(kind_a_name) == 1
    assert defs.count(kind_b_name) == 1

    shared_func = getattr(module, shared_name)
    kind_a_func = getattr(module, kind_a_name)
    kind_b_func = getattr(module, kind_b_name)
    assert kind_a_func is not kind_b_func
    assert shared_func.__globals__[shared_name] is shared_func
    assert shared_name in shared_func.__code__.co_names
    assert kind_a_name in module.VALIDATORS['rules_a'].__code__.co_names
    assert kind_b_name in module.VALIDATORS['rules_a'].__code__.co_names
    assert kind_a_name in module.VALIDATORS['rules_b'].__code__.co_names
    assert kind_b_name in module.VALIDATORS['rules_b'].__code__.co_names


def test_acceptance_script_passes_end_to_end(tmp_path):
    workdir = tmp_path / 'acceptance'
    proc = subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT), '--workdir', str(workdir)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads((workdir / 'acceptance_report.json').read_text(encoding='utf-8'))
    assert report['ok'] is True
    assert all(report['checks'].values())
    # Both independently imported deliveries matched the compile oracle on every case.
    assert len(report['comparison']) == 32
    assert all(row['verdict_match'] and row['message_match'] for row in report['comparison'])
    assert report['structure_delivery_1']['same_named_kinds_distinct_objects'] is True
    assert report['structure_delivery_2']['shared_recursive_self_reference'] is True
