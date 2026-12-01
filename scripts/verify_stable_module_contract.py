#!/usr/bin/env python3
"""
Acceptance verifier for the stable naming contract of generated modules.

Implements the scenario from task FB-20261202-WORK-57051:

* two local rule documents define the same local name ``Kind`` under their own
  base URIs with different constraints;
* the documents cross-reference each other's ``Kind``;
* both reference one shared recursive ``TreeNode`` definition (in a third local
  document);
* the entry dictionary and the document loading order are swapped between two
  generator deliveries;
* each delivered module is saved and imported independently (fresh subprocess);
* every entry is exercised with valid and invalid inputs and compared against
  ordinary ``fastjsonschema.compile``;
* actual function references (distinct same-named functions, the shared
  recursive function emitted once with a self-reference, entry -> helper wiring)
  and byte-reproducible source are checked.

Exit code 0 means the whole acceptance passed.
"""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import fastjsonschema  # noqa: E402
from fastjsonschema.naming import entry_identifier, scope_identifier  # noqa: E402

WORKER = REPO_ROOT / 'scripts' / 'stable_contract_worker.py'

A_URI = 'rules_a.json'
B_URI = 'rules_b.json'
S_URI = 'shared_tree.json'

ENTRY_A = 'rules_a'
ENTRY_B = 'rules_b'


def build_documents(docs_dir: Path) -> dict[str, dict]:
    """Write the three local rule documents and return them keyed by file URI."""
    docs_dir.mkdir(parents=True, exist_ok=True)
    base = docs_dir.resolve().as_uri() + '/'

    shared_tree = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + S_URI,
        'definitions': {
            'TreeNode': {
                'type': 'object',
                'properties': {
                    'name': {'type': 'string', 'minLength': 1},
                    'children': {
                        'type': 'array',
                        'items': {'$ref': '#/definitions/TreeNode'},
                    },
                },
                'required': ['name'],
            }
        },
    }

    rules_a = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + A_URI,
        'type': 'object',
        'definitions': {
            # Same local name as rules_b's Kind, but a string enum here.
            'Kind': {'type': 'string', 'enum': ['alpha', 'omega']},
        },
        'properties': {
            'kind': {'$ref': '#/definitions/Kind'},
            # Cross-document reference to the same local name in rules_b.
            'peer_kind': {'$ref': B_URI + '#/definitions/Kind'},
            # Shared recursive definition.
            'tree': {'$ref': S_URI + '#/definitions/TreeNode'},
        },
        'required': ['kind', 'peer_kind', 'tree'],
        'additionalProperties': False,
    }

    rules_b = {
        '$schema': 'http://json-schema.org/draft-07/schema#',
        '$id': base + B_URI,
        'type': 'object',
        'definitions': {
            # Same local name as rules_a's Kind, but an integer range here.
            'Kind': {'type': 'integer', 'minimum': 1, 'maximum': 9},
        },
        'properties': {
            'kind': {'$ref': '#/definitions/Kind'},
            # Cross-document reference back to rules_a's Kind.
            'peer_kind': {'$ref': A_URI + '#/definitions/Kind'},
            # Same shared recursive definition.
            'tree': {'$ref': S_URI + '#/definitions/TreeNode'},
        },
        'required': ['kind', 'peer_kind', 'tree'],
        'additionalProperties': False,
    }

    documents = {
        base + S_URI: shared_tree,
        base + A_URI: rules_a,
        base + B_URI: rules_b,
    }
    for uri, doc in documents.items():
        (docs_dir / Path(uri).name).write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + '\n', encoding='utf-8'
        )
    # Reload from disk, exactly like a build system loading local rule files.
    loaded = {}
    for path in sorted(docs_dir.glob('*.json')):
        loaded[path.resolve().as_uri()] = json.loads(path.read_text(encoding='utf-8'))
    return loaded


def case_battery() -> list[dict]:
    tree_valid = {'name': 'root', 'children': [{'name': 'leaf', 'children': []}]}
    tree_deep_valid = {
        'name': 'a',
        'children': [{'name': 'b', 'children': [{'name': 'c', 'children': []}]}],
    }
    tree_bad_child = {'name': 'root', 'children': [{'name': '', 'children': []}]}
    tree_bad_deep = {
        'name': 'root',
        'children': [{'name': 'child', 'children': [{'name': ''}]}],
    }
    return [
        # Entry A: own Kind is the string enum; peer_kind is B's integer Kind.
        {'id': 'a-valid-enum-boundary', 'entry': ENTRY_A,
         'input': {'kind': 'alpha', 'peer_kind': 7, 'tree': tree_valid}, 'valid': True},
        {'id': 'a-valid-omega-and-range-edge', 'entry': ENTRY_A,
         'input': {'kind': 'omega', 'peer_kind': 9, 'tree': tree_deep_valid}, 'valid': True},
        {'id': 'a-invalid-own-kind-enum', 'entry': ENTRY_A,
         'input': {'kind': 'beta', 'peer_kind': 7, 'tree': tree_valid}, 'valid': False},
        {'id': 'a-invalid-cross-kind-type', 'entry': ENTRY_A,
         'input': {'kind': 'alpha', 'peer_kind': 'seven', 'tree': tree_valid}, 'valid': False},
        {'id': 'a-invalid-cross-kind-maximum', 'entry': ENTRY_A,
         'input': {'kind': 'alpha', 'peer_kind': 10, 'tree': tree_valid}, 'valid': False},
        {'id': 'a-invalid-recursive-child', 'entry': ENTRY_A,
         'input': {'kind': 'alpha', 'peer_kind': 7, 'tree': tree_bad_child}, 'valid': False},
        {'id': 'a-invalid-recursive-deep', 'entry': ENTRY_A,
         'input': {'kind': 'omega', 'peer_kind': 1, 'tree': tree_bad_deep}, 'valid': False},
        {'id': 'a-invalid-extra-property', 'entry': ENTRY_A,
         'input': {'kind': 'alpha', 'peer_kind': 7, 'tree': tree_valid, 'extra': 1}, 'valid': False},
        # Entry B: own Kind is the integer range; peer_kind is A's string enum.
        {'id': 'b-valid-integer-boundary', 'entry': ENTRY_B,
         'input': {'kind': 1, 'peer_kind': 'alpha', 'tree': tree_valid}, 'valid': True},
        {'id': 'b-valid-upper-bound', 'entry': ENTRY_B,
         'input': {'kind': 9, 'peer_kind': 'omega', 'tree': tree_deep_valid}, 'valid': True},
        {'id': 'b-invalid-own-kind-type', 'entry': ENTRY_B,
         'input': {'kind': 'alpha', 'peer_kind': 'omega', 'tree': tree_valid}, 'valid': False},
        {'id': 'b-invalid-own-kind-minimum', 'entry': ENTRY_B,
         'input': {'kind': 0, 'peer_kind': 'alpha', 'tree': tree_valid}, 'valid': False},
        {'id': 'b-invalid-cross-kind-enum', 'entry': ENTRY_B,
         'input': {'kind': 5, 'peer_kind': 'beta', 'tree': tree_valid}, 'valid': False},
        {'id': 'b-invalid-cross-kind-type', 'entry': ENTRY_B,
         'input': {'kind': 5, 'peer_kind': 42, 'tree': tree_valid}, 'valid': False},
        {'id': 'b-invalid-recursive-child', 'entry': ENTRY_B,
         'input': {'kind': 5, 'peer_kind': 'alpha', 'tree': tree_bad_child}, 'valid': False},
        {'id': 'b-invalid-missing-required', 'entry': ENTRY_B,
         'input': {'kind': 5}, 'valid': False},
    ]


def oracle_verdicts(documents: dict[str, dict], cases: list[dict]) -> dict[str, dict]:
    """Run ordinary fastjsonschema.compile for each entry and record verdicts."""
    uri_a = next(u for u in documents if u.endswith('/' + A_URI))
    uri_b = next(u for u in documents if u.endswith('/' + B_URI))

    def file_handler(uri: str):
        key = uri.split('#', 1)[0]
        if key not in documents:
            raise KeyError(uri)
        return copy.deepcopy(documents[key])

    validators = {
        ENTRY_A: fastjsonschema.compile(copy.deepcopy(documents[uri_a]), handlers={'file': file_handler}),
        ENTRY_B: fastjsonschema.compile(copy.deepcopy(documents[uri_b]), handlers={'file': file_handler}),
    }
    verdicts = {}
    for case in cases:
        validator = validators[case['entry']]
        record = {'expected_valid': case['valid'], 'error_type': None, 'message': None, 'error_name': None}
        try:
            validator(copy.deepcopy(case['input']))
            if not case['valid']:
                record['oracle_mismatch'] = True
        except fastjsonschema.JsonSchemaException as exc:
            record['error_type'] = type(exc).__name__
            record['message'] = exc.message
            record['error_name'] = getattr(exc, 'name', None)
            if case['valid']:
                record['oracle_mismatch'] = True
        verdicts[case['id']] = record
    return verdicts


def build_delivery(documents, entry_order, doc_order):
    uri_by_suffix = {Path(uri).name: uri for uri in documents}
    entry_schemas = {
        ENTRY_A: documents[uri_by_suffix[A_URI]],
        ENTRY_B: documents[uri_by_suffix[B_URI]],
    }
    # Construct the input dictionary in the requested (possibly swapped) order.
    entries = {name: entry_schemas[name] for name in entry_order}
    # Construct the document mapping in the requested loading order.
    docs = {uri_by_suffix[name]: documents[uri_by_suffix[name]] for name in doc_order}

    def file_handler(uri: str):
        return docs[uri.split('#', 1)[0]]

    return fastjsonschema.compile_to_module(
        entries,
        documents=docs,
        handlers={'file': file_handler},
    )


def run_worker(module_path: Path, battery_path: Path, report_path: Path) -> dict:
    proc = subprocess.run(
        [sys.executable, str(WORKER), '--module', str(module_path),
         '--battery', str(battery_path), '--report', str(report_path)],
        capture_output=True, text=True,
    )
    report = json.loads(report_path.read_text(encoding='utf-8')) if report_path.exists() else {}
    report['worker_returncode'] = proc.returncode
    report['worker_stdout'] = proc.stdout
    report['worker_stderr'] = proc.stderr
    return report


def run_acceptance(workdir: Path) -> dict:
    workdir.mkdir(parents=True, exist_ok=True)
    deliveries_dir = workdir / 'deliveries'
    deliveries_dir.mkdir(exist_ok=True)

    documents = build_documents(workdir / 'rules_docs')
    uri_by_suffix = {Path(uri).name: uri for uri in documents}
    uri_a, uri_b, uri_s = uri_by_suffix[A_URI], uri_by_suffix[B_URI], uri_by_suffix[S_URI]

    cases = case_battery()
    verdicts = oracle_verdicts(documents, cases)
    oracle_problems = [cid for cid, v in verdicts.items() if v.get('oracle_mismatch')]

    # Two deliveries with swapped input-dictionary and document-load order.
    source_1 = build_delivery(documents, [ENTRY_A, ENTRY_B], [A_URI, B_URI, S_URI])
    source_2 = build_delivery(documents, [ENTRY_B, ENTRY_A], [S_URI, B_URI, A_URI])
    source_1_repeat = build_delivery(documents, [ENTRY_A, ENTRY_B], [A_URI, B_URI, S_URI])

    module_1 = deliveries_dir / 'delivery_order_1.py'
    module_2 = deliveries_dir / 'delivery_order_2.py'
    module_1.write_text(source_1, encoding='utf-8')
    module_2.write_text(source_2, encoding='utf-8')

    context = {
        'entry_names': {
            ENTRY_A: entry_identifier(ENTRY_A),
            ENTRY_B: entry_identifier(ENTRY_B),
        },
        'helper_names': {
            'shared': scope_identifier(uri_s + '#/definitions/TreeNode'),
            'kind_a': scope_identifier(uri_a + '#/definitions/Kind'),
            'kind_b': scope_identifier(uri_b + '#/definitions/Kind'),
        },
    }
    battery = {
        'context': context,
        'cases': [
            dict(case, expected_valid=verdicts[case['id']]['expected_valid'],
                 expected_message=verdicts[case['id']]['message'])
            for case in cases
        ],
    }
    battery_path = workdir / 'battery.json'
    battery_path.write_text(json.dumps(battery, indent=2, ensure_ascii=False), encoding='utf-8')

    report_1 = run_worker(module_1, battery_path, workdir / 'report_delivery_1.json')
    report_2 = run_worker(module_2, battery_path, workdir / 'report_delivery_2.json')

    # Cross-check worker outcomes against the in-process ordinary-compile oracle.
    comparison = []
    for report, label in ((report_1, 'delivery_1'), (report_2, 'delivery_2')):
        for case_result in report.get('cases', []):
            oracle = verdicts[case_result['id']]
            message_match = (
                case_result['message'] == oracle['message']
                if not case_result['expected_valid'] else True
            )
            comparison.append({
                'delivery': label,
                'case': case_result['id'],
                'oracle_valid': oracle['expected_valid'],
                'module_accepted': case_result['accepted'],
                'verdict_match': case_result['accepted'] == oracle['expected_valid'],
                'message_match': message_match,
                'error_type': case_result['error_type'],
                'message': case_result['message'],
            })

    checks = {
        'oracle_battery_consistent': not oracle_problems,
        'source_order_swap_identical': source_1 == source_2,
        'source_rebuild_reproducible': source_1 == source_1_repeat,
        'delivery_1_worker_ok': report_1.get('ok') is True and report_1.get('worker_returncode') == 0,
        'delivery_2_worker_ok': report_2.get('ok') is True and report_2.get('worker_returncode') == 0,
        'all_verdicts_match_compile': all(row['verdict_match'] and row['message_match'] for row in comparison),
    }
    ok = all(checks.values())

    summary = {
        'ok': ok,
        'workdir': str(workdir),
        'docs_dir': str(workdir / 'rules_docs'),
        'modules': [str(module_1), str(module_2)],
        'source_sha256': {
            'delivery_1': fastjsonschema_native_sha(source_1),
            'delivery_2': fastjsonschema_native_sha(source_2),
            'repeat': fastjsonschema_native_sha(source_1_repeat),
        },
        'source_length': {'delivery_1': len(source_1), 'delivery_2': len(source_2)},
        'expected_names': context,
        'checks': checks,
        'oracle_problems': oracle_problems,
        'comparison': comparison,
        'structure_delivery_1': report_1.get('structure', {}),
        'structure_delivery_2': report_2.get('structure', {}),
        'worker_failures': report_1.get('failures', []) + report_2.get('failures', []),
        'worker_stdout_1': report_1.get('worker_stdout', ''),
        'worker_stdout_2': report_2.get('worker_stdout', ''),
        'worker_stderr_1': report_1.get('worker_stderr', ''),
        'worker_stderr_2': report_2.get('worker_stderr', ''),
    }
    (workdir / 'acceptance_report.json').write_text(
        json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding='utf-8'
    )
    return summary


def fastjsonschema_native_sha(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def print_report(summary: dict) -> None:
    print('=' * 78)
    print('fastjsonschema stable naming contract - acceptance verification (FB-57051)')
    print('workdir: {}'.format(summary['workdir']))
    print('documents: {}'.format(summary['docs_dir']))
    print('modules:')
    for path in summary['modules']:
        print('  - {}'.format(path))
    print('source sha256:')
    for label, digest in summary['source_sha256'].items():
        print('  {}: {}'.format(label, digest))
    print('-' * 78)
    print('contract checks:')
    for name, passed in summary['checks'].items():
        print('  [{}] {}'.format('PASS' if passed else 'FAIL', name))
    print('-' * 78)
    print('case comparison vs ordinary compile:')
    for row in summary['comparison']:
        verdict = 'VALID ' if row['oracle_valid'] else 'INVALID'
        match = 'ok' if row['verdict_match'] and row['message_match'] else 'MISMATCH'
        detail = row['message'] or ''
        if len(detail) > 96:
            detail = detail[:93] + '...'
        print('  [{}] {:<10} {:<34} {} {} {}'.format(
            match, row['delivery'], row['case'], verdict, row['error_type'] or '', detail))
    print('-' * 78)
    for label in ('structure_delivery_1', 'structure_delivery_2'):
        facts = summary.get(label, {})
        print('{}:'.format(label))
        for key in (
            'registry_keys',
            'same_named_kinds_distinct_objects',
            'shared_recursive_self_reference',
            'shared_def_count',
            'kind_a_def_count',
            'kind_b_def_count',
        ):
            if key in facts:
                print('  {} = {}'.format(key, facts[key]))
    if summary['worker_failures']:
        print('-' * 78)
        print('worker failures:')
        for failure in summary['worker_failures']:
            print('  - {}'.format(failure))
    if summary.get('worker_stderr_1') or summary.get('worker_stderr_2'):
        print('-' * 78)
        print('worker stderr (delivery 1): {}'.format(summary.get('worker_stderr_1', '').strip()))
        print('worker stderr (delivery 2): {}'.format(summary.get('worker_stderr_2', '').strip()))
    print('=' * 78)
    print('ACCEPTANCE {}'.format('PASSED' if summary['ok'] else 'FAILED'))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workdir', type=Path, default=None,
                        help='directory for docs, modules and reports (default: temp dir)')
    args = parser.parse_args(argv)
    workdir = args.workdir or Path(tempfile.mkdtemp(prefix='fjs57051_contract_'))
    summary = run_acceptance(workdir)
    print_report(summary)
    return 0 if summary['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
