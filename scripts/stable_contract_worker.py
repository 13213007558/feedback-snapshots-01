#!/usr/bin/env python3
"""
Independent-import worker for the fastjsonschema stable-naming acceptance.

Runs in a fresh Python process: imports one delivered module by path (so the
module is loaded exactly like an application startup would load a saved
validator module), executes the case battery against its ``VALIDATORS``
registry, and checks the actual function references (distinct same-named
definitions, shared recursive function emitted once and self-referential,
entry -> helper call wiring).

Writes a JSON report and exits non-zero when any check fails.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import fastjsonschema  # noqa: E402


def load_module(module_path: Path):
    spec = importlib.util.spec_from_file_location('delivered_validator_module', module_path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def run_cases(module, battery):
    results = []
    failures = []
    for case in battery['cases']:
        entry_name = case['entry']
        validator = module.VALIDATORS[entry_name]
        record = {
            'id': case['id'],
            'entry': entry_name,
            'expected_valid': bool(case['expected_valid']),
            'accepted': None,
            'error_type': None,
            'message': None,
            'error_name': None,
        }
        try:
            result = validator(case['input'])
            record['accepted'] = True
            record['returned'] = result
        except fastjsonschema.JsonSchemaException as exc:
            record['accepted'] = False
            record['error_type'] = type(exc).__name__
            record['message'] = exc.message
            record['error_name'] = getattr(exc, 'name', None)
        except Exception as exc:  # noqa: BLE001 - any runtime defect fails acceptance
            record['accepted'] = False
            record['error_type'] = type(exc).__name__
            record['message'] = str(exc)
            failures.append('{} raised unexpected {}: {}'.format(case['id'], type(exc).__name__, exc))

        if record['accepted'] != record['expected_valid']:
            failures.append(
                '{} (entry {}) expected {} but module {}'.format(
                    case['id'], entry_name,
                    'valid' if record['expected_valid'] else 'invalid',
                    'accepted' if record['accepted'] else 'rejected with ' + str(record['message']),
                )
            )
        if not record['expected_valid'] and case.get('expected_message'):
            if record['message'] != case['expected_message']:
                failures.append(
                    '{} message mismatch:\n  expected: {!r}\n  actual:   {!r}'.format(
                        case['id'], case['expected_message'], record['message']
                    )
                )
        results.append(record)
    return results, failures


def check_structure(module, module_path: Path, context):
    failures = []
    facts = {}

    entry_names = context['entry_names']
    helper_names = context['helper_names']

    registry = getattr(module, 'VALIDATORS', None)
    if not isinstance(registry, dict):
        return ['module has no VALIDATORS registry'], facts

    facts['registry_keys'] = sorted(registry.keys())
    if set(registry) != set(entry_names):
        failures.append('VALIDATORS keys {!r} != expected {!r}'.format(sorted(registry), sorted(entry_names)))

    for entry_key, expected_func_name in entry_names.items():
        func = registry.get(entry_key)
        if func is None:
            failures.append('VALIDATORS missing entry {!r}'.format(entry_key))
            continue
        if func.__name__ != expected_func_name:
            failures.append(
                'entry {!r} function __name__ is {!r}, expected {!r}'.format(
                    entry_key, func.__name__, expected_func_name
                )
            )
        facts['entry_{}_name'.format(entry_key)] = func.__name__

    source = module_path.read_text(encoding='utf-8')
    tree = ast.parse(source)
    defined = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    facts['defined_functions'] = sorted(defined)

    resolved_helpers = {}
    for label, expected_name in helper_names.items():
        count = sum(1 for name in defined if name == expected_name)
        facts['{}_def_count'.format(label)] = count
        if count != 1:
            failures.append('expected exactly one def {} (found {})'.format(expected_name, count))
        func = getattr(module, expected_name, None)
        if func is None or not callable(func):
            failures.append('module attribute {!r} is not a callable function'.format(expected_name))
            continue
        resolved_helpers[label] = func
        if func.__globals__.get(expected_name) is not func:
            failures.append('{} is not reachable under its own module global name'.format(expected_name))

    kind_a = resolved_helpers.get('kind_a')
    kind_b = resolved_helpers.get('kind_b')
    shared = resolved_helpers.get('shared')
    if kind_a is not None and kind_b is not None:
        facts['same_named_kinds_distinct_objects'] = kind_a is not kind_b
        if kind_a is kind_b:
            failures.append('the two same-local-name Kind definitions collapsed into one function')
        if kind_a.__code__.co_code == kind_b.__code__.co_code:
            failures.append('the two Kind functions have identical bytecode')

    if shared is not None:
        facts['shared_recursive_self_reference'] = shared.__name__ in shared.__code__.co_names
        if shared.__name__ not in shared.__code__.co_names:
            failures.append('shared recursive function {} does not reference itself'.format(shared.__name__))
        if shared.__globals__.get(shared.__name__) is not shared:
            failures.append('shared recursive function global self-reference is not identity')

    for entry_key, expected_func_name in entry_names.items():
        entry_func = registry.get(entry_key)
        if entry_func is None:
            continue
        co_names = set(entry_func.__code__.co_names)
        facts['{}_co_names'.format(entry_key)] = sorted(co_names)
        for label, helper_name in helper_names.items():
            if helper_name not in co_names:
                failures.append(
                    'entry {!r} ({}) does not reference helper {} ({})'.format(
                        entry_key, expected_func_name, label, helper_name
                    )
                )
            else:
                target = entry_func.__globals__.get(helper_name)
                if target is not resolved_helpers.get(label):
                    failures.append(
                        'entry {!r} references {} but its global does not bind the expected function object'.format(
                            entry_key, helper_name
                        )
                    )

    return failures, facts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--module', required=True, type=Path)
    parser.add_argument('--battery', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args(argv)

    battery = json.loads(args.battery.read_text(encoding='utf-8'))
    report = {'module': str(args.module), 'ok': False, 'cases': [], 'structure': {}, 'failures': []}

    try:
        module = load_module(args.module.resolve())
    except Exception as exc:  # noqa: BLE001
        report['failures'].append('import failed: {}: {}'.format(type(exc).__name__, exc))
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding='utf-8')
        print('WORKER FAIL: import failed: {}'.format(exc))
        return 2

    case_results, case_failures = run_cases(module, battery)
    structure_failures, facts = check_structure(module, args.module.resolve(), battery['context'])

    report['cases'] = case_results
    report['structure'] = facts
    report['failures'] = case_failures + structure_failures
    report['ok'] = not report['failures']

    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False, default=str), encoding='utf-8')
    print('worker {}: {} cases, {} structure facts, {} failure(s)'.format(
        args.module.name, len(case_results), len(facts), len(report['failures'])
    ))
    for failure in report['failures']:
        print('  FAIL:', failure)
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
