#-------------------------------------------------------------------------------
# Regression tests for DWARF range-table truncation causing cross-CU drift.
#
# Covers both DWARF v4 (.debug_ranges) and DWARF v5 (.debug_rnglists) with
# synthetic corpora that place a half-preserved CU table immediately before
# two healthy units' tables. Asserts that:
#   * still-provable ranges are exact for healthy and damaged units;
#   * the damaged unit never receives intervals from adjacent CUs;
#   * strict calls raise a diagnostic carrying CU + read boundary;
#   * sequential summary and random address lookup agree;
#   * the scripts/dwarf_coverage.py terminal tool reports the same.
#
# This code is in the public domain
#-------------------------------------------------------------------------------
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dwarf_range_drift_fixture import (  # noqa: E402
    ALPHA_INTERVALS,
    BETA_INTERVALS,
    GAMMA_BASE,
    GAMMA_INTERVALS,
    GAMMA_PROVABLE_INTERVALS,
    build_corpus,
)

from elftools.common.exceptions import DWARFError, ELFParseError  # noqa: E402
from elftools.dwarf.coverage import (  # noqa: E402
    CoverageIndex,
    iter_function_coverage,
    resolve_range_entries,
)
from elftools.dwarf.ranges import RangeListTruncatedError  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, 'scripts', 'dwarf_coverage.py')


def _open_dwarfinfo(path):
    stream = open(path, 'rb')
    try:
        elffile = ELFFile(stream)
        return elffile.get_dwarf_info()
    finally:
        # All DWARF sections are copied into in-memory streams, so the file
        # handle can be closed once get_dwarf_info() returns.
        stream.close()


def _cu_by_name(dwarfinfo, name):
    for cu in dwarfinfo.iter_CUs():
        value = cu.get_top_DIE().attributes['DW_AT_name'].value
        if isinstance(value, bytes):
            value = value.decode('utf-8', 'replace')
        if value == name:
            return cu
    raise KeyError(name)


def _resolved(outcome_entries, base):
    return [(interval.begin, interval.end)
            for interval in resolve_range_entries(outcome_entries, base)]


class RangeDriftCoreTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _corpus(self, version, mode):
        path = os.path.join(self.tmpdir, f'corpus_v{version}_{mode}.elf')
        truth = build_corpus(path, version, mode)
        return path, truth

    def test_drift_keeps_only_own_provable_prefix(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path, truth = self._corpus(version, 'drift')
                di = _open_dwarfinfo(path)
                ranges = di.range_lists()

                gamma = _cu_by_name(di, 'cu_gamma')
                gamma_off = truth['range_offsets']['gamma']
                outcome = ranges.get_range_list_outcome_at_offset(gamma_off, gamma)

                self.assertFalse(outcome.complete)
                self.assertEqual(outcome.diagnostic.reason, 'foreign_table')
                self.assertEqual(outcome.diagnostic.list_offset, gamma_off)
                self.assertEqual(outcome.diagnostic.boundary_offset,
                                 truth['range_offsets']['alpha'])
                self.assertEqual(outcome.diagnostic.cu_offset,
                                 truth['cu_offsets']['cu_gamma'])
                self.assertEqual(
                    _resolved(outcome.entries, GAMMA_BASE),
                    GAMMA_PROVABLE_INTERVALS)

                for cu_name, key, intervals, base in (
                        ('cu_alpha', 'alpha', ALPHA_INTERVALS, ALPHA_INTERVALS[0][0]),
                        ('cu_beta', 'beta', BETA_INTERVALS, BETA_INTERVALS[0][0])):
                    cu = _cu_by_name(di, cu_name)
                    off = truth['range_offsets'][key]
                    healthy = ranges.get_range_list_outcome_at_offset(off, cu)
                    self.assertTrue(healthy.complete, healthy.diagnostic)
                    self.assertEqual(_resolved(healthy.entries, base), intervals)

    def test_strict_api_raises_rich_boundary_error(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path, truth = self._corpus(version, 'drift')
                di = _open_dwarfinfo(path)
                ranges = di.range_lists()
                gamma = _cu_by_name(di, 'cu_gamma')
                gamma_off = truth['range_offsets']['gamma']

                with self.assertRaises(RangeListTruncatedError) as ctx:
                    ranges.get_range_list_at_offset(gamma_off, gamma)
                error = ctx.exception
                self.assertIsInstance(error, DWARFError)
                self.assertIsInstance(error, ELFParseError)
                self.assertEqual(error.reason, 'foreign_table')
                self.assertEqual(error.list_offset, gamma_off)
                self.assertEqual(error.boundary_offset,
                                 truth['range_offsets']['alpha'])
                self.assertEqual(error.cu_offset, truth['cu_offsets']['cu_gamma'])
                self.assertEqual(
                    _resolved(error.recovered, GAMMA_BASE),
                    GAMMA_PROVABLE_INTERVALS)
                # The diagnostic text is keyed by unit and read boundary.
                self.assertIn('0x%x' % error.cu_offset, str(error))
                self.assertIn('0x%x' % error.boundary_offset, str(error))
                self.assertIn('another CU', str(error))

    def test_healthy_control_returns_all_intervals(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path, truth = self._corpus(version, 'healthy')
                di = _open_dwarfinfo(path)
                ranges = di.range_lists()
                for cu_name, key, intervals, base in (
                        ('cu_alpha', 'alpha', ALPHA_INTERVALS, ALPHA_INTERVALS[0][0]),
                        ('cu_beta', 'beta', BETA_INTERVALS, BETA_INTERVALS[0][0]),
                        ('cu_gamma', 'gamma', GAMMA_INTERVALS, GAMMA_BASE)):
                    cu = _cu_by_name(di, cu_name)
                    outcome = ranges.get_range_list_outcome_at_offset(
                        truth['range_offsets'][key], cu)
                    self.assertTrue(outcome.complete, outcome.diagnostic)
                    self.assertIsNone(outcome.diagnostic)
                    self.assertEqual(_resolved(outcome.entries, base), intervals)

    def test_eof_truncation_reports_section_boundary(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path, truth = self._corpus(version, 'eof')
                di = _open_dwarfinfo(path)
                ranges = di.range_lists()
                gamma = _cu_by_name(di, 'cu_gamma')
                outcome = ranges.get_range_list_outcome_at_offset(0, gamma)
                self.assertFalse(outcome.complete)
                self.assertIn(outcome.diagnostic.reason,
                              ('section_end', 'short_read'))
                self.assertEqual(outcome.diagnostic.boundary_offset,
                                 truth['range_section_size'])
                self.assertEqual(
                    _resolved(outcome.entries, GAMMA_BASE),
                    GAMMA_PROVABLE_INTERVALS)

    def test_iter_range_lists_does_not_cross_unit(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path, _truth = self._corpus(version, 'drift')
                di = _open_dwarfinfo(path)
                ranges = di.range_lists()
                lists = list(ranges.iter_range_lists())
                # Referenced offsets sort as gamma(0), alpha, beta; the first
                # yielded list is the damaged gamma list and must be prefix.
                self.assertEqual(len(lists), 3)
                self.assertEqual(
                    _resolved(lists[0], GAMMA_BASE),
                    GAMMA_PROVABLE_INTERVALS)


class SequentialRandomConsistencyTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _probe_addresses(self):
        probes = set()
        for address in range(0x400000, 0x407000, 0x10):
            probes.add(address)
        for begin, end in ALPHA_INTERVALS + BETA_INTERVALS + GAMMA_INTERVALS:
            probes.update((begin, begin + 1, end - 1, end))
        rng = random.Random(77724)
        for _ in range(500):
            probes.add(rng.randrange(0x400000, 0x408000))
        return sorted(probes)

    def test_sequential_summary_matches_random_lookup(self):
        probes = self._probe_addresses()
        for version in (4, 5):
            for mode in ('healthy', 'drift', 'eof'):
                with self.subTest(version=version, mode=mode):
                    path = os.path.join(self.tmpdir,
                                        f'c_v{version}_{mode}.elf')
                    build_corpus(path, version, mode)
                    di = _open_dwarfinfo(path)
                    records = list(iter_function_coverage(di))
                    index = CoverageIndex.build(di)

                    for address in probes:
                        sequential = {
                            (record.cu_offset, record.die_offset)
                            for record in records
                            if any(interval.begin <= address < interval.end
                                   for interval in record.intervals)
                        }
                        random_hits = {
                            (record.cu_offset, record.die_offset)
                            for record in index.lookup(address)
                        }
                        self.assertEqual(sequential, random_hits,
                                         f'address {address:#x}')

    def test_drift_address_ownership(self):
        for version in (4, 5):
            with self.subTest(version=version):
                path = os.path.join(self.tmpdir, f'ownership_v{version}.elf')
                build_corpus(path, version, 'drift')
                di = _open_dwarfinfo(path)
                index = CoverageIndex.build(di)

                for address, expected_cu in (
                        (0x401100, 'cu_alpha'),
                        (0x402100, 'cu_alpha'),
                        (0x403100, 'cu_beta'),
                        (0x404100, 'cu_beta'),
                        (0x405100, 'cu_gamma')):
                    hits = index.lookup(address)
                    self.assertEqual([record.cu_name for record in hits],
                                     [expected_cu], hex(address))

                # The lost second gamma interval is not fabricated...
                self.assertEqual(index.lookup(0x406100), [])
                # ...and no healthy address is ever attributed to gamma.
                for begin, end in ALPHA_INTERVALS + BETA_INTERVALS:
                    for address in (begin, (begin + end) // 2, end - 1):
                        self.assertNotIn(
                            'cu_gamma',
                            [record.cu_name for record in index.lookup(address)],
                            hex(address))

    def test_real_repo_binary_smoke(self):
        sample = os.path.join(ROOT, 'test', 'testfiles_for_unittests',
                              'sample_exe64.elf')
        if not os.path.exists(sample):
            self.skipTest('sample_exe64.elf not present')
        di = _open_dwarfinfo(sample)
        records = list(iter_function_coverage(di))
        index = CoverageIndex.build(di)
        # Every non-empty catalog interval must be findable at its midpoint.
        checked = 0
        for record in records:
            for interval in record.intervals:
                if interval.end <= interval.begin:
                    continue  # degenerate zero-length range has no half-open point
                address = (interval.begin + interval.end) // 2
                hits = index.lookup(address)
                checked += 1
                self.assertTrue(any(r.die_offset == record.die_offset
                                    for r in hits))
        self.assertGreater(checked, 0)


class CoverageCliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name
        self.env = dict(os.environ)
        self.env['PYTHONPATH'] = ROOT + os.pathsep + self.env.get('PYTHONPATH', '')

    def tearDown(self):
        self._tmp.cleanup()

    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, CLI, *args],
            cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=120)

    def test_summary_json_reports_diagnostic_boundary(self):
        path = os.path.join(self.tmpdir, 'cli_v5_drift.elf')
        truth = build_corpus(path, 5, 'drift')
        result = self._run_cli('summary', path, '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        gamma = next(r for r in payload['records'] if r['cu_name'] == 'cu_gamma')
        self.assertFalse(gamma['complete'])
        self.assertEqual(gamma['intervals'], [['0x405000', '0x405200']])
        self.assertEqual(gamma['diagnostic']['reason'], 'foreign_table')
        self.assertEqual(gamma['diagnostic']['boundary_offset'],
                         hex(truth['range_offsets']['alpha']))
        self.assertEqual(gamma['diagnostic']['cu_offset'],
                         hex(truth['cu_offsets']['cu_gamma']))

    def test_strict_exit_code(self):
        drift = os.path.join(self.tmpdir, 'strict_drift.elf')
        healthy = os.path.join(self.tmpdir, 'strict_healthy.elf')
        build_corpus(drift, 4, 'drift')
        build_corpus(healthy, 4, 'healthy')
        self.assertEqual(self._run_cli('summary', drift, '--strict').returncode, 2)
        self.assertEqual(self._run_cli('summary', healthy, '--strict').returncode, 0)

    def test_lookup_text_diagnostic_on_stderr(self):
        path = os.path.join(self.tmpdir, 'cli_v4_drift.elf')
        truth = build_corpus(path, 4, 'drift')
        result = self._run_cli('lookup', path, '0x401100', '0x405100', '0x406100')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('address 0x401100 -> cu_alpha', result.stdout)
        self.assertIn('address 0x405100 -> cu_gamma', result.stdout)
        self.assertIn('[TRUNCATED]', result.stdout)
        self.assertIn('address 0x406100 -> no provable', result.stdout)
        self.assertIn('DIAGNOSTIC', result.stderr)
        self.assertIn(f"boundary_offset={hex(truth['range_offsets']['alpha'])}",
                      result.stderr)

    def test_lookup_json_consistency(self):
        path = os.path.join(self.tmpdir, 'cli_lookup.elf')
        build_corpus(path, 4, 'drift')
        result = self._run_cli('lookup', path, '0x403100', '0x405100', '--json')
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        by_address = {query['address']: query['matches']
                       for query in payload['queries']}
        self.assertEqual([m['cu_name'] for m in by_address['0x403100']],
                         ['cu_beta'])
        gamma_hits = by_address['0x405100']
        self.assertEqual([m['cu_name'] for m in gamma_hits], ['cu_gamma'])
        self.assertFalse(gamma_hits[0]['complete'])


if __name__ == '__main__':
    unittest.main()
