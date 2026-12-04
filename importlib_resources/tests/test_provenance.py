import pathlib
import shutil
import tempfile
import unittest

from importlib_resources import abc
from importlib_resources._provenance import (
    Receipt,
    ReceiptState,
    ResourceProvenance,
    trace_resources,
)
from importlib_resources.readers import MultiplexedPath

from ._path import build

fragment_a = {
    'only_a.txt': 'from A',
    'shared.txt': 'shared from A',
    'shared': {'data.txt': 'A data'},
    # A contributes a directory at the clashing name.
    'clash': {'inner.txt': 'inside A directory'},
}

fragment_b = {
    'only_b.txt': 'from B',
    'shared.txt': 'shared from B',
    'shared': {'data.txt': 'B data'},
    # B contributes a *file* at the same clashing name.
    'clash': 'B clash file',
}


class ProvenanceSetup(unittest.TestCase):
    def setUp(self):
        self.temp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.temp)
        self.root_a = self.temp / 'frag_a' / 'nspkg'
        self.root_b = self.temp / 'frag_b' / 'nspkg'
        self.root_a.mkdir(parents=True)
        self.root_b.mkdir(parents=True)
        build(fragment_a, self.root_a)
        build(fragment_b, self.root_b)

    def trace(self, order):
        fragments = (
            (self.root_a, self.root_b)
            if order == 'AB'
            else (
                self.root_b,
                self.root_a,
            )
        )
        return trace_resources(MultiplexedPath(*fragments))

    def by_name(self, provenance):
        return {entry.name: entry for entry in provenance.root.iterdir()}


class ReceiptLifecycleTest(ProvenanceSetup):
    def test_listed_by_default(self):
        provenance = self.trace('AB')
        entries = self.by_name(provenance)
        for entry in entries.values():
            self.assertIs(entry.receipt.state, ReceiptState.listed)
            self.assertTrue(entry.receipt.is_listed)
            self.assertFalse(entry.receipt.is_opened)

    def test_open_transitions_receipt_state(self):
        provenance = self.trace('AB')
        shared = provenance.root.joinpath('shared.txt')
        self.assertTrue(shared.receipt.is_listed)
        with shared.open() as stream:
            self.assertEqual(stream.read(), 'shared from A')
        self.assertTrue(shared.receipt.is_opened)
        # A merely listed neighbor is unaffected.
        self.assertTrue(provenance.receipt('only_a.txt').is_listed)

    def test_read_bytes_marks_opened(self):
        provenance = self.trace('AB')
        shared = provenance.root.joinpath('shared.txt')
        self.assertEqual(shared.read_bytes(), b'shared from A')
        self.assertIs(shared.receipt.state, ReceiptState.opened)

    def test_failed_open_keeps_listed_state(self):
        provenance = self.trace('AB')
        clash = provenance.root.joinpath('clash')
        self.assertTrue(clash.is_dir())
        with self.assertRaises(OSError):
            clash.read_text()
        self.assertTrue(clash.receipt.is_listed)


class MergeAndSourceTest(ProvenanceSetup):
    def test_merged_listing(self):
        provenance = self.trace('AB')
        self.assertEqual(
            set(self.by_name(provenance)),
            {'only_a.txt', 'only_b.txt', 'shared.txt', 'shared', 'clash'},
        )

    def test_unique_entry_has_single_origin(self):
        provenance = self.trace('AB')
        only_a = provenance.receipt('only_a.txt')
        self.assertIsInstance(only_a, Receipt)
        self.assertEqual(len(only_a.origins), 1)
        self.assertEqual(only_a.source, self.root_a / 'only_a.txt')
        only_b = provenance.receipt('only_b.txt')
        self.assertEqual(only_b.source, self.root_b / 'only_b.txt')

    def test_duplicate_entry_records_all_origins(self):
        provenance = self.trace('AB')
        shared = provenance.receipt('shared.txt')
        self.assertEqual(len(shared.origins), 2)
        self.assertEqual(
            [pathlib.Path(str(origin)) for origin in shared.origins],
            [self.root_a / 'shared.txt', self.root_b / 'shared.txt'],
        )

    def test_first_fragment_wins_in_each_order(self):
        ab = self.trace('AB')
        self.assertEqual(ab.receipt('shared.txt').source, self.root_a / 'shared.txt')
        with ab.open('shared.txt') as stream:
            self.assertEqual(stream.read(), 'shared from A')

        ba = self.trace('BA')
        self.assertEqual(ba.receipt('shared.txt').source, self.root_b / 'shared.txt')
        with ba.open('shared.txt') as stream:
            self.assertEqual(stream.read(), 'shared from B')

    def test_directory_clash_resolves_to_first_fragment(self):
        # A (directory) first: the merged entry is a directory and cannot be
        # read as a file, even though B has a file at the same name.
        ab = self.trace('AB')
        clash_ab = ab.receipt('clash')
        self.assertEqual(len(clash_ab.origins), 2)
        self.assertTrue(clash_ab.source.is_dir())
        self.assertTrue(ab.root.joinpath('clash').is_dir())
        with self.assertRaises(OSError):
            ab.open('clash')
        # The directory's own contents remain reachable.
        self.assertEqual(
            ab.root.joinpath('clash', 'inner.txt').read_text(),
            'inside A directory',
        )

        # B (file) first: the file wins and is directly readable.
        ba = self.trace('BA')
        clash_ba = ba.receipt('clash')
        self.assertTrue(clash_ba.source.is_file())
        self.assertTrue(ba.root.joinpath('clash').is_file())
        with ba.open('clash') as stream:
            self.assertEqual(stream.read(), 'B clash file')

    def test_nested_merge_keeps_provenance(self):
        ab = self.trace('AB')
        data = ab.receipt('shared', 'data.txt')
        self.assertEqual(len(data.origins), 2)
        self.assertEqual(data.source, self.root_a / 'shared' / 'data.txt')
        with ab.open('shared', 'data.txt') as stream:
            self.assertEqual(stream.read(), 'A data')

        ba = self.trace('BA')
        self.assertEqual(
            ba.receipt('shared', 'data.txt').source,
            self.root_b / 'shared' / 'data.txt',
        )
        with ba.open('shared', 'data.txt') as stream:
            self.assertEqual(stream.read(), 'B data')


class TracedPathContractTest(ProvenanceSetup):
    def test_is_traversable(self):
        provenance = self.trace('AB')
        self.assertIsInstance(provenance.root, abc.Traversable)
        for entry in provenance.root.iterdir():
            self.assertIsInstance(entry, abc.Traversable)

    def test_name_and_path(self):
        provenance = self.trace('AB')
        receipt = provenance.receipt('shared', 'data.txt')
        self.assertEqual(receipt.name, 'data.txt')
        self.assertEqual(receipt.path, 'nspkg/shared/data.txt')
        self.assertEqual(provenance.root.joinpath('shared').name, 'shared')

    def test_joinpath_no_descendants_returns_self(self):
        provenance = self.trace('AB')
        self.assertIs(provenance.root.joinpath(), provenance.root)

    def test_missing_entry_raises_traversal_error(self):
        provenance = self.trace('AB')
        with self.assertRaises(abc.TraversalError):
            provenance.root.joinpath('does-not-exist')

    def test_receipts_ledger_deduplicates_entries(self):
        provenance = self.trace('AB')
        list(provenance.root.iterdir())
        # Re-listing must not create duplicate receipts for the same path.
        list(provenance.root.iterdir())
        paths = [receipt.path for receipt in provenance.receipts()]
        self.assertEqual(len(paths), len(set(paths)))

    def test_construct_with_plain_traversable(self):
        provenance = ResourceProvenance(self.root_a)
        names = {entry.name for entry in provenance.root.iterdir()}
        self.assertIn('only_a.txt', names)
        self.assertNotIn('only_b.txt', names)


if __name__ == '__main__':
    unittest.main()
