# -*- coding: utf-8 -*-
#
# Copyright (C) 2013 Vinay Sajip.
# Licensed to the Python Software Foundation under a contributor agreement.
# See LICENSE.txt and CONTRIBUTORS.txt.
#
import logging
import logging.handlers
import os
import re

from compat import unittest
from support import DistlibTestCase, TempdirManager, skip_unless_symlink

from distlib import DistlibException
from distlib.manifest import Manifest

logger = logging.getLogger(__name__)

HERE = os.path.abspath(os.path.dirname(__file__))


class ManifestTestCase(DistlibTestCase):

    def setUp(self):
        self.base = os.path.join(HERE, 'testsrc')
        self.manifest = Manifest(self.base)

    def get_files(self, files):
        return set([os.path.relpath(p, self.base) for p in files])

    def test_findall(self):
        mf = self.manifest
        mf.findall()
        actual = self.get_files(mf.allfiles)
        expected = set([
            '.hidden',
            'README.txt',
            'LICENSE',
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
            os.path.join('subdir', 'subsubdir', 'somedata.bin'),
            os.path.join('keep', 'keep.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_add(self):
        mf = self.manifest
        mf.add('README.txt')
        actual = self.get_files(mf.files)
        expected = set(['README.txt'])
        self.assertEqual(actual, expected)

    def test_add_many(self):
        mf = self.manifest
        mf.add_many(['README.txt', 'LICENSE'])
        actual = self.get_files(mf.files)
        expected = set(['README.txt', 'LICENSE'])
        self.assertEqual(actual, expected)

    def test_clear(self):
        mf = self.manifest
        mf.findall()
        mf.add('abc')
        self.assertTrue(mf.files)
        mf.clear()
        self.assertFalse(mf.files)
        self.assertFalse(mf.allfiles)

    def test_invalid(self):
        mf = self.manifest
        self.assertRaises(DistlibException, mf.process_directive, 'random abc')
        for directive in ('', ' ', '\t\r\n'):
            self.assertRaises(DistlibException, mf.process_directive, directive)
        for cmd in ('include', 'exclude', 'global-include', 'global-exclude'):
            self.assertRaises(DistlibException, mf.process_directive, cmd)
        for cmd in ('recursive-include', 'recursive-exclude'):
            s = '%s dir' % cmd
            self.assertRaises(DistlibException, mf.process_directive, s)
        for cmd in ('prune', 'graft'):
            self.assertRaises(DistlibException, mf.process_directive, cmd)
            s = '%s abc def' % cmd
            self.assertRaises(DistlibException, mf.process_directive, s)

    def test_default_action(self):
        mf = self.manifest
        mf.process_directive('*')
        actual = self.get_files(mf.files)
        expected = set(['.hidden', 'README.txt', 'LICENSE'])
        self.assertEqual(actual, expected)

    def test_include(self):
        mf = self.manifest
        mf.process_directive('include README.txt LICENSE')
        actual = self.get_files(mf.files)
        expected = set(['README.txt', 'LICENSE'])
        self.assertEqual(actual, expected)

    def test_exclude(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        mf.process_directive('exclude README.txt')
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_exclude_regex_str(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        mf._exclude_pattern(r'R.*\.txt', is_regex=True)
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_exclude_regex_re(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        mf._exclude_pattern(re.compile(r'R.*\.txt'), is_regex=True)
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_global_include(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        actual = self.get_files(mf.files)
        expected = set([
            'README.txt',
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_global_exclude(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        mf.process_directive('global-exclude *d*.txt')
        actual = self.get_files(mf.files)
        expected = set([
            'README.txt',
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_recursive_include(self):
        mf = self.manifest
        mf.process_directive('recursive-include subdir *.txt')
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_recursive_exclude(self):
        mf = self.manifest
        mf.process_directive('global-include *.txt')
        mf.process_directive('recursive-exclude subdir *d*.txt')
        actual = self.get_files(mf.files)
        expected = set([
            'README.txt',
            os.path.join('keep', 'keep.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_graft(self):
        mf = self.manifest
        mf.process_directive('graft keep')
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('keep', 'keep.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_prune(self):
        mf = self.manifest
        mf.process_directive('graft subdir')
        mf.process_directive('prune subdir/lose')
        actual = self.get_files(mf.files)
        expected = set([
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'subsubdir', 'somedata.bin'),
        ])
        self.assertEqual(actual, expected)

    def test_sorting(self):
        mf = self.manifest
        mf.process_directive('global-include *')
        actual = self.get_files(mf.sorted())
        expected = set([
            '.hidden',
            'LICENSE',
            'README.txt',
            os.path.join('subdir', 'somedata.txt'),
            os.path.join('subdir', 'lose', 'lose.txt'),
            os.path.join('subdir', 'subsubdir', 'somedata.bin'),
            os.path.join('keep', 'keep.txt'),
        ])
        self.assertEqual(actual, expected)

    def test_find_warnings(self):
        mf = self.manifest
        lines = (
            'include nonexistent',
            'exclude nonexistent',
            'global-include nonexistent',
            'global-exclude nonexistent',
            'recursive-include subdir nonexistent',
            'recursive-exclude subdir nonexistent',
            'graft nonexistent',
            'prune nonexistent',
        )
        h = logging.handlers.MemoryHandler(len(lines))
        dl_logger = logging.getLogger('distlib.manifest')
        dl_logger.addHandler(h)
        try:
            for line in lines:
                mf.process_directive(line)
        finally:
            dl_logger.removeHandler(h)
        h.close()
        actual = [r.getMessage() for r in h.buffer]
        expected = [
            "no files found matching 'nonexistent'",
            # "no previously-included files found matching 'nonexistent'",
            "no files found matching 'nonexistent' anywhere in distribution",
            # "no previously-included files matching 'nonexistent' found "
            #    "anywhere in distribution",
            "no files found matching 'nonexistent' under directory 'subdir'",
            # "no previously-included files matching 'nonexistent' found under "
            #    "directory 'subdir'",
            "no directories found matching 'nonexistent'",
            "no previously-included directories found matching 'nonexistent'",
        ]
        self.assertEqual(actual, expected)


class ManifestTrackingTestCase(TempdirManager, DistlibTestCase):
    """Tests for the optional directive provenance API."""

    def setUp(self):
        super(ManifestTrackingTestCase, self).setUp()
        self.base = self.mkdtemp()
        # Two ordinary subtrees holding same-named files in different
        # directories.  "stable" stays in the manifest; "later" is the
        # subtree which gets pruned and partly restored.
        for tree in ('stable', 'later'):
            os.makedirs(os.path.join(self.base, tree, 'nested'))
            self.write_file(os.path.join(self.base, tree, 'shared.txt'), tree)
            self.write_file(os.path.join(self.base, tree, 'only-%s.txt' % tree), tree)
            self.write_file(os.path.join(self.base, tree, 'nested', 'shared.txt'), tree)
        self.manifest = Manifest(self.base, track=True)

    def relative(self, names):
        return sorted(os.path.relpath(name, self.base).replace(os.sep, '/') for name in names)

    def members(self):
        return self.relative(self.manifest.files)

    def test_tracking_is_opt_in(self):
        plain = Manifest(self.base)
        self.assertFalse(plain.tracking)
        self.assertIsNone(plain.process_directive('recursive-include stable *'))
        self.assertEqual(plain.records(), [])
        self.assertEqual(plain.explain(), {})
        tracked = Manifest(self.base, track=True)
        self.assertTrue(tracked.tracking)
        record = tracked.process_directive('recursive-include stable *')
        self.assertIsNotNone(record)
        self.assertTrue(record.changed)
        self.assertEqual(tracked.records(), [record])

    def test_default_behaviour_unchanged(self):
        plain = Manifest(self.base)
        self.assertIsNone(plain.process_directive('recursive-include stable *.txt'))
        plain.process_directive('recursive-include later *.txt')
        plain.process_directive('prune later')
        plain.process_directive('include later/shared.txt')
        self.assertEqual(self.members_for(plain), ['later/shared.txt', 'stable/nested/shared.txt',
                                                    'stable/only-stable.txt', 'stable/shared.txt'])

    def members_for(self, manifest):
        return self.relative(manifest.files)

    def test_recursive_include_prune_restore(self):
        mf = self.manifest
        first = mf.process_directive('recursive-include stable *.txt')
        second = mf.process_directive('recursive-include later *.txt')
        third = mf.process_directive('prune later')
        fourth = mf.process_directive('include later/shared.txt')

        self.assertEqual(first.added, ['stable/nested/shared.txt', 'stable/only-stable.txt', 'stable/shared.txt'])
        self.assertEqual(second.added, ['later/nested/shared.txt', 'later/only-later.txt', 'later/shared.txt'])
        self.assertEqual(third.removed, ['later/nested/shared.txt', 'later/only-later.txt', 'later/shared.txt'])
        self.assertEqual(fourth.added, ['later/shared.txt'])
        self.assertEqual(self.members(), ['later/shared.txt', 'stable/nested/shared.txt',
                                          'stable/only-stable.txt', 'stable/shared.txt'])

        explanation = mf.explain_member('later/shared.txt')
        self.assertTrue(explanation.current)
        self.assertEqual(explanation.index, 3)
        self.assertEqual(explanation.action, 'add')
        self.assertEqual([event['action'] for event in explanation.history], ['add', 'remove', 'add'])
        self.assertEqual(explanation.added_by, (1, 3))
        self.assertEqual(explanation.removed_by, (2,))

        gone = mf.explain_member('later/only-later.txt')
        self.assertFalse(gone.current)
        self.assertEqual(gone.action, 'remove')
        self.assertEqual(gone.index, 2)
        self.assertEqual(gone.history[-1]['directive'], 'prune later')

        # Only relative names are exposed by the tracking API.
        for name in mf.explain():
            self.assertFalse(os.path.isabs(name))
            self.assertNotIn(self.base, name)

    def test_directive_order_swap_changes_winner(self):
        # Prune then restore: the explicit include is the last effective rule.
        pruned_first = Manifest(self.base, track=True)
        pruned_first.process_directive('recursive-include stable *.txt')
        pruned_first.process_directive('recursive-include later *.txt')
        pruned_first.process_directive('prune later')
        restore = pruned_first.process_directive('include later/shared.txt')
        explain_pruned_first = pruned_first.explain_member('later/shared.txt')
        self.assertEqual(explain_pruned_first.action, 'add')
        self.assertEqual(explain_pruned_first.index, restore.index)
        self.assertTrue(pruned_first.explain_member('later/only-later.txt').current is False)

        # Restore then prune: the prune is the last effective rule, so the
        # same restore directive now matches but changes nothing.
        restored_first = Manifest(self.base, track=True)
        restored_first.process_directive('recursive-include stable *.txt')
        restored_first.process_directive('recursive-include later *.txt')
        restore2 = restored_first.process_directive('include later/shared.txt')
        prune2 = restored_first.process_directive('prune later')
        explain_restored_first = restored_first.explain_member('later/shared.txt')
        self.assertEqual(explain_restored_first.action, 'remove')
        self.assertEqual(explain_restored_first.index, prune2.index)
        self.assertFalse(explain_restored_first.current)
        self.assertFalse(restore2.changed)
        self.assertTrue(restore2.noop)
        self.assertEqual(restore2.matched, ['later/shared.txt'])
        self.assertEqual(restore2.added, [])
        self.assertEqual(restore2.removed, [])
        self.assertEqual(restore2.matched_only, ['later/shared.txt'])
        self.assertEqual(prune2.removed, ['later/nested/shared.txt', 'later/only-later.txt',
                                          'later/shared.txt'])
        self.assertIn(restore2.index, explain_restored_first.matched_only)

        # The final member lists differ: one keeps the file, the other does not.
        self.assertIn('later/shared.txt', self.members_for(pruned_first))
        self.assertNotIn('later/shared.txt', self.members_for(restored_first))

        changed_pruned_first = [record.index for record in pruned_first.changed_records()]
        changed_restored_first = [record.index for record in restored_first.changed_records()]
        self.assertEqual(changed_pruned_first, [0, 1, 2, 3])
        self.assertEqual(changed_restored_first, [0, 1, 3])

    def test_pattern_helper_without_directive_is_tracked(self):
        mf = self.manifest
        mf._include_pattern('*.txt', prefix='stable')
        record = mf.records()[0]
        self.assertIsNone(record.directive)
        self.assertEqual(record.action, 'recursive-include')
        self.assertEqual(record.directory, 'stable')
        self.assertEqual(record.added, ['stable/nested/shared.txt', 'stable/only-stable.txt',
                                        'stable/shared.txt'])
        explanation = mf.explain_member('stable/shared.txt')
        self.assertEqual(explanation.added_by, (0,))
        self.assertIsNone(explanation.directive)

    def test_enable_tracking_later(self):
        mf = Manifest(self.base)
        mf.process_directive('include stable/shared.txt')
        mf.enable_tracking()
        record = mf.process_directive('include later/shared.txt')
        self.assertEqual(mf.records(), [record])
        self.assertEqual(record.index, 0)
        self.assertEqual(record.added, ['later/shared.txt'])
        # The earlier untracked member is still explainable by membership.
        explanation = mf.explain_member('stable/shared.txt')
        self.assertTrue(explanation.current)
        self.assertEqual(explanation.history, [])

    def test_repeated_include_is_matched_only(self):
        mf = self.manifest
        mf.process_directive('recursive-include stable *.txt')
        repeat = mf.process_directive('recursive-include stable *.txt')
        self.assertFalse(repeat.changed)
        self.assertTrue(repeat.noop)
        self.assertEqual(repeat.added, [])
        self.assertEqual(repeat.matched_only, ['stable/nested/shared.txt', 'stable/only-stable.txt',
                                              'stable/shared.txt'])
        explanation = mf.explain_member('stable/shared.txt')
        self.assertEqual(explanation.added_by, (0,))
        self.assertEqual(explanation.matched_only, (1,))
        self.assertEqual(mf.matched_only_records(), [repeat])

    def test_outside_paths_are_not_exposed(self):
        mf = self.manifest
        mf.process_directive('recursive-include stable *.txt')
        mf.add(os.path.join(self.base, 'stable', '..', '..', 'outside.txt'))
        for name in mf.explain():
            self.assertFalse(os.path.isabs(name))
            self.assertNotIn(os.pardir, name.split('/'))
            self.assertNotIn(self.base, name)
        with self.assertRaises(ValueError):
            mf.explain_member(os.path.join(self.base, '..', 'outside.txt'))

    def test_final_members_and_clear(self):
        mf = self.manifest
        mf.process_directive('recursive-include stable *.txt')
        mf.process_directive('recursive-include later *.txt')
        mf.process_directive('prune later')
        mf.add('manual.txt')
        final = mf.explain_final_members()
        self.assertEqual(sorted(final), ['manual.txt', 'stable/nested/shared.txt',
                                         'stable/only-stable.txt', 'stable/shared.txt'])
        self.assertTrue(all(item.current for item in final.values()))
        self.assertEqual(final['manual.txt'].history, [dict(index=None, action='add', directive=None)])
        self.assertIsNone(final['manual.txt'].index)
        self.assertEqual(final['manual.txt'].action, 'add')
        mf.clear()
        self.assertEqual(mf.records(), [])
        self.assertEqual(mf.explain(), {})
        self.assertEqual(mf.files, set())


class ManifestSymlinkTestCase(TempdirManager, DistlibTestCase):

    def setUp(self):
        super(ManifestSymlinkTestCase, self).setUp()
        self.base = self.mkdtemp()
        self.manifest = Manifest(self.base)

    @skip_unless_symlink
    def test_findall_file_symlinks(self):
        target = os.path.join(self.base, 'actual.txt')
        self.write_file(target)
        os.symlink('actual.txt', os.path.join(self.base, 'relative.txt'))
        os.symlink(target, os.path.join(self.base, 'absolute.txt'))
        os.symlink('relative.txt', os.path.join(self.base, 'chained.txt'))
        self.manifest.findall()
        expected = set(os.path.join(self.base, name) for name in
                       ('actual.txt', 'relative.txt', 'absolute.txt', 'chained.txt'))
        self.assertEqual(set(self.manifest.allfiles), expected)

    @skip_unless_symlink
    def test_include_file_symlink(self):
        self.write_file(os.path.join(self.base, 'actual.txt'))
        link = os.path.join(self.base, 'LICENSE')
        os.symlink('actual.txt', link)
        self.manifest.process_directive('include LICENSE')
        self.assertEqual(self.manifest.sorted(), [link])

    @skip_unless_symlink
    def test_findall_skips_directory_and_broken_symlinks(self):
        directory = self.mkdtemp()
        self.write_file(os.path.join(directory, 'outside.txt'))
        os.symlink(directory, os.path.join(self.base, 'directory'))
        os.symlink('.', os.path.join(self.base, 'loop'))
        os.symlink('missing.txt', os.path.join(self.base, 'broken.txt'))
        self.manifest.findall()
        self.assertEqual(self.manifest.allfiles, [])


if __name__ == '__main__':  # pragma: no cover
    unittest.main()
