##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Tests for managed type migration during an export/import.

The scenario mirrors moving classes out of an old archive into new modules:

* two objects (``Alpha`` and ``Beta``) share one dependency (``Dep``);
* the shared dependency points back at one of the two objects;
* a separate record uses a class that is neither mapped nor present in the
  target environment.

Importing with an explicit type mapping must rewrite the classes while
keeping object identity and persistent references.  An unmappable type must
abort the whole import atomically, leaving no partial object chain, while the
original archive stays openable read-only for inspection.
"""

import os
import shutil
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stderr
from io import BytesIO
from io import StringIO

import persistent
import transaction

import ZODB
from ZODB import broken
from ZODB.FileStorage import FileStorage
from ZODB.MappingStorage import DB as MappingDB
from ZODB.migration import TypeMapper
from ZODB.POSException import TypeMigrationError


# --------------------------------------------------------------------------
# Synthetic "old archive" and "new library" modules.  These are created and
# torn down for every test so the suite is independent of installed code.
# --------------------------------------------------------------------------

def _register_module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    sys.modules[name] = module
    return module


def _persistent_class(name, module_name, init=None):
    namespace = {'__module__': module_name}
    if init is not None:
        namespace['__init__'] = init
    return type(name, (persistent.Persistent,), namespace)


def _tag_init(self, tag=None):
    self.tag = tag


class ManagedTypeMigrationTest(unittest.TestCase):

    # Dotted names as they appear in the legacy archive.
    OLD_DEP = 'oldarchive.legacy.OldDep'
    OLD_ALPHA = 'oldarchive.legacy.OldAlpha'
    OLD_BETA = 'oldarchive.legacy.OldBeta'
    GONE = 'oldarchive.gone.Unregistered'

    NEW_DEP = 'newlib.models.Dep'
    NEW_ALPHA = 'newlib.models.Alpha'
    NEW_BETA = 'newlib.models.Beta'

    def setUp(self):
        # Stale broken classes from other tests must not make a genuinely
        # missing type look resolvable.
        broken.broken_cache.clear()
        self.tmpdir = tempfile.mkdtemp(prefix='zodb-migration-')
        self._modules = []
        self._build_new_library()
        self._build_old_archive()
        self.source_path = os.path.join(self.tmpdir, 'source.fs')
        self._build_source_archive()

    def tearDown(self):
        transaction.abort()
        for name in self._modules:
            sys.modules.pop(name, None)
        broken.broken_cache.clear()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    # -- fixture construction ------------------------------------------------

    def _build_new_library(self):
        new_pkg = _register_module('newlib')
        models = _register_module('newlib.models')
        new_pkg.models = models
        self._modules.extend(['newlib', 'newlib.models'])

        self.Dep = _persistent_class('Dep', 'newlib.models', _tag_init)
        self.Alpha = _persistent_class('Alpha', 'newlib.models')
        self.Beta = _persistent_class('Beta', 'newlib.models')
        models.Dep = self.Dep
        models.Alpha = self.Alpha
        models.Beta = self.Beta

    def _build_old_archive(self):
        old_pkg = _register_module('oldarchive')
        legacy = _register_module('oldarchive.legacy')
        gone = _register_module('oldarchive.gone')
        old_pkg.legacy = legacy
        old_pkg.gone = gone
        self._modules.extend(
            ['oldarchive', 'oldarchive.legacy', 'oldarchive.gone'])

        self.OldDep = _persistent_class(
            'OldDep', 'oldarchive.legacy', _tag_init)
        self.OldAlpha = _persistent_class('Alpha', 'oldarchive.legacy')
        # Keep the legacy class name distinct from the target name.
        self.OldAlpha.__name__ = 'OldAlpha'
        self.OldBeta = _persistent_class('Beta', 'oldarchive.legacy')
        self.OldBeta.__name__ = 'OldBeta'
        self.Unregistered = _persistent_class(
            'Unregistered', 'oldarchive.gone')
        legacy.OldDep = self.OldDep
        legacy.OldAlpha = self.OldAlpha
        legacy.OldBeta = self.OldBeta
        gone.Unregistered = self.Unregistered

    def _build_source_archive(self):
        db = ZODB.DB(FileStorage(self.source_path))
        conn = db.open()
        transaction.begin()
        # Two objects sharing one dependency; the dependency points back to
        # the first object.
        dep = self.OldDep('shared-dependency')
        alpha = self.OldAlpha()
        alpha.name = 'alpha'
        alpha.dep = dep
        beta = self.OldBeta()
        beta.name = 'beta'
        beta.dep = dep
        dep.back = alpha

        ghost = self.Unregistered()
        ghost.note = 'no mapping available'

        root = conn.root()
        root['alpha'] = alpha
        root['beta'] = beta
        root['ghost'] = ghost
        transaction.commit()
        conn.close()
        db.close()

        # Reachable graph without the unregistered record.
        self.clean_stream = self._export('alpha')
        # Graph that also pulls in the unregistered record.
        self.bad_stream = self._export_with_ghost()

    def _open_source(self, read_only=False):
        return ZODB.DB(FileStorage(self.source_path, read_only=read_only))

    def _export(self, root_key):
        db = self._open_source()
        try:
            conn = db.open()
            obj = conn.root()[root_key]
            stream = BytesIO()
            conn.exportFile(obj._p_oid, stream)
            stream.seek(0)
            conn.close()
            return stream
        finally:
            db.close()

    def _export_with_ghost(self):
        db = self._open_source()
        try:
            conn = db.open()
            transaction.begin()
            alpha = conn.root()['alpha']
            alpha.ghost = conn.root()['ghost']
            transaction.commit()
            stream = BytesIO()
            conn.exportFile(alpha._p_oid, stream)
            stream.seek(0)
            # Drop the extra reference so the on-disk archive used by the
            # read-only checks keeps its original, minimal shape.
            transaction.begin()
            del alpha.ghost
            transaction.commit()
            conn.close()
            return stream
        finally:
            db.close()

    def _type_mapping(self):
        return {
            self.OLD_DEP: self.NEW_DEP,
            self.OLD_ALPHA: self.Alpha,
            self.OLD_BETA: self.NEW_BETA,
        }

    def _new_target_db(self, name='target.fs'):
        return ZODB.DB(FileStorage(os.path.join(self.tmpdir, name)))

    # -- tests ----------------------------------------------------------------

    def test_migrates_types_and_keeps_identity_and_references(self):
        db = self._new_target_db()
        try:
            conn = db.open()
            transaction.begin()
            imported = conn.importFile(
                self.clean_stream, type_mapping=self._type_mapping())
            conn.root()['imported'] = imported
            transaction.commit()

            # In-session: classes are rewritten, sharing and the
            # back-reference keep their identity.
            self.assertIs(type(imported), self.Alpha)
            self.assertIs(type(imported.dep), self.Dep)
            self.assertIs(imported.dep.back, imported)
            self.assertEqual(imported.dep.tag, 'shared-dependency')
            conn.close()
        finally:
            db.close()

        # Reopen the target database and inspect what was actually persisted.
        db = self._new_target_db()
        try:
            conn = db.open()
            alpha = conn.root()['imported']
            self.assertIs(type(alpha), self.Alpha)
            self.assertIs(type(alpha.dep), self.Dep)
            # The persistent reference survives a full close/reopen and the
            # dependency still points back to the migrated alpha.
            self.assertIs(alpha.dep.back, alpha)
            self.assertEqual(alpha.name, 'alpha')
            self.assertEqual(alpha.dep.tag, 'shared-dependency')
            conn.close()
        finally:
            db.close()

    def test_two_objects_share_one_migrated_dependency(self):
        # Export the full graph containing both Alpha and Beta in one stream
        # by exporting a temporary mapping holding both.
        db = self._open_source()
        try:
            conn = db.open()
            transaction.begin()
            holder = persistent.mapping.PersistentMapping()
            holder['alpha'] = conn.root()['alpha']
            holder['beta'] = conn.root()['beta']
            conn.root()['holder'] = holder
            transaction.commit()
            stream = BytesIO()
            conn.exportFile(holder._p_oid, stream)
            stream.seek(0)
            transaction.begin()
            del conn.root()['holder']
            transaction.commit()
            conn.close()
        finally:
            db.close()

        target = self._new_target_db('shared.fs')
        try:
            conn = target.open()
            transaction.begin()
            holder = conn.importFile(stream, type_mapping=self._type_mapping())
            conn.root()['holder'] = holder
            transaction.commit()
            conn.close()
        finally:
            target.close()

        # Reopen the target to prove the shared reference was persisted.
        target = self._new_target_db('shared.fs')
        try:
            conn = target.open()
            holder = conn.root()['holder']
            alpha = holder['alpha']
            beta = holder['beta']
            self.assertIs(type(alpha), self.Alpha)
            self.assertIs(type(beta), self.Beta)
            # One shared dependency object, referenced by both parents.
            self.assertIs(alpha.dep, beta.dep)
            self.assertIs(type(alpha.dep), self.Dep)
            # And the dependency's back-reference is still the alpha object.
            self.assertIs(alpha.dep.back, alpha)
            conn.close()
        finally:
            target.close()

    def test_unmappable_type_aborts_and_leaves_no_partial_chain(self):
        # The unregistered type's code is genuinely gone from the target
        # environment.  Remove its module (the mapped legacy classes stay, so
        # the mapping path is still exercised) and clear any broken cache.
        sys.modules.pop('oldarchive.gone', None)
        broken.broken_cache.clear()

        db = self._new_target_db('failed.fs')
        try:
            storage = db.storage
            before = set(storage._index)
            conn = db.open()
            transaction.begin()
            # The optimistic-savepoint rollback logs a (pre-existing,
            # framework-level) "Error in tpc_abort" message even though the
            # transaction is aborted cleanly; keep the test output quiet.
            with redirect_stderr(StringIO()):
                with self.assertRaises(TypeMigrationError) as caught:
                    conn.importFile(
                        self.bad_stream, type_mapping=self._type_mapping())
                transaction.abort()

            error = caught.exception
            # The isolation scope is reported explicitly, by legacy type name
            # and the source OIDs carrying that type.
            self.assertEqual(set(error.unmappable), {self.GONE})
            oids = error.oids_for(self.GONE)
            self.assertTrue(oids)
            self.assertTrue(
                all(isinstance(oid, bytes) and len(oid) == 8 for oid in oids))

            # Nothing reached the storage: the whole graph was rejected.
            self.assertEqual(set(storage._index), before)
            conn.close()

            # A reopened target still contains only the root object.
            conn = db.open()
            self.assertEqual(list(conn.root().keys()), [])
            conn.close()
        finally:
            db.close()

    def test_old_archive_remains_readable_read_only(self):
        # The old code is "removed": the legacy modules must not be needed to
        # open the archive.  Drop them (and any cached broken classes) before
        # opening read-only.
        for name in ('oldarchive.gone', 'oldarchive.legacy', 'oldarchive'):
            sys.modules.pop(name, None)
        broken.broken_cache.clear()

        db = self._open_source(read_only=True)
        try:
            conn = db.open()
            root = conn.root()
            alpha = root['alpha']
            # Without the classes, legacy objects load as broken objects but
            # their recorded state stays inspectable.
            self.assertTrue(issubclass(type(alpha), broken.Broken))
            self.assertEqual(alpha.__Broken_state__['name'], 'alpha')
            dep = alpha.__Broken_state__['dep']
            self.assertEqual(
                dep.__Broken_state__['tag'], 'shared-dependency')
            self.assertEqual(type(alpha).__module__, 'oldarchive.legacy')
            self.assertEqual(type(alpha).__name__, 'OldAlpha')

            ghost = root['ghost']
            self.assertTrue(issubclass(type(ghost), broken.Broken))
            self.assertEqual(type(ghost).__module__, 'oldarchive.gone')
            self.assertEqual(
                ghost.__Broken_state__['note'], 'no mapping available')
            conn.close()
        finally:
            db.close()

    def test_import_without_mapping_keeps_existing_usage(self):
        # The default call (no type_mapping) keeps working for classes that
        # resolve in the current environment.
        db = MappingDB()
        try:
            conn = db.open()
            transaction.begin()
            dep = self.Dep('plain')
            alpha = self.Alpha()
            alpha.dep = dep
            conn.root()['alpha'] = alpha
            transaction.commit()

            stream = BytesIO()
            conn.exportFile(alpha._p_oid, stream)
            stream.seek(0)

            target = MappingDB()
            try:
                tconn = target.open()
                transaction.begin()
                imported = tconn.importFile(stream)  # no type_mapping
                transaction.commit()
                self.assertIs(type(imported), self.Alpha)
                self.assertIs(type(imported.dep), self.Dep)
                self.assertEqual(imported.dep.tag, 'plain')
                tconn.close()
            finally:
                target.close()
            conn.close()
        finally:
            db.close()


class TypeMapperUnitTest(unittest.TestCase):

    def setUp(self):
        broken.broken_cache.clear()
        self.addCleanup(broken.broken_cache.clear)

    def _setup_module(self):
        pkg = _register_module('maplib')
        mod = _register_module('maplib.models')
        pkg.models = mod

        class NewThing(persistent.Persistent):
            pass
        NewThing.__module__ = 'maplib.models'
        mod.NewThing = NewThing
        self.addCleanup(sys.modules.pop, 'maplib.models', None)
        self.addCleanup(sys.modules.pop, 'maplib', None)
        return NewThing

    def test_resolve_dotted_string_target(self):
        NewThing = self._setup_module()
        mapper = TypeMapper({'old.mod.OldThing': 'maplib.models.NewThing'})
        self.assertIs(mapper.mapped_name('old.mod', 'OldThing'), NewThing)

    def test_validate_reports_unmappable_name(self):
        NewThing = self._setup_module()
        mapper = TypeMapper({'old.mod.OldThing': NewThing})

        klass, name = mapper.validate(None, 'old.mod', 'OldThing')
        self.assertIs(klass, NewThing)
        self.assertIsNone(name)

        klass, name = mapper.validate(None, 'missing.mod', 'Missing')
        self.assertTrue(issubclass(klass, broken.Broken))
        self.assertEqual(name, 'missing.mod.Missing')

    def test_bad_mapping_target_raises(self):
        with self.assertRaises((ImportError, AttributeError)):
            TypeMapper({'old.mod.OldThing': 'no.such.module.Thing'})


def test_suite():
    loader = unittest.defaultTestLoader
    return loader.loadTestsFromModule(sys.modules[__name__])
