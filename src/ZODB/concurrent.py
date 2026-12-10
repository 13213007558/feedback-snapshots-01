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
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Application objects and storage helpers for concurrent updates.

The pieces in this module support the common pattern of several ZODB
clients updating the same logical object concurrently:

* :class:`MergeableMapping` is a persistent mapping whose cumulative
  scalar values are added together across transactions while disjoint
  business fields are merged by key.  Changes that really do clash raise
  :class:`~ZODB.POSException.ConflictError`, leaving the last confirmed
  state untouched.

* :class:`DurableFileStorage` is a thin :class:`FileStorage
  <ZODB.FileStorage.FileStorage.FileStorage>` subclass that makes the
  outcome of a failure in the second commit phase deterministic: a
  transaction whose record was fully written and flushed to disk is
  adopted instead of being silently discarded when the process dies
  after the merge was returned but before the in-memory index caught up.

Both helpers rely only on the public storage protocol, so ordinary
no-conflict commits keep the FileStorage fast path.
"""

import logging
import os

from persistent.mapping import PersistentMapping

from ZODB.FileStorage.FileStorage import FileStorage
from ZODB.POSException import ConflictError
from ZODB.utils import as_bytes


logger = logging.getLogger(__name__)

__all__ = [
    'MergeableMapping',
    'DurableFileStorage',
]


class MergeableMapping(PersistentMapping):
    """Persistent mapping with field-aware conflict resolution.

    The state is the usual ``{'data': {...}}`` PersistentMapping state.
    Conflict resolution distinguishes two kinds of entries:

    * keys named in *cumulative_keys* (default: ``('total',)``) hold
      additive counters.  The delta each side applied relative to the
      common base is computed, so two clients that both increment the
      counter never overwrite each other's contribution.

    * every other key is an independent business field.  A key changed
      by only one side is taken as is.  When both sides changed the same
      key to different values the conflict cannot be merged and
      :class:`~ZODB.POSException.ConflictError` is raised; the storage
      then keeps the previously committed revision.
    """

    cumulative_keys = ('total',)

    def _p_resolveConflict(self, old_state, committed_state, new_state):
        old = old_state['data']
        committed = committed_state['data']
        new = new_state['data']

        merged = dict(committed)
        cumulative = self.cumulative_keys

        for key in cumulative:
            base_value = old.get(key, 0)
            committed_value = committed.get(key, base_value)
            new_value = new.get(key, base_value)
            merged[key] = (
                committed_value
                + (new_value - base_value)
            )

        for key, value in new.items():
            if key in cumulative:
                continue
            if key in committed and committed[key] != value:
                raise ConflictError(
                    "Conflicting changes to non-mergeable field %r"
                    % (key,),
                )
            merged[key] = value

        return {'data': merged}


class DurableFileStorage(FileStorage):
    """File storage that reconciles failures at the commit boundary.

    FileStorage writes a checkpoint (status ``c``) transaction record in
    ``tpc_vote`` and only clears the checkpoint once the record has been
    flushed/fsynced in ``tpc_finish``.  A hard process exit in that
    window is recovered on the next open: checkpoint records are
    truncated, complete records are kept.  This subclass closes the
    in-process counterpart of that window.

    If ``_finish_finish`` raises after the record has been fully flushed
    to disk, the transaction is adopted (position, index and last
    transaction id are advanced) rather than leaving a closed storage
    whose on-disk tail disagrees with the state the client was told to
    retry.  When the record did not reach disk, the checkpoint is left in
    place so a reopen truncates it exactly as plain FileStorage would.
    """

    def _finish(self, tid, u, d, e):
        # Clear the checkpoint flag, as the base class does.
        self._file.seek(self._pos + 16)
        self._file.write(as_bytes(self._tstatus))
        try:
            self._finish_finish(tid)
        except:  # noqa: E722 do not use bare 'except'
            logger.critical(
                "Failure in _finish for transaction %s; reconciling "
                "durable state before closing.", tid, exc_info=True)
            self._adopt_durable_tail(tid)
            # Preserve the historical behavior: shut the storage down so
            # no caller keeps writing against a half-finished transaction.
            self.close()
            raise

    def _adopt_durable_tail(self, tid):
        """Adopt a fully flushed record after a finish-phase failure.

        Returns ``True`` when the record was durable and the in-memory
        state was advanced, otherwise ``False`` and the caller is left to
        rely on reopen-time truncation.
        """
        if not self._nextpos:
            return False
        try:
            self._file.flush()
            if os.fstat(self._file.fileno()).st_size < self._nextpos:
                return False

            pos = self._pos
            header = self._read_txn_header(pos)
            if header.tid != tid or header.status == 'c':
                return False
            if pos + header.tlen + 8 != self._nextpos:
                return False

            self._pos = self._nextpos
            self._index.update(self._tindex)
            self._ltid = tid
            return True
        except:  # noqa: E722 do not use bare 'except'
            logger.exception(
                "Could not adopt durable transaction tail at %s", self._pos)
            return False
