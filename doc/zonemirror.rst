.. _zonemirror:

Verified Zone-Transfer Commit Receipts (``dns.zonemirror``)
-----------------------------------------------------------

The :mod:`dns.zonemirror` module is an optional layer around
:class:`dns.xfr.Inbound` for an intranet DNS mirror that accepts both
full (AXFR) and incremental (IXFR) transfers.  It produces a
reviewable commit credential, :class:`~dns.zonemirror.CommitReceipt`,
which keeps three events that the transfer machinery exposes as distinct
separate facts:

* the zone serials *seen* in the transfer messages
  (``seen_serials`` and the interpreted ``observed_sequence``);
* the shape of the answer actually received
  (``answer_kind`` is ``ixfr`` for a genuine incremental diff,
  ``axfr`` for a requested full transfer, or ``axfr_fallback`` when an
  IXFR request is answered with AXFR-style full data);
* the transaction *commit* and the authoritative result a fresh reader
  sees afterwards (``committed``, ``published_serial`` and
  ``zone_after``).

A serial appearing in an early message — in particular the opening SOA
of a multi-segment IXFR, which already announces the final serial — is
only a seen serial.  It is not the published version until every segment
has been processed and the writer transaction has committed.  If the
stream is interrupted before the final segment, the inbound context
rolls the pending transaction back, so existing zone readers keep seeing
the last committed zone.  Likewise, an IXFR request that is answered with
full data is committed as a full replacement and the receipt's
``increment_applied`` flag stays false; the fallback is never counted as
having applied the original increment.

The module ships a recording transaction double,
:class:`~dns.zonemirror.RecordingTransactionManager` /
:class:`~dns.zonemirror.RecordingTransaction`, which records every
transaction action (rdataset ``add``/``replace``/``delete_exact``,
``commit`` and ``rollback``) while delegating to the real zone
transaction.  :func:`~dns.zonemirror.zone_evidence` independently
re-reads the committed zone through a fresh reader and records the
SOA serial, record map and a SHA-256 fingerprint.  Every receipt carries
a SHA-256 ``evidence_digest`` over its JSON content and can be checked
with :meth:`~dns.zonemirror.CommitReceipt.verify`;
:meth:`~dns.zonemirror.CommitReceipt.to_json` serializes it for saving.

The original transfer entry point, :class:`dns.xfr.Inbound` and
:func:`dns.query.xfr`, remains fully usable; this module only composes
them and adds the credential.  A runnable offline demonstration of the
interrupted two-segment transfer, the successful retry, a no-op IXFR and
the IXFR-to-AXFR fallback is ``examples/zone_mirror_receipt.py``, with
assertions in ``tests/test_zone_mirror.py``.

.. automodule:: dns.zonemirror
   :members:
   :undoc-members:
