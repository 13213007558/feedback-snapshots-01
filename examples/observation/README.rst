Restricted room observation
===========================

These examples show the optional, restricted observation entry points added to
the synchronous and asynchronous managers. An administrator is given a scope
(the sids it is allowed to watch) and receives an *observation* of a room that
only contains those members, each classified as ``active``, ``disconnecting``
or ``gone``. The observation acts as a credential: when the administrator
scope is updated, previously issued observations become stale and the
operations they carry are rejected. Business message dispatch is untouched and
keeps using the original, unfiltered participant list.

Files
-----

- ``inprocess_client.py``: a minimal Socket.IO polling client driven directly
  through the WSGI interface, so the example needs no open TCP port and can
  run inside restricted sandboxes.
- ``restricted_observation_demo.py``: the synchronous scenario with three
  local clients controlling room entry, the start of a disconnect, an
  administrator scope change and the final removal.
- ``async_restricted_observation_demo.py``: the same scenario driven through
  the ``AsyncManager`` coroutine interface.

Run them with::

    python -m examples.observation.restricted_observation_demo
    python -m examples.observation.async_restricted_observation_demo
