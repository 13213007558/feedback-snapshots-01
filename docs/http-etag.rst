.. _http.etag:

ETag and Last-Modified Headers
==============================

ETags and Last-Modified headers are two ways that feed publishers can save
bandwidth, but they only work if clients take advantage of them.
:program:`Universal Feed Parser` gives you the ability to take advantage of
these features, but you must use them properly.

The basic concept is that a feed publisher may provide a special
:abbr:`HTTP (Hypertext Transfer Protocol)` header, called an ETag, when it
publishes a feed.  You should send this ETag back to the server on subsequent
requests.  If the feed has not changed since the last time you requested it,
the server will return a special :abbr:`HTTP (Hypertext Transfer Protocol)`
status code (``304``) and no feed data.

Using ETags to reduce bandwidth
-------------------------------

..  code-block:: pycon

    >>> import feedparser
    >>> d = feedparser.parse('$READTHEDOCS_CANONICAL_URL/examples/atom10.xml')
    >>> d.etag
    '"6c132-941-ad7e3080"'
    >>> d2 = feedparser.parse('$READTHEDOCS_CANONICAL_URL/examples/atom10.xml', etag=d.etag)
    >>> d2.status
    304
    >>> d2.feed
    {}
    >>> d2.entries
    []
    >>> d2.debug_message
    'The feed has not changed since you last checked, so
    the server sent no data.  This is a feature, not a bug!'

There is a related concept which accomplishes the same thing, but slightly
differently.  In this case, the server publishes the last-modified date of the
feed in the :abbr:`HTTP (Hypertext Transfer Protocol)` header.  You can send
this back to the server on subsequent requests, and if the feed has not
changed, the server will return :abbr:`HTTP (Hypertext Transfer Protocol)`
status code ``304`` and no feed data.


Using Last-Modified headers to reduce bandwidth
-----------------------------------------------

..  code-block:: pycon

    >>> import feedparser
    >>> d = feedparser.parse('$READTHEDOCS_CANONICAL_URL/examples/atom10.xml')
    >>> d.modified
    Fri, 11 Jun 2012 23:00:34 GMT
    >>> d.modified_parsed
    (2004, 6, 11, 23, 0, 34, 4, 163, 0)
    >>> d2 = feedparser.parse('$READTHEDOCS_CANONICAL_URL/examples/atom10.xml', modified=d.modified)
    >>> d2.status
    304
    >>> d2.feed
    {}
    >>> d2.entries
    []
    >>> d2.debug_message
    'The feed has not changed since you last checked, so
    the server sent no data.  This is a feature, not a bug!'

Clients should support both ETag and Last-Modified headers, as some servers support one but not the other.


.. important::

    If you do not support ETag and Last-Modified headers, you will repeatedly
    download feeds that have not changed.  This wastes your bandwidth and the
    publisher's bandwidth, and the publisher may ban you from accessing their
    server.


.. note::

    You can control the behaviour of :abbr:`HTTP (Hypertext Transfer Protocol)`
    caches between your application and the origin server by using the
    ``request_headers`` parameter.  For example, you may want to send
    ``Cache-control: max-age=60`` to make the caches revalidate against the
    origin server unless their cached copy is less than a minute old.  Again,
    this should be used with consideration.


Incremental collection cache handoff
------------------------------------

A scheduler that saves ``etag`` and ``modified`` between polls should not
replace its collection store with the (empty) ``entries`` of a ``304``
response.  The ``feedparser.cache_handoff`` module defines the explicit
handoff contract for this situation.  ``IncrementalCollector.poll()`` sends
the saved validators through ``feedparser.parse(etag=..., modified=...)``
and returns a ``HandoffResult`` with one of four outcomes:

``fresh``
    A full body was parsed and committed as a new content generation.

``reused``
    A ``304`` was received and the retained parse snapshot for the saved
    validator is still available; the original entries and generation are
    kept on display and no supplementary read is made.

``refetch_required``
    The ``304`` cannot restore content (the parsed snapshot was reclaimed,
    or the validator identity no longer matches).  ``entries`` is ``None``
    and ``next_step`` prescribes an unconditional supplementary read via
    ``IncrementalCollector.supplementary_read()``.  The collection
    repository is never written for this outcome.

``failed``
    The transport failed before a status was available; ``next_step``
    prescribes a retry.

Validators are scoped to the URL that issued them.  When a source redirects
to a new location the collector re-anchors the validator to the final URL
(``d.href``); if the new URL echoes the same validator value the result records
the ``marker_value_reused_at_new_origin`` event and advances the generation
because the evidence was re-acquired.  A runnable end-to-end walkthrough with
a scripted local transport lives at ``examples/cache_handoff_demo.py`` and the
scenario is locked by ``tests/test_cache_handoff_contract.py``.


.. seealso::

    * `HTTP Conditional Get For RSS Hackers <http://fishbowl.pastiche.org/2002/10/21/http_conditional_get_for_rss_hackers>`_
    * `HTTP Web Services <http://diveintopython.org/http_web_services/>`_
