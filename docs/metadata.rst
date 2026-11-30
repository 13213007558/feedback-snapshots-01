Metadata
========

.. currentmodule:: packaging.metadata


Both `source distributions`_ and `binary distributions`_
(*sdists* and *wheels*, respectively) contain files recording the
`core metadata`_ for the distribution. This information is used for
everything from recording the name of the distribution to the
installation dependencies.


Usage
-----

.. doctest::

    >>> from packaging.metadata import parse_email
    >>> metadata = "Metadata-Version: 2.6\nName: packaging\nVersion: 24.0"
    >>> raw, unparsed = parse_email(metadata)
    >>> raw["metadata_version"]
    '2.6'
    >>> raw["name"]
    'packaging'
    >>> raw["version"]
    '24.0'
    >>> from packaging.metadata import Metadata
    >>> parsed = Metadata.from_raw(raw)
    >>> parsed.name
    'packaging'
    >>> parsed.version
    <Version('24.0')>


Publication views
-----------------

A :class:`~packaging.metadata.Metadata` object keeps the original parsed
values, including objects such as :class:`~packaging.version.Version`, and
local-only contact details. Use :meth:`~packaging.metadata.Metadata.publish` to
derive a JSON-compatible view for publishing:

.. doctest::

    >>> metadata = """\
    ... Metadata-Version: 2.6
    ... Name: packaging
    ... Version: 24.0
    ... License-Expression: MIT
    ... Project-URL: Source, https://github.com/pypa/packaging
    ... Author: Local Maintainer
    ... Author-email: maintainer@example.invalid
    ... """
    >>> parsed = Metadata.from_email(metadata)
    >>> published = parsed.publish()
    >>> published.fields["license_expression"]
    'MIT'
    >>> "author" in published.fields
    False
    >>> published.required["version"].valid
    True
    >>> parsed.author
    'Local Maintainer'

The published view excludes ``Author``, ``Author-email``, ``Maintainer`` and
``Maintainer-email`` by default. Select an exact set with *fields*, or pass
``include_private=True`` to keep them. Parsed values are rendered in their
canonical string form so the view can be serialized without exposing Python
types; invalid selected fields are listed in
:attr:`~packaging.metadata.PublishedMetadata.errors` instead of aborting the
whole view. The required fields are always reported in
:attr:`~packaging.metadata.PublishedMetadata.required`, so readers can check
whether the metadata itself is usable even when those fields are not published.


Reference
---------

High Level Interface
''''''''''''''''''''

.. autoclass:: packaging.metadata.Metadata
    :members:

Low Level Interface
'''''''''''''''''''

.. autoclass:: packaging.metadata.RawMetadata
    :members:
    :undoc-members:

.. autoclass:: packaging.metadata.PublishedMetadata
    :members:

.. autoclass:: packaging.metadata.FieldStatus
    :members:

.. autofunction:: packaging.metadata.parse_email

.. autoclass:: packaging.metadata.RFC822Message

.. autoclass:: packaging.metadata.RFC822Policy


Exceptions
''''''''''

.. autoclass:: packaging.metadata.InvalidMetadata
    :members:

.. note::

    ``packaging.metadata.ExceptionGroup`` is a backward-compatible re-export
    of :class:`packaging.errors.ExceptionGroup` and is omitted here to avoid
    duplicate documentation. See :mod:`packaging.errors` for the canonical
    documentation.


.. _source distributions: https://packaging.python.org/en/latest/specifications/source-distribution-format/
.. _binary distributions: https://packaging.python.org/en/latest/specifications/binary-distribution-format/
.. _core metadata: https://packaging.python.org/en/latest/specifications/core-metadata/
