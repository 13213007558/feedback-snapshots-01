OGG
===

.. automodule:: mutagen.ogg

.. autoclass:: mutagen.ogg.OggPage
    :members:

.. autoclass:: mutagen.ogg.OggFileType
    :show-inheritance:
    :members:

Multiplexed carriers
--------------------

A physical Ogg carrier may interleave several logical streams, each
identified by its own serial number. Scanning the carrier with
:class:`OggCarrier` groups pages by serial and keeps every completed
stream's records and comments even when one stream's last page is
truncated or corrupt. Damaged page regions are reported as
:class:`OggDamage` records attributed to the stream serial parsed from
the page header; the scan then resynchronizes at the next ``OggS``
marker instead of treating one stream's end or error as the end of the
whole carrier.

.. autofunction:: mutagen.ogg.iter_pages

.. autoclass:: mutagen.ogg.OggCarrier
    :members:

.. autoclass:: mutagen.ogg.OggLogicalStream
    :members:

.. autoclass:: mutagen.ogg.OggStreamRecord
    :members:

.. autoclass:: mutagen.ogg.OggDamage
    :members:
