.. module:: itsdangerous.url_safe

URL Safe Serialization
======================

Often it is helpful if you can pass these trusted strings in places
where you only have a limited set of characters available. Because of
this, ItsDangerous also provides URL safe serializers:

.. code-block:: python

    from itsdangerous.url_safe import URLSafeSerializer
    s = URLSafeSerializer("secret-key")
    s.dumps([1, 2, 3, 4])
    'WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo'
    s.loads("WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo")
    [1, 2, 3, 4]

Resource budgets can be configured separately. ``auth_budget`` limits the
signed value accepted before signature verification. ``body_budget`` limits
the recovered JSON bytes, including streamed zlib decompression. Existing
compressed and uncompressed payloads continue to load when they are within
the configured budgets.

.. code-block:: python

    s = URLSafeSerializer(
        "secret-key", auth_budget=4096, body_budget=16384
    )

.. autoclass:: URLSafeSerializer

.. autoclass:: URLSafeTimedSerializer
