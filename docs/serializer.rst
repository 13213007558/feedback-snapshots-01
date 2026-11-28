.. module:: itsdangerous.serializer

Serialization Interface
=======================

The :doc:`/signer` only signs bytes. To sign other types, the
:class:`Serializer` class provides a ``dumps``/``loads`` interface
similar to Python's :mod:`json` module, which serializes the object to a
string then signs that.

Use :meth:`~Serializer.dumps` to serialize and sign the data:

.. code-block:: python

    from itsdangerous.serializer import Serializer
    s = Serializer("secret-key")
    s.dumps([1, 2, 3, 4])
    b'[1, 2, 3, 4].r7R9RhGgDPvvWl3iNzLuIIfELmo'

Use :meth:`~Serializer.loads` to verify the signature and deserialize
the data.

.. code-block:: python

    s.loads('[1, 2, 3, 4].r7R9RhGgDPvvWl3iNzLuIIfELmo')
    [1, 2, 3, 4]

By default, data is serialized to JSON with the built-in :mod:`json`
module. This internal serializer can be changed by subclassing.

To record and validate the age of the signature, see :doc:`/timed`.
To serialize to a format that is safe to use in URLs, see
:doc:`/url_safe`.


Responding to Failure
---------------------

Exceptions have helpful attributes which allow you to inspect the
payload if the signature check failed. This has to be done with extra
care because at that point you know that someone tampered with your data
but it might be useful for debugging purposes.

.. code-block:: python

    from itsdangerous.serializer import Serializer
    from itsdangerous.exc import BadSignature, BadData

    s = URLSafeSerializer("secret-key")
    decoded_payload = None

    try:
        decoded_payload = s.loads(data)
        # This payload is decoded and safe
    except BadSignature as e:
        if e.payload is not None:
            try:
                decoded_payload = s.load_payload(e.payload)
            except BadData:
                pass
            # This payload is decoded but unsafe because someone
            # tampered with the signature. The decode (load_payload)
            # step is explicit because it might be unsafe to unserialize
            # the payload (think pickle instead of json!)

If you don't want to inspect attributes to figure out what exactly went
wrong you can also use :meth:`~Serializer.loads_unsafe`:

.. code-block:: python

    sig_okay, payload = s.loads_unsafe(data)

The first item in the returned tuple is a boolean that indicates if the
signature was correct.


Fallback Signers
----------------

You may want to upgrade the signing parameters without invalidating
existing signatures immediately. For example, you may decide that you
want to use a different digest method. New signatures should use the new
method, but old signatures should still validate.

A list of ``fallback_signers`` can be given that will be tried if
unsigning with the current signer fails. Each item in the list can be:

-   A dict of ``signer_kwargs`` to instantiate the ``signer`` class
    passed to the serializer.
-   A :class:`~itsdangerous.signer.Signer` class to instantiated with
    the ``secret_key``, ``salt``, and ``signer_kwargs`` passed to the
    serializer.
-   A tuple of ``(signer_class, signer_kwargs)`` to instantiate the
    given class with the given args.

For example, this is a serializer that signs using SHA-512, but will
unsign using either SHA-512 or SHA-1:

.. code-block:: python

    s = Serializer(
        signer_kwargs={"digest_method": hashlib.sha512},
        fallback_signers=[{"digest_method": hashlib.sha1}]
    )


Resource Budgets
----------------

A signed token can occasionally carry a large payload. Two independent
budgets let an integrator cap resource use at each stage of ``loads``:

-   ``max_token_size`` limits the authentication stage. A token larger
    than this is rejected with :exc:`.SignatureTooLarge` before its
    signature is verified, so an oversized token is never processed
    further.
-   ``max_payload_size`` limits the body recovery stage. After the
    signature verifies, the decoded (and, for URL-safe serializers,
    decompressed) body is rejected with :exc:`.PayloadTooLarge` if it is
    larger than the budget. Compressed data is decompressed with a
    bounded buffer, so a compression bomb cannot force the full expanded
    body into memory.

Both default to ``None``, which applies no limit and preserves the
previous behavior. Existing compressed and uncompressed records continue
to load as long as they fit the configured budgets. Neither exception
retains the value it rejected.

.. code-block:: python

    s = URLSafeSerializer(
        "secret-key",
        max_token_size=4096,     # authentication stage
        max_payload_size=2048,   # body recovery stage
    )

Because the two errors belong to different stages, callers can tell
exactly where the budget was exhausted: :exc:`.SignatureTooLarge` is a
:exc:`.BadSignature`, while :exc:`.PayloadTooLarge` is a
:exc:`.BadPayload`.


API
---

.. autoclass:: Serializer
    :members:
