.. module:: dns.dnssec
.. _dnssec:

DNSSEC
======

Dnspython can do simple DNSSEC signature validation and signing.  In order to use DNSSEC functions, you must have
``python cryptography`` installed.

DNSSEC Functions
----------------

.. autofunction:: dns.dnssec.algorithm_from_text
.. autofunction:: dns.dnssec.algorithm_to_text
.. autofunction:: dns.dnssec.key_id
.. autofunction:: dns.dnssec.make_ds
.. autofunction:: dns.dnssec.make_cds
.. autofunction:: dns.dnssec.make_dnskey
.. autofunction:: dns.dnssec.make_cdnskey()
.. autofunction:: dns.dnssec.sign
.. autofunction:: dns.dnssec.validate
.. autofunction:: dns.dnssec.validate_rrsig
.. autofunction:: dns.dnssec.evaluate_rrsig
.. autofunction:: dns.dnssec.scan_rrsigs
.. autofunction:: dns.dnssec.key_fingerprint
.. autofunction:: dns.dnssec.nsec3_hash
.. autofunction:: dns.dnssec.make_ds_rdataset()
.. autofunction:: dns.dnssec.cds_rdataset_to_ds_rdataset()
.. autofunction:: dns.dnssec.dnskey_rdataset_to_cds_rdataset()
.. autofunction:: dns.dnssec.dnskey_rdataset_to_cdnskey_rdataset()
.. autofunction:: dns.dnssec.default_rrset_signer()
.. autofunction:: dns.dnssec.sign_zone()

DNSSEC Policy
-------------

.. autoclass:: dns.dnssec.Policy
   :members:

Rotation Trust Views
--------------------

When signing keys are rotated per zone, a validator may need to distinguish
cryptographic verification from governance approval: a retired key can still
verify old releases used for historical re-checks, while live publishing may
only accept the currently approved key generation.  The optional rotation
trust view adds this governance layer on top of the unchanged DNSSEC checks
(algorithm policy and the RRSIG validity window are still enforced).

Pass a :class:`~dns.dnssec.RotationTrust` view (or a pinned
:class:`~dns.dnssec.TrustVersion`) as the ``trust`` argument of
:func:`~dns.dnssec.validate` / :func:`~dns.dnssec.validate_rrsig`, or use the
report-oriented :func:`~dns.dnssec.scan_rrsigs` /
:func:`~dns.dnssec.evaluate_rrsig` entry points.  Approval is bound to the
exact DNSKEY public key that actually verified a signature (owner, key tag,
algorithm and a SHA-256 fingerprint of the key wire encoding); a key with the
same tag but different key material never matches an approval.

When scanning a set of RRSIGs, the trust-aware group scan evaluates every
signature in order and selects the first one that both verifies and is
approved by the pinned version, so an earlier verifiable but retired
signature cannot hide a later signature usable for live publishing.  One
verification pins a single trust version for its whole scan; rotating the
view between calls lets subsequent verifications adopt the new version.

The returned :class:`~dns.dnssec.TrustValidationResult` and
:class:`~dns.dnssec.SignatureVerdict` objects expose the used key, the
allowance reason and the policy/trust version, and keep the per-signature
outcomes (approved, verified but not approved, expired, not yet valid,
policy denied, ...) visible for auditing and for detecting conclusions
missed by the legacy short-circuiting entry point.

.. autoclass:: dns.dnssec.TrustVersion
   :members:

.. autoclass:: dns.dnssec.RotationTrust
   :members:

.. autoclass:: dns.dnssec.ApprovedKey
   :members:

.. autoclass:: dns.dnssec.SignatureVerdict
   :members:

.. autoclass:: dns.dnssec.TrustValidationResult
   :members:

DNSSEC Algorithm Types
----------------------

.. autoclass:: dns.dnssectypes.Algorithm
   :members:

.. autoclass:: dns.dnssectypes.DSDigest
   :members:

DNSSEC Algorithm Implementations
---------------------------------

.. autoclass:: dns.dnssecalgs.base.GenericPublicKey
   :members:

.. autoclass:: dns.dnssecalgs.base.GenericPrivateKey
   :members:

DNSSEC Key Serialization
---------------------------------

.. autoclass:: dns.dnssecalgs.serialization.Key
   :members:

DNSSEC Algorithm Constants
---------------------------

.. autodata:: dns.dnssec.RSAMD5
.. autodata:: dns.dnssec.DH
.. autodata:: dns.dnssec.DSA
.. autodata:: dns.dnssec.ECC
.. autodata:: dns.dnssec.RSASHA1
.. autodata:: dns.dnssec.DSANSEC3SHA1
.. autodata:: dns.dnssec.RSASHA1NSEC3SHA1
.. autodata:: dns.dnssec.RSASHA256
.. autodata:: dns.dnssec.RSASHA512
.. autodata:: dns.dnssec.ECDSAP256SHA256
.. autodata:: dns.dnssec.ECDSAP384SHA384
.. autodata:: dns.dnssec.ED25519
.. autodata:: dns.dnssec.ED448
.. autodata:: dns.dnssec.MLDSA44
.. autodata:: dns.dnssec.INDIRECT
.. autodata:: dns.dnssec.PRIVATEDNS
.. autodata:: dns.dnssec.PRIVATEOID
