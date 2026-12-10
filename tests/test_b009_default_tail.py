# coding: utf-8
"""
Regression coverage for the B009 feedback item:

"Explicit default values in old ASN.1 manifests are silently swallowed when a
broken artifact is written back."

Two healthy encodings of a defaulted field (the default explicitly present, as
in old manifests, or legally omitted by newer encoders) must yield the same
business value and the same canonical DER serialization. An artifact that is
truncated after the default field, losing the required value that follows it,
must fail with a precise position in the original document instead of being
assembled with a default substitute and reconciled as complete.

The batch properties (5,000 small artifacts, one failure never poisoning the
documents that follow) are exercised here as well.
"""

from __future__ import unicode_literals, division, absolute_import, print_function

import time
import unittest

from asn1crypto import core
from asn1crypto import parser

from ._unittest_compat import patch

patch()


class DefaultTailManifest(core.Sequence):
    # `version` carries a schema default and may be either explicitly encoded
    # (old manifests) or omitted (new DER output). `payload` is the required
    # real value that follows the default field.
    _fields = [
        ('version', core.Integer, {'default': 1}),
        ('payload', core.OctetString),
    ]


class TaggedDefaultTailManifest(core.Sequence):
    _fields = [
        ('version', core.Integer, {'default': 1, 'implicit': 0}),
        ('payload', core.OctetString),
    ]


# Complete old-style artifact: explicit DEFAULT INTEGER(1) + real payload.
COMPLETE_EXPLICIT = bytes.fromhex('300a020101040568656c6c6f')
# Complete new-style artifact: the default is legally omitted.
COMPLETE_OMITTED = bytes.fromhex('3007040568656c6c6f')
# Truncated right after the explicit default TLV; the required tail is absent.
NEAR_DEFAULT = bytes.fromhex('3003020101')
# The real payload TLV header is present but declares five content bytes while
# the document ends at the declared content start.
NEAR_REAL_HEADER = bytes.fromhex('30050201010405')
# The real payload body is cut after two of its five declared content bytes.
NEAR_REAL_BODY = bytes.fromhex('300702010104056865')
# Raw outer truncation with a stale SEQUENCE length (load-time failure).
OUTER_TRUNCATED = bytes.fromhex('300a02010104056865')


def convert(data):
    """Business conversion: read value, canonicalize, and read the result back."""
    document = DefaultTailManifest.load(data)
    value = dict(document.native)
    canonical = document.dump(force=True)
    reread = dict(DefaultTailManifest.load(canonical).native)
    return value, canonical, reread


class DefaultTailEquivalenceTests(unittest.TestCase):

    def test_two_healthy_representations_have_same_business_value(self):
        old_value, old_der, old_reread = convert(COMPLETE_EXPLICIT)
        new_value, new_der, new_reread = convert(COMPLETE_OMITTED)

        expected = {'version': 1, 'payload': b'hello'}
        self.assertEqual(expected, old_value)
        self.assertEqual(expected, new_value)
        self.assertEqual(expected, old_reread)
        self.assertEqual(expected, new_reread)

    def test_two_healthy_representations_have_same_canonical_serialization(self):
        _, old_der, _ = convert(COMPLETE_EXPLICIT)
        _, new_der, _ = convert(COMPLETE_OMITTED)

        # DER omits the value that equals the schema default, so both forms
        # normalize to the same encoding.
        self.assertEqual(COMPLETE_OMITTED, old_der)
        self.assertEqual(COMPLETE_OMITTED, new_der)

    def test_plain_dump_preserves_valid_explicit_default_bytes(self):
        # Existing compatibility semantics: an unforced dump of a loaded
        # artifact returns its original bytes instead of rewriting them.
        document = DefaultTailManifest.load(COMPLETE_EXPLICIT)
        self.assertEqual(COMPLETE_EXPLICIT, document.dump())

    def test_constructed_canonical_form_matches_omitted_fixture(self):
        built = DefaultTailManifest({'version': 1, 'payload': b'hello'})
        self.assertEqual(COMPLETE_OMITTED, built.dump())


class MissingTailPositionTests(unittest.TestCase):

    def _assert_position_error(self, data, expected_offset, access):
        with self.assertRaises(ValueError) as context:
            access(data)
        error = context.exception
        self.assertEqual(expected_offset, getattr(error, 'offset', None), str(error))
        message = str(error)
        self.assertIn('offset', message.lower())
        self.assertIn(str(expected_offset), message)
        return error

    def test_missing_tail_after_default_reports_end_position(self):
        self._assert_position_error(
            NEAR_DEFAULT, len(NEAR_DEFAULT),
            lambda data: DefaultTailManifest.load(data).native
        )

    def test_truncated_real_header_reports_content_start_position(self):
        self._assert_position_error(
            NEAR_REAL_HEADER, len(NEAR_REAL_HEADER),
            lambda data: DefaultTailManifest.load(data).native
        )

    def test_truncated_real_body_reports_eof_position(self):
        self._assert_position_error(
            NEAR_REAL_BODY, len(NEAR_REAL_BODY),
            lambda data: DefaultTailManifest.load(data).native
        )

    def test_outer_truncation_reports_document_eof_at_load(self):
        self._assert_position_error(
            OUTER_TRUNCATED, len(OUTER_TRUNCATED),
            lambda data: DefaultTailManifest.load(data).native
        )

    def test_position_is_stable_across_access_paths(self):
        for access in (
            lambda data: DefaultTailManifest.load(data).native,
            lambda data: DefaultTailManifest.load(data)['payload'].native,
            lambda data: DefaultTailManifest.load(data).dump(force=True),
        ):
            with self.assertRaises(ValueError) as context:
                access(NEAR_REAL_BODY)
            self.assertEqual(len(NEAR_REAL_BODY), context.exception.offset)

    def test_failed_parse_does_not_publish_default_substitute(self):
        document = DefaultTailManifest.load(NEAR_DEFAULT)
        with self.assertRaises(ValueError):
            document.native
        # The failed parse resets the lazy state; a second read fails again
        # rather than returning an assembled default for the missing tail.
        with self.assertRaises(ValueError):
            document['payload']
        with self.assertRaises(ValueError):
            document.dump(force=True)

    def test_parser_errors_carry_document_offset_attribute(self):
        # A payload TLV whose length declares five content bytes but only two
        # are present; parser-level errors record the truncation offset.
        with self.assertRaises(ValueError) as context:
            parser.parse(b'\x04\x05\x68\x65')
        self.assertEqual(4, context.exception.offset)
        self.assertIn('offset 4', str(context.exception))

    def test_tagged_default_truncation_still_localizes(self):
        # SEQUENCE { [0] IMPLICIT INTEGER DEFAULT 1 } with the required tail
        # removed after the explicit-on-wire default TLV.
        near_tagged_default = bytes.fromhex('3003800101')
        with self.assertRaises(ValueError) as context:
            TaggedDefaultTailManifest.load(near_tagged_default).native
        self.assertEqual(len(near_tagged_default), context.exception.offset)


class BatchIsolationAndThroughputTests(unittest.TestCase):

    ARTIFACTS = [COMPLETE_OMITTED for _ in range(5000)]

    def test_one_failure_does_not_affect_later_legal_default_configs(self):
        batch = list(self.ARTIFACTS)
        bad_index = 2500
        batch[bad_index] = NEAR_REAL_BODY

        successes = {}
        failures = []
        for index, data in enumerate(batch):
            try:
                value, canonical, reread = convert(data)
            except ValueError as error:
                failures.append((index, getattr(error, 'offset', None)))
            else:
                successes[index] = (value, canonical, reread)

        self.assertEqual([bad_index], [index for index, _ in failures])
        self.assertEqual(len(self.ARTIFACTS) - 1, len(successes))
        self.assertEqual(len(self.ARTIFACTS) - bad_index - 1,
                         len([i for i in successes if i > bad_index]))
        for index in range(bad_index + 1, len(batch)):
            value, canonical, reread = successes[index]
            self.assertEqual({'version': 1, 'payload': b'hello'}, value)
            self.assertEqual(COMPLETE_OMITTED, canonical)
            self.assertEqual({'version': 1, 'payload': b'hello'}, reread)
        self.assertEqual(len(NEAR_REAL_BODY), failures[0][1])

    def test_repeated_failure_then_healthy_document_is_stable(self):
        for _ in range(200):
            with self.assertRaises(ValueError):
                DefaultTailManifest.load(NEAR_DEFAULT).native
            value, canonical, reread = convert(COMPLETE_OMITTED)
            self.assertEqual(1, value['version'])
            self.assertEqual(COMPLETE_OMITTED, canonical)
            self.assertEqual(1, reread['version'])

    def test_five_thousand_small_artifacts_are_fast(self):
        start = time.perf_counter()
        for data in self.ARTIFACTS:
            DefaultTailManifest.load(data).native
        elapsed = time.perf_counter() - start
        # Generous absolute bound; the implementation is at microsecond scale
        # per artifact and adds no per-item validation on the success path.
        self.assertLess(elapsed, 3.0, '5000 artifacts took %.3fs' % elapsed)


if __name__ == '__main__':
    unittest.main()
