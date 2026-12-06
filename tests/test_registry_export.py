#!/usr/bin/python
# -*- coding: utf-8 -*-
"""Tests for the read-only typed export surface.

The two snapshot fixtures are derived from tests/reg_samples/issue22.hive by
changing only value metadata (name length and data type); their bytes are
deterministic and verified by digest in each test.
"""
import hashlib
import io
import json
import os
import unittest

from Registry import Registry, RegistryExport

HERE = os.path.dirname(__file__)
SAMPLES = os.path.join(HERE, 'reg_samples')
SNAPSHOT_TEXT = os.path.join(SAMPLES, 'snapshot_text.hive')
SNAPSHOT_BINARY = os.path.join(SAMPLES, 'snapshot_binary.hive')

SNAPSHOT_SHA256 = {
    'snapshot_text.hive': '1b5bd1946b2cc052422eb39cd06dd7fe38bbdffb6123c1f5a584d7ca95a2b646',
    'snapshot_binary.hive': '93856ba4323889373ba30c09591cf94459b37a964ad408dfcdeb17b2cb771b52',
}

DEFAULT_NAME = '(default)'
KEY_PATH = 'TimeZoneInformation'
CHANGED_NAME = 'TimeZoneKeyName'
UNKNOWN_NAME = 'StandardStart'
UNKNOWN_TYPE = 0x234


class TestRegistryExport(unittest.TestCase):
    def _read(self, path):
        with open(path, 'rb') as f:
            data = f.read()
        name = os.path.basename(path)
        self.assertEqual(SNAPSHOT_SHA256[name], hashlib.sha256(data).hexdigest(),
                         'fixture bytes changed')
        snapshot, round_trip = RegistryExport.load_snapshot(
            io.BytesIO(data), source='/evidence/raw/' + name)
        return snapshot, round_trip

    def _rules(self, snapshot, names):
        return [RegistryExport.ExportRule(snapshot, KEY_PATH, name) for name in names]

    def test_snapshot_identity_is_bound_and_sanitized(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        self.assertEqual(os.path.basename(SNAPSHOT_TEXT), snapshot.source)
        self.assertEqual(hashlib.sha256(data).hexdigest(), snapshot.sha256)
        self.assertEqual(len(data), snapshot.size)
        self.assertNotIn('evidence', snapshot.source)
        self.assertNotIn('/', snapshot.source)

    def test_default_and_named_values_in_same_key(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        records = RegistryExport.export_values(
            snapshot, data,
            self._rules(snapshot, [DEFAULT_NAME, 'StandardName']))
        default, named = records
        self.assertIsInstance(default, RegistryExport.ExportedValue)
        self.assertIsInstance(named, RegistryExport.ExportedValue)
        self.assertEqual(DEFAULT_NAME, default.value.name)
        self.assertTrue(default.value.is_default)
        self.assertEqual('StandardName', named.value.name)
        self.assertFalse(named.value.is_default)
        # Same key path, distinct names and values.
        self.assertEqual(KEY_PATH, default.key_path)
        self.assertEqual(KEY_PATH, named.key_path)
        self.assertEqual('@tzres.dll,-321', default.value.value)
        self.assertEqual('@tzres.dll,-322', named.value.value)
        self.assertEqual(Registry.RegSZ, default.value.data_type)
        self.assertEqual('RegSZ', default.value.type_name)

    def test_text_to_binary_type_change_across_snapshots(self):
        text_snapshot, text_data = self._read(SNAPSHOT_TEXT)
        bin_snapshot, bin_data = self._read(SNAPSHOT_BINARY)
        text_records = RegistryExport.export_values(
            text_snapshot, text_data, self._rules(text_snapshot, [CHANGED_NAME]))
        bin_records = RegistryExport.export_values(
            bin_snapshot, bin_data, self._rules(bin_snapshot, [CHANGED_NAME]))
        text_value = text_records[0].value
        bin_value = bin_records[0].value

        self.assertEqual(Registry.RegSZ, text_value.data_type)
        self.assertEqual('RegSZ', text_value.type_name)
        self.assertEqual('W. Europe Standard Time', text_value.value)

        self.assertEqual(Registry.RegBin, bin_value.data_type)
        self.assertEqual('RegBin', bin_value.type_name)
        self.assertEqual(b'W\x00.\x00 \x00E\x00u\x00r\x00o\x00p\x00e\x00 '
                         b'\x00S\x00t\x00a\x00n\x00d\x00a\x00r\x00d\x00 '
                         b'\x00T\x00i\x00m\x00e\x00\x00\x00',
                         bin_value.value)
        self.assertNotEqual(text_value.data_type, bin_value.data_type)
        self.assertNotEqual(text_records[0].snapshot.sha256, bin_records[0].snapshot.sha256)

    def test_unknown_type_keeps_exact_raw_bytes(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        [record] = RegistryExport.export_values(
            snapshot, data, self._rules(snapshot, [UNKNOWN_NAME]))
        self.assertIsInstance(record, RegistryExport.ExportedValue)
        typed = record.value
        self.assertEqual(UNKNOWN_TYPE, typed.data_type)
        self.assertEqual('Unknown', typed.type_name)
        self.assertEqual('unknown', typed.type_family)
        source_value = Registry.Registry(io.BytesIO(data)).root().value(UNKNOWN_NAME)
        expected = source_value.raw_data()
        self.assertEqual(expected, typed.raw)
        self.assertEqual(expected, typed.value)
        # The original decoded reader remains independent and still reports
        # unknown types through its existing exception.
        with self.assertRaises(Registry.RegistryParse.UnknownTypeException):
            source_value.value()

    def test_each_snapshot_reopens_independently(self):
        text_snapshot, text_data = self._read(SNAPSHOT_TEXT)
        bin_snapshot, bin_data = self._read(SNAPSHOT_BINARY)

        # Interleave reads and repeat them; each read gets a fresh parser.
        first = RegistryExport.export_values(
            text_snapshot, text_data, self._rules(text_snapshot, [CHANGED_NAME]))
        second = RegistryExport.export_values(
            bin_snapshot, bin_data, self._rules(bin_snapshot, [CHANGED_NAME]))
        again = RegistryExport.export_values(
            text_snapshot, text_data, self._rules(text_snapshot, [CHANGED_NAME]))
        self.assertEqual(Registry.RegSZ, first[0].value.data_type)
        self.assertEqual(Registry.RegBin, second[0].value.data_type)
        self.assertEqual(Registry.RegSZ, again[0].value.data_type)
        self.assertEqual(first[0].value.raw, again[0].value.raw)
        self.assertNotEqual(first[0].snapshot.sha256, second[0].snapshot.sha256)

    def test_original_value_and_decoded_reads_continue(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        [record] = RegistryExport.export_values(
            snapshot, data, self._rules(snapshot, [CHANGED_NAME]))
        # The caller can still use the original Registry API on the same bytes.
        original = Registry.Registry(io.BytesIO(data))
        decoded = original.root().value(CHANGED_NAME)
        self.assertEqual('W. Europe Standard Time', decoded.value())
        self.assertEqual(Registry.RegSZ, decoded.value_type())
        self.assertEqual(record.value.raw, decoded.raw_data())
        # And the export read remains independently repeatable afterwards.
        repeat = RegistryExport.export_values(
            snapshot, data, self._rules(snapshot, [CHANGED_NAME]))[0]
        self.assertEqual(record.value.raw, repeat.value.raw)

    def test_missing_rule_returns_sanitized_error(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        missing = RegistryExport.ExportRule(snapshot, KEY_PATH, 'NotPresent')
        [error] = RegistryExport.export_values(snapshot, data, [missing])
        self.assertIsInstance(error, RegistryExport.ExportErrorRecord)
        self.assertEqual('value-not-found', error.code)
        self.assertEqual(KEY_PATH, error.key_path)
        self.assertEqual('NotPresent', error.value_name)
        self.assertEqual(snapshot.sha256, error.snapshot.sha256)
        self.assertNotIn('Hive', error.detail)
        # Error records serialize without carrying arbitrary hive content.
        self.assertEqual(set(['snapshot', 'key_path', 'value_name', 'code', 'detail']),
                         set(error.as_dict().keys()))

    def test_missing_key_returns_sanitized_error(self):
        snapshot, data = self._read(SNAPSHOT_TEXT)
        missing = RegistryExport.ExportRule(snapshot, 'Missing\\Key', 'Bias')
        [error] = RegistryExport.export_values(snapshot, data, [missing])
        self.assertIsInstance(error, RegistryExport.ExportErrorRecord)
        self.assertEqual('key-not-found', error.code)
        self.assertNotIn('Missing\\Key', error.detail)

    def test_rules_retain_snapshot_for_independent_reads(self):
        text_snapshot, text_data = self._read(SNAPSHOT_TEXT)
        bin_snapshot, bin_data = self._read(SNAPSHOT_BINARY)
        text_rule = RegistryExport.ExportRule(
            text_snapshot, KEY_PATH, CHANGED_NAME, data=text_data)
        bin_rule = RegistryExport.ExportRule(
            bin_snapshot, KEY_PATH, CHANGED_NAME, data=bin_data)

        # Interleave the two snapshots in one round; each record keeps its own
        # source identity and type.
        [text_record, bin_record] = RegistryExport.export_rules([text_rule, bin_rule])
        self.assertEqual(Registry.RegSZ, text_record.value.data_type)
        self.assertEqual(Registry.RegBin, bin_record.value.data_type)
        self.assertEqual(CHANGED_NAME, text_record.value.name)
        self.assertEqual(CHANGED_NAME, bin_record.value.name)
        self.assertNotEqual(text_record.snapshot.sha256, bin_record.snapshot.sha256)

        # Each rule can be read again on its own with no external byte argument.
        [again] = RegistryExport.export_values(text_snapshot, None, [text_rule])
        self.assertEqual(text_record.value.raw, again.value.raw)
        [again] = RegistryExport.export_values(bin_snapshot, None, [bin_rule])
        self.assertEqual(bin_record.value.raw, again.value.raw)

    def test_rule_rejects_mismatched_retained_bytes(self):
        text_snapshot, _ = self._read(SNAPSHOT_TEXT)
        _, bin_data = self._read(SNAPSHOT_BINARY)
        with self.assertRaises(RegistryExport.RuleError) as cm:
            RegistryExport.ExportRule(
                text_snapshot, KEY_PATH, CHANGED_NAME, data=bin_data)
        self.assertEqual('rule-data-mismatch', cm.exception.code)

    def test_rule_is_bound_to_snapshot(self):
        text_snapshot, text_data = self._read(SNAPSHOT_TEXT)
        bin_snapshot, _ = self._read(SNAPSHOT_BINARY)
        rule = RegistryExport.ExportRule(text_snapshot, KEY_PATH, CHANGED_NAME)
        with self.assertRaises(RegistryExport.RuleError) as cm:
            RegistryExport.read_rule(bin_snapshot, text_data, rule)
        self.assertEqual('rule-snapshot-mismatch', cm.exception.code)

    def test_byte_input_and_record_conveniences(self):
        with open(SNAPSHOT_BINARY, 'rb') as f:
            data = f.read()
        snapshot, loaded = RegistryExport.load_snapshot(data, source='snapshot_binary.hive')
        self.assertEqual(data, loaded)
        self.assertEqual(hashlib.sha256(data).hexdigest(), snapshot.digest)
        self.assertEqual(snapshot.sha256, snapshot.identity)
        self.assertEqual('snapshot_binary.hive', snapshot.name)

        # Rule supports the shorthand registration style.
        rule = RegistryExport.register(
            snapshot, KEY_PATH, CHANGED_NAME, data=loaded)
        [record] = RegistryExport.export_registered_values(
            snapshot, loaded, [rule])
        self.assertEqual(Registry.RegBin, record.data_type)
        self.assertEqual('RegBin', record.type_name)
        self.assertEqual(CHANGED_NAME, record.value_name)
        self.assertEqual(record.value.value, record.decoded)
        self.assertEqual(record.value.raw, record.raw)
        self.assertEqual(snapshot.sha256, record.snapshot_id)
        self.assertFalse(record.is_default)
        self.assertEqual(KEY_PATH, record.key_path)

    def test_records_are_json_serializable_and_shareable(self):
        snapshot, data = self._read(SNAPSHOT_BINARY)
        records = RegistryExport.export_values(
            snapshot, data,
            self._rules(snapshot, [DEFAULT_NAME, CHANGED_NAME, UNKNOWN_NAME]))
        payload = [record.as_dict() for record in records]
        encoded = json.dumps(payload, sort_keys=True)
        decoded = json.loads(encoded)
        self.assertEqual(3, len(decoded))
        self.assertEqual(Registry.RegBin, decoded[0]['value']['data_type'])
        self.assertEqual('hex', decoded[2]['value']['raw']['format'])
        self.assertEqual('hex', decoded[2]['value']['value']['format'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
