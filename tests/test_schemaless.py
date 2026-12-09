from io import BytesIO
from decimal import Decimal
import fastavro
from fastavro import _read_py
from fastavro.read import SchemaResolutionError

import pytest


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
@pytest.mark.parametrize(
    "field_type, value",
    [
        ("boolean", True),
        ("int", 1 << 28),
        ("long", 1 << 56),
        ("float", 1.0),
        ("double", 1.0),
        ("bytes", b"payload"),
        ("string", "caf\u00e9"),
        ({"type": "fixed", "name": "Payload", "size": 4}, b"data"),
    ],
)
def test_truncated_skipped_field(reader, field_type, value):
    writer_schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {"name": "keep", "type": "int"},
            {"name": "ignored", "type": field_type},
        ],
    }
    reader_schema = {
        "type": "record",
        "name": "Message",
        "fields": [{"name": "keep", "type": "int"}],
    }
    output = BytesIO()
    fastavro.schemaless_writer(output, writer_schema, {"keep": 1, "ignored": value})
    data = output.getvalue()
    assert reader(BytesIO(data), writer_schema, reader_schema) == {"keep": 1}
    with pytest.raises(EOFError):
        reader(BytesIO(data[:-1]), writer_schema, reader_schema)


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
@pytest.mark.parametrize("avro_type", ["int", "long"])
def test_truncated_integer_continuation(reader, avro_type):
    with pytest.raises(EOFError):
        reader(BytesIO(b"\x80"), avro_type)


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
@pytest.mark.parametrize("scale", [0, 2])
@pytest.mark.parametrize("precision", [2, 10])
def test_truncated_bytes_decimal_does_not_convert_empty_payload(
    reader, scale, precision
):
    """A bytes decimal with no payload must be an incomplete physical record,
    not Decimal("0")."""
    schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {
                "name": "value",
                "type": {
                    "type": "bytes",
                    "logicalType": "decimal",
                    "precision": precision,
                    "scale": scale,
                },
            }
        ],
    }

    # Bytes decimals are encoded as a long length followed by the payload. A
    # zero length is the case where the payload is missing; b"" decodes to an
    # unscaled value of zero and previously produced a valid-looking Decimal.
    with pytest.raises(EOFError):
        reader(BytesIO(b"\x00"), schema)


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
def test_truncated_fixed_decimal_is_incomplete_read(reader):
    schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {
                "name": "value",
                "type": {
                    "type": "fixed",
                    "name": "FixedDecimal",
                    "size": 8,
                    "logicalType": "decimal",
                    "precision": 10,
                    "scale": 2,
                },
            }
        ],
    }

    for missing in range(1, 8):
        with pytest.raises(EOFError):
            reader(BytesIO(b"\x00" * (8 - missing)), schema)


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
@pytest.mark.parametrize("decimal_type", ["bytes", "fixed"])
@pytest.mark.parametrize(
    "value",
    [
        Decimal("123456789012345678.1234"),
        Decimal("-123456789012345678.1234"),
        Decimal("0.0000"),
        Decimal("-0.0000"),
    ],
)
def test_valid_decimal_precision_is_preserved(reader, decimal_type, value):
    decimal_schema = {
        "type": decimal_type,
        "logicalType": "decimal",
        "precision": 22,
        "scale": 4,
    }
    if decimal_type == "fixed":
        decimal_schema["name"] = "HighPrecisionDecimal"
        decimal_schema["size"] = 12

    schema = {
        "type": "record",
        "name": "Message",
        "fields": [{"name": "value", "type": decimal_schema}],
    }

    output = BytesIO()
    fastavro.schemaless_writer(output, schema, {"value": value})
    output.seek(0)
    assert reader(output, schema) == {"value": value}


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
def test_decimal_truncation_is_not_schema_incompatibility(reader):
    writer_schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {
                "name": "value",
                "type": {
                    "type": "bytes",
                    "logicalType": "decimal",
                    "precision": 10,
                    "scale": 2,
                },
            }
        ],
    }
    incompatible_reader_schema = {
        "type": "record",
        "name": "Message",
        "fields": [{"name": "value", "type": "int"}],
    }
    compatible_reader_schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {
                "name": "value",
                "type": {
                    "type": "bytes",
                    "logicalType": "decimal",
                    "precision": 10,
                    "scale": 2,
                },
            }
        ],
    }

    output = BytesIO()
    fastavro.schemaless_writer(output, writer_schema, {"value": Decimal("1.23")})
    data = output.getvalue()

    # A real type incompatibility is a schema resolution failure.
    with pytest.raises(SchemaResolutionError):
        reader(BytesIO(data), writer_schema, incompatible_reader_schema)

    # A truncated record remains a physical read failure, not a successful
    # logical conversion, even when a compatible reader schema is supplied.
    with pytest.raises(EOFError):
        reader(BytesIO(data[:-1]), writer_schema, compatible_reader_schema)


@pytest.mark.parametrize(
    "reader", [fastavro.schemaless_reader, _read_py.schemaless_reader]
)
def test_truncated_decimal_does_not_consume_following_record(reader):
    """The failed record must not decode as a Decimal and must leave the
    following independent record readable."""
    schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {"name": "id", "type": "long"},
            {
                "name": "value",
                "type": {
                    "type": "bytes",
                    "logicalType": "decimal",
                    "precision": 10,
                    "scale": 2,
                },
            },
        ],
    }

    following = BytesIO()
    fastavro.schemaless_writer(following, schema, {"id": 2, "value": Decimal("1.23")})
    following_bytes = following.getvalue()

    # Record 1 ends with a zero-length decimal payload, directly followed by
    # an independent record 2.
    stream = BytesIO(b"\x02\x00" + following_bytes)
    with pytest.raises(EOFError):
        reader(stream, schema)

    assert reader(stream, schema) == {"id": 2, "value": Decimal("1.23")}


def test_block_with_empty_decimal_payload_raises_eoferror():
    schema = {
        "type": "record",
        "name": "Message",
        "fields": [
            {"name": "id", "type": "long"},
            {
                "name": "value",
                "type": {
                    "type": "bytes",
                    "logicalType": "decimal",
                    "precision": 10,
                    "scale": 2,
                },
            },
        ],
    }

    output = BytesIO()
    fastavro.writer(
        output,
        schema,
        [
            {"id": 1, "value": Decimal("1.23")},
            {"id": 2, "value": Decimal("4.56")},
        ],
    )
    output.seek(0)

    block = list(fastavro.block_reader(output, schema))[0]
    payload = block.bytes_.read()

    # Keep the first record intact and give the second record's decimal a
    # zero-length payload.
    bad_payload = payload[:4] + b"\x04\x00"
    bad_block = type(block)(
        BytesIO(bad_payload),
        block.num_records,
        block.codec,
        block.reader_schema,
        block.writer_schema,
        block._named_schemas,
        block.offset,
        len(bad_payload),
        block.options,
    )

    with pytest.raises(EOFError):
        list(bad_block)


def roundtrip(schema, record, *, writer_kwargs={}):
    new_file = BytesIO()
    fastavro.schemaless_writer(new_file, schema, record, **writer_kwargs)
    new_file.seek(0)
    new_record = fastavro.schemaless_reader(new_file, schema)
    return new_record


def test_schemaless_writer_and_reader():
    schema = {
        "type": "record",
        "name": "Test",
        "namespace": "test",
        "fields": [{"name": "field", "type": {"type": "string"}}],
    }
    record = {"field": "test"}
    assert record == roundtrip(schema, record)


def test_schemaless_writer_and_reader_with_union():
    """Testing basic functionality of reader with union when option to
    return_record_name is true.
    """
    schema = {
        "name": "Message",
        "type": "record",
        "namespace": "test",
        "fields": [
            {"name": "id", "type": "long"},
            {
                "name": "payload",
                "type": [
                    {
                        "name": "ApplicationCreated",
                        "type": "record",
                        "fields": [
                            {"name": "applicationId", "type": "string"},
                            {"name": "data", "type": "string"},
                        ],
                    },
                    {
                        "name": "ApplicationSubmitted",
                        "type": "record",
                        "fields": [
                            {"name": "applicationId", "type": "string"},
                            {"name": "data", "type": "string"},
                        ],
                    },
                ],
            },
        ],
    }
    record = {
        "id": 123,
        "payload": (
            "test.ApplicationSubmitted",
            {"applicationId": "123456789UT", "data": "..."},
        ),
    }
    new_file = BytesIO()
    fastavro.schemaless_writer(new_file, schema, record)
    new_file.seek(0)
    new_record = fastavro.schemaless_reader(new_file, schema, return_record_name=True)
    assert record == new_record


def test_boolean_roundtrip():
    schema = {
        "type": "record",
        "name": "test_boolean_roundtrip",
        "fields": [{"name": "field", "type": "boolean"}],
    }
    record = {"field": True}
    assert record == roundtrip(schema, record)

    record = {"field": False}
    assert record == roundtrip(schema, record)


def test_default_values_in_reader():
    writer_schema = {
        "name": "name1",
        "type": "record",
        "namespace": "namespace1",
        "fields": [{"doc": "test", "type": "int", "name": "good_field"}],
        "doc": "test",
    }

    reader_schema = {
        "name": "name1",
        "doc": "test",
        "namespace": "namespace1",
        "fields": [
            {"name": "good_field", "doc": "test", "type": "int"},
            {
                "name": "good_compatible_field",
                "doc": "test",
                "default": 1,
                "type": "int",
            },
        ],
        "type": "record",
    }

    record = {"good_field": 1}
    new_file = BytesIO()
    fastavro.schemaless_writer(new_file, writer_schema, record)
    new_file.seek(0)
    new_record = fastavro.schemaless_reader(
        new_file,
        writer_schema,
        reader_schema,
    )
    assert new_record == {"good_field": 1, "good_compatible_field": 1}


def test_newer_versions_of_named_schemas():
    """https://github.com/fastavro/fastavro/issues/450"""
    schema_v1 = [
        {
            "name": "Location",
            "type": "record",
            "fields": [{"name": "city", "type": "string"}],
        },
        {
            "name": "Weather",
            "type": "record",
            "fields": [{"name": "of", "type": "Location"}],
        },
    ]

    schema_v2 = [
        {
            "name": "Location",
            "type": "record",
            "fields": [{"name": "city", "type": "long"}],
        },
        {
            "name": "Weather",
            "type": "record",
            "fields": [{"name": "of", "type": "Location"}],
        },
    ]

    example_1 = {"of": {"city": "London"}}
    example_2 = {"of": {"city": 123}}

    parse_v1 = fastavro.parse_schema(schema_v1)
    parse_v2 = fastavro.parse_schema(schema_v2)

    fastavro.schemaless_writer(BytesIO(), parse_v2, example_2)
    fastavro.schemaless_writer(BytesIO(), parse_v1, example_1)


def test_newer_versions_of_named_schemas_2():
    """https://github.com/fastavro/fastavro/issues/450"""
    schema = {
        "name": "Weather",
        "type": "record",
        "fields": [
            {
                "name": "place1",
                "type": {
                    "name": "Location",
                    "type": "record",
                    "fields": [{"name": "city", "type": "string"}],
                },
            },
            {
                "name": "place2",
                "type": "Location",
            },
        ],
    }

    example_1 = {"place1": {"city": "London"}, "place2": {"city": "Berlin"}}
    parsed_schema = fastavro.parse_schema(schema)

    assert example_1 == roundtrip(parsed_schema, example_1)


def test_strict_option():
    """https://github.com/fastavro/fastavro/issues/549"""
    schema = {
        "namespace": "namespace",
        "name": "name",
        "type": "record",
        "fields": [
            {"name": "field_1", "type": "boolean"},
            {"name": "field_2", "type": ["null", "string"], "default": None},
        ],
    }

    test_record1 = {"field_1": True, "field_2": "foo", "field_3": "something"}
    test_record2 = {"field_1": True}
    test_record3 = {"field_2": "foo"}

    with pytest.raises(ValueError, match="field_3"):
        roundtrip(schema, test_record1, writer_kwargs={"strict": True})

    with pytest.raises(ValueError, match="field_2 is specified .*? but missing"):
        roundtrip(schema, test_record2, writer_kwargs={"strict": True})

    with pytest.raises(ValueError, match="field_1 is specified .*? but missing"):
        roundtrip(schema, test_record3, writer_kwargs={"strict": True})


def test_strict_allow_default_option():
    """https://github.com/fastavro/fastavro/issues/549"""
    schema = {
        "namespace": "namespace",
        "name": "name",
        "type": "record",
        "fields": [
            {"name": "field_1", "type": "boolean"},
            {"name": "field_2", "type": ["null", "string"], "default": None},
        ],
    }

    test_record1 = {"field_1": True, "field_2": "foo", "field_3": "something"}
    test_record2 = {"field_1": True}
    test_record3 = {"field_2": "foo"}

    with pytest.raises(ValueError, match="field_3"):
        roundtrip(schema, test_record1, writer_kwargs={"strict_allow_default": True})

    roundtrip(schema, test_record2, writer_kwargs={"strict_allow_default": True})

    with pytest.raises(ValueError, match="field_1 is specified .*? but missing"):
        roundtrip(schema, test_record3, writer_kwargs={"strict_allow_default": True})


def test_disable_tuple_notation_option():
    """https://github.com/fastavro/fastavro/issues/548"""
    schema = {
        "namespace": "namespace",
        "name": "name",
        "type": "record",
        "fields": [
            {"name": "foo", "type": ["string", {"type": "array", "items": "string"}]}
        ],
    }

    new_record = roundtrip(
        schema, {"foo": ("string", "0")}, writer_kwargs={"disable_tuple_notation": True}
    )
    assert new_record == {"foo": ["string", "0"]}


def test_strict_allow_default_bug():
    """https://github.com/fastavro/fastavro/issues/638"""
    schema = {
        "namespace": "namespace",
        "name": "name",
        "type": "record",
        "fields": [{"name": "some_field", "type": "string", "default": "test"}],
    }

    test_record = {"eggs": "eggs"}

    with pytest.raises(ValueError, match="record contains more fields .*? eggs"):
        roundtrip(schema, test_record, writer_kwargs={"strict_allow_default": True})


def test_unicode_decode_errors():
    """https://github.com/fastavro/fastavro/issues/695"""
    schema = {"type": "string"}

    test_record = b"\x08\xa1\x66\x6f\x6f"

    new_file = BytesIO(test_record)

    new_file.seek(0)
    with pytest.raises(UnicodeDecodeError):
        new_record = fastavro.schemaless_reader(new_file, schema)

    new_file.seek(0)
    new_record = fastavro.schemaless_reader(
        new_file, schema, handle_unicode_errors="replace"
    )
    assert new_record == "�foo"

    new_file.seek(0)
    new_record = fastavro.schemaless_reader(
        new_file, schema, handle_unicode_errors="ignore"
    )
    assert new_record == "foo"


def test_return_record_name_with_reader_schema():
    """https://github.com/fastavro/fastavro/issues/733"""
    schema_a = {
        "type": "record",
        "name": "ProtocolA",
        "namespace": "test",
        "doc": "",
        "fields": [
            {
                "name": "main_union",
                "type": [
                    {
                        "type": "record",
                        "name": "MessageA",
                        "doc": "",
                        "fields": [
                            {"name": "id", "type": "string", "doc": ""},
                            {"name": "offset", "type": "long", "doc": ""},
                        ],
                    },
                    {
                        "type": "record",
                        "name": "MessageB",
                        "doc": "",
                        "fields": [
                            {"name": "foooo", "type": "string", "doc": ""},
                        ],
                    },
                ],
            }
        ],
    }

    schema_b = {
        "type": "record",
        "name": "ProtocolA",
        "namespace": "test",
        "doc": "",
        "fields": [
            {
                "name": "main_union",
                "type": [
                    {
                        "type": "record",
                        "name": "MessageA",
                        "doc": "",
                        "fields": [{"name": "id", "type": "string", "doc": ""}],
                    },
                    {
                        "type": "record",
                        "name": "MessageB",
                        "doc": "",
                        "fields": [
                            {"name": "foooo", "type": "string", "doc": ""},
                        ],
                    },
                ],
            }
        ],
    }

    msg = {"main_union": ("test.MessageA", {"id": "101", "offset": 1512})}

    parse_a = fastavro.parse_schema(schema_a)
    parse_b = fastavro.parse_schema(schema_b)

    bio = BytesIO()
    fastavro.schemaless_writer(bio, parse_a, msg)

    bio.seek(0)
    first_record = fastavro.schemaless_reader(bio, parse_a, return_record_name=True)
    assert first_record == msg

    bio.seek(0)
    second_record = fastavro.schemaless_reader(
        bio, parse_a, reader_schema=parse_b, return_record_name=True
    )
    assert second_record == {"main_union": ("test.MessageA", {"id": "101"})}
