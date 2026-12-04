Python package
==============

By default, OpenAPI spec version is detected. To validate spec:

.. code:: python

    from openapi_spec_validator import validate
    from openapi_spec_validator.readers import read_from_filename

    spec_dict, base_uri = read_from_filename('openapi.yaml')

    # If no exception is raised by validate(), the spec is valid.
    validate(spec_dict)

    # Example of an intentionally invalid spec.
    invalid_spec = {'openapi': '3.1.0'}

    validate(invalid_spec)

    Traceback (most recent call last):
    ...
    OpenAPIValidationError: 'info' is a required property
         
Add ``base_uri`` to validate spec with relative files:

.. code:: python

    validate(spec_dict, base_uri='file:///path/to/spec/openapi.yaml')

You can also validate spec from url:

.. code:: python

    from openapi_spec_validator import validate_url

    # If no exception is raised by validate_url(), the spec is valid.
    validate_url('http://example.com/openapi.json')

In order to explicitly validate a:

* Swagger / OpenAPI 2.0 spec, import ``OpenAPIV2SpecValidator``
* OpenAPI 3.0 spec, import ``OpenAPIV30SpecValidator`` 
* OpenAPI 3.1 spec, import ``OpenAPIV31SpecValidator``
* OpenAPI 3.2 spec, import ``OpenAPIV32SpecValidator``

and pass the validator class to ``validate`` or ``validate_url`` function:

.. code:: python

    validate(spec_dict, cls=OpenAPIV32SpecValidator)

You can also explicitly import ``OpenAPIV3SpecValidator`` which is a shortcut to the latest v3 release.

If you want to iterate through validation errors:

.. code:: python

    from openapi_spec_validator import OpenAPIV32SpecValidator

    errors_iterator = OpenAPIV32SpecValidator(spec).iter_errors()

Diagnostic locations
--------------------

Validation errors keep their usual type, message and attributes by default.
When an error is reported while validating a multi-file specification whose
components are spread across directories, the message alone may only name
the component or field (for example two subdirectories each containing an
``Identity.yaml`` with an ``email`` field).

Pass ``include_location=True`` to ``validate``, ``validate_url`` or a
``SpecValidator`` to attach an optional ``location`` object to every raised
``OpenAPIValidationError``. It reconstructs the coordinates from the entry
document through the actual ``$ref`` chain and the composition branches
(``allOf``/``anyOf``/``oneOf``) on the error path:

.. code:: python

    from openapi_spec_validator import validate
    from openapi_spec_validator.readers import read_from_filename

    spec_dict, base_uri = read_from_filename("openapi.yaml")
    try:
        validate(spec_dict, base_uri=base_uri, include_location=True)
    except Exception as exc:
        location = exc.location
        print(location.render())
        # Structured coordinates are available as location.to_dict().

The trace contains:

* ``definition_uri`` and ``definition_pointer`` (plus a 1-based
  ``definition_position`` line/column for local YAML/JSON files) of the
  schema node that failed;
* ``reference_chain``: every ``$ref`` hop from the entry document, with the
  source document URI, the pointer and line of the ``$ref`` site, the raw
  reference and the resolved target URI;
* ``composition_branches`` and ``failing_composition``: each branch of the
  composition keyword on the path, its reference site and resolved file, and
  its conclusion (``failed`` for the branch the error came from,
  ``control`` for the unaffected sibling branch).

The command line exposes the same report with ``--show-location``:

.. code:: bash

    openapi-spec-validator --show-location openapi.yaml

A ready-made reproduction fixture lives under
``tests/integration/data/v3.0/location-trace/``: the entry composes
``branches/control/Identity.yaml`` (valid control branch) and
``branches/broken/Identity.yaml`` (the only failing branch, whose shared
``email`` field is an invalid schema). The integration tests in
``tests/integration/validation/test_location_trace.py`` assert the exact
definition position, reference hops and branch conclusion from the real
raised exception.

Resolved path cache
-------------------

``openapi-spec-validator`` can configure the ``jsonschema-path`` resolved
path cache through an environment variable:

.. code-block:: bash

   OPENAPI_SPEC_VALIDATOR_RESOLVED_CACHE_MAXSIZE=2048

Rules:

* Default is ``128``.
* Set ``0`` to disable the resolved cache.
* Invalid values (non-integer or negative) fall back to ``128``.

Schema validator backend can be selected with:

.. code-block:: bash

   OPENAPI_SPEC_VALIDATOR_SCHEMA_VALIDATOR_BACKEND=jsonschema-rs

Allowed values are ``auto`` (default), ``jsonschema``, and
``jsonschema-rs`` (requires the ``jsonschema-rs`` Python package to be
installed, for example via ``pip install jsonschema-rs``).
Invalid values raise a warning and fall back to ``auto``.
