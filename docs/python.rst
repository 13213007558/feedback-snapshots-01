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

Deployment manifests
--------------------

In addition to validation, a pre-release deployment manifest can be
built for an OpenAPI 3 spec. It lists, for every operation, the server
addresses that can actually take effect once the OpenAPI override rules
(operation, then path item, then root) are applied.

Each candidate carries a ``DeclarationLocation`` describing where the
server was declared, including the source document and JSON pointer.
Servers brought in through a referenced path item keep the location of
the document that declares them.

.. code-block:: python

    from openapi_spec_validator import build_deployment_manifest

    manifest = build_deployment_manifest(spec_dict, base_uri=base_uri)

    for operation in manifest.operations:
        print(operation.method, operation.path)
        for candidate in operation.candidates:
            print(candidate.status, candidate.addresses, candidate.location)

Candidates are classified into three groups:

* ``known``: every server variable has a default, so a concrete address
  is fully enumerable and comparable.
* ``unenumerable``: at least one variable has no default value. The
  template is reported with the missing variable names, but it is never
  treated as a confirmed deployment address.
* ``ambiguous``: the override rule is not unambiguous, for example a path
  item that declares ``$ref`` together with sibling keys (OpenAPI 3.0
  ignores reference siblings while OpenAPI 3.1 forbids them).

Two releases of the same service can be compared. The diff keeps
unenumerable and ambiguous candidates in their own category instead of
reporting them as added or removed confirmed addresses.

.. code-block:: python

    from openapi_spec_validator import compare_deployment_manifests

    diff = compare_deployment_manifests(
        current_spec,
        previous_spec,
        current_base_uri=current_base_uri,
        previous_base_uri=previous_base_uri,
    )

    for operation_diff in diff.operation_diffs:
        for change in operation_diff.changes:
            print(change.status, change.template, change.addresses)

``build_deployment_manifest`` and ``compare_deployment_manifests`` accept
either a raw spec mapping, a ``jsonschema_path.SchemaPath``, or (for the
comparison) an already built ``DeploymentManifest``.
