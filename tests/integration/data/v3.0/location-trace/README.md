# Location trace fixture

Reproduces the "same component name in two subdirectories" diagnostics
problem. Both branch files define a schema component named `Identity` with
the same field name `email`; only the branch reached by the failing
composition item contains an invalid schema.

## Layout

```text
openapi.yaml
branches/
  control/
    Identity.yaml   # normal branch: email is a valid string schema
  broken/
    Identity.yaml   # failing branch: email is the bare string "string"
                    # instead of a Schema Object ({type: string, ...})
```

## Reference chain

`openapi.yaml` validates as an OpenAPI 3.0 document. Its
`POST /identities` response schema references the in-document component
`#/components/schemas/IdentityChoice`, which composes two branches with
`allOf`:

- `allOf[0]` -> `./branches/control/Identity.yaml` (control, valid)
- `allOf[1]` -> `./branches/broken/Identity.yaml` (failing)

The validator raises the library error
`"'string' is not of type 'object', 'boolean'"`. Without location
information the message only names the offending value/field and does not
say which of the two `Identity.yaml` files is involved.

## Reproduce

CLI (opt-in location report):

```sh
openapi-spec-validator --show-location \
  tests/integration/data/v3.0/location-trace/openapi.yaml
```

Python API (opt-in; default `validate()` result is unchanged):

```python
from openapi_spec_validator import validate
from openapi_spec_validator.readers import read_from_filename

spec, base_uri = read_from_filename(
    "tests/integration/data/v3.0/location-trace/openapi.yaml"
)
try:
    validate(spec, base_uri=base_uri, include_location=True)
except Exception as exc:
    print(exc.location.render())
```

The trace points at `branches/broken/Identity.yaml#/properties/email`
(line 10), records both `$ref` hops with their source pointers and lines,
and identifies `allOf[1]` as the failed composition branch while
`allOf[0]` is the control branch. Fix
`branches/broken/Identity.yaml` by replacing the bare `email: string`
with a Schema Object, e.g. `email: {type: string}`.
