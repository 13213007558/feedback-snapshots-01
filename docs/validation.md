---
hide:
  - navigation
---

# Validation

Validation is a process to validate request/response data under a given schema defined in the OpenAPI specification.

Additionally, openapi-core uses the `format` keyword to check if primitive types conform to defined formats.

Such valid formats can be further unmarshalled (See [Unmarshalling](unmarshalling.md)).

Depending on the OpenAPI version, openapi-core comes with a set of built-in format validators such as: `date`, `date-time`, `binary`, `uuid`, or `byte`.

!!! note

    For backward compatibility, OpenAPI 3.1 validation in openapi-core currently accepts OpenAPI 3.0-style format checker behavior, including `byte` and `binary`.

You can also define your own format validators (See [Extra Format Validators](configuration.md#extra-format-validators)).

## Request validation

Use the `validate_request` method to validate request data against a given spec. By default, the OpenAPI spec version is detected:

```python
# raises error if request is invalid
openapi.validate_request(request)
```

The request object should implement the OpenAPI Request protocol (See [Integrations](integrations/index.md)).

!!! note

    The Webhooks feature is part of OpenAPI v3.1+

Use the same method to validate webhook request data against a given spec.

```python
# raises error if request is invalid
openapi.validate_request(webhook_request)
```

The webhook request object should implement the OpenAPI WebhookRequest protocol (See [Integrations](integrations/index.md)).

You can also define your own request validator (See [Request Validator](configuration.md#request-validator)).

### Iterating request errors

If you want to collect errors instead of raising on the first one, use iterator-based APIs:

```python
errors = list(openapi.iter_request_errors(request))
if errors:
    for error in errors:
        print(type(error), str(error))
```

You can also call `iter_errors` directly on a validator class:

```python
from openapi_core import V31RequestValidator

errors = list(V31RequestValidator(spec).iter_errors(request))
```

Validation errors expose structured details directly:

```python
for error in openapi.iter_request_errors(request):
    details = getattr(error, "details", {})
    print(details.get("message"))
    for schema_error in details.get("schema_errors", []):
        print(schema_error["message"], schema_error["path"])
```

Some high-level errors wrap detailed schema errors in `__cause__`. You can still access those low-level objects directly:

```python
for error in openapi.iter_request_errors(request):
    cause = getattr(error, "__cause__", None)
    schema_errors = getattr(cause, "schema_errors", None)
    if schema_errors:
        for schema_error in schema_errors:
            print(schema_error.message)
```

### Validation scopes: headers only vs. body decoding

Proxy and gateway entry points do not always own the request body. A proxy path may only ask OpenAPI Core to check the request headers (and the other parameters and security), leaving the body stream to a later handler. Other paths must decode the body and bound how much of it is read.

Every request entry accepts a `scope` that expresses which validation stages are allowed to touch the request:

- `RequestValidationScope.HEADERS` (`"headers"`): path matching, parameters (path/query/header/cookie) and security only. The body and any attached `body_stream` are never read, so the original reader keeps ownership of the same stream and can consume it afterwards.
- `RequestValidationScope.BODY` (`"body"`): request body decoding and schema validation only.
- `RequestValidationScope.FULL` (`"full"`, the default): headers/parameters/security followed by body validation — the historical behavior of `validate_request`.

Dedicated methods make the two lightweight entry shapes explicit:

```python
from openapi_core import OpenAPI, RequestValidationScope
from openapi_core.testing import ChunkedMemoryStream, MockRequest

# In-memory adapter that returns the body in several segments and records
# every underlying read. The same object is the original stream reader.
stream = ChunkedMemoryStream(body, chunk_size=4)
request = MockRequest(
    "http://example.com", "post", "/things",
    headers={"X-Request-Id": "trace-1"},
    body_stream=stream,
)

# Proxy path: header check stops after headers; the stream is untouched.
openapi.validate_request_headers(request)
first_segment = stream.read_segment()  # the original reader takes segment one

# Equivalent scope expression:
openapi.validate_request(request, scope=RequestValidationScope.HEADERS)
```

### Shared per-request body read quota

Body-scoped entries accept a `read_quota`, either a `BodyReadQuota` or an integer byte limit. One quota is shared by every chunk pull and by the media type adapter for that single request — it is never reset per segment, so a body that needs decoding cannot exceed the total by counting chunks separately. The quota is enforced while the body is drained, before JSON/form/XML decoding and schema validation run.

```python
from openapi_core import BodyReadQuota

quota = BodyReadQuota(limit=4096)  # or read_quota=4096 shorthand
openapi.validate_request_body(request, read_quota=quota)
# or, with the full scope:
openapi.validate_request(request, scope=RequestValidationScope.FULL, read_quota=quota)
```

When a segment crosses the limit, validation raises `RequestBodyReadQuotaExceeded` (a `RequestBodyValidationError`); the low-level `BodyReadQuotaExceeded` is chained as `__cause__` and carries `limit`, `used` (bytes actually accepted) and `requested` (the crossing segment size). The recording `ChunkedMemoryStream.read_log` and `quota.used` let you verify the underlying reads, the available body prefix and the validation outcome separately. Quota objects are per request: create a fresh one for each request so calls stay isolated.

Requests that carry a buffered `body: bytes` keep working exactly as before; without a quota the default path is unchanged.

## Response validation

Use the `validate_response` function to validate response data against a given spec. By default, the OpenAPI spec version is detected:

```python
# raises error if response is invalid
openapi.validate_response(request, response)
```

The response object should implement the OpenAPI Response protocol (See [Integrations](integrations/index.md)).

!!! note

    The Webhooks feature is part of OpenAPI v3.1+

Use the same function to validate response data from a webhook request against a given spec.

```python
# raises error if request is invalid
openapi.validate_response(webhook_request, response)
```

You can also define your own response validator (See [Response Validator](configuration.md#response-validator)).

### Iterating response errors

Use `iter_response_errors` to collect validation errors for a response:

```python
errors = list(openapi.iter_response_errors(request, response))
```
