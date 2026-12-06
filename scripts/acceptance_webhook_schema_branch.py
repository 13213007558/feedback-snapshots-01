#!/usr/bin/env python3
"""可复跑验收：webhook 事件的 schema 分支贯穿到校验结果。

场景（对应任务验收描述）：
  1. 两条本地事件分别走公共 webhook 入口：一条同时符合两个旧分支，
     另一条只有新分支匹配但格式转换器失败。
  2. 带 ``$ref`` 的分支与内联分支各跑一遍。
  3. 核对：真实调用的格式转换器、交付的业务对象与原始出错位置；
     普通 webhook（无组合 schema）仍按原接口返回。

运行：
    .venv/bin/python scripts/acceptance_webhook_schema_branch.py
退出码 0 表示全部核对通过。
"""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from jsonschema_path import SchemaPath  # noqa: E402
from openapi_spec_validator.readers import read_from_filename  # noqa: E402

from openapi_core import Config  # noqa: E402
from openapi_core import OpenAPI  # noqa: E402
from openapi_core.testing.requests import MockRequest  # noqa: E402
from openapi_core.unmarshalling.schemas.exceptions import (  # noqa: E402
    FormatConversionError,
)
from openapi_core.validation.request.exceptions import (  # noqa: E402
    InvalidRequestBody,
)
from openapi_core.validation.schemas.datatypes import (  # noqa: E402
    SchemaBranchStatus,
)

SPEC_FILE = "tests/integration/data/v3.1/webhook-events.yaml"
HOST_URL = "http://partner.example"
CONTENT_TYPE = "application/json"

AMBIGUOUS_EVENT = {
    "kind": "legacy",
    "legacy_id": "evt-1",
    "legacy_note": "matches both legacy branches",
}
LEGACY_EVENT = {"kind": "legacy", "legacy_id": "evt-1"}
NEW_EVENT = {
    "kind": "new",
    "event_class": "new",
    "base": 1,
    "occurred_at": "2018-01-02T00:00:00Z",
}

checks = []


def check(label, condition, detail=""):
    checks.append((label, condition, detail))
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}" + (f" ({detail})" if detail else ""))


def load_spec(occurred_at_format=None):
    spec_dict, base_uri = read_from_filename(SPEC_FILE)
    spec_dict = json.loads(json.dumps(spec_dict))
    if occurred_at_format is not None:
        spec_dict["components"]["schemas"]["NewEvent"]["properties"][
            "occurred_at"
        ]["format"] = occurred_at_format
        inline_new = spec_dict["webhooks"]["partnerEventInline"]["post"][
            "requestBody"
        ]["content"]["application/json"]["schema"]["oneOf"][2]
        inline_new["properties"]["occurred_at"]["format"] = occurred_at_format
    return SchemaPath.from_dict(spec_dict, base_uri=base_uri)


def make_request(name, payload):
    request = MockRequest(
        HOST_URL,
        "post",
        "/",
        data=json.dumps(payload).encode("utf-8"),
        headers={"content-type": CONTENT_TYPE},
    )
    request.name = name
    return request


def branch_of(result):
    return result.branch


def root_cause(result):
    return result.errors[0].__cause__


def run_ambiguous(openapi, name, *, reference):
    result = openapi.unmarshal_webhook_request(
        make_request(name, AMBIGUOUS_EVENT)
    )
    branch = branch_of(result)
    check(
        f"{name}: ambiguous status",
        branch is not None and branch.status == SchemaBranchStatus.AMBIGUOUS,
        branch.status.value if branch else "no branch",
    )
    check(
        f"{name}: two candidates",
        branch is not None and len(branch.candidates) == 2,
        str(len(branch.candidates) if branch else 0),
    )
    check(
        f"{name}: selected cleared",
        branch is None or branch.selected is None,
    )
    check(
        f"{name}: is_reference={reference}",
        all(
            candidate.is_reference is reference
            for candidate in (branch.candidates if branch else ())
        ),
    )
    check(
        f"{name}: invalid body, no object",
        result.body is None
        and isinstance(result.errors[0], InvalidRequestBody),
        type(result.errors[0]).__name__,
    )
    detail = result.errors[0].details.get("branch") or {}
    check(
        f"{name}: error details expose branch",
        detail.get("status") == "ambiguous",
        str(detail.get("status")),
    )


def run_selected(openapi, name, *, reference):
    result = openapi.unmarshal_webhook_request(make_request(name, NEW_EVENT))
    branch = branch_of(result)
    check(
        f"{name}: selected status",
        branch is not None and branch.status == SchemaBranchStatus.SELECTED,
        branch.status.value if branch else "no branch",
    )
    check(
        f"{name}: branch form",
        branch is not None
        and branch.selected is not None
        and branch.selected.is_reference is reference,
    )
    check(
        f"{name}: branch model",
        branch is not None
        and branch.selected is not None
        and branch.selected.x_model == "NewEvent",
        branch.selected.x_model if branch and branch.selected else "",
    )
    check(
        f"{name}: downstream object matches branch",
        branch is not None
        and branch.object is result.body
        and result.body.__class__.__name__ == "NewEvent",
        type(result.body).__name__ if result.body is not None else "none",
    )
    check(
        f"{name}: no validation errors",
        result.errors == [],
    )


def run_conversion_failure(
    openapi, name, converter, calls, baseline, *, reference
):
    result = openapi.unmarshal_webhook_request(make_request(name, NEW_EVENT))
    branch = branch_of(result)
    cause = root_cause(result)
    check(
        f"{name}: conversion_failed status",
        branch is not None
        and branch.status == SchemaBranchStatus.CONVERSION_FAILED,
        branch.status.value if branch else "no branch",
    )
    check(
        f"{name}: selected branch kept",
        branch is not None
        and branch.selected is not None
        and branch.selected.is_reference is reference,
    )
    check(
        f"{name}: real converter used",
        branch is not None and branch.converter is converter,
    )
    check(
        f"{name}: converter input",
        calls[baseline:] == ["2018-01-02T00:00:00Z"],
        str(calls[baseline:]),
    )
    check(
        f"{name}: original error preserved",
        branch is not None and branch.error is cause.original_exception,
        repr(branch.error) if branch else "none",
    )
    check(
        f"{name}: original error location",
        branch is not None and branch.error_path == ("occurred_at",),
        str(branch.error_path) if branch else "none",
    )
    check(
        f"{name}: cause is format conversion",
        isinstance(cause, FormatConversionError),
        type(cause).__name__,
    )
    check(
        f"{name}: cause carries same branch",
        cause.branch is branch,
    )
    check(
        f"{name}: no downstream object",
        result.body is None,
    )


def run_no_match(openapi, name):
    result = openapi.unmarshal_webhook_request(
        make_request(name, {"kind": "unknown"})
    )
    branch = branch_of(result)
    check(
        f"{name}: no_match status",
        branch is not None and branch.status == SchemaBranchStatus.NO_MATCH,
        branch.status.value if branch else "no branch",
    )
    check(
        f"{name}: no candidates",
        branch is not None and branch.candidates == (),
    )
    check(
        f"{name}: invalid body",
        isinstance(result.errors[0], InvalidRequestBody),
    )


def run_plain(openapi):
    result = openapi.unmarshal_webhook_request(
        make_request("plainEvent", LEGACY_EVENT)
    )
    check("plain: old interface body", result.body == LEGACY_EVENT)
    check("plain: old interface errors", result.errors == [])
    check("plain: no branch", result.branch is None)
    check("plain: no branch status", result.branch_status is None)


def main():
    openapi = OpenAPI(load_spec())
    run_ambiguous(openapi, "partnerEvent", reference=True)
    run_ambiguous(openapi, "partnerEventInline", reference=False)
    run_selected(openapi, "partnerEvent", reference=True)
    run_selected(openapi, "partnerEventInline", reference=False)
    run_no_match(openapi, "legacyOnlyEvent")
    run_plain(openapi)

    calls = []

    def converter(value):
        calls.append(value)
        raise ValueError("converter rejects this value")

    broken_openapi = OpenAPI(
        load_spec("partner-broken"),
        config=Config(
            extra_format_unmarshallers={"partner-broken": converter},
            extra_format_validators={"partner-broken": lambda value: True},
        ),
    )
    run_conversion_failure(
        broken_openapi, "partnerEvent", converter, calls, 0, reference=True
    )
    run_conversion_failure(
        broken_openapi,
        "partnerEventInline",
        converter,
        calls,
        len(calls),
        reference=False,
    )

    failures = [label for label, ok, _ in checks if not ok]
    print()
    if failures:
        print(f"FAILED: {len(failures)} check(s)")
        for label in failures:
            print(f"  - {label}")
        return 1
    print(f"All {len(checks)} checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
