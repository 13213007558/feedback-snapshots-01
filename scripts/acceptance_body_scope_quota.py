#!/usr/bin/env python3
"""可复跑验收脚本：两类校验范围 + 单次请求共享正文读取额度。

场景（对应任务验收描述）：
  1. 内存适配器把正文切成数段返回；头部范围入口只检查请求头/参数/安全，
     不触碰正文流；结束后由“原读者”取首段，并可继续拼回完整正文。
  2. 正文校验入口携带一次请求共享的小额度（= 首段字节数）；读取在第二段
     越过额度而停止。分别核对：底层读取序列、实际被接受的正文、验证结局。
  3. 普通成功请求（bytes 全量与分块流 + 充足额度）仍能走完校验/解组。

运行：
    .venv/bin/python scripts/acceptance_body_scope_quota.py
退出码 0 表示全部核对通过。
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from openapi_core import BodyReadQuota  # noqa: E402
from openapi_core import BodyReadQuotaExceeded  # noqa: E402
from openapi_core import OpenAPI  # noqa: E402
from openapi_core import RequestBodyReadQuotaExceeded  # noqa: E402
from openapi_core.testing import ChunkedMemoryStream  # noqa: E402
from openapi_core.testing import MockRequest  # noqa: E402

HOST_URL = "http://proxy.example"
PATH = "/proxy/things"
HEADERS = {"X-Request-Id": "trace-acceptance"}
BODY = b'{"name":"alice","role":"analyst"}'
SEGMENTS = [BODY[index : index + 4] for index in range(0, len(BODY), 4)]
FIRST_SEGMENT = SEGMENTS[0]
SECOND_SEGMENT = SEGMENTS[1]
SMALL_QUOTA_LIMIT = len(SEGMENTS[0])

SPEC_DICT = {
    "openapi": "3.1.0",
    "info": {"title": "Body scope quota acceptance", "version": "1.0.0"},
    "paths": {
        PATH: {
            "post": {
                "parameters": [
                    {
                        "name": "X-Request-Id",
                        "in": "header",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": {"type": "string"},
                                    "role": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "Accepted"}},
            }
        }
    },
}

failures: list[str] = []


def check(label: str, condition: bool, detail: str = "") -> None:
    mark = "PASS" if condition else "FAIL"
    print(f"[{mark}] {label}" + (f" -- {detail}" if detail else ""))
    if not condition:
        failures.append(label)


def section(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def main() -> int:
    app = OpenAPI.from_dict(SPEC_DICT)
    print(f"正文 {len(BODY)} 字节，内存适配器分为 {len(SEGMENTS)} 段:")
    for index, segment in enumerate(SEGMENTS, start=1):
        print(f"  段{index}: {segment!r} ({len(segment)} 字节)")
    print(f"小额度（首段大小）= {SMALL_QUOTA_LIMIT} 字节")

    # ------------------------------------------------------------------
    # 请求一：头部范围入口；检查结束后原读者接管同一条流并取首段
    # ------------------------------------------------------------------
    section("请求一 · 头部范围（HEADERS）：停在头部，原读者取首段")
    stream_one = ChunkedMemoryStream(SEGMENTS)
    request_one = MockRequest(
        HOST_URL, "post", PATH, headers=dict(HEADERS), body_stream=stream_one
    )

    app.validate_request_headers(request_one)
    check(
        "头部检查期间底层读取次数为 0",
        stream_one.read_count == 0,
        f"read_count={stream_one.read_count}, log={stream_one.read_log!r}",
    )

    first_segment = stream_one.read_segment()
    check(
        "原读者取到的首段等于适配器第一段",
        first_segment == SEGMENTS[0],
        f"first={first_segment!r}",
    )
    check(
        "取首段后底层读取日志恰好一条且为首段",
        stream_one.read_count == 1
        and stream_one.read_log[0].returned == SEGMENTS[0],
        f"log={[r.returned for r in stream_one.read_log]!r}",
    )

    remaining = stream_one.read_all_segments()
    reassembled = first_segment + remaining
    check(
        "同一条流可继续读完并拼回完整正文（首段未丢失）",
        reassembled == BODY,
        f"reassembled={reassembled!r}",
    )

    # 头部校验确实在工作：缺少必填头时拒绝，且仍不读正文
    bad_stream = ChunkedMemoryStream(SEGMENTS)
    bad_request = MockRequest(
        HOST_URL, "post", PATH, headers={}, body_stream=bad_stream
    )
    header_rejected = False
    try:
        app.validate_request_headers(bad_request)
    except Exception as exc:  # noqa: BLE001 - 验收脚本需记录任意校验结局
        header_rejected = True
        print(f"  缺少必填头的验证结局: {type(exc).__name__}: {exc}")
    check("缺少必填请求头被头部入口拒绝", header_rejected)
    check(
        "头部校验失败也不消费正文流",
        bad_stream.read_count == 0,
        f"read_count={bad_stream.read_count}",
    )

    # ------------------------------------------------------------------
    # 请求二：正文范围 + 一次请求共享小额度；第二段越界
    # ------------------------------------------------------------------
    section("请求二 · 正文范围（BODY）+ 共享小额度：第二段达到额度")
    stream_two = ChunkedMemoryStream(SEGMENTS)
    request_two = MockRequest(
        HOST_URL, "post", PATH, headers=dict(HEADERS), body_stream=stream_two
    )
    quota = BodyReadQuota(limit=SMALL_QUOTA_LIMIT)

    outcome_error: Exception | None = None
    try:
        app.validate_request_body(request_two, read_quota=quota)
    except RequestBodyReadQuotaExceeded as exc:
        outcome_error = exc
    except Exception as exc:  # noqa: BLE001
        outcome_error = exc

    print("\n-- 核对 1/3：底层读取 --")
    read_sequence = [
        (record.sequence, record.requested_size, record.returned)
        for record in stream_two.read_log
    ]
    for sequence, requested, returned in read_sequence:
        print(
            f"  底层 read #{sequence}: 请求 size={requested}, "
            f"实际返回 {returned!r} ({len(returned)} 字节)"
        )
    check(
        "底层恰好拉取前两段，第三次读取未发生",
        stream_two.read_count == 2,
        f"read_count={stream_two.read_count}",
    )
    check(
        "第二段正是触发额度的段",
        [record.returned for record in stream_two.read_log] == SEGMENTS[:2]
        and stream_two.read_log[1].returned == SECOND_SEGMENT,
        f"returns={[r.returned for r in stream_two.read_log]!r}",
    )

    print("\n-- 核对 2/3：实际可用正文 / 共享额度记账 --")
    print(
        f"  quota.limit={quota.limit}, quota.used(已接受)={quota.used}, "
        f"remaining={quota.remaining}"
    )
    check(
        "共享额度只接受了首段字节（额度为单次请求共享，未逐段重置）",
        quota.used == len(FIRST_SEGMENT) and quota.remaining == 0,
        f"used={quota.used}",
    )

    print("\n-- 核对 3/3：验证结局 --")
    if isinstance(outcome_error, RequestBodyReadQuotaExceeded):
        print(f"  抛出 {type(outcome_error).__name__}: {outcome_error}")
        print(
            f"  计数器 limit={outcome_error.limit}, "
            f"used={outcome_error.used}, requested={outcome_error.requested}"
        )
        print(
            "  链上底层异常: "
            f"{type(outcome_error.__cause__).__name__}: "
            f"{outcome_error.__cause__}"
        )
        check(
            "验证结局为正文额度越界（RequestBodyReadQuotaExceeded）",
            True,
        )
        check(
            "异常计数器与三层观测一致 (limit=4, used=4, requested=4)",
            outcome_error.limit == SMALL_QUOTA_LIMIT
            and outcome_error.used == len(FIRST_SEGMENT)
            and outcome_error.requested == len(SECOND_SEGMENT)
            and isinstance(outcome_error.__cause__, BodyReadQuotaExceeded),
        )
    else:
        check(
            "验证结局为 RequestBodyReadQuotaExceeded",
            False,
            f"实际结局: {type(outcome_error).__name__ if outcome_error else None}",
        )

    # ------------------------------------------------------------------
    # 对照：普通成功请求继续走完
    # ------------------------------------------------------------------
    section("对照 · 普通成功请求仍可继续走完")

    plain_request = MockRequest(
        HOST_URL, "post", PATH, headers=dict(HEADERS), data=BODY
    )
    app.validate_request(plain_request)
    result = app.unmarshal_request(plain_request)
    check(
        "bytes 全量请求校验 + 解组成功",
        list(result.errors) == []
        and result.body == {"name": "alice", "role": "analyst"},
        f"errors={list(result.errors)}, body={result.body}",
    )

    stream_three = ChunkedMemoryStream(BODY, chunk_size=4)
    chunked_request = MockRequest(
        HOST_URL, "post", PATH, headers=dict(HEADERS), body_stream=stream_three
    )
    ample_quota = BodyReadQuota(limit=len(BODY))
    app.validate_request_body(chunked_request, read_quota=ample_quota)
    check(
        "分块流 + 充足共享额度的正文校验走完全部段",
        ample_quota.used == len(BODY)
        and stream_three.read_count == len(SEGMENTS),
        f"quota_used={ample_quota.used}, reads={stream_three.read_count}",
    )

    stream_four = ChunkedMemoryStream(BODY, chunk_size=3)
    stream_request = MockRequest(
        HOST_URL, "post", PATH, headers=dict(HEADERS), body_stream=stream_four
    )
    stream_result = app.unmarshal_request(stream_request)
    check(
        "分块流直接解组成功（媒体适配层正常解码）",
        list(stream_result.errors) == []
        and stream_result.body == {"name": "alice", "role": "analyst"},
        f"errors={list(stream_result.errors)}, body={stream_result.body}",
    )

    section("验收结论")
    if failures:
        print(f"存在 {len(failures)} 项未通过: {failures}")
        return 1
    print("全部核对通过：头部范围不消费流且原读者可取首段；")
    print("正文范围共享额度在第二段停止，三层证据一致；普通成功请求正常走完。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
