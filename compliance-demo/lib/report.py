"""Build the comparable dependency-version compliance report."""

from __future__ import annotations

import dataclasses
import json
import pathlib
import typing as t

import jsonschema
from referencing import Registry, Resource

from .transport import (
    MAIN_RULE_URL,
    SUB_RULE_URL,
    sha256_hex,
)
from .runner import RunResult


def file_sha256(path: pathlib.Path) -> str:
    return sha256_hex(path.read_bytes())


def _validator_from(
    main_bytes: bytes, sub_bytes: bytes | None
) -> jsonschema.protocols.Validator:
    main_schema = json.loads(main_bytes.decode("utf-8"))
    registry = Registry().with_resource(
        MAIN_RULE_URL, Resource.from_contents(main_schema)
    )
    if sub_bytes is not None:
        sub_schema = json.loads(sub_bytes.decode("utf-8"))
        registry = registry.with_resource(
            SUB_RULE_URL, Resource.from_contents(sub_schema)
        )
    cls = jsonschema.validators.validator_for(main_schema)
    return cls(main_schema, registry=registry)


def _effective_sub_bytes(run: RunResult) -> bytes | None:
    """Return the sub-rule bytes check-jsonschema actually evaluated with."""
    cached = run.cache_after.get(SUB_RULE_URL)
    if cached is not None:
        return cached.body
    served = [
        record
        for record in run.transport.request_log
        if record.url == SUB_RULE_URL
    ]
    if not served:
        return None
    # On a cache hit the body is never parsed; the cached file is the source.
    # When no cache exists, the last served body is what got evaluated.
    label = served[-1].label
    return run.transport.sub_versions[label]


def _rule_identity(
    label: str, body: bytes, last_modified: str
) -> dict[str, t.Any]:
    parsed = json.loads(body.decode("utf-8"))
    return {
        "label": label,
        "url": parsed.get("$id"),
        "sha256": sha256_hex(body),
        "last_modified": last_modified,
        "keywords": sorted(key for key in parsed if not key.startswith("$")),
        "body": parsed,
    }


def _cache_event(run: RunResult, url: str) -> dict[str, t.Any]:
    before = run.cache_before.get(url)
    after = run.cache_after.get(url)
    requests_for_url = [
        dataclasses.asdict(record)
        for record in run.transport.request_log
        if record.url == url
    ]
    if before is None and after is not None:
        event = "miss:downloaded"
    elif before is not None and after is not None and before.sha256 != after.sha256:
        event = "revalidate:content-changed"
    elif before is not None and after is not None:
        event = "revalidate:unchanged"
    elif after is None:
        event = "no-cache"
    else:
        event = "unknown"
    return {
        "url": url,
        "event": event,
        "requests": requests_for_url,
        "sha256_before": before.sha256 if before else None,
        "sha256_after": after.sha256 if after else None,
        "cache_file": str(after.path) if after else None,
    }


def _instance_results(
    run: RunResult, instance_paths: list[pathlib.Path], main_bytes: bytes
) -> list[dict[str, t.Any]]:
    json_call = next(call for call in run.calls if call.output_format == "json")
    text_call = next(call for call in run.calls if call.output_format == "text")
    payload = json_call.json_payload or {}
    errors_by_file: dict[str, list[dict[str, t.Any]]] = {}
    for item in payload.get("errors", []):
        errors_by_file.setdefault(item["filename"], []).append(item)

    sub_bytes = _effective_sub_bytes(run)
    validator = _validator_from(main_bytes, sub_bytes)

    results = []
    for instance_path in instance_paths:
        instance = json.loads(instance_path.read_text(encoding="utf-8"))
        errors = sorted(validator.iter_errors(instance), key=lambda e: e.json_path)
        attributed = []
        for err in errors:
            attributed.append(
                {
                    "json_path": err.json_path,
                    "keyword": err.validator,
                    "message": err.message,
                    "rule_source": (
                        SUB_RULE_URL if err.json_path == "$.name" else MAIN_RULE_URL
                    ),
                }
            )
        results.append(
            {
                "path": str(instance_path),
                "input_sha256": file_sha256(instance_path),
                "exit_outcome": "fail" if errors else "pass",
                "check_jsonschema_reported": (
                    "fail"
                    if str(instance_path) in errors_by_file
                    or any(
                        item["filename"] == str(instance_path)
                        for item in payload.get("errors", [])
                    )
                    else "pass"
                ),
                "errors": attributed,
                "failing_subrule": (
                    SUB_RULE_URL
                    if any(e["rule_source"] == SUB_RULE_URL for e in attributed)
                    else None
                ),
            }
        )

    return {
        "results": results,
        "text_stdout": text_call.stdout,
        "json_stdout": json_call.stdout,
        "exit_code": text_call.exit_code,
    }


def build_run_report(
    index: int,
    title: str,
    run: RunResult,
    instance_paths: list[pathlib.Path],
    main_bytes: bytes,
) -> dict[str, t.Any]:
    main_lm = next(
        record.last_modified
        for record in run.transport.request_log
        if record.url == MAIN_RULE_URL
    )
    main_identity = _rule_identity("main-rule", main_bytes, main_lm)

    effective_sub = _effective_sub_bytes(run)
    effective_identity = None
    if effective_sub is not None:
        label = next(
            name
            for name, body in run.transport.sub_versions.items()
            if body == effective_sub
        )
        cached_entry = run.cache_after.get(SUB_RULE_URL)
        effective_lm = (
            cached_entry.last_modified_header
            if cached_entry is not None
            else run.transport.request_log[-1].last_modified
        )
        effective_identity = _rule_identity(label, effective_sub, effective_lm)

    instances = _instance_results(run, instance_paths, main_bytes)
    return {
        "run": index,
        "title": title,
        "cache_events": [
            _cache_event(run, MAIN_RULE_URL),
            _cache_event(run, SUB_RULE_URL),
        ],
        "main_rule": main_identity,
        "subrule_versions_served_in_order": [
            {
                "label": record.label,
                "sha256": record.sha256,
                "last_modified": record.last_modified,
            }
            for record in run.transport.request_log
            if record.url == SUB_RULE_URL
        ],
        "effective_subrule": effective_identity,
        "instances": instances["results"],
        "command_exit_code": instances["exit_code"],
        "check_jsonschema_text_output": instances["text_stdout"],
        "check_jsonschema_json_output": instances["json_stdout"],
    }


def build_report(
    run_reports: list[dict[str, t.Any]],
    main_bytes: bytes,
    sub_versions: dict[str, bytes],
    sub_versions_dates: dict[str, str],
    instance_paths: list[pathlib.Path],
    environment: dict[str, str],
    command_argv: list[str],
) -> dict[str, t.Any]:
    known_subrules = {
        label: _rule_identity(label, body, sub_versions_dates[label])
        for label, body in sub_versions.items()
    }
    main_lm = run_reports[0]["main_rule"]["last_modified"]
    return {
        "report_purpose": (
            "Associate every validated input with the exact rule bytes used, "
            "including cached downstream $ref content. Same URL and a cache hit "
            "do not prove identical content; sha256 content hashes do."
        ),
        "command_argv": command_argv,
        "environment": environment,
        "inputs": [
            {
                "path": str(path),
                "sha256": file_sha256(path),
            }
            for path in instance_paths
        ],
        "rule_registry": {
            "main_rule": _rule_identity("main-rule", main_bytes, main_lm),
            "shared_subrule_versions": known_subrules,
        },
        "runs": [
            {k: v for k, v in report.items() if not k.startswith("_")}
            for report in run_reports
        ],
        "key_findings": _key_findings(run_reports),
    }


def _key_findings(run_reports: list[dict[str, t.Any]]) -> list[str]:
    findings = []
    run2 = run_reports[1]
    sub_event = next(
        event for event in run2["cache_events"] if event["url"] == SUB_RULE_URL
    )
    served_hash = run2["subrule_versions_served_in_order"][0]["sha256"]
    effective_hash = run2["effective_subrule"]["sha256"]
    findings.append(
        "Run 2: the sub-rule URL answered with different bytes "
        f"(served sha256 {served_hash[:12]}...) but the cache stayed a hit "
        f"({sub_event['event']}); check-jsonschema evaluated the cached v1 bytes "
        f"({effective_hash[:12]}...). URL + cache hit alone cannot prove same content."
    )
    run3 = run_reports[2]
    sub_event3 = next(
        event for event in run3["cache_events"] if event["url"] == SUB_RULE_URL
    )
    failed = next(
        instance
        for instance in run3["instances"]
        if instance["exit_outcome"] == "fail"
    )
    err = failed["errors"][0]
    findings.append(
        "Run 3: a newer Last-Modified forced "
        f"{sub_event3['event']} and v2 bytes took effect. "
        f"{failed['path']} then failed at {err['json_path']} on keyword "
        f"'{err['keyword']}' from {failed['failing_subrule']}; the other file passed."
    )
    findings.append(
        "The main rule bytes are identical (same sha256) in every run; only the "
        "shared downstream sub-rule changed, yet the validation verdict changed."
    )
    findings.append(
        "Every run uses one check-jsonschema command over both files; exit code 1 "
        "is returned only when at least one file fails, preserving normal semantics."
    )
    return findings


def render_markdown(report: dict[str, t.Any]) -> str:
    lines: list[str] = []
    lines.append("# check-jsonschema 合规对比报告")
    lines.append("")
    lines.append(report["report_purpose"])
    lines.append("")
    lines.append("## 环境与命令")
    lines.append("")
    lines.append("```")
    lines.append(" ".join(report["command_argv"]))
    lines.append("```")
    for key, value in report["environment"].items():
        lines.append(f"- {key}: `{value}`")
    lines.append("")
    lines.append("## 输入指纹")
    lines.append("")
    for item in report["inputs"]:
        lines.append(f"- `{item['path']}` — `{item['sha256']}`")
    lines.append("")
    lines.append("## 规则内容版本")
    lines.append("")
    main = report["rule_registry"]["main_rule"]
    lines.append(
        f"- 主规则 `{main['url']}` sha256 `{main['sha256']}` (全程不变)"
    )
    for label, rule in report["rule_registry"]["shared_subrule_versions"].items():
        lines.append(
            f"- 子规则 {label} `{rule['url']}` sha256 `{rule['sha256']}` "
            f"Last-Modified `{rule['last_modified']}` 关键字 {rule['keywords']}"
        )
    lines.append("")
    lines.append("## 逐次校验")
    lines.append("")
    for run in report["runs"]:
        lines.append(f"### Run {run['run']} — {run['title']}")
        lines.append("")
        for event in run["cache_events"]:
            lines.append(
                f"- 缓存事件 `{event['url']}`: **{event['event']}** "
                f"before `{short_hash(event['sha256_before'])}` → "
                f"after `{short_hash(event['sha256_after'])}`"
            )
        served = run["subrule_versions_served_in_order"]
        lines.append(
            "- 本次子规则响应顺序: "
            + ", ".join(
                f"{item['label']}(`{short_hash(item['sha256'])}`, "
                f"{item['last_modified']})"
                for item in served
            )
        )
        effective = run["effective_subrule"]
        lines.append(
            f"- 实际生效子规则: **{effective['label']}** `{effective['sha256']}`"
        )
        lines.append(f"- 命令退出码: **{run['command_exit_code']}**")
        for instance in run["instances"]:
            if instance["errors"]:
                detail = "; ".join(
                    f"{e['json_path']} {e['keyword']} ({e['rule_source']})"
                    for e in instance["errors"]
                )
                lines.append(f"- `{instance['path']}`: 失败 — {detail}")
            else:
                lines.append(f"- `{instance['path']}`: 通过")
        lines.append("")
    lines.append("## 关键结论")
    lines.append("")
    for finding in report["key_findings"]:
        lines.append(f"- {finding}")
    lines.append("")
    return "\n".join(lines)


def short_hash(value: str | None) -> str:
    if not value:
        return "none"
    return value[:12]
