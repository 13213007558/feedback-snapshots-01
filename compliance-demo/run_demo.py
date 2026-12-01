"""End-to-end compliance demo.

Four identical check-jsonschema invocations over the same two files. Only the
in-memory answers for the shared downstream sub-rule (content version and
Last-Modified header) change between runs; the main rule and the input files
never change.
"""

from __future__ import annotations

import json
import pathlib
import platform
import tempfile
from importlib.metadata import version

from lib.report import build_report, build_run_report, render_markdown
from lib.runner import (
    RunResult,
    age_cache_to_served_dates,
    run_once,
    snapshot_cache,
)
from lib.transport import (
    LM_V1,
    LM_V2,
    MAIN_RULE_URL,
    SUB_RULE_URL,
    InMemoryTransport,
)

HERE = pathlib.Path(__file__).resolve().parent
RULES = HERE / "rules"
INSTANCES = HERE / "instances"
OUTPUT = HERE / "output"

V1_LABEL = "shared-name-rule-v1"
V2_LABEL = "shared-name-rule-v2"


def _sub_versions() -> dict[str, bytes]:
    return {
        V1_LABEL: (RULES / "shared-name-rule-v1.json").read_bytes(),
        V2_LABEL: (RULES / "shared-name-rule-v2.json").read_bytes(),
    }


# Canonical Last-Modified date advertised by each content version.
SUB_VERSION_DATES = {
    V1_LABEL: LM_V1,
    V2_LABEL: LM_V2,
}

# One script entry per GET to the sub-rule URL. Each run invokes the CLI twice
# (text + json output, identical arguments), so two entries are consumed/run.
# Entries pair a content version with an independently chosen Last-Modified
# date, which is what check-jsonschema's mtime cache rule reacts to.
RUN_PLANS = [
    (
        "Cold start: v1 downloaded and cached",
        [(V1_LABEL, LM_V1), (V1_LABEL, LM_V1)],
    ),
    (
        "Revalidation without change: v2 bytes are answered with v1's old "
        "Last-Modified, so the cache hits and v1 stays effective",
        [(V2_LABEL, LM_V1), (V2_LABEL, LM_V1)],
    ),
    (
        "Revalidation with newer Last-Modified: v2 content takes effect",
        [(V2_LABEL, LM_V2), (V2_LABEL, LM_V2)],
    ),
    (
        "Alternating back: v1 bytes are answered with v2's Last-Modified, "
        "the cache hits again and v2 remains effective",
        [(V1_LABEL, LM_V2), (V1_LABEL, LM_V2)],
    ),
]


def main() -> int:
    main_bytes = (RULES / "main-rule.json").read_bytes()
    sub_versions = _sub_versions()
    instance_paths = [
        INSTANCES / "record-a.json",
        INSTANCES / "record-b.json",
    ]

    cache_root = pathlib.Path(tempfile.mkdtemp(prefix="cjs-compliance-cache-"))
    # Last-Modified date associated with the bytes actually held in the cache.
    # Both rule URLs are tracked from the start; a missing file simply yields
    # no snapshot entry before the first download.
    content_dates = {MAIN_RULE_URL: LM_V1, SUB_RULE_URL: LM_V1}

    run_reports = []
    for index, (title, script) in enumerate(RUN_PLANS, start=1):
        transport = InMemoryTransport(main_bytes, sub_versions, script)
        cache_before = snapshot_cache(cache_root, content_dates)
        calls = run_once(transport, cache_root, instance_paths)

        latest_lm = {
            record.url: record.last_modified for record in transport.request_log
        }
        # A cache rewrite happens exactly when the stored hash changes.
        cache_after = snapshot_cache(cache_root, content_dates)
        for url, entry in cache_after.items():
            previous = cache_before.get(url)
            if previous is None or previous.sha256 != entry.sha256:
                content_dates[url] = latest_lm[url]
        cache_after = snapshot_cache(cache_root, content_dates)
        age_cache_to_served_dates(cache_root, latest_lm)

        result = RunResult(
            calls=calls,
            transport=transport,
            cache_before=cache_before,
            cache_after=cache_after,
        )
        run_reports.append(
            build_run_report(index, title, result, instance_paths, main_bytes)
        )

    command_argv = [
        "check-jsonschema",
        "--schemafile",
        MAIN_RULE_URL,
        *(str(path) for path in instance_paths),
    ]
    environment = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "check-jsonschema": version("check-jsonschema"),
        "jsonschema": version("jsonschema"),
        "referencing": version("referencing"),
        "requests": version("requests"),
        "click": version("click"),
        "cache_root": str(cache_root),
    }

    report = build_report(
        run_reports,
        main_bytes,
        sub_versions,
        SUB_VERSION_DATES,
        instance_paths,
        environment,
        command_argv,
    )

    OUTPUT.mkdir(exist_ok=True)
    json_path = OUTPUT / "compliance-report.json"
    md_path = OUTPUT / "compliance-report.md"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    md_path.write_text(render_markdown(report))
    print(f"wrote {json_path}")
    print(f"wrote {md_path}")

    for item in run_reports:
        print(
            f"run {item['run']}: exit={item['command_exit_code']} "
            f"effective={item['effective_subrule']['label']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
