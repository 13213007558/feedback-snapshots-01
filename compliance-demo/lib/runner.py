"""Drive the real check-jsonschema CLI under the in-memory transport."""

from __future__ import annotations

import contextlib
import dataclasses
import email.utils
import hashlib
import json
import os
import pathlib
import typing as t

from click.testing import CliRunner

from check_jsonschema import cachedownloader
from check_jsonschema.cli.main_command import main as cli_main
from check_jsonschema.cachedownloader import url_to_cache_filename

from .transport import MAIN_RULE_URL, InMemoryTransport

CACHE_SUBDIRS = ("schemas", "refs")


def http_date_to_epoch(value: str) -> float:
    return float(email.utils.parsedate_to_datetime(value).timestamp())


@dataclasses.dataclass
class CacheEntry:
    url: str
    path: pathlib.Path
    sha256: str
    mtime: float
    last_modified_header: str
    body: bytes

    @property
    def parsed(self) -> dict[str, t.Any]:
        return json.loads(self.body.decode("utf-8"))


def _entry_for(
    url: str,
    cache_root: pathlib.Path,
    content_dates: dict[str, str],
) -> CacheEntry | None:
    filename = url_to_cache_filename(url)
    for subdir in CACHE_SUBDIRS:
        candidate = cache_root / "check_jsonschema" / subdir / filename
        if candidate.exists():
            body = candidate.read_bytes()
            return CacheEntry(
                url=url,
                path=candidate,
                sha256=hashlib.sha256(body).hexdigest(),
                mtime=candidate.stat().st_mtime,
                last_modified_header=content_dates.get(url, ""),
                body=body,
            )
    return None


def snapshot_cache(
    cache_root: pathlib.Path, content_dates: dict[str, str]
) -> dict[str, CacheEntry]:
    entries: dict[str, CacheEntry] = {}
    for url in content_dates:
        entry = _entry_for(url, cache_root, content_dates)
        if entry is not None:
            entries[url] = entry
    return entries


def age_cache_to_served_dates(
    cache_root: pathlib.Path, last_modified_by_url: dict[str, str]
) -> None:
    """Pin each cached file's mtime to the Last-Modified date last served.

    This makes check-jsonschema's mtime-based hit rule deterministic: a later
    answer carrying a newer Last-Modified is guaranteed to miss, while an
    answer carrying the same date hits.
    """
    for url, last_modified in last_modified_by_url.items():
        entry = _entry_for(url, cache_root, last_modified_by_url)
        if entry is not None:
            epoch = http_date_to_epoch(last_modified)
            os.utime(entry.path, (epoch, epoch))


@dataclasses.dataclass
class CliCall:
    output_format: str
    exit_code: int
    stdout: str
    stderr: str
    json_payload: dict[str, t.Any] | None


@dataclasses.dataclass
class RunResult:
    calls: list[CliCall]
    transport: InMemoryTransport
    cache_before: dict[str, CacheEntry]
    cache_after: dict[str, CacheEntry]


@contextlib.contextmanager
def _patched_runtime(transport: InMemoryTransport, cache_root: pathlib.Path):
    original_get = cachedownloader.requests.get
    original_base_cache_dir = cachedownloader._base_cache_dir
    cachedownloader.requests.get = transport.get  # type: ignore[assignment]
    cachedownloader._base_cache_dir = lambda: str(cache_root)  # type: ignore[assignment]
    try:
        yield
    finally:
        cachedownloader.requests.get = original_get  # type: ignore[assignment]
        cachedownloader._base_cache_dir = (  # type: ignore[assignment]
            original_base_cache_dir
        )


def invoke_cli(
    transport: InMemoryTransport,
    cache_root: pathlib.Path,
    instance_paths: list[pathlib.Path],
    output_format: str,
) -> CliCall:
    args = [
        "--schemafile",
        MAIN_RULE_URL,
        "--output-format",
        output_format,
        *(str(path) for path in instance_paths),
    ]
    with _patched_runtime(transport, cache_root):
        click_result = CliRunner().invoke(cli_main, args)

    payload = None
    if output_format == "json" and click_result.stdout.strip():
        payload = json.loads(click_result.stdout.strip())
    return CliCall(
        output_format=output_format,
        exit_code=click_result.exit_code,
        stdout=click_result.stdout,
        stderr=click_result.stderr or "",
        json_payload=payload,
    )


def run_once(
    transport: InMemoryTransport,
    cache_root: pathlib.Path,
    instance_paths: list[pathlib.Path],
) -> list[CliCall]:
    # The text call is the user-visible command; the json call repeats the same
    # check with identical arguments to obtain structured errors for the report.
    text_call = invoke_cli(transport, cache_root, instance_paths, "text")
    json_call = invoke_cli(transport, cache_root, instance_paths, "json")
    return [text_call, json_call]
