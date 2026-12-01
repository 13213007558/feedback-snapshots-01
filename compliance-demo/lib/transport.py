"""In-memory HTTP transport for the compliance demo.

No real network is used. Every GET to the two rule URLs is served from bytes
held in memory, and every response is logged with the sha256 of the exact
bytes handed to check-jsonschema. The shared sub-rule can answer with
different bytes and an independently scripted Last-Modified header while its
URL never changes.
"""

from __future__ import annotations

import dataclasses
import hashlib
import typing as t

import requests

MAIN_RULE_URL = "https://rules.invalid/compliance/main-rule.json"
SUB_RULE_URL = "https://rules.invalid/compliance/shared-name-rule.json"

# HTTP-date (RFC 7231) values used as Last-Modified headers.
LM_V1 = "Mon, 01 Jan 2024 00:00:00 GMT"
LM_V2 = "Thu, 01 Jan 2026 00:00:00 GMT"

# One scripted sub-rule answer: (version label, Last-Modified header).
SubScriptEntry = t.Tuple[str, str]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclasses.dataclass
class RequestRecord:
    """What actually happened on a single GET."""

    url: str
    label: str
    sha256: str
    last_modified: str
    stream: bool


class _FakeResponse:
    """Minimal requests.Response surface used by CacheDownloader."""

    def __init__(self, body: bytes, last_modified: str) -> None:
        self.status_code = 200
        self.ok = True
        self.content = body
        # Case-insensitive headers, exactly like a real requests.Response.
        self.headers = requests.structures.CaseInsensitiveDict(
            {"Last-Modified": last_modified}
        )

    def json(self) -> t.Any:
        import json

        return json.loads(self.content.decode("utf-8"))


class InMemoryTransport:
    """Scripted, in-memory replacement for ``requests.get``.

    The main rule always answers with the same bytes and date. The shared
    sub-rule answers from an explicit per-GET script pairing a content version
    with a Last-Modified date, so "same URL, different bytes" and "newer date,
    cache miss" scenarios are both reproducible without a network.
    """

    def __init__(
        self,
        main_bytes: bytes,
        sub_versions: dict[str, bytes],
        sub_script: list[SubScriptEntry],
    ) -> None:
        self._main_bytes = main_bytes
        self.sub_versions = dict(sub_versions)
        self._sub_script = list(sub_script)
        self._sub_cursor = 0
        self.request_log: list[RequestRecord] = []

    def _serve(self, url: str, stream: bool) -> _FakeResponse:
        if url == MAIN_RULE_URL:
            label = "main-rule"
            body = self._main_bytes
            last_modified = LM_V1
        elif url == SUB_RULE_URL:
            if self._sub_cursor >= len(self._sub_script):
                raise AssertionError(
                    "sub-rule transport script exhausted; add another scripted entry"
                )
            label, last_modified = self._sub_script[self._sub_cursor]
            self._sub_cursor += 1
            body = self.sub_versions[label]
        else:
            raise requests.ConnectionError(f"no in-memory route for {url}")

        self.request_log.append(
            RequestRecord(
                url=url,
                label=label,
                sha256=sha256_hex(body),
                last_modified=last_modified,
                stream=stream,
            )
        )
        return _FakeResponse(body, last_modified)

    def get(self, url: str, stream: bool = False, **_: t.Any) -> _FakeResponse:
        return self._serve(url, stream)

    @property
    def requests_for_url(self) -> dict[str, list[RequestRecord]]:
        grouped: dict[str, list[RequestRecord]] = {}
        for record in self.request_log:
            grouped.setdefault(record.url, []).append(record)
        return grouped
