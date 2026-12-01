# Copyright 2015 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from html import escape as html_escape
from typing import Any

from .clean import clean
from .diagnostics import (
    Diagnostic,
    DiagnosticSink,
    SourceText,
    as_sink,
)


def _render_with_diagnostics(
    prepared: SourceText,
    *,
    stream: Any = None,
    diagnostics: DiagnosticSink | Any | None = None,
) -> str | None:
    sink = as_sink(diagnostics)
    rendered = html_escape(prepared.text).replace("\n", "<br>")
    result = clean(rendered, tags={"br"}, source=prepared, diagnostics=sink)
    if result is None:
        sink.add(
            Diagnostic(
                format="txt",
                stage="render",
                severity="error",
                message="No content rendered from plain-text source.",
                level=3,
                source=prepared.source,
                blocking=True,
                evidence=(
                    (
                        "plain text has no markup parser; a failure here is in "
                        "the rendering or sanitizer stage"
                    ),
                ),
            )
        )
    return result


def render(raw: str, **kwargs: Any) -> str | None:
    diagnostics = kwargs.pop("diagnostics", None)
    source = kwargs.pop("source", None)
    prepared = SourceText(raw, source)
    return _render_with_diagnostics(
        prepared, stream=kwargs.pop("stream", None), diagnostics=diagnostics
    )
