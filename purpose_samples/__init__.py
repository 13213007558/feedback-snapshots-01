"""
purpose_samples — a tiny, executable publication-purpose sample specification.

The package demonstrates a DLP control for drf-spectacular generated OpenAPI
documents: one shared set of *fictional* samples is wired to both the main
response and a callback operation (inline direct declarations plus shared
``components/examples`` ``$ref`` entries). A purpose gate projects the complete
document graph (operations, callbacks, components and resolved references)
for either ``public`` (partner-facing) or ``internal`` release.

Modules:
    catalog  - fictional sample registry + approval policy (pure data).
    spec     - minimal DRF/drf-spectacular spec: serializer, main view,
               callback and the shared ``components/examples`` reference wiring.
    guard    - pure, non-mutating purpose projection of a generated document.
    audit    - loads persisted documents from disk, resolves every ``$ref`` and
               classifies sample provenance (direct vs reference-only).
    matrix   - runs both generation orders x both purposes, writes artifacts
               and the provenance/leak report.
    runtime  - minimal Django bootstrap for the standalone runner.
"""

__all__ = ["catalog", "spec", "guard", "audit", "matrix", "runtime"]
