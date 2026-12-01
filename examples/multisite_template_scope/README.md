# Multi-site Mako template lookup scope

One Mako process serves several sites whose template directories contain
the **same URI names** — a shared skeleton (`base.mako`), the same
fragment (`frag.mako`), and the same namespace module (`widgets.mako`).
This package implements and verifies an explicit, render-pinned template
lookup scope so that every level of one complete render reads from the
same site/generation source range.

It is a self-contained reference service plus the acceptance scenario from
the task. It only uses the public Mako API plus one small additive core
hook (`Template.render(scope_lookup=...)`, see `mako/runtime.py` and
`mako/template.py`).

## The scope rule

For one request/render the scope is fixed before any template level is
resolved and is carried through every resolution path Mako has:

- runtime-selected include: `<%include file="${fragment}"/>`
  → `runtime._include_file` → `runtime._lookup_template`;
- inheritance chain: `<%inherit file="base.mako"/>`
  → `runtime._inherit_from` → `_lookup_template`, recursively;
- namespace: `<%namespace file="widgets.mako" name="w"/>`
  → `runtime.TemplateNamespace(..., templateuri=...)` → `_lookup_template`;
- nested includes inside included fragments (context copies propagate the
  bound scope via `Context._copy` / `Context._clean_inheritance_tokens`).

`Context.lookup` returns the render-bound scope when one was attached;
`_lookup_template` always reads `context.lookup`. The service passes the
pinned generation's `TemplateLookup` both as the template's own lookup and
as `scope_lookup`, so the contract is enforced even if an entry template
was built independently.

## Site generations and cache isolation

Each site owns a **live template tree** and a sequence of immutable
**generations**. Publishing a generation copies the live tree into
`state/<site>/gen-N/templates/` and creates a `TemplateLookup` over that
snapshot with `filesystem_checks=False`. In disk-cache mode the generation
also gets a private `state/<site>/gen-N/modules/` `module_directory`; in
memory mode compiled modules live only in the lookup collection.

- A render pins one `RenderScope` to the generation current at request
  start. A directory update + `publish()` (v1 → v2) creates gen-2 and only
  affects renders started afterwards. The in-flight render keeps reading
  its gen-1 snapshot (including a sub-template resolved *after* the update).
- The next request uses the site's new gen-2 tree and v2 markers.
- Site B keeps its own gen-1 tree/caches; the interleaved missing-file
  request (`does-not-exist.mako`) raises `TemplateLookupException` and its
  trace touches only site B directories.
- Same URI names (`base.mako`, `frag.mako`, …) can never share a compiled
  entry across sites: collections are per-lookup and disk module paths are
  per-site/per-generation.

The package also runs a **hazard control** with the naive configuration
(two site trees, one shared `module_directory`, same URIs): site B's render
actually loads site A's compiled `base.mako.py` because the module path is
derived from the URI and the stale-cache check uses coarse mtimes. The
scenario asserts this leak reproduces, proving the isolation checks can
fail.

## Evidence collected

- Ordered interleaving steps (pause at the sub-template → update A →
  publish gen-2 → B missing request → release A).
- HTML for every phase with per-level markers:
  `PAGE-<site>-<version>`, `SKELETON-...` (inheritance),
  `WIDGET-...` (namespace), `FRAG-...` / `FRAGALT-...` (dynamic include).
- Actual file reads: a CPython `open` audit hook plus a wrapped
  `mako.util.read_file` record the real paths and the markers found in the
  bytes read; `TracingTemplateLookup` records every URI → selected file.
- Disk-cache checks grep the generated `.py` modules for site markers and
  assert no other-site token is present, including A gen-1 cache retaining
  v1 while A gen-2 cache carries v2.

## Run

From the repository root (the repository `.venv` already has Mako and
pytest):

```sh
# Full acceptance report for BOTH compiled-cache sources (memory + disk),
# prints the evidence report and exits non-zero on any failed check.
.venv/bin/python examples/multisite_template_scope/verify_scenario.py

# Only the on-disk compiled-cache source.
.venv/bin/python examples/multisite_template_scope/verify_scenario.py --cache-source disk

# Pytest suites (repo-native, no network):
.venv/bin/python -m pytest -q -o addopts= test/test_multisite_scope.py test/test_render_scope.py
```

The standalone script creates fresh work directories under `$TMPDIR`
(prefix `mako-multisite-<cache>-`) and prints their paths so the generated
snapshots and compiled modules can be inspected afterwards.

## Files

- `multisite.py` — `MultiSiteTemplateService`, `Generation`/`RenderScope`,
  `TracingTemplateLookup`, `ReadTracer`, fixture trees,
  `run_acceptance_scenario`, and the naive leak control.
- `verify_scenario.py` — CLI entry point and report printing.
- `../test/test_multisite_scope.py` — parametrized acceptance tests
  (memory + disk), hazard control, generation pinning and cross-site
  non-interference.
- `../test/test_render_scope.py` — core `scope_lookup` propagation tests
  for include/inherit/namespace and context copying.
- `../../mako/runtime.py`, `../../mako/template.py` — the additive
  per-render scope hook.
