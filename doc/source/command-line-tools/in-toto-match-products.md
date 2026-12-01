# in-toto-match-products

```{eval-rst}
.. argparse::
  :ref: in_toto.in_toto_match_products.create_parser
  :prog: in-toto-match-products
  :noepilog: true
```

Scoped checks from a moved artifact root can be expressed with
`--base-path`, `--paths`, and optional `--lstrip-paths`/`--exclude`:

```sh
in-toto-match-products -l step.link \
    -p approved/one approved/two \
    --base-path /storage/new-root \
    --lstrip-paths /storage/new-root/ \
    --exclude '*.log' --json --verbose
```

Artifact names in the report are the registered product names, i.e. after
left-stripping. The JSON report distinguishes:

- `read` and `read_paths`: artifacts actually read, with their local paths.
- `not_read` and `not_read_reasons`: products outside the selected paths,
  matched by an exclude pattern, or otherwise skipped; these are reported but
  do not fail the check.
- `missing`: in-scope products that do not exist locally; these fail.
- `differ`: read products whose hashes differ; these fail.
- `not_in_products`: read local artifacts absent from the link; these fail.

The command exits 0 if there are no `missing`, `differ`, or `not_in_products`
findings, and 1 otherwise, so a re-runner can use both the exit status and the
report.
