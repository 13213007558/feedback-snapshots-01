# Classified metadata export

This directory contains a small acceptance example for saving the same audit
workbook as an internal copy and a customer copy, plus the generated
`internal.xlsx` and `customer.xlsx` files so the metadata can be inspected.

`generate_acceptance.py` builds the workbook in memory, saves both copies, and
then reads the generated OOXML parts back from the ZIP files. It doesn't need
Excel or any desktop software.

## Results

- `internal.xlsx` keeps the handler custom property, the core creator, and
  the named comment author, including the internal-only comment.
- `customer.xlsx` keeps the public summary cell, the public comment text, and
  the explicitly public company property. It omits the internal-only comment,
  the handler custom property, and the core creator, and replaces the named
  comment author with a stable anonymous label.
- `audit.json` and `audit.md` record the observations from both packages.

Run from the repository root:

```sh
.venv/bin/python deliverables/classified-metadata/generate_acceptance.py
```
