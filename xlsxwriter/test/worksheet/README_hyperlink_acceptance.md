# Hyperlink export acceptance

This directory contains two complementary checks for hyperlink behavior:

- `test_write_url.py`: unit-level regressions for `write_url()` with string
  and `Url` inputs, including display text, tooltips and `max_url_length`.
- `test_write_url_acceptance.py`: real `.xlsx` artifacts that are reopened and
  inspected at the XML/relationship level.

## Business rule

Only `internal:` targets may be written as real hyperlinks. Every other link
type (`http`, `https`, `ftp`, `ftps`, `mailto`, `file`, `external`) is display
text only and must not create a worksheet relationship record.

## What the acceptance check proves

The generator builds several small workbooks with the same display text and
then reads back:

- `xl/worksheets/sheet1.xml` for `<hyperlink>` elements;
- `xl/worksheets/_rels/sheet1.xml.rels` for actual relationship records;
- `xl/sharedStrings.xml` for the displayed text.

It covers automatic `write()`, explicit `write_url()`, `Url` objects, and the
final `close()`/save step. Ordinary text and colon-containing text are control
cells and must never be auto-converted.

## Integration note

`write_url()` always emits a hyperlink. To keep a link as display text, write
it with `write_string()` (or configure the workbook with
`{"strings_to_urls": False}` when using automatic `write()`).
