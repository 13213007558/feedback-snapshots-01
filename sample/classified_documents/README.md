# Classified directory listing example

This small, self-contained example shows how `WEBrick::HTTPServlet::FileHandler`
can expose one directory to two viewing scopes while using an explicit level for
each entry.

* `:public` entries appear in the partner-facing index and can be fetched.
* `:internal` entries and staged entries (`:published => false`) are absent from
  the public index and return `404` when requested directly.
* An internal viewer sees every entry, including entries that have no
  classification yet and scheduled entries whose release time is still ahead.

Run it from the repository root:

```sh
ruby -Ilib sample/classified_documents/run.rb
```

The script prints the index links and direct responses for the public and
internal scopes, then verifies that a hidden file added later does not change
the public listing or its timestamp-derived order.
