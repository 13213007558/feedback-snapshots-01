Upload progress now reports a per-attempt snapshot that keeps distribution and
signature bytes separate from multipart protocol overhead, and resets at the
start of each retry. The same snapshot sequence drives the Rich progress bar and
an optional ``progress_callback`` on :class:`twine.repository.Repository`, so
scripted and interactive uploads share the same verifiable semantics.
