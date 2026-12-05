"""Per-request resource budgets and collectible usage for html5lib parses.

The preview batch and the ordinary parse traffic are meant to share one pool
of workers.  Before that happens, every parse request needs two independent
resource readings so operations can size quotas and tell which layer needs
capacity:

* **Source-stream reads** (``read_bytes``): the physical bytes pulled from
  the chunked input source while reading the document.  Encoding detection
  probes the first bytes (BOM / ``<meta>`` prescan / chardet) and then the
  stream is rewound; those rewound reads are served from the cache kept by
  :class:`MeteredByteStream` and are reported as ``cached_read_bytes`` but
  never added to ``read_bytes`` again.
* **Tokenizer work** (``processed_chars``): the characters actually consumed
  by the HTML tokenizer state machine.  When a late encoding declaration
  makes the parser restart the tokenizer (``_ReparseException``), every
  character of the second pass is counted again: re-parsing still consumes
  the processing quota even though the bytes come from cache.

Both full documents (``html5lib.parse`` / ``HTMLParser.parse``) and
fragments (``html5lib.parseFragment`` / ``HTMLParser.parseFragment``) use the
same metering rules.  Budgets and usage are per request: a worker
(``HTMLParser`` instance) can be reused for the next request with a fresh
:class:`Budget` and :class:`Usage`; counters never leak between requests.

When neither ``budget`` nor ``usage`` nor ``meter`` is passed to a parse
entry point, html5lib follows its original, unmetered path.
"""

from __future__ import absolute_import, division, unicode_literals

__all__ = [
    "STAGE_ENCODING_PROBE",
    "STAGE_SOURCE_READ",
    "STAGE_TOKENIZE",
    "METRIC_READ_BYTES",
    "METRIC_PROCESSED_CHARS",
    "BudgetExceeded",
    "Usage",
    "Budget",
    "Meter",
    "MeteredByteStream",
    "resolve_meter",
]


#: The limit was exhausted while encoding detection probed the raw source.
STAGE_ENCODING_PROBE = "encoding_probe"

#: The limit was exhausted while the parser read chunks from the source.
STAGE_SOURCE_READ = "source_read"

#: The limit was exhausted while the tokenizer consumed characters.
STAGE_TOKENIZE = "tokenize"

METRIC_READ_BYTES = "read_bytes"
METRIC_PROCESSED_CHARS = "processed_chars"


class BudgetExceeded(Exception):
    """Raised when a parse request crosses one of its per-request budgets.

    The record keeps the values needed by support/operations to see exactly
    which layer stopped the request:

    :ivar metric: ``"read_bytes"`` or ``"processed_chars"``
    :ivar limit: the configured budget for that resource
    :ivar used: the counter value after the increment that crossed the limit
    :ivar stage: where the crossing happened (one of the ``STAGE_*``
        constants)
    :ivar usage: the :class:`Usage` collector for the failed request
    """

    def __init__(self, metric, limit, used, stage, usage=None):
        self.metric = metric
        self.limit = limit
        self.used = used
        self.stage = stage
        self.usage = usage
        super(BudgetExceeded, self).__init__(
            "html5lib budget exceeded: %s used %d > limit %d at stage %s"
            % (metric, used, limit, stage)
        )

    def as_record(self):
        return {
            "metric": self.metric,
            "resource": self.metric,
            "limit": self.limit,
            "used": self.used,
            "stage": self.stage,
        }


class Usage(object):
    """Collectible per-request resource counters.

    A fresh instance is created for every parse request (either by the
    caller or by the :class:`Meter`).  All counters start at zero and are
    monotonically increasing for the lifetime of one request, including
    internal tokenizer restarts caused by encoding changes.
    """

    __slots__ = (
        "read_bytes",
        "cached_read_bytes",
        "read_calls",
        "processed_chars",
        "tokens_emitted",
        "parse_passes",
        "encoding",
        "violation",
    )

    def __init__(self):
        #: Physical bytes read from the underlying source (cache hits excluded).
        self.read_bytes = 0
        #: Bytes delivered from the re-read cache after a probe/rewind.
        self.cached_read_bytes = 0
        #: Number of physical read segments pulled from the underlying source.
        self.read_calls = 0
        #: Characters consumed by the tokenizer (counted per tokenizer pass).
        self.processed_chars = 0
        #: Tokens (including parse-error tokens) emitted by the tokenizer.
        self.tokens_emitted = 0
        #: Number of main tokenizer/parser passes (1 normally, 2 on reparse).
        self.parse_passes = 0
        #: Encoding actually used for the parse, once known.
        self.encoding = None
        #: Violation record dict, or ``None`` when the request stayed in budget.
        self.violation = None

    # Convenience aliases for metric pipelines that prefer shorter names.
    @property
    def bytes_read(self):
        return self.read_bytes

    @property
    def chars_processed(self):
        return self.processed_chars

    def as_dict(self):
        """Return a JSON-serializable snapshot of the usage counters."""
        return {
            "read_bytes": self.read_bytes,
            "bytes_read": self.read_bytes,
            "cached_read_bytes": self.cached_read_bytes,
            "read_calls": self.read_calls,
            "processed_chars": self.processed_chars,
            "chars_processed": self.processed_chars,
            "tokens_emitted": self.tokens_emitted,
            "parse_passes": self.parse_passes,
            "encoding": self.encoding,
            "violation": dict(self.violation) if self.violation else None,
        }

    def __repr__(self):
        return (
            "Usage(read_bytes=%d, cached_read_bytes=%d, processed_chars=%d, "
            "tokens=%d, passes=%d, violation=%r)"
            % (
                self.read_bytes,
                self.cached_read_bytes,
                self.processed_chars,
                self.tokens_emitted,
                self.parse_passes,
                self.violation,
            )
        )


def _validate_limit(value, name):
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("%s must be a non-negative integer or None" % name)
    if value < 0:
        raise ValueError("%s must be non-negative, got %d" % (name, value))
    return value


class Budget(object):
    """Configurable per-request quotas for the two metered resources.

    ``max_read_bytes`` limits physical source bytes (the read/IO layer) and
    ``max_processed_chars`` limits tokenizer-consumed characters (the
    parsing/CPU layer).  ``None`` (the default) means unlimited for that
    resource.

    A budget is cheap and immutable in practice: construct one per request
    (or share a read-only template across requests and pass it together
    with a fresh :class:`Usage`).
    """

    __slots__ = ("max_read_bytes", "max_processed_chars")

    def __init__(self, max_read_bytes=None, max_processed_chars=None):
        self.max_read_bytes = _validate_limit(max_read_bytes, "max_read_bytes")
        self.max_processed_chars = _validate_limit(
            max_processed_chars, "max_processed_chars"
        )

    @classmethod
    def coerce(cls, value):
        """Coerce ``None``, a :class:`Budget`, a ``(read, process)`` pair or
        a mapping into a :class:`Budget`."""
        if value is None or isinstance(value, cls):
            return value if isinstance(value, cls) else cls()
        if isinstance(value, (tuple, list)):
            if len(value) != 2:
                raise TypeError(
                    "Budget pair must be (max_read_bytes, max_processed_chars)"
                )
            return cls(value[0], value[1])
        if isinstance(value, dict):
            return cls(
                max_read_bytes=value.get("max_read_bytes", value.get("read_bytes")),
                max_processed_chars=value.get(
                    "max_processed_chars", value.get("processed_chars")
                ),
            )
        raise TypeError("Cannot coerce %r into a Budget" % (value,))

    def as_dict(self):
        return {
            "max_read_bytes": self.max_read_bytes,
            "max_processed_chars": self.max_processed_chars,
        }

    def __repr__(self):
        return "Budget(max_read_bytes=%r, max_processed_chars=%r)" % (
            self.max_read_bytes,
            self.max_processed_chars,
        )


class Meter(object):
    """Ties a :class:`Budget` to a :class:`Usage` and enforces limits.

    The parser/stream/tokenizer report work through the ``account_*`` methods.
    When a counter crosses its limit a violation is recorded on the usage
    and :class:`BudgetExceeded` is raised carrying the used value and stage.
    """

    def __init__(self, budget=None, usage=None):
        self.budget = Budget.coerce(budget) or Budget()
        self.usage = usage if usage is not None else Usage()

    def _violate(self, metric, limit, used, stage):
        record = {
            "metric": metric,
            "resource": metric,
            "limit": limit,
            "used": used,
            "stage": stage,
        }
        self.usage.violation = record
        raise BudgetExceeded(metric, limit, used, stage, self.usage)

    def account_read(self, count, stage=STAGE_SOURCE_READ):
        """Account ``count`` freshly read physical source bytes."""
        if not count:
            return
        usage = self.usage
        usage.read_bytes += count
        usage.read_calls += 1
        limit = self.budget.max_read_bytes
        if limit is not None and usage.read_bytes > limit:
            self._violate(METRIC_READ_BYTES, limit, usage.read_bytes, stage)

    def account_cached_read(self, count):
        """Account bytes served from the re-read cache (no new IO)."""
        if count:
            self.usage.cached_read_bytes += count

    def account_processed(self, count, stage=STAGE_TOKENIZE):
        """Account ``count`` characters consumed by the tokenizer."""
        if not count:
            return
        usage = self.usage
        usage.processed_chars += count
        limit = self.budget.max_processed_chars
        if limit is not None and usage.processed_chars > limit:
            self._violate(
                METRIC_PROCESSED_CHARS, limit, usage.processed_chars, stage
            )

    def account_token(self, count=1):
        self.usage.tokens_emitted += count

    def account_pass(self):
        """Mark the start of one parser/tokenizer main pass."""
        self.usage.parse_passes += 1


def resolve_meter(budget=None, usage=None, meter=None):
    """Return a :class:`Meter` for a parse call, or ``None`` when metering
    was not requested so the original code path is untouched."""
    if meter is not None:
        return meter
    if budget is None and usage is None:
        return None
    return Meter(budget=budget, usage=usage)


class MeteredByteStream(object):
    """Binary file-like wrapper that meters physical reads and caches re-reads.

    The cache is the contiguous prefix of bytes already pulled from the
    underlying stream.  html5lib's encoding detection reads the leading bytes
    and then calls ``seek(0)``; the following parse reads those bytes back
    through the cache, so the re-read does not touch the underlying source
    and does not increase :attr:`Usage.read_bytes`.  Bytes beyond the cached
    prefix are pulled from the underlying stream exactly once.

    :param raw: the underlying binary file-like object (must provide
        ``read``; ``seek``/``tell`` are used when available)
    :param meter: the :class:`Meter` reporting the reads
    """

    def __init__(self, raw, meter):
        self.raw = raw
        self.meter = meter
        self._cache = bytearray()
        self._position = 0
        #: Stage attributed to the next physical read; the binary input
        #: stream switches this to ``encoding_probe`` around detection.
        self.read_stage = STAGE_SOURCE_READ

    # -- file-like protocol -------------------------------------------------
    def readable(self):
        return True

    def seekable(self):
        return hasattr(self.raw, "seek")

    def tell(self):
        return self._position

    def seek(self, offset, whence=0):
        if whence == 0:
            position = offset
        elif whence == 1:
            position = self._position + offset
        elif whence == 2:
            position = len(self._cache) + offset
        else:
            raise ValueError("unsupported whence value %r" % (whence,))
        if position < 0:
            raise ValueError("negative seek position %r" % (position,))
        self._position = position
        return position

    def read(self, size=-1):
        if size is None:
            size = -1
        if size == 0:
            return b""

        chunks = []
        remaining = size

        # Serve the part covered by the physical-read cache first.
        if self._position < len(self._cache):
            end = len(self._cache) if size < 0 else min(
                self._position + size, len(self._cache)
            )
            cached = bytes(self._cache[self._position:end])
            self._position = end
            chunks.append(cached)
            self.meter.account_cached_read(len(cached))
            if size >= 0:
                remaining = size - len(cached)
            else:
                remaining = -1

        # Pull whatever is not cached from the underlying source.
        if remaining != 0:
            want = -1 if remaining < 0 else remaining
            fresh = self.raw.read(want)
            if fresh:
                # Only extend the contiguous cache when we are reading right
                # after its high-water mark; a seek across a gap is a
                # passthrough read and is not cached.
                if self._position == len(self._cache):
                    self._cache.extend(fresh)
                self.meter.account_read(len(fresh), self.read_stage)
                self._position += len(fresh)
                chunks.append(fresh)

        return b"".join(chunks)

    def close(self):
        close = getattr(self.raw, "close", None)
        if close is not None:
            return close()

    def __repr__(self):
        return "MeteredByteStream(%r, position=%d, cached=%d)" % (
            self.raw,
            self._position,
            len(self._cache),
        )
