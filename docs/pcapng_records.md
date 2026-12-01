# Per-record pcapng parser selection

A pcapng capture can contain multiple interfaces, and each interface declares
its own link type.  `dpkt.pcapng.Reader` keeps the historical iteration shape:

``` python
for ts, raw in pcapng.Reader(fobj):
    ...  # (timestamp, raw frame bytes)
```

For captures that mix link types, use `iter_records()` (or `readrecords()`)
instead.  Each `PacketRecord` reports the interface and parser that were
selected for the frame:

``` python
for record in pcapng.Reader(fobj).iter_records():
    print(record.ts, record.iface_id, record.linktype, record.parser)
    if record.parser is None:
        # No parser for this link type: the original bytes remain available.
        handle_raw(record.raw)
    elif record.error is not None:
        # The selected parser could not decode this frame (e.g. truncated).
        handle_bad_frame(record.raw, record.error)
    else:
        handle_packet(record.packet)

# Individual link types can be looked up directly.
parser = pcapng.get_linktype_parser(pcapng.DLT_EN10MB)
```

`PacketRecord` fields:

- `ts` — timestamp in seconds using the referenced interface's resolution
  and offset.
- `raw` — the captured frame bytes exactly as stored in the file.
- `iface_id` — the interface id referenced by the packet block.
- `interface` — the `InterfaceDescriptionBlock` for that interface.
- `linktype` — the interface's link type.
- `parser` — the parser class selected for the link type, or `None`.
- `packet` — the parsed object, or `None` when there is no parser or parsing
  failed.
- `error` — the exception raised by the parser, or `None`.
- `pkt` — the parsed object, or `raw` when unparsed.
- `parsed` — `True` when `packet` was produced.

Iteration does not stop for an unsupported link type or a malformed frame;
the record keeps its raw bytes and later records are still read.

Built-in mappings are available through `pcapng.LINKTYPE_PARSERS` and
`pcapng.get_linktype_parser()`.  Callers that need another protocol can add an
entry to `LINKTYPE_PARSERS` with their own parser class.
