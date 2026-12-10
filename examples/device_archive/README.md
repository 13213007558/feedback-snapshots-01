# DeviceArchive

Two generations of devices share one BinData record format. The legacy
generation (version 1) allows the business field to be blank; the modern
generation (version 2) requires a value in the same position.

## Wire format

Each frame is a fixed 7-byte little-endian header followed by exactly
`payload_length` bytes:

    uint8  version          # 1 = legacy, 2 = modern
    uint32 device_id
    uint16 payload_length
    # payload
    uint16 value_length
    string business_value   # read_length => value_length

The length-bounded frame is the integrity boundary. A parser reads exactly the
declared payload bytes, so a malformed record can never reach into the next
frame and register the neighbour's value as its own.

## Three distinguishable value shapes

- empty: `value_length == 0` — valid and indexed on v1, an alarm on v2
  (`:missing`)
- value: `value_length > 0` with every byte present — indexed on both versions
- truncated: the frame or value declares bytes that never arrive — alarmed,
  never indexed

## Indexing rules

- Only fully validated outcomes (`:value`, `:empty`) touch the index.
- Bad records (`:missing`, `:truncated`, `:bad_version`) raise an alarm and
  leave every published entry, including a prior entry for the same id,
  untouched.
- `Ingestor#index` returns a frozen snapshot; `#alarms` returns the alarm list.

## Chunk handling

`FrameStream` retains any partial frame and only emits it once all declared
bytes arrive, so the classification of a frame is identical regardless of
where chunk boundaries fall. Call `#finish` at end-of-stream to flush a
physically cut frame as `:truncated`.

## Usage

    require 'device_archive/ingestor'

    ingestor = DeviceArchive::Ingestor.new
    socket.each_chunk { |chunk| ingestor.process(chunk) }
    ingestor.finish
    ingestor.index   # { device_id => business_value }
    ingestor.alarms

Run the tests with:

    ruby test/device_archive_test.rb
