# Zlib

This module provides access to the [zlib library](http://zlib.net). Zlib is designed to be a portable, free, general-purpose, legally unencumbered -- that is, not covered by any patents -- lossless data-compression library for use on virtually any computer hardware and operating system.

The zlib compression library provides in-memory compression and decompression functions, including integrity checks of the uncompressed data.

The zlib compressed data format is described in RFC 1950, which is a wrapper around a deflate stream which is described in RFC 1951.

The library also supports reading and writing files in gzip (.gz) format with an interface similar to that of IO. The gzip format is described in RFC 1952 which is also a wrapper around a deflate stream.

The zlib format was designed to be compact and fast for use in memory and on communications channels. The gzip format was designed for single-file compression on file systems, has a larger header than zlib to maintain directory information, and uses a different, slower check method than zlib.

See your system's zlib.h for further information about zlib

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'zlib'
```

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install zlib

## Usage

Using the wrapper to compress strings with default parameters is quite simple:

```ruby
require "zlib"

data_to_compress = File.read("don_quixote.txt")

puts "Input size: #{data_to_compress.size}"
#=> Input size: 2347740

data_compressed = Zlib::Deflate.deflate(data_to_compress)

puts "Compressed size: #{data_compressed.size}"
#=> Compressed size: 887238

uncompressed_data = Zlib::Inflate.inflate(data_compressed)

puts "Uncompressed data is: #{uncompressed_data}"
#=> Uncompressed data is: The Project Gutenberg EBook of Don Quixote...
```

## Segment archive verification

`Zlib::SegmentArchive` verifies an archive made of an **ordered list of
independently compressed segments** and folds their real decoded checksums into
one unified digest. Each segment is its own zlib (RFC 1950), gzip (RFC 1952)
or raw deflate stream, optionally described by a manifest entry that declares
the decoded byte count and/or CRC-32.

The merged digest is built from the **actual verified decoded length and
CRC-32 of every segment in order** with `Zlib.crc32_combine`; a manifest
declaration that disagrees with the produced bytes can never be used as the
combine length. Legal zero-byte segments decode to length `0` / CRC `0`, keep
their position in the order and do not change the digest. Every segment is
scanned independently with bounded chunks, so one truncated or corrupt
segment is attributed to its own position and never affects the others.

```ruby
require "zlib/segment_archive"

segments = [
  Zlib::Deflate.deflate("first part"),
  Zlib::Deflate.deflate(""),                 # legal empty segment, keeps its order
  Zlib.gzip("second part")
]

summary = Zlib::SegmentArchive.verify(segments)
summary.valid?   # => true
summary.digest   # => CRC-32 of "first part" + "" + "second part", eight hex digits
summary.length   # => real total decoded length
summary.crc32    # => combined CRC-32 (equals Zlib.crc32(concatenated content))

# Manifest declarations are checked against the real output.
summary = Zlib::SegmentArchive.verify([
  { data: compressed_bytes, length: 1234, crc32: 0xdeadbeef, id: "seg-0" }
])
summary.valid?            # => false when the declaration is wrong
summary.failures.first    # => #<Result position=0 reason=:length_mismatch ...>
```

Failure reasons are stable symbols: `:length_mismatch` (declared byte count
differs from the real output — opening that segment alone reports it as not
fully collected), `:crc_mismatch` (same length but different content),
`:truncated` / `:missing_footer` (missing tail or checksum trailer),
`:data_error`, `:format_error`, `:missing_segment` and `:scan_error`.
`verify` always returns a `Summary`; `verify(..., strict: true)` or
`Summary#raise_if_invalid!` raises `Zlib::SegmentArchive::ArchiveInvalid`
with the full per-segment results. `Zlib::SegmentArchive.verify_segment`
and `verify_segment!` cover opening a single segment.

The command line reads a JSON manifest (segment `file` paths are relative to
the manifest directory; `crc32` accepts a JSON number, a decimal string, a
`0x..` hex string or canonical 8-digit hex):

```bash
bin/zlib-segment-verify manifest.json --json
# exit 0: whole ordered archive verified
# exit 2: one or more segments failed (JSON reports each position/reason)
# exit 1: usage or I/O error
```

The functional suite is `test/zlib/test_segment_archive.rb` (runs with plain
`test-unit`), and `benchmark/segment_archive_benchmark.rb` compares the
streaming segmented path against a plain complete scan (`fullscan` vs
`segment`, workloads `normal`/`large`/`xl`).

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake compile test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/ruby/zlib.


## License

The gem is available as open source under the terms of the [2-Clause BSD License](https://opensource.org/licenses/BSD-2-Clause).
