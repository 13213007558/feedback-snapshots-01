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

## Previewing and verifying gzip archives

`Zlib::GzipReader` returns decompressed bytes as soon as they are available,
which is what a fast "first page" preview needs, but the gzip footer (CRC32
and ISIZE) is only checked when a read drains the whole member.  The
`Zlib::GzipArchive` helper makes the two commitments explicit:

```ruby
require "zlib/gzip_archive"

# Bounded prefix only: cheap and independent of the total archive size.
# A non-empty prefix is always state :preview with verified? == false,
# even when the tail of the archive is damaged.
preview = Zlib::GzipArchive.preview("archive.gz", limit: 4096)
preview.state      # => :preview
preview.preview    # => first up to 4096 decompressed bytes (ASCII-8BIT)
preview.verified?  # => false

# Explicit whole-archive verification: streams fixed-size chunks and checks
# every concatenated member footer.  Success is reported only here.
result = Zlib::GzipArchive.verify("archive.gz", digest: true)
result.state        # => :verified
result.verified?    # => true
result.decoded_bytes
result.members
result.digest_hex   # SHA-256 of the decoded body when digest: true
```

The result states distinguish the cases that a listing UI must not conflate:

- `:preview` - only a bounded prefix was read; no full-archive promise.
- `:empty`   - a valid gzip member with zero decompressed bytes (a healthy
  empty archive); its footer was validated at EOF and `verified?` is true.
- `:verified` - the complete archive, including all concatenated members,
  passed CRC32 and length checks.
- `:missing` - the path does not exist (`Errno::ENOENT`).
- `:corrupt` - the header, deflate stream or footer failed; `result.error`
  holds the original `Zlib::Error` and no success marker is ever set.

`Zlib::GzipArchive.verify!` returns the verified result or raises the
captured error.  `verify` accepts a block that receives each decoded chunk;
the scan reuses one output buffer and never accumulates the decoded body, so
its extra resident memory stays bounded by the chunk size (a 32 MiB scan
adds well under 8 MiB of peak RSS).  The cached preview bytes are exactly the
prefix of a later full read of the same archive.

On the low-level reader, `Zlib::GzipReader#verified?` reports whether the
current member's footer has passed validation, and argument-less
`GzipReader#read` now validates the footer just like `Zlib.gunzip` and the
chunked read loop do.

## Development

After checking out the repo, run `bin/setup` to install dependencies. Then, run `rake compile test` to run the tests. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/ruby/zlib.


## License

The gem is available as open source under the terms of the [2-Clause BSD License](https://opensource.org/licenses/BSD-2-Clause).
