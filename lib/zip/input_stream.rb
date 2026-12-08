# frozen_string_literal: true

##
module Zip
  # InputStream is the basic class for reading zip entries in a
  # zip file. It is possible to create a InputStream object directly,
  # passing the zip file name to the constructor, but more often than not
  # the InputStream will be obtained from a File (perhaps using the
  # ZipFileSystem interface) object for a particular entry in the zip
  # archive.
  #
  # A InputStream inherits IOExtras::AbstractInputStream in order
  # to provide an IO-like interface for reading from a single zip
  # entry. Beyond methods for mimicking an IO-object it contains
  # the method get_next_entry for iterating through the entries of
  # an archive. get_next_entry returns a Entry object that describes
  # the zip entry the InputStream is currently reading from.
  #
  # Example that creates a zip archive with ZipOutputStream and reads it
  # back again with a InputStream.
  #
  #   require 'zip'
  #
  #   Zip::OutputStream.open("my.zip") do |io|
  #
  #     io.put_next_entry("first_entry.txt")
  #     io.write "Hello world!"
  #
  #     io.put_next_entry("adir/first_entry.txt")
  #     io.write "Hello again!"
  #   end
  #
  #
  #   Zip::InputStream.open("my.zip") do |io|
  #
  #     while (entry = io.get_next_entry)
  #       puts "Contents of #{entry.name}: '#{io.read}'"
  #     end
  #   end
  #
  # java.util.zip.ZipInputStream is the original inspiration for this
  # class.
  class InputStream
    CHUNK_SIZE = 32_768 # :nodoc:

    include ::Zip::IOExtras::AbstractInputStream

    # Opens the indicated zip file. An exception is thrown
    # if the specified offset in the specified filename is
    # not a local zip entry header.
    #
    # @param context [String||IO||StringIO] file path or IO/StringIO object
    # @param offset [Integer] offset in the IO/StringIO
    # This method also accepts the standard IO encoding options:
    # `external_encoding:`, `internal_encoding:` and `encoding:`.
    def initialize(context, offset: 0, decrypter: nil, **opts)
      super(**opts)
      @archive_io = get_io(context, offset)
      @decompressor = ::Zip::NullDecompressor
      @decrypter = decrypter
      @current_entry = nil
      @complete_entry = nil
      @streaming_current = false
      @streaming_io = nil
    end

    # Close this InputStream. All further IO will raise an IOError.
    def close
      @archive_io.close
    end

    # Returns an Entry object and positions the stream at the beginning of
    # the entry data. It is necessary to call this method on a newly created
    # InputStream before reading from the first entry in the archive.
    # Returns nil when there are no more entries.
    def get_next_entry
      unless @current_entry.nil?
        if @streaming_current
          advance_past_streaming_entry
        else
          raise StreamingError, @current_entry if @current_entry.incomplete?

          @archive_io.seek(@current_entry.next_header_offset, IO::SEEK_SET)
        end
      end

      open_entry
    end

    # Rewinds the stream to the beginning of the current entry.
    def rewind
      return if @current_entry.nil?

      @lineno = 0
      @pos    = 0
      @archive_io.seek(@current_entry.local_header_offset, IO::SEEK_SET)
      open_entry
    end

    # Modelled after IO#sysread.
    #
    # Reads up to maxlen bytes from the stream; returns a string
    # (either a new string or the given out_string).
    # Its encoding is the unchanged encoding of out_string, if out_string is
    # given; ASCII-8BIT, otherwise. Output contains maxlen bytes from the
    # stream, if available; otherwise contains all available bytes, if any
    # available; otherwise is an empty string.
    #
    # This method should not be used with buffered input stream-reader methods,
    # such as #read, #readline, #gets.
    def sysread(maxlen = nil, out_string = nil)
      # Remove the default value for maxlen for version 4.
      return (maxlen.nil? || maxlen.zero? ? '' : nil) if eof?

      output = produce_input(maxlen)

      if out_string.nil?
        output.force_encoding(@internal_encoding || @external_encoding)
      else
        encoding = out_string.encoding
        out_string.replace(output).force_encoding(encoding)
      end
    end

    # Returns the size of the current entry, or `nil` if there isn't one.
    def size
      return if @current_entry.nil?

      @current_entry.size
    end

    class << self
      # Same as #initialize but if a block is passed the opened
      # stream is passed to the block and closed when the block
      # returns.
      def open(filename_or_io, offset: 0, decrypter: nil, **opts)
        zio = new(filename_or_io, offset: offset, decrypter: decrypter, **opts)
        return zio unless block_given?

        begin
          yield zio
        ensure
          zio.close if zio
        end
      end
    end

    protected

    def get_io(io_or_file, offset = 0) # :nodoc:
      if io_or_file.respond_to?(:seek)
        io = io_or_file.dup
        io.seek(offset, ::IO::SEEK_SET)
        io
      else
        file = ::File.open(io_or_file, 'rb')
        file.seek(offset, ::IO::SEEK_SET)
        file
      end
    end

    def open_entry # :nodoc:
      @current_entry = ::Zip::Entry.read_local_entry(@archive_io)
      return if @current_entry.nil?

      @streaming_io = nil
      @streaming_current = false
      if streaming_entry?
        if @current_entry.encrypted?
          raise StreamingError, @current_entry
        end

        @streaming_current = true
        @streaming_io = StreamingBufferedIo.new(@archive_io)
        @decompressor = build_streaming_decompressor
      else
        if @current_entry.incomplete? && @current_entry.compressed_size == 0 &&
           !@complete_entry
          raise StreamingError, @current_entry
        end

        @decompressor = assemble_io
      end

      flush
      @current_entry
    end

    # A "streaming" entry signals with general purpose bit 3 that its sizes and
    # crc are only known once the data has been written, so they are carried in
    # a trailing data descriptor rather than in the local header.
    def streaming_entry?
      @current_entry &&
        (@current_entry.gp_flags & 8 == 8) &&
        @current_entry.compressed_size.zero? &&
        @complete_entry.nil?
    end

    def build_streaming_decompressor # :nodoc:
      case @current_entry.compression_method
      when COMPRESSION_METHOD_STORE
        StreamingStoredReader.new(@archive_io)
      when COMPRESSION_METHOD_DEFLATE
        StreamingInflater.new(@streaming_io, @current_entry.size.nonzero?)
      else
        raise CompressionMethodError, @current_entry.compression_method
      end
    end

    def assemble_io # :nodoc:
      io = if @current_entry.encrypted?
             raise Error, 'A password is required to decode this zip file.' if @decrypter.nil?

             @decrypted_io = get_decrypted_io
           else
             @decrypted_io = nil
             @archive_io
           end

      get_decompressor(io)
    end

    def get_decrypted_io # :nodoc:
      header = @archive_io.read(@decrypter.header_bytesize)
      @decrypter.reset!(header)

      compressed_size =
        if @current_entry.incomplete? && @current_entry.crc == 0 &&
           @current_entry.compressed_size == 0 && @complete_entry
          @complete_entry.compressed_size
        else
          @current_entry.compressed_size
        end

      if @decrypter.kind_of?(::Zip::AESDecrypter)
        compressed_size -= @decrypter.header_bytesize
        compressed_size -= ::Zip::AESEncryption::AUTHENTICATION_CODE_LENGTH
        check_aes_sizes(compressed_size)
      end

      ::Zip::DecryptedIo.new(@archive_io, @decrypter, compressed_size)
    end

    def get_decompressor(io) # :nodoc:
      return ::Zip::NullDecompressor if @current_entry.nil?

      decompressor_class = ::Zip::Decompressor.find_by_compression_method(
        @current_entry.compression_method
      )
      if decompressor_class.nil?
        raise ::Zip::CompressionMethodError, @current_entry.compression_method
      end

      decompressor_class.new(io, decompressed_size)
    end

    def decompressed_size # :nodoc:
      if @current_entry.incomplete? && @current_entry.crc == 0 &&
         @current_entry.size == 0 && @complete_entry
        @complete_entry.size
      else
        @current_entry.size
      end
    end

    def produce_input(maxlen = CHUNK_SIZE) # :nodoc:
      output = @decompressor.read(maxlen)
      verify_entry_integrity
      output
    end

    def input_finished? # :nodoc:
      verify_entry_integrity
      @decompressor.eof?
    end

    private

    # Finishes a streaming entry: locates the exact end of its compressed data,
    # reads and validates the trailing data descriptor (with or without its
    # signature), and leaves the archive IO positioned at the next local header.
    def advance_past_streaming_entry
      case @decompressor
      when StreamingInflater
        finish_streaming_inflate
      when StreamingStoredReader
        finish_streaming_store
      else
        raise StreamingError, @current_entry
      end
    end

    def finish_streaming_inflate
      # Drain any remaining inflated data so the inflater reaches its end marker.
      @decompressor.read until @decompressor.eof?
      compressed_end = @decompressor.locate_stream_end
      compressed_size = compressed_end - @current_entry.local_entry_offset

      descriptor = DataDescriptorScanner.scan(
        @streaming_io,
        @decompressor.crc,
        @decompressor.uncompressed_size,
        compressed_size
      )
      apply_descriptor(descriptor)
    end

    def finish_streaming_store
      @decompressor.read until @decompressor.eof?
      unless @decompressor.descriptor
        raise Error, 'Reached end of file before finding the streaming entry data descriptor'
      end

      # The stored reader validates the descriptor itself and leaves the archive
      # IO positioned on the boundary signature, so no wrapper commit is needed.
      apply_descriptor(@decompressor.descriptor, commit_wrapper: false)
    end

    # Copies the now-known metadata back onto the entry and records where the
    # next entry begins, so rewind/seek stay consistent with non-streaming
    # entries.
    def apply_descriptor(descriptor, commit_wrapper: true)
      @current_entry.crc = descriptor.crc
      @current_entry.compressed_size = descriptor.compressed_size
      @current_entry.size = descriptor.uncompressed_size
      @next_header_offset =
        if commit_wrapper
          @streaming_io.commit_position!
        else
          @archive_io.tell
        end
    end

    # The sizes in the entry headers are not covered by the AES
    # authentication code, so make sure that they are consistent with each
    # other before trusting them.
    def check_aes_sizes(payload_size)
      raise Error, 'Invalid AES encrypted entry size' if payload_size.negative?
      return unless @current_entry.compression_method == ::Zip::COMPRESSION_METHOD_STORE

      # Stored data is the same size as its encrypted form.
      raise Error, 'Invalid AES encrypted entry size' if payload_size != decompressed_size
    end

    # The decompressor decides when it has reached the end of an entry, based
    # on data that is not covered by any integrity check, so once it has
    # finished, make sure that all of the encrypted data has been consumed
    # and verified.
    def verify_entry_integrity
      @decrypted_io.finish! if @decrypted_io && @decompressor.eof?
    end
  end
end

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
