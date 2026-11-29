# frozen_string_literal: true

require 'fileutils'
require 'tempfile'
require 'stringio'

module Rack
  module Test
    # Wraps a Tempfile with a content type. Including one or more UploadedFile's
    # in the params causes Rack::Test to build and issue a multipart request.
    #
    # Example:
    #   post "/photos", "file" => Rack::Test::UploadedFile.new("me.jpg", "image/jpeg")
    class UploadedFile
      # The filename, *not* including the path, of the "uploaded" file
      attr_reader :original_filename

      # The tempfile
      attr_reader :tempfile

      # The content type of the "uploaded" file
      attr_accessor :content_type

      # Creates a new UploadedFile instance.
      #
      # Arguments:
      # content :: is a path to a file, or an {IO} or {StringIO} object representing the content.
      # content_type :: MIME type of the file
      # binary :: Whether the file should be set to binmode (content treated as binary).
      # original_filename :: The filename to use for the file. Required if content is StringIO, optional override if not
      # io_record :: When +true+, keep a share-safe {Rack::Test::IoRecord} of streaming
      #              telemetry, available through {#io_record}. Defaults to +false+ so
      #              fixtures that do not need it pay no overhead.
      def initialize(content, content_type = 'text/plain', binary = false, original_filename: nil, io_record: false)
        @content_type = content_type
        @original_filename = original_filename
        @io_record = io_record ? IoRecord.new : NullIoRecord.new
        @recording = io_record

        case content
        when StringIO
          initialize_from_stringio(content)
        else
          initialize_from_file_path(content)
        end

        @tempfile.binmode if binary
      end

      # The path to the tempfile. Will not work if the receiver's content is from a StringIO.
      def path
        tempfile.path
      end
      alias local_path path

      # Return the share-safe {Rack::Test::IoRecord} when recording is
      # enabled, otherwise +nil+. The record never exposes the local path or
      # the file's bytes.
      def io_record
        @io_record if @recording
      end

      # Whether this fixture keeps a share-safe {#io_record}.
      def io_record?
        @recording
      end

      # Delegate all methods not handled to the tempfile.
      def method_missing(method_name, *args, &block)
        # TODO: After Ruby <2.7.3 support is dropped, switch to ...
        tempfile.public_send(method_name, *args, &block)
      end

      # Append to given buffer in 64K chunks to avoid multiple large
      # copies of file data in memory.  Rewind tempfile before and
      # after to make sure all data in tempfile is appended to the
      # buffer.
      #
      # When recording is enabled, the {#io_record} captures the failure
      # classification, the read position at the point of failure, the
      # position after recovery, and whether the IO is still reusable.
      def append_to(buffer)
        error = nil
        failure_position = nil
        phase = :read

        begin
          tempfile.rewind

          begin
            buf = String.new
            buffer << tempfile.readpartial(65_536, buf) until tempfile.eof?
          rescue StandardError => read_error
            # Capture before the ensure-block rewind restores the position.
            failure_position = stream_position
            error = read_error
          end
        rescue StandardError => rewind_error
          phase = :rewind
          failure_position = stream_position
          error = rewind_error
        end

        nil
      ensure
        recovered = recover_position
        @io_record.record(error, tempfile, recovered, failure_position, phase)
        raise error unless error.nil?
      end

      def respond_to_missing?(method_name, include_private = false) #:nodoc:
        tempfile.respond_to?(method_name, include_private) || super
      end

      private

      # Rewind the tempfile and return the restored position, or +nil+ when
      # the stream is closed or the rewind/position cannot be read.
      def recover_position
        tempfile.rewind
        tempfile.pos
      rescue IOError, SystemCallError
        nil
      end

      # Read the current stream position without moving it, returning +nil+
      # when the stream is closed or unreadable.
      def stream_position
        tempfile.pos
      rescue IOError, SystemCallError
        nil
      end

      # Use the StringIO as the tempfile.
      def initialize_from_stringio(stringio)
        raise(ArgumentError, 'Missing `original_filename` for StringIO object') unless @original_filename

        @tempfile = stringio
      end

      # Create a tempfile and copy the content from the given path into the tempfile, optionally renaming if
      # original_filename has been set.
      def initialize_from_file_path(path)
        raise "#{path} file does not exist" unless ::File.exist?(path)

        @original_filename ||= ::File.basename(path)
        extension = ::File.extname(@original_filename)

        @tempfile = Tempfile.new([::File.basename(@original_filename, extension), extension])
        @tempfile.set_encoding(Encoding::BINARY)

        FileUtils.copy_file(path, @tempfile.path)
      end
    end
  end
end
