# frozen_string_literal: true

require 'forwardable'

require_relative 'dirtyable'

module Zip
  class CentralDirectory # :nodoc:
    extend Forwardable
    include Dirtyable

    END_OF_CD_SIG          = 0x06054b50
    ZIP64_END_OF_CD_SIG    = 0x06064b50
    ZIP64_EOCD_LOCATOR_SIG = 0x07064b50

    STATIC_EOCD_SIZE       = 22
    ZIP64_STATIC_EOCD_SIZE = 56
    ZIP64_EOCD_LOC_SIZE    = 20
    MAX_FILE_COMMENT_SIZE  = (1 << 16) - 1
    MAX_END_OF_CD_SIZE     =
      MAX_FILE_COMMENT_SIZE + STATIC_EOCD_SIZE + ZIP64_EOCD_LOC_SIZE

    attr_accessor :comment

    def_delegators :@entry_set,
                   :<<, :delete, :each, :entries, :find_entry, :glob,
                   :include?, :size

    mark_dirty :<<, :comment=, :delete

    def initialize(entries = EntrySet.new, comment = '') # :nodoc:
      super(dirty_on_create: false)
      @entry_set = entries.kind_of?(EntrySet) ? entries : EntrySet.new(entries)
      @comment   = comment
    end

    def read_from_stream(io)
      read_eocds(io)
      read_central_directory_entries(io)
    end

    # Entries whose platform attributes could not be verified while reading the
    # central directory. These are still listed, but expose no type or
    # permissions; the healthy entries around them are unaffected.
    def incomplete_entries
      @entry_set.reject(&:attributes_complete?)
    end

    def write_to_stream(io, suppress_extra_fields: false) # :nodoc:
      cdir_offset = io.tell
      @entry_set.each do |entry|
        entry.write_c_dir_entry(io, suppress_extra_fields: suppress_extra_fields)
      end
      eocd_offset = io.tell
      cdir_size = eocd_offset - cdir_offset
      if Zip.write_zip64_support &&
         (cdir_offset > 0xFFFFFFFF || cdir_size > 0xFFFFFFFF || @entry_set.size > 0xFFFF)
        write_64_e_o_c_d(io, cdir_offset, cdir_size)
        write_64_eocd_locator(io, eocd_offset)
      end
      write_e_o_c_d(io, cdir_offset, cdir_size)
    end

    # Reads the End of Central Directory Record (and the Zip64 equivalent if
    # needs be) and returns the number of entries in the archive. This is a
    # convenience method that avoids reading in all of the entry data to get a
    # very quick entry count.
    def count_entries(io)
      read_eocds(io)
      @size
    end

    def ==(other) # :nodoc:
      return false unless other.kind_of?(CentralDirectory)

      @entry_set.entries.sort == other.entries.sort && comment == other.comment
    end

    private

    def write_e_o_c_d(io, offset, cdir_size) # :nodoc:
      tmp = [
        END_OF_CD_SIG,
        0, # @numberOfThisDisk
        0, # @numberOfDiskWithStartOfCDir
        @entry_set ? [@entry_set.size, 0xFFFF].min : 0,
        @entry_set ? [@entry_set.size, 0xFFFF].min : 0,
        [cdir_size, 0xFFFFFFFF].min,
        [offset, 0xFFFFFFFF].min,
        @comment ? @comment.bytesize : 0
      ]
      io << tmp.pack('VvvvvVVv')
      io << @comment
    end

    def write_64_e_o_c_d(io, offset, cdir_size) # :nodoc:
      tmp = [
        ZIP64_END_OF_CD_SIG,
        44, # size of zip64 end of central directory record (excludes signature and field itself)
        VERSION_MADE_BY,
        VERSION_NEEDED_TO_EXTRACT_ZIP64,
        0, # @numberOfThisDisk
        0, # @numberOfDiskWithStartOfCDir
        @entry_set ? @entry_set.size : 0, # number of entries on this disk
        @entry_set ? @entry_set.size : 0, # number of entries total
        cdir_size, # size of central directory
        offset # offset of start of central directory in its disk
      ]
      io << tmp.pack('VQ<vvVVQ<Q<Q<Q<')
    end

    def write_64_eocd_locator(io, zip64_eocd_offset)
      tmp = [
        ZIP64_EOCD_LOCATOR_SIG,
        0, # number of disk containing the start of zip64 eocd record
        zip64_eocd_offset, # offset of the start of zip64 eocd record in its disk
        1 # total number of disks
      ]
      io << tmp.pack('VVQ<V')
    end

    def unpack_64_e_o_c_d(buffer) # :nodoc:
      signature,
      size_of_zip64_e_o_c_d,
      _version_made_by,
      _version_needed_for_extract,
      _number_of_this_disk,
      _number_of_disk_with_start_of_cdir,
      _total_number_of_entries_in_cdir_on_this_disk,
      @size,
      size_in_bytes,
      @cdir_offset = buffer.unpack('VQ<vvVVQ<Q<Q<Q<')

      # In a damaged file the locator can point at anything, and a stray
      # signature can be too close to the locator to start a whole record.
      unless signature == ZIP64_END_OF_CD_SIG
        raise Error, 'Zip64 end of central directory signature not found'
      end
      if buffer.bytesize < ZIP64_STATIC_EOCD_SIZE
        raise Error, 'Zip64 end of central directory record is truncated'
      end

      validate_size!(@size, size_in_bytes)
      @cdir_size = size_in_bytes

      # The size of the record can be wrong, so only take the data we have.
      zip64_extensible_data_size =
        size_of_zip64_e_o_c_d - ZIP64_STATIC_EOCD_SIZE + 12
      @zip64_extensible_data = if zip64_extensible_data_size.zero?
                                 ''
                               else
                                 buffer.slice(
                                   ZIP64_STATIC_EOCD_SIZE,
                                   [zip64_extensible_data_size, buffer.bytesize].min
                                 )
                               end
    end

    def unpack_64_eocd_locator(buffer) # :nodoc:
      _, # ZIP64_EOCD_LOCATOR_SIG. We know we have this at this point.
      _, zip64_eocd_offset, = buffer.unpack('VVQ<V')

      zip64_eocd_offset
    end

    # Unpack the EOCD and return a boolean indicating whether this header is
    # complete without needing Zip64 extensions.
    def unpack_e_o_c_d(buffer) # :nodoc:
      # A file that has been cut short can have the signature, but not the
      # rest of the record.
      if buffer.bytesize < STATIC_EOCD_SIZE
        raise Error, 'Zip end of central directory record is truncated'
      end

      _, # END_OF_CD_SIG. We know we have this at this point.
      number_of_this_disk,
      number_of_disk_with_start_of_cdir,
      total_number_of_entries_in_cdir_on_this_disk,
      @size,
      size_in_bytes,
      @cdir_offset,
      comment_length = buffer.unpack('VvvvvVVv')

      @cdir_size = size_in_bytes
      complete = !([number_of_this_disk, number_of_disk_with_start_of_cdir,
                    total_number_of_entries_in_cdir_on_this_disk, @size].any?(0xFFFF) ||
                    size_in_bytes == 0xFFFFFFFF || @cdir_offset == 0xFFFFFFFF)

      validate_size!(@size, size_in_bytes) if complete

      @comment = if comment_length.positive?
                   buffer.slice(STATIC_EOCD_SIZE, comment_length)
                 else
                   ''
                 end

      complete
    end

    def read_central_directory_entries(io) # :nodoc:
      # `StringIO` doesn't raise `EINVAL` if you seek beyond the current end,
      # so we need to catch that *and* query `io#eof?` here. An offset that is
      # too big for `seek` to take at all (`RangeError`) is beyond the end too.
      eof = false
      begin
        io.seek(@cdir_offset, IO::SEEK_SET)
      rescue Errno::EINVAL, RangeError
        eof = true
      end
      raise Error, 'Zip consistency problem while reading central directory entry' if eof || io.eof?

      init_local_header_budget(io)
      @archive_end = @local_header_budget
      init_central_directory_region(io)

      @entry_set = EntrySet.new
      pos = @cdir_offset

      @size.times do
        break if pos >= @archive_end

        io.seek(pos, IO::SEEK_SET)
        entry, following = read_c_dir_entry_in_region(io)

        if entry.nil?
          # No readable record at this position. Skip to the next record
          # signature so a later, independent entry is not lost.
          pos = next_central_directory_signature(io, pos + 1)
          break if pos.nil?

          next
        end

        attach_local_extra_field(io, entry) if entry.attributes_complete?
        @entry_set << entry
        pos = following
        break if pos.nil?
      end
    end

    # Read one central directory entry. Returns `[entry, following]`, where
    # `following` is the position of the next record. A record that is cut
    # short, or whose declared lengths run into a following record, is returned
    # with no usable type or permissions rather than filled in with defaults
    # inferred from unverifiable bytes.
    def read_c_dir_entry_in_region(io) # :nodoc:
      start = io.tell
      region_left = central_directory_region_left(start)
      return unconstrained_c_dir_entry(io) if region_left.nil?

      return nil if region_left < 4

      static_buf = io.read([::Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH, region_left].min)
      return nil unless static_buf && static_buf.bytesize >= 4
      return nil unless static_buf.byteslice(0, 4).unpack1('V') ==
                        ::Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE

      if static_buf.bytesize < ::Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH
        # The fixed part of the record is cut short: even the name cannot be
        # read, so nothing can be attributed to it. Treat it as unreadable and
        # let the caller resynchronise on later records.
        return nil
      end

      name_length, extra_length, comment_length = static_buf.byteslice(28, 6).unpack('vvv')
      declared_length = ::Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH +
                        name_length + extra_length + comment_length
      record_end = start + declared_length

      # The common, healthy case: the record ends exactly at the end of the
      # directory or at the next record signature.
      aligned = record_end == @cdir_region_end || record_signature_at?(io, record_end)
      if aligned
        io.seek(start, ::IO::SEEK_SET)
        entry = Entry.read_c_dir_entry(io)
        return entry.nil? ? nil : [entry, record_end]
      end

      # Otherwise the declared lengths do not line up with the next structure.
      # Find where the next record actually begins; if it is inside the extent
      # this record claims, the claimed lengths overlap it.
      next_signature = next_central_directory_signature(io, start + 4)

      # Build the damaged entry only from bytes that really belong to it: up to
      # the next record, or the declared record end when nothing follows. No
      # type or permissions are inferred from the bytes borrowed by the
      # inflated lengths.
      boundary = next_signature
      name_bytes = boundary ? boundary - start - ::Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH : 0
      name_bytes = [[name_bytes, 0].max, name_length].min
      io.seek(start, ::IO::SEEK_SET)
      raw = io.read([name_bytes + ::Zip::CDIR_ENTRY_STATIC_HEADER_LENGTH, region_left].min) || ''.b
      probe = Entry.new(io)
      probe.unpack_c_dir_entry(static_buf)
      entry = probe.read_partial_c_dir_entry(raw, name_bytes)
      [entry, boundary]
    end

    # The number of bytes from `position` to the end of the central directory,
    # or nil when the declared size is not a usable bound for this archive.
    def central_directory_region_left(position) # :nodoc:
      return nil if @cdir_region_end.nil? || @cdir_region_end > @archive_end
      return nil if @cdir_region_end < @cdir_offset

      @cdir_region_end - position
    end

    def unconstrained_c_dir_entry(io) # :nodoc:
      entry = Entry.read_c_dir_entry(io)
      [entry, entry && io.tell]
    end

    def record_signature_at?(io, position) # :nodoc:
      return false if position + 4 > @archive_end

      io_save = io.tell
      io.seek(position, ::IO::SEEK_SET)
      io.read(4) == [::Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V')
    ensure
      io.seek(io_save, ::IO::SEEK_SET) if io_save
    end

    # Find the next central directory record signature, bounded by the declared
    # directory region (or the archive end). Returns the absolute position, or
    # nil when there is no further record.
    def next_central_directory_signature(io, from) # :nodoc:
      return nil if from.nil?

      limit = [@cdir_region_end, @archive_end].compact.min
      signature = [::Zip::CENTRAL_DIRECTORY_ENTRY_SIGNATURE].pack('V')
      position = from

      while position + signature.bytesize <= limit
        io.seek(position, ::IO::SEEK_SET)
        chunk = io.read([limit - position, 65_536].min)
        break if chunk.nil? || chunk.empty?

        found = chunk.index(signature)
        return position + found if found

        position += [chunk.bytesize - signature.bytesize + 1, 1].max
      end

      nil
    end

    def attach_local_extra_field(io, entry) # :nodoc:
      offset = if entry.zip64?
                 entry.extra[:zip64].relative_header_offset
               else
                 entry.local_header_offset
               end
      return if offset.nil?

      io_save = io.tell
      io.seek(offset, IO::SEEK_SET)
      entry.read_extra_field(read_local_extra_field(io), local: true)
      io.seek(io_save, IO::SEEK_SET)
    end

    # The declared size of the central directory bounds every entry record and
    # extra block. A record that runs past the end of that region, or whose
    # own lengths exceed the bytes left in it, is damaged; it must not consume
    # bytes belonging to a following structure.
    def init_central_directory_region(io)
      @cdir_region_end = @cdir_offset + @cdir_size if @cdir_size && @cdir_offset
    end

    # In a well-formed archive local headers do not overlap, so the total
    # size of all of the local headers cannot be more than the size of the
    # archive itself. Track this while reading local headers so that a small
    # archive cannot cause the same data to be read and stored repeatedly.
    def init_local_header_budget(io)
      io_save = io.tell
      io.seek(0, IO::SEEK_END)
      @local_header_budget = io.tell
      io.seek(io_save, IO::SEEK_SET)
    end

    def consume_local_header_budget(length)
      @local_header_budget -= length
      return unless @local_header_budget.negative?

      raise Error, 'Zip consistency problem: local headers exceed archive size'
    end

    def read_local_extra_field(io)
      buf = io.read(::Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH) || ''
      return '' unless buf.bytesize == ::Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH

      head, _, _, _, _, _, _, _, _, _, n_len, e_len = buf.unpack('VCCvvvvVVVvv')
      return '' unless head == ::Zip::LOCAL_ENTRY_SIGNATURE

      # Check before reading the extra field, so it is never allocated.
      consume_local_header_budget(::Zip::LOCAL_ENTRY_STATIC_HEADER_LENGTH + n_len + e_len)

      io.seek(n_len, IO::SEEK_CUR) # Skip over the entry name.
      io.read(e_len)
    end

    def read_eocds(io) # :nodoc:
      base_location, data = eocd_data(io)

      eocd_location = data.rindex([END_OF_CD_SIG].pack('V'))
      raise Error, 'Zip end of central directory signature not found' unless eocd_location

      # Parse the EOCD and return if it is complete without Zip64 extensions.
      return if unpack_e_o_c_d(data.slice(eocd_location..-1))

      # Need to read in the Zip64 EOCD locator and then the Zip64 EOCD.
      zip64_eocd_locator = data.rindex([ZIP64_EOCD_LOCATOR_SIG].pack('V'), eocd_location)
      unless zip64_eocd_locator
        raise Error, 'Zip64 end of central directory locator signature expected but not found'
      end

      # Do we already have the Zip64 EOCD in the data we've read?
      zip64_eocd_location = data.rindex([ZIP64_END_OF_CD_SIG].pack('V'), zip64_eocd_locator)

      zip64_eocd_data =
        if zip64_eocd_location
          # Yes.
          data.slice(zip64_eocd_location..zip64_eocd_locator)
        else
          # No. Read its location from the locator and then read it in.
          zip64_eocd_location = unpack_64_eocd_locator(
            data.slice(zip64_eocd_locator..eocd_location)
          )
          unless zip64_eocd_location
            raise Error, 'Zip64 end of central directory signature not found'
          end

          # A damaged locator can point anywhere, but there has to be room for
          # the whole record between where it points and the locator itself.
          zip64_eocd_size = base_location + zip64_eocd_locator - zip64_eocd_location
          if zip64_eocd_size < ZIP64_STATIC_EOCD_SIZE
            raise Error, 'Zip64 end of central directory signature not found'
          end

          io.seek(zip64_eocd_location, IO::SEEK_SET)
          io.read(zip64_eocd_size)
        end

      # Finally, unpack the Zip64 EOCD.
      unpack_64_e_o_c_d(zip64_eocd_data)
    end

    def eocd_data(io)
      begin
        io.seek(-MAX_END_OF_CD_SIZE, IO::SEEK_END)
      rescue Errno::EINVAL
        io.seek(0, IO::SEEK_SET)
      end

      [io.tell, io.read]
    end

    def validate_size!(size, size_in_bytes)
      return if size * CDIR_ENTRY_STATIC_HEADER_LENGTH <= size_in_bytes

      error = EntryNumberMismatchError.new(size, size_in_bytes)
      raise error if Zip.validate_declared_number_of_entries

      warn error.message
    end
  end
end

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
