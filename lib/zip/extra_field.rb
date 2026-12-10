# frozen_string_literal: true

require_relative 'errors'

module Zip
  class ExtraField < Hash # :nodoc:all
    ID_MAP = {}

    def initialize(binstr = nil, local: false, strict: false)
      @modified = false
      merge(binstr, local: local, strict: strict) if binstr
    end

    # True if a field was added or removed after the block was parsed, so a
    # re-save must regenerate the serialised block rather than copy the
    # original bytes through.
    def modified?
      @modified
    end

    def extra_field_type_exist(binstr, id, len, index)
      field_name = ID_MAP[id].name
      if member?(field_name)
        self[field_name].merge(binstr[index, len + 4])
      else
        field_obj        = ID_MAP[id].new(binstr[index, len + 4])
        self[field_name] = field_obj
      end
    end

    def extra_field_type_unknown(binstr, len, index, local)
      self[:unknown] ||= Unknown.new

      if !len || len + 4 > binstr[index..].bytesize
        self[:unknown].merge(binstr[index..], local: local)
        return
      end

      self[:unknown].merge(binstr[index, len + 4], local: local)
    end

    def merge(binstr, local: false, strict: false)
      return if binstr.nil? || binstr.empty?

      i = 0
      while i < binstr.bytesize
        remaining = binstr.bytesize - i

        # A record needs its full 4-byte header (id + declared length).
        if remaining < 4
          raise ExtraFieldError, truncated_header_message(local, i, remaining) if strict

          extra_field_type_unknown(binstr, nil, i, local)
          break
        end

        id  = binstr[i, 2]
        len = binstr[i + 2, 2].unpack1('v')
        record_size = len + 4

        if strict && record_size > remaining
          raise ExtraFieldError, truncated_record_message(local, i, id, len, remaining)
        end

        if id && ID_MAP.member?(id)
          extra_field_type_exist(binstr, id, len, i)
        elsif id
          break unless extra_field_type_unknown(binstr, len, i, local)
        end
        i += record_size
      end
    end

    def create(name)
      field_class = ID_MAP.values.find { |k| k.name == name }
      raise Error, "Unknown extra field '#{name}'" unless field_class

      field = field_class.new
      self[name] = field
      @modified = true
      field
    end

    # Place Unknown last, so "extra" data that is missing the proper
    # signature/size does not prevent known fields from being read back in.
    def ordered_values
      result = []
      each { |k, v| k == :unknown ? result.push(v) : result.unshift(v) }
      result
    end

    # Remove any extra fields that indicate they can be safely suppressed.
    def suppress_fields!(fields)
      changed = false
      reject! do |k, v|
        remove = v.suppress? if fields == true || [*fields].include?(k)
        changed ||= remove
        remove
      end
      @modified = true if changed
    end

    def to_local_bin
      ordered_values.map! { |v| v.to_local_bin.force_encoding('BINARY') }.join
    end

    alias to_s to_local_bin

    def to_c_dir_bin
      ordered_values.map! { |v| v.to_c_dir_bin.force_encoding('BINARY') }.join
    end

    def c_dir_size
      to_c_dir_bin.bytesize
    end

    def local_size
      to_local_bin.bytesize
    end

    alias length local_size
    alias size local_size

    private

    def location_name(local)
      local ? 'local header' : 'central directory'
    end

    def truncated_header_message(local, index, remaining)
      "Truncated ZIP extra field in the #{location_name(local)} at offset #{index}: " \
        "only #{remaining} byte(s) remain for the 4-byte record header"
    end

    def truncated_record_message(local, index, id, declared_length, remaining)
      available_data = remaining - 4
      "Truncated ZIP extra field in the #{location_name(local)} at offset #{index}: " \
        "field id 0x#{id.unpack1('H*')} declares #{declared_length} data byte(s) " \
        "but only #{available_data} remain(s) in the extra field block"
    end
  end
end

require 'zip/extra_field/unknown'
require 'zip/extra_field/generic'
require 'zip/extra_field/universal_time'
require 'zip/extra_field/old_unix'
require 'zip/extra_field/unix'
require 'zip/extra_field/zip64'
require 'zip/extra_field/ntfs'
require 'zip/extra_field/aes'

# Copyright (C) 2002, 2003 Thomas Sondergaard
# rubyzip is free software; you can redistribute it and/or
# modify it under the terms of the ruby license.
