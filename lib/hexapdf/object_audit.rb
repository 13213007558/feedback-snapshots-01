# -*- encoding: utf-8; frozen_string_literal: true -*-

require 'digest'
require 'hexapdf/error'
require 'hexapdf/serializer'
require 'hexapdf/type/object_stream'

module HexaPDF

  # Read-only, access-order independent audit of the complete indirect object
  # inventory of a PDF document.
  #
  # The audit is built from the current revision's cross-reference section and
  # therefore lists every object number exactly once. Compressed entries are
  # checked against the independent object-number/offset tables of their object
  # stream: each entry is parsed in its own byte range, so a truncated tail
  # only affects the entry whose range is damaged. The resulting report is
  # deterministic and can be compared between sequential and random access.
  #
  # This class never mutates the document and never fabricates an object with
  # another object number.
  class ObjectAuditor

    # One row of the object inventory.
    class Entry

      # @!attribute oid [Integer] the authoritative object number from the xref.
      # @!attribute gen [Integer] the generation number.
      # @!attribute kind [Symbol] :direct, :compressed or :free.
      # @!attribute objstm_oid [Integer, nil] object stream containing a
      #   compressed entry.
      # @!attribute index [Integer, nil] entry index inside the object stream.
      # @!attribute offset [Integer, nil] absolute start byte in the decoded
      #   object stream data.
      # @!attribute end_offset [Integer, nil] absolute end byte of the entry
      #   range in the decoded object stream data.
      # @!attribute status [Symbol] :readable, :damaged, :unavailable or :free.
      # @!attribute summary [String] short human-readable content summary.
      # @!attribute digest [String, nil] stable SHA-256 digest of the content.
      # @!attribute header_oid [Integer, nil] object number recorded in the
      #   object stream header for this index.
      # @!attribute consistent [Boolean] whether xref and stream header agree.
      # @!attribute error_class [String, nil] class of the localized error.
      # @!attribute error_message [String, nil] localized diagnostic message.
      # @!attribute error_pos [Integer, nil] absolute stream position of error.
      attr_reader :oid, :gen, :kind, :objstm_oid, :index, :offset, :end_offset,
                  :status, :summary, :digest, :header_oid, :consistent,
                  :error_class, :error_message, :error_pos

      def initialize(oid:, gen:, kind:, status:, consistent: true, **attributes)
        @oid = oid
        @gen = gen
        @kind = kind
        @status = status
        @consistent = consistent
        %i[objstm_oid index offset end_offset summary digest header_oid
           error_class error_message error_pos].each do |name|
          instance_variable_set(:"@#{name}", attributes[name])
        end
      end

      def readable?
        @status == :readable
      end

      def damaged?
        @status == :damaged
      end

      def free?
        @status == :free
      end

      def consistent?
        @consistent
      end

      # The half-open byte range of the entry inside the decoded object
      # stream data, or +nil+ for entries without a stream range.
      def byte_range
        @offset && @end_offset ? [@offset, @end_offset] : nil
      end

      # The canonical row used for order-independent inventory signatures.
      def canonical
        [@oid, @gen, @kind, @objstm_oid, @index, @offset, @end_offset,
         @status, @header_oid, @consistent == true, @digest,
         @error_class, @error_message, @error_pos].join('|')
      end

      def to_h
        {oid: @oid, gen: @gen, kind: @kind, status: @status,
         objstm_oid: @objstm_oid, index: @index,
         byte_range: (@offset && @end_offset ? [@offset, @end_offset] : nil),
         header_oid: @header_oid, consistent: @consistent,
         summary: @summary, digest: @digest,
         error: (@error_message ? {class: @error_class, message: @error_message,
                                    pos: @error_pos} : nil)}
      end
    end

    # The deterministic audit report.
    class Report

      # All inventory entries sorted by object number.
      attr_reader :entries

      def initialize(entries)
        @entries = entries.sort_by(&:oid)
      end

      def oids
        @entries.map(&:oid)
      end

      def readable_entries
        @entries.select(&:readable?)
      end

      def damaged_entries
        @entries.select(&:damaged?)
      end

      def free_entries
        @entries.select(&:free?)
      end

      # Returns +true+ if every non-free entry is readable and the xref/index
      # identities agree with the object stream headers.
      def complete?
        damaged_entries.empty? && @entries.all? {|entry| entry.consistent }
      end

      # Stable signature of the whole inventory; identical for identical files
      # regardless of the order in which objects were accessed.
      def inventory_digest
        Digest::SHA256.hexdigest(@entries.map(&:canonical).join("\n"))
      end

      def to_h
        {object_count: @entries.size,
         readable_count: readable_entries.size,
         damaged_count: damaged_entries.size,
         free_count: free_entries.size,
         complete: complete?,
         inventory_digest: inventory_digest,
         entries: @entries.map(&:to_h)}
      end
    end

    # Audits the given document and returns a Report.
    def self.audit_document(document)
      new(document).audit
    end

    def initialize(document)
      @document = document
      @serializer = HexaPDF::Serializer.new
    end

    # Performs the audit.
    def audit
      xref = @document.revisions.current.xref_section
      entries = []
      stream_data_cache = {}

      xref.oids.sort.each do |oid|
        xref_entry = xref[oid]
        case xref_entry.type
        when :free
          entries << Entry.new(oid: oid, gen: xref_entry.gen, kind: :free,
                               status: :free, summary: 'free entry')
        when :in_use
          audit_direct_entry(xref_entry, entries)
        when :compressed
          audit_compressed_entry(xref_entry, entries, stream_data_cache)
        end
      end

      Report.new(entries)
    end

    private

    def audit_direct_entry(xref_entry, entries)
      oid = xref_entry.oid
      begin
        object = @document.object(oid)
        if object.nil? || (object.kind_of?(HexaPDF::Object) && object.null?)
          entries << Entry.new(oid: oid, gen: xref_entry.gen, kind: :direct,
                               status: :unavailable,
                               summary: 'object resolves to PDF null')
          return
        end

        value = object.respond_to?(:value) ? object.value : object
        entries << Entry.new(oid: oid, gen: xref_entry.gen, kind: :direct,
                             status: :readable,
                             summary: summarize(value, object),
                             digest: digest_value(value))
      rescue HexaPDF::MalformedPDFError => error
        entries << damaged_entry(xref_entry, error, kind: :direct)
      end
    end

    def audit_compressed_entry(xref_entry, entries, stream_data_cache)
      oid = xref_entry.oid
      stream_oid = xref_entry.objstm
      index = xref_entry.pos

      data = stream_data_cache.fetch(stream_oid) do
        stream_object = @document.object(stream_oid)
        unless stream_object.respond_to?(:parse_stream)
          raise HexaPDF::MalformedPDFError,
                "xref compressed entry references object #{stream_oid},0 which is not an " \
                'object stream'
        end
        stream_data_cache[stream_oid] = stream_object.parse_stream
      end

      header_oid = data.oids[index] rescue nil
      consistent = header_oid == oid

      begin
        range_entry = data.entry(index)
        object, entry_oid = data.object_by_index(index)
      rescue HexaPDF::MalformedPDFError => error
        entries << damaged_entry(xref_entry, error, kind: :compressed,
                                 stream_oid: stream_oid, index: index,
                                 header_oid: header_oid, consistent: consistent,
                                 offset: range_entry&.offset,
                                 end_offset: range_entry&.end_offset)
        return
      rescue ArgumentError => error
        entries << Entry.new(oid: oid, gen: 0, kind: :compressed, status: :damaged,
                             objstm_oid: stream_oid, index: index,
                             header_oid: header_oid, consistent: consistent,
                             error_class: error.class.name, error_message: error.message,
                             summary: 'invalid stream entry index')
        return
      end

      entries << Entry.new(oid: oid, gen: 0, kind: :compressed, status: :readable,
                           objstm_oid: stream_oid, index: index,
                           offset: range_entry.offset, end_offset: range_entry.end_offset,
                           header_oid: entry_oid, consistent: consistent && entry_oid == oid,
                           summary: summarize(object), digest: digest_value(object))
    rescue HexaPDF::MalformedPDFError => error
      # The whole object stream could not be parsed; attribute the failure to
      # each compressed entry that references it.
      entries << Entry.new(oid: xref_entry.oid, gen: 0, kind: :compressed,
                           status: :damaged, objstm_oid: xref_entry.objstm,
                           index: xref_entry.pos, consistent: false,
                           error_class: error.class.name, error_message: error.message,
                           error_pos: error.pos,
                           summary: "object stream #{xref_entry.objstm} unreadable")
    end

    def damaged_entry(xref_entry, error, kind:, stream_oid: nil, index: nil,
                      header_oid: nil, consistent: true, offset: nil, end_offset: nil)
      Entry.new(oid: xref_entry.oid, gen: xref_entry.gen, kind: kind, status: :damaged,
                objstm_oid: stream_oid || (kind == :compressed ? xref_entry.objstm : nil),
                index: index || (kind == :compressed ? xref_entry.pos : nil),
                header_oid: header_oid, consistent: consistent,
                offset: offset, end_offset: end_offset,
                error_class: error.class.name, error_message: error.message,
                error_pos: error.pos, summary: 'entry cannot be read within its range')
    end

    def summarize(value, wrapper = nil)
      case value
      when Hash
        type = value[:Type] || value[:Subtype]
        "Dictionary[#{value.keys.size} keys#{type ? ", Type=#{type}" : ''}]"
      when Array then "Array[#{value.size}]"
      when String then "String[#{value.bytesize} bytes]"
      when Symbol then "Name(#{value})"
      when HexaPDF::Reference then "Reference(#{value.oid},#{value.gen})"
      when Integer then "Integer(#{value})"
      when Float then "Real(#{value})"
      when true, false then "Boolean(#{value})"
      when nil then 'null'
      else
        wrapper&.type ? "#{wrapper.class.name.split('::').last}(#{wrapper.type})" :
          value.class.name.split('::').last
      end
    end

    def digest_value(value)
      Digest::SHA256.hexdigest(@serializer.serialize(value))
    rescue StandardError
      Digest::SHA256.hexdigest(value.inspect)
    end

  end

end
