# frozen_string_literal: true

module HTTParty
  class Request
    # A redacted, publicly shareable record of the multipart parts encoded
    # for a request. Entries never contain field names, field values, file
    # names, paths, or references to the underlying stream objects, so the
    # manifest can be handed to external support systems as-is.
    class MultipartManifest
      # One encoded multipart part. Duplicate field names show up as
      # distinct entries because every entry is keyed by its part index.
      class Entry
        attr_reader :index, :kind, :content_type, :bytes, :state

        def initialize(index:, kind:, content_type: nil)
          @index = index
          @kind = kind
          @content_type = content_type
          @bytes = nil
          @state = :pending
        end

        def pending?
          @state == :pending
        end

        def sent?
          @state == :sent
        end

        def failed?
          @state == :failed
        end

        def record_sent(bytes)
          @bytes = bytes
          @state = :sent
        end

        def record_failed(bytes = nil)
          @bytes = bytes
          @state = :failed
        end

        def reset!
          @bytes = nil
          @state = :pending
        end

        def to_h
          {
            index: index,
            kind: kind,
            content_type: content_type,
            bytes: bytes,
            state: state
          }
        end
      end

      # Builds a manifest from Body#prepared_parts. The block resolves the
      # content type (category) for file parts; it is the only information
      # files reveal.
      def self.build(prepared_parts)
        entries = prepared_parts.map.with_index do |(_key, value, is_file), index|
          Entry.new(
            index: index,
            kind: is_file ? :file : :field,
            content_type: is_file ? yield(value) : nil
          )
        end
        new(entries)
      end

      def initialize(entries)
        @entries = entries
      end

      def entries
        @entries.dup
      end

      def record_sent(index, bytes)
        @entries[index].record_sent(bytes)
      end

      def record_failed(index, bytes = nil)
        @entries[index].record_failed(bytes)
      end

      def reset!
        @entries.each(&:reset!)
      end

      def complete?
        @entries.all?(&:sent?)
      end

      # Parts that were never (fully) sent: still pending or failed midway.
      def unsent_entries
        @entries.reject(&:sent?)
      end

      def to_h
        {
          complete: complete?,
          parts: @entries.map(&:to_h)
        }
      end
    end
  end
end
