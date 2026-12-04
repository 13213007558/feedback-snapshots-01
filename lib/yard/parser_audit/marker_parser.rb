# frozen_string_literal: true

module YARD
  module ParserAudit
    # Shared implementation for the two marker-only local extensions.
    #
    # A marker parser never interprets the source language. On {#parse} it:
    #
    # 1. writes an invocation record through the configured {InvocationSink},
    #    which is the "the approved extension actually ran this run" evidence;
    # 2. registers exactly one {YARD::CodeObjects::ConstantObject} in the
    #    current {YARD::Registry}. The object docstring carries the run id of
    #    the process that created it, so the durable index artifact records
    #    its own provenance.
    #
    # The class is configured per catalogue entry by {DecisionGate}; the
    # extension subclasses only bind their catalogue entry.
    class MarkerParser < YARD::Parser::Base
      class << self
        # @return [Hash, nil] catalogue entry this parser implements
        attr_accessor :audit_entry

        # @return [InvocationSink, nil] sink receiving invocation evidence
        attr_accessor :sink
      end

      # @param source [String] file contents
      # @param filename [String] source file path
      def initialize(source, filename)
        @source = source
        @filename = filename
      end

      # Records the call and registers the marker object.
      # @return [self]
      def parse
        entry = self.class.audit_entry
        raise "audit entry is not configured for #{self.class}" unless entry

        self.class.sink&.record(entry, @filename, @source)

        object = YARD::CodeObjects::ConstantObject.new(nil, object_path_name(entry))
        object.value = @source.to_s.strip
        object.docstring = marker_docstring(entry)
        object.add_file(@filename, 1)
        YARD::Registry.register(object)
        self
      end

      # Marker parsers produce no tokens for YARD's Ruby handler pipeline.
      # @return [Array] empty token list
      def tokenize
        []
      end

      # No semantic enumerator: {SourceParser} skips handler post-processing.
      # @return [nil]
      def enumerator
        nil
      end

      private

      # @param entry [Hash] catalogue entry
      # @return [String] the stable marker object path for the parsed file
      def object_path_name(entry)
        file_token = File.basename(@filename).gsub(/\W/, "_").upcase
        "#{entry[:object_prefix]}_#{file_token}"
      end

      # @param entry [Hash] catalogue entry
      # @return [String] docstring embedding the creating run id
      def marker_docstring(entry)
        run_id = self.class.sink&.run_id || "unknown-run"
        "Audit marker object for #{entry[:label]} (marker-only extension " \
          "#{entry[:class_name]}). Created by run #{run_id}; this object is " \
          "the durable final-product evidence for that parser invocation."
      end
    end
  end
end
