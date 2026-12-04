# frozen_string_literal: true

require "digest"

module YARD
  module ParserAudit
    # Reads a persisted `.yardoc` registry into plain descriptors. Used to
    # snapshot the final product before and after a run so objects can be
    # partitioned into cache-retained (stale) and newly generated (fresh or
    # regenerated) entries.
    module RegistryIndex
      # @param db_path [String] `.yardoc` directory
      # @return [Array(Array<Hash>, Hash)] object descriptors and checksum map
      def self.snapshot(db_path)
        return [[], {}] unless db_path && File.directory?(db_path)

        YARD::Registry.yardoc_file = db_path
        YARD::Registry.load!(db_path)
        objects = YARD::Registry.all.map { |object| descriptor(object) }
        checksums = YARD::Registry.checksums.dup
        [objects, checksums]
      ensure
        YARD::Registry.clear
      end

      # @param db_path [String] `.yardoc` directory
      # @return [Array<Hash>] object descriptors only
      def self.objects(db_path)
        snapshot(db_path).first
      end

      # @param object [YARD::CodeObjects::Base] registry object
      # @return [Hash] serializable descriptor with a content fingerprint
      def self.descriptor(object)
        value = object.respond_to?(:value) ? object.value : nil
        docstring = object.docstring.to_s
        {
          path: object.path,
          type: object.type.to_s,
          files: object.files.map { |file, line| [file.to_s, line] },
          value: value.nil? ? nil : value.to_s,
          docstring: docstring,
          fingerprint: fingerprint(object, value, docstring)
        }
      end

      def self.fingerprint(object, value, docstring)
        Digest::SHA1.hexdigest(Marshal.dump(object))
      rescue StandardError
        Digest::SHA1.hexdigest([object.path, object.type.to_s, value.to_s, docstring].join("\0"))
      end
    end
  end
end
