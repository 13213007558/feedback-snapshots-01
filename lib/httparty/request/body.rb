# frozen_string_literal: true

require_relative 'multipart_boundary'
require_relative 'multipart_manifest'
require_relative 'streaming_multipart_body'

module HTTParty
  class Request
    class Body
      NEWLINE = "\r\n"
      private_constant :NEWLINE

      def initialize(params, query_string_normalizer: nil, force_multipart: false, multipart_manifest: false)
        @params = params
        @query_string_normalizer = query_string_normalizer
        @force_multipart = force_multipart
        @multipart_manifest_enabled = multipart_manifest
      end

      def call
        if params.respond_to?(:to_hash)
          multipart? ? generate_multipart : normalize_query(params)
        else
          params
        end
      end

      def boundary
        @boundary ||= MultipartBoundary.generate
      end

      def multipart?
        params.respond_to?(:to_hash) && (force_multipart || has_file?(params))
      end

      def streaming?
        multipart? && has_file?(params)
      end

      def to_stream
        return nil unless streaming?
        StreamingMultipartBody.new(prepared_parts, boundary, manifest: multipart_manifest)
      end

      # Redacted record of the encoded multipart parts, or nil when the
      # manifest is disabled (the default) or the body is not multipart.
      def multipart_manifest
        return nil unless @multipart_manifest_enabled && multipart?
        @multipart_manifest ||= MultipartManifest.build(prepared_parts) { |value| content_type(value) }
      end

      def prepared_parts
        normalized_params = params.to_hash.flat_map { |key, value| HashConversions.normalize_keys(key, value) }
        normalized_params.map do |key, value|
          [key, value, file?(value)]
        end
      end

      private

      # https://html.spec.whatwg.org/#multipart-form-data
      MULTIPART_FORM_DATA_REPLACEMENT_TABLE = {
        '"'  => '%22',
        "\r" => '%0D',
        "\n" => '%0A'
      }.freeze

      def generate_multipart
        normalized_params = params.to_hash.flat_map { |key, value| HashConversions.normalize_keys(key, value) }

        multipart = ''.b
        normalized_params.each_with_index do |(key, value), index|
          multipart << "--#{boundary}#{NEWLINE}".b
          multipart << %(Content-Disposition: form-data; name="#{key}").b
          # value.path is used to support ActionDispatch::Http::UploadedFile
          # https://github.com/jnunemaker/httparty/pull/585
          multipart << %(; filename="#{file_name(value).gsub(/["\r\n]/, MULTIPART_FORM_DATA_REPLACEMENT_TABLE)}").b if file?(value)
          multipart << NEWLINE.b
          multipart << "Content-Type: #{content_type(value)}#{NEWLINE}".b if file?(value)
          multipart << NEWLINE.b
          content = encode_part_content(value, index)
          multipart << content
          multipart << NEWLINE.b
          multipart_manifest&.record_sent(index, content.bytesize)
        end

        multipart << "--#{boundary}--#{NEWLINE}".b
      end

      def encode_part_content(value, index)
        content_body(value)
      rescue StandardError
        multipart_manifest&.record_failed(index)
        raise
      end

      def has_file?(value)
        if value.respond_to?(:to_hash)
          value.to_hash.any? { |_, v| has_file?(v) }
        elsif value.respond_to?(:to_ary)
          value.to_ary.any? { |v| has_file?(v) }
        else
          file?(value)
        end
      end

      def file?(object)
        object.respond_to?(:path) && object.respond_to?(:read)
      end

      def normalize_query(query)
        if query_string_normalizer
          # Normalizers may return an array of pairs, which the query string joins with '&'
          normalized = query_string_normalizer.call(query)
          normalized.respond_to?(:to_ary) ? normalized.to_ary.join('&') : normalized
        else
          HashConversions.to_params(query)
        end
      end

      def content_body(object)
        if file?(object)
          object = (file = object).read
          object.force_encoding(Encoding::BINARY) if object.respond_to?(:force_encoding)
          file.rewind if file.respond_to?(:rewind)
          object.to_s
        else
          object.to_s.b
        end
      end

      def content_type(object)
        return object.content_type if object.respond_to?(:content_type)
        require 'mini_mime'
        mime = MiniMime.lookup_by_filename(object.path)
        mime ? mime.content_type : 'application/octet-stream'
      end

      def file_name(object)
        object.respond_to?(:original_filename) ? object.original_filename : File.basename(object.path)
      end

      attr_reader :params, :query_string_normalizer, :force_multipart
    end
  end
end
