# frozen_string_literal: true

require 'digest'
require 'json'

module Rack
  class Cors
    # A Batch is one complete, ordered set of CORS +allow+ groups intended to
    # be published together.
    #
    # A batch is built with the exact same DSL and Resource/Resources objects
    # the middleware uses at request time, so preview and live matching share
    # one rule representation and one matching order. Its fingerprint covers
    # group order, origin order, resource order and every effective option; a
    # confirmation must bind to the fingerprint that was previewed.
    class Batch
      SCHEMA = 'rack-cors.batch/1'

      attr_reader :id, :note, :groups, :created_at

      def self.build(id: nil, note: nil, &block)
        new(id: id, note: note, &block)
      end

      def self.from_groups(groups, id: nil, note: nil)
        batch = new(id: id || 'installed', note: note)
        batch.groups.concat(groups)
        batch
      end

      def initialize(id: nil, note: nil, &block)
        @id = id || "batch-#{Digest::SHA256.hexdigest(object_id.to_s)[0, 12]}"
        @note = note
        @groups = []
        @created_at = Time.now.utc
        @fingerprint = nil
        instance_eval(&block) if block_given?
      end

      # Same DSL entry point as Rack::Cors#allow: every call appends one
      # ordered Resources group to this batch.
      def allow(&block)
        group = Resources.new
        if block.arity == 1
          block.call(group)
        else
          group.instance_eval(&block)
        end
        @groups << group
        group
      end

      # Stable content/order fingerprint of the whole batch.
      def fingerprint
        @fingerprint ||= Digest::SHA256.hexdigest(JSON.generate(canonical))
      end

      alias digest fingerprint

      # Short operator-facing token of the bound rule version.
      def token(length = 12)
        fingerprint[0, length]
      end

      def canonical
        {
          'schema' => SCHEMA,
          'id' => @id,
          'groups' => @groups.map.with_index do |group, group_index|
            {
              'group_index' => group_index,
              'public_origins' => group.public_resources?,
              'origins' => group.origin_specs.map { |origin| describe_origin(origin) },
              'resources' => group.resources.map.with_index do |resource, resource_index|
                {
                  'resource_index' => resource_index,
                  'path' => describe_path(resource.path),
                  'methods' => resource.methods,
                  'headers' => resource.headers == :any ? 'any' : resource.headers,
                  'expose' => resource.expose,
                  'max_age' => resource.max_age,
                  'credentials' => resource.credentials,
                  'vary' => resource.vary_headers,
                  'if' => resource.if_proc ? resource.if_proc.inspect : nil
                }
              end
            }
          end
        }
      end

      def to_h
        canonical.merge('fingerprint' => fingerprint, 'token' => token)
      end

      def inspect
        "#<#{self.class} id=#{@id.inspect} token=#{token} groups=#{@groups.length}>"
      end

      private

      def describe_origin(origin)
        case origin
        when Regexp then { 'kind' => 'regexp', 'value' => origin.source }
        when Proc then { 'kind' => 'proc', 'value' => origin.inspect }
        else { 'kind' => 'string', 'value' => origin.to_s }
        end
      end

      def describe_path(path)
        if path.respond_to?(:to_str)
          { 'kind' => 'string', 'value' => path.to_str }
        elsif path.respond_to?(:match)
          { 'kind' => 'regexp', 'value' => path.source }
        else
          { 'kind' => path.class.name, 'value' => path.inspect }
        end
      end
    end
  end
end
