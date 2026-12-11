# frozen_string_literal: true

# Logic for serializing to/from JSON. We assume that the standard library's JSON
# module is good enough for our purposes.

require 'json'

module Que
  module Utils
    module JSONSerialization
      # The `create_additions` parser option was removed in json gem 3.x (the
      # addition mechanism no longer exists). Older json releases default to
      # allowing additions, so they must be told explicitly to disable it.
      CREATE_ADDITIONS_OPTION_SUPPORTED =
        begin
          require 'rubygems' unless defined?(Gem::Version)
          Gem::Version.new(JSON::VERSION) < Gem::Version.new('3.0.0')
        rescue StandardError
          true
        end
        .freeze

      def serialize_json(object)
        JSON.dump(object)
      end

      def deserialize_json(json)
        if CREATE_ADDITIONS_OPTION_SUPPORTED
          # Allowing `create_additions` would be a security vulnerability.
          JSON.parse(json, symbolize_names: true, create_additions: false)
        else
          JSON.parse(json, symbolize_names: true)
        end
      end
    end
  end
end
