# frozen_string_literal: true

module Rack
  class Cors
    # Holds the ordered rule groups (Rack::Cors::Resources) currently served by a
    # Rack::Cors middleware.
    #
    # A release activates a whole batch by swapping the group array in a single
    # synchronized assignment, so requests never observe a partially applied
    # batch. Requests that already started keep referencing the previous array
    # for their matching pass.
    class Configuration
      attr_reader :version

      def initialize(groups = [], version: 0)
        @mutex = Mutex.new
        @groups = groups
        @version = version
      end

      # Current ordered groups. The returned array reference is stable for the
      # duration of a matching pass; activation replaces the whole array.
      def groups
        @mutex.synchronize { @groups }
      end

      # Atomically install the complete ordered group set of one batch.
      def replace!(groups, version:)
        @mutex.synchronize do
          @groups = groups
          @version = version
        end
      end

      # Build and append one DSL group, preserving the historical
      # Rack::Cors#allow behaviour used by direct middleware configuration.
      def add_group
        group = Resources.new
        yield(group) if block_given?
        @mutex.synchronize { @groups = @groups + [group] }
        group
      end

      def size
        groups.length
      end
    end
  end
end
