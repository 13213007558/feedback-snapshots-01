# frozen_string_literal: true

class Redis
  module DeviceCatalog
    # Producer-side helper for the device catalog.
    #
    # Every effective change is one {Commit} with a unique id and a monotonic
    # version; the same immutable JSON is written to the commit record and the
    # device's current key in one pipelined round trip. Dual-writing the very
    # same commit to two independent Redis instances creates the mirrored
    # notifications the synchronizer must deduplicate by commit id and tag by
    # source.
    #
    # Write failures are counted and re-raised so workload drivers can assert
    # the "healthy writes zero failures" contract instead of swallowing them.
    class CatalogWriter
      attr_reader :redis, :prefix, :tag

      def initialize(redis, prefix:, tag: "producer")
        @redis = redis
        @prefix = prefix.to_s
        @tag = tag.to_s
        @mutex = Mutex.new
        @write_count = 0
        @failure_count = 0
      end

      # @return [Integer] number of successful commit writes
      def write_count
        @mutex.synchronize { @write_count }
      end

      # @return [Integer] number of failed commit writes
      def failure_count
        @mutex.synchronize { @failure_count }
      end

      # Build a commit without writing it (so one commit object can be
      # dual-written to several sources with identical identity/timestamp).
      def build_commit(id:, device_id:, version:, state:, payload: nil,
                       deleted: false, written_at: Time.now.to_f)
        Commit.new(
          id: id, device_id: device_id, version: version, state: state,
          payload: payload, source_tag: @tag, written_at: written_at, deleted: deleted
        )
      end

      # Persist one commit to this writer's Redis.
      #
      # @param commit [Commit]
      # @return [Commit] the same commit
      def write(commit)
        json = commit.to_json
        @redis.pipelined do |pipeline|
          pipeline.set(Commit.commit_key(@prefix, commit.id), json)
          pipeline.set(Commit.device_key(@prefix, commit.device_id), json)
        end
        @mutex.synchronize { @write_count += 1 }
        commit
      rescue StandardError
        @mutex.synchronize { @failure_count += 1 }
        raise
      end

      # Build and write a commit in one step.
      def write_commit(**options)
        write(build_commit(**options))
      end
    end
  end
end
