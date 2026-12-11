# typed: false
# frozen_string_literal: true

require "active_job/arguments"

module GoodJob
  # Versioned parameter-format compatibility for ActiveJob serialized payloads.
  #
  # During a rolling migration of job argument schemas (for example an archive
  # export service rolling from a legacy parameter envelope to a new one), rows
  # written by different service generations coexist in the
  # +good_jobs.serialized_params+ JSON column and may be consumed by worker
  # processes built from different code generations.
  #
  # GoodJob always persists the standard ActiveJob envelope produced by
  # +ActiveJob::Base#serialize+. Applications that hand GoodJob an explicit
  # parameter generation stamp the envelope with {METADATA_KEY} and register a
  # decoder for each format id with {register}. At the execution boundary
  # {resolve!} converts a stamped payload back into canonical ActiveJob wire
  # arguments, so the job's +perform+ method receives exactly the arguments the
  # original producer intended. A stamped format without a registered decoder,
  # or a structurally malformed envelope, raises
  # {GoodJob::Job::UnsupportedParameterFormatError} deterministically instead of
  # letting Ruby bind missing arguments to default +perform+ parameters (which
  # would silently produce wrong business artifacts).
  #
  # The registry is per process: a legacy worker only registers the legacy
  # decoder and therefore rejects newer formats with a clear boundary, while a
  # rolled-forward worker can register every generation it must read.
  module ParameterFormat
    # Top-level key inside +serialized_params+ holding GoodJob parameter metadata.
    METADATA_KEY = "_good_job"
    # Key inside the metadata hash identifying the registered parameter format.
    FORMAT_KEY = "parameter_format"
    # Key inside the metadata hash carrying the human-readable generation label.
    GENERATION_KEY = "parameter_generation"

    # Format id for an unstamped, standard ActiveJob envelope.
    STANDARD_FORMAT = "activejob/standard"

    # A registered parameter format generation and its decoder.
    class Format
      # @return [String] the stable format identifier stamped in payloads.
      attr_reader :id

      # @return [String, nil] optional human-readable generation label.
      attr_reader :generation

      # @param id [String, Symbol] stable format identifier.
      # @param generation [String, Symbol, nil] generation label.
      # @param decoder [#call, nil] callable receiving the full serialized
      #   envelope and returning the canonical Ruby arguments for +perform+.
      # @param block [Proc] alternative decoder block.
      def initialize(id, generation: nil, decoder: nil, &block)
        raise ArgumentError, "Parameter format id is required" if id.nil? || id.to_s.empty?

        @id = id.to_s
        @generation = generation&.to_s
        @decoder = decoder || block
        unless @decoder.respond_to?(:call)
          raise ArgumentError, "Parameter format #{@id.inspect} requires a decoder callable"
        end
      end

      # Decode a stamped envelope into canonical Ruby arguments.
      # @param job_data [Hash] the full serialized ActiveJob envelope.
      # @return [Array] canonical Ruby arguments to serialize through ActiveJob.
      def decode(job_data)
        arguments = @decoder.call(job_data)
        unless arguments.is_a?(Array)
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "Parameter format #{id.inspect} decoder must return an Array of arguments, " \
                "got #{arguments.class} for job #{job_data&.dig('job_id').inspect}"
        end

        arguments
      end
    end

    class << self
      # Registered formats keyed by format id.
      # @return [Hash{String => Format}]
      def registry
        @registry ||= {}
      end

      # Register a decoder for a named parameter format generation.
      #
      # The decoder receives the full +serialized_params+ hash (including the
      # versioned business payload) and must return the canonical Ruby arguments
      # that the target job's +perform+ method expects. GoodJob re-serializes
      # those arguments with ActiveJob's own argument serializer, preserving
      # symbols, keyword hashes, time values and other supported types.
      #
      # @param id [String, Symbol] stable identifier written via {stamp}.
      # @param generation [String, Symbol, nil] optional generation label.
      # @param decoder [#call, nil] decoder callable.
      # @yield [Hash] decoder block receiving the serialized envelope.
      # @return [Format] the registered format.
      # @example
      #   GoodJob::ParameterFormat.register("archive-params/v2") do |data|
      #     p = data["archive_params"]
      #     [p["requestNumber"], { "template" => p["profile"], "body" => p["bundle"] }]
      #   end
      def register(id, generation: nil, decoder: nil, &block)
        format = Format.new(id, generation: generation, decoder: decoder, &block)
        registry[format.id] = format
        format
      end

      # Remove a registered format (primarily for tests and process reloads).
      # @param id [String, Symbol]
      # @return [Format, nil]
      def unregister(id)
        registry.delete(id.to_s)
      end

      # @param id [String, Symbol]
      # @return [Boolean]
      def registered?(id)
        registry.key?(id.to_s)
      end

      # Reset the registry.
      # @return [Hash]
      def reset_registry!
        @registry = {}
      end

      # Format id stamped on an envelope, or +nil+ for a standard ActiveJob
      # envelope.
      # @param job_data [Hash]
      # @return [String, nil]
      def format_id(job_data)
        metadata = metadata(job_data)
        metadata&.fetch(FORMAT_KEY, nil)
      end

      # Generation label stamped on an envelope.
      # @param job_data [Hash]
      # @return [String, nil]
      def generation(job_data)
        metadata = metadata(job_data)
        metadata&.fetch(GENERATION_KEY, nil)
      end

      # Stamp an ActiveJob envelope with a parameter-format marker. Mutates the
      # given hash and returns it. Producers normally call this from a custom
      # +serialize+ override; it does not alter the business arguments.
      # @param job_data [Hash]
      # @param format_id [String, Symbol]
      # @param generation [String, Symbol, nil]
      # @return [Hash]
      def stamp(job_data, format_id, generation: nil)
        marker = { FORMAT_KEY => format_id.to_s }
        marker[GENERATION_KEY] = generation.to_s if generation.present?
        job_data[METADATA_KEY] = marker
        job_data
      end

      # Resolve an envelope into a standard ActiveJob envelope whose
      # +"arguments"+ value is in ActiveJob wire format. The input hash is not
      # mutated; unknown or malformed formats raise
      # {GoodJob::Job::UnsupportedParameterFormatError}.
      # @param job_data [Hash]
      # @return [Hash] a resolved copy of the envelope.
      def resolve(job_data)
        resolve_into(job_data, job_data.deep_dup)
      end

      # Resolve an envelope in place. This is used at the execution boundary
      # where the envelope is already a private deep copy of the persisted
      # +serialized_params+.
      # @param job_data [Hash]
      # @return [Hash] the same resolved hash.
      def resolve!(job_data)
        resolve_into(job_data, job_data)
      end

      private

      def metadata(job_data)
        return nil unless job_data.is_a?(Hash)

        metadata = job_data[METADATA_KEY]
        metadata.is_a?(Hash) ? metadata : nil
      end

      def resolve_into(original, resolved)
        unless original.is_a?(Hash)
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "Serialized ActiveJob parameters must be a Hash, got #{original.class}"
        end

        format_id = self.format_id(original)
        if format_id.nil?
          validate_standard_arguments!(resolved)
          return resolved
        end

        format = registry[format_id.to_s]
        unless format
          known = registry.keys.sort
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "Unsupported parameter format #{format_id.inspect} for job #{original.fetch("job_id", nil).inspect}; " \
                "this worker has no decoder registered for it (known formats: #{known.empty? ? "none" : known.join(", ")})"
        end

        canonical_arguments = format.decode(original)
        resolved["arguments"] = ActiveJob::Arguments.serialize(canonical_arguments)
        validate_standard_arguments!(resolved)
        resolved
      end

      def validate_standard_arguments!(job_data)
        return job_data unless job_data.key?("arguments")

        arguments = job_data["arguments"]
        unless arguments.is_a?(Array)
          raise GoodJob::Job::UnsupportedParameterFormatError,
                "Malformed ActiveJob payload for job #{job_data.fetch("job_id", nil).inspect}: " \
                "\"arguments\" must be an Array, got #{arguments.class} (#{arguments.inspect[0, 120]})"
        end

        job_data
      end
    end
  end
end
