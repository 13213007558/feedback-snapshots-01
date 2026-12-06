# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

module Rackup
  class Server
    # Records a single startup attempt across its distinct phases.
    #
    # The same report instance backs both views of an attempt:
    #
    # * {#public_report} only exposes the release channel codename and the
    #   phase that failed, never the underlying error or local paths.
    # * The report itself (the internal branch) keeps the original exception
    #   and the configuration that was actually read, for local operators.
    class Report
      # The startup phases, in the order they are reached.
      PHASES = [:config, :app, :handler, :prepare, :run].freeze

      # Attribute keys that are safe to publish to a release channel.
      PUBLIC_KEYS = [:codename, :attempt, :phases, :failed_phase, :run_count].freeze
      private_constant :PUBLIC_KEYS

      attr_accessor :codename
      attr_reader :attempt, :config, :phases, :events, :exceptions, :run_count

      def initialize(codename: nil)
        @codename = codename
        @attempt = 0
        @config = nil
        @phases = {}
        @events = []
        @exceptions = []
        @run_count = 0
      end

      # Marks the start of a startup attempt. A report always describes the
      # single attempt it was involved in.
      def begin_attempt!
        @attempt += 1
        record(:attempt_begun)
      end

      def select_config(config_path, codename = nil)
        @config = config_path
        @codename = codename || self.codename || derive_codename(config_path)
        record(:config_selected)
      end

      def begin_phase(phase)
        @phases[phase] = :started
        record(phase)
      end

      def complete_phase(phase)
        @phases[phase] = :completed
        record(:"#{phase}_completed")
      end

      def fail_phase(phase, exception)
        @phases[phase] = :failed
        @failed_phase = phase
        @exceptions << [phase, exception]
        record(:"#{phase}_failed")
      end

      def failed_phase
        @failed_phase
      end

      def failure
        @exceptions.last&.last
      end

      def enter_run!
        @run_count += 1
        record(:run_entered)
      end

      # The publishable view of this attempt: the codename and phase statuses
      # only. It never contains the original exception or local configuration
      # paths, and it is derived from the very same attempt as the internal
      # branch.
      def public_report
        hash = {
          codename: codename,
          attempt: attempt,
          phases: phases.dup,
          failed_phase: failed_phase,
          run_count: run_count,
        }

        hash.select { |key, _| PUBLIC_KEYS.include?(key) }
      end

      private

      def record(event)
        @events << event
      end

      def derive_codename(config_path)
        return nil if config_path.nil? || config_path.empty?

        File.basename(config_path).sub(/\.[^.]*\z/, "")
      end
    end
  end
end
