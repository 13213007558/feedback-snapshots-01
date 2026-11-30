# frozen_string_literal: true
#--
# typed: true
module GraphQL
  class Backtrace
    # When [Backtrace](rdoc-ref:GraphQL::Backtrace) is enabled, raised errors are wrapped with [TracedError](rdoc-ref:GraphQL::Backtrace::TracedError).
    class TracedError < GraphQL::Error
      # **Returns**
      #
      # - `Array<String>` — Printable backtrace of GraphQL error context
      attr_reader :graphql_backtrace

      # **Returns**
      #
      # - `GraphQL::Query::Context` — The context at the field where the error was raised
      attr_reader :context

      # **Returns**
      #
      # - `Array<String>` — A redacted GraphQL backtrace which is safe to share externally,
      #   for example, in support tickets. It contains locations, response paths (with field
      #   aliases and list indices), the error class, and the execution phase, but never
      #   arguments, objects, results, or error messages.
      attr_reader :public_graphql_backtrace

      MESSAGE_TEMPLATE = <<-MESSAGE
Unhandled error during GraphQL execution:

  %{cause_message}
    %{cause_backtrace}
    %{cause_backtrace_more}
Use #cause to access the original exception (including #cause.backtrace).

GraphQL Backtrace:
%{graphql_table}
MESSAGE

      # This many lines of the original Ruby backtrace
      # are included in the message
      CAUSE_BACKTRACE_PREVIEW_LENGTH = 10

      def initialize(err, current_ctx)
        @context = current_ctx
        backtrace = Backtrace.new(current_ctx, value: err)
        @graphql_backtrace = backtrace.to_a
        origin_err = err
        while origin_err.is_a?(TracedError) && origin_err.cause
          origin_err = origin_err.cause
        end
        @public_graphql_backtrace = backtrace.to_public_a(phase: execution_phase(origin_err), error_class: origin_err.class.name)

        cause_backtrace_preview = err.backtrace.first(CAUSE_BACKTRACE_PREVIEW_LENGTH).join("\n    ")

        cause_backtrace_remainder_length = err.backtrace.length - CAUSE_BACKTRACE_PREVIEW_LENGTH
        cause_backtrace_more = if cause_backtrace_remainder_length < 0
          ""
        elsif cause_backtrace_remainder_length == 1
          "... and 1 more line\n"
        else
          "... and #{cause_backtrace_remainder_length} more lines\n"
        end

        message = MESSAGE_TEMPLATE % {
          cause_message: err.message,
          cause_backtrace: cause_backtrace_preview,
          cause_backtrace_more: cause_backtrace_more,
          graphql_table: backtrace.inspect,
        }
        super(message)
      end

      private

      def execution_phase(err)
        if err.backtrace&.any? { |line| line.include?("sync_lazy") }
          "lazy resolution"
        else
          "field resolution"
        end
      end
    end
  end
end
