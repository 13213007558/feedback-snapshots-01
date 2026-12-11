# frozen_string_literal: true

module Faktory
  module Deadline
    ##
    # Convenience mixin for job classes that carry a result deadline.
    #
    #   class ArchivePageJob
    #     include Faktory::Job
    #     include Faktory::Deadline::Job
    #
    #     def perform(catalog, page)
    #       with_result_deadline(catalog["id"]) do |ctx|
    #         artifact = produce(page)
    #         ctx.commit("succeeded", payload: artifact)
    #         artifact
    #       end
    #     end
    #   end
    #
    # The payload deadline is enforced before +perform+ by
    # Faktory::Deadline::Worker (registered below).
    module Job
      attr_writer :result_deadline

      def result_deadline
        @result_deadline || Deadline.current
      end

      def with_result_deadline(key = nil)
        context = result_deadline
        raise MissingDeadline, "job was not started with deadline metadata" if context.nil?

        if key && key.to_s != context.key
          raise ArgumentError, "artifact key #{key.inspect} does not match job #{context.key.inspect}"
        end

        context.run { |ctx| yield ctx }
      end
    end
  end
end
