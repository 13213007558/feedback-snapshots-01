# frozen_string_literal: true

module Migration
  # The "business" side. It dispatches a logical job (resolved from either
  # packaging) to a registered handler. The ledger claim in the Worker already
  # guarantees the handler runs at most once per logical job; the Fencer writes
  # the durable que_job_runs evidence on completion.
  class Executor
    def initialize
      @handlers = {}
      @invocations = []
      @mutex = Mutex.new
    end

    def register(job_class, &block)
      @handlers[job_class] = block
    end

    def invocations
      @mutex.synchronize { @invocations.dup }
    end

    def call(logical, _context)
      job_class = logical.fetch('job_class')
      args = logical.fetch('arguments', [])

      result =
        if (handler = @handlers[job_class])
          handler.call(args)
        else
          { handled: 'default', args: args }
        end

      @mutex.synchronize { @invocations << logical }
      result
    end
  end
end
