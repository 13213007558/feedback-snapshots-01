module DatabaseCleaner
  # Optional sink for lifecycle events emitted while a strategy runs its
  # #cleaning block. It captures, in order:
  #
  #   * :block_error      - the user's block raised
  #   * :clean_error      - the strategy's clean step raised
  #   * :clean_completed  - a nested cleaning block finished despite an error
  #
  # Every event is a hash carrying the scope (nesting depth, starting at 0)
  # and, where relevant, the exception object. Any object responding to
  # #record can be used instead, so this is just the bundled default.
  class EventRecorder
    attr_reader :events

    def initialize
      @events = []
      @mutex = Mutex.new
    end

    def record(event)
      @mutex.synchronize { @events << event }
    end
  end
end
