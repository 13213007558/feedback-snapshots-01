# Abstract strategy class for orm adapter gems to subclass

require "database_cleaner/event_recorder"

module DatabaseCleaner
  class Strategy
    # Per-recorder stack of nesting depths, shared across every strategy.
    # Keyed by the recorder object so one recorder shared by nested #cleaning
    # calls reports distinct scopes (outer = 0, inner = 1, ...). Class instance
    # variables are deliberately avoided: subclasses would not inherit them.
    RECORDER_SCOPES = {}
    RECORDER_SCOPES_MUTEX = Mutex.new
    # Override this method if the strategy accepts options
    def initialize(options=nil)
      if options
        name = self.class.name.sub("DatabaseCleaner::","").sub("::"," ") # e.g. "ActiveRecord Transaction"
        raise ArgumentError, "No options are available for the #{name} strategy."
      end
    end

    def db
      @db ||= :default
    end
    attr_writer :db

    # Override this method to start a database transaction if the strategy uses them
    def start
    end

    # Override this method with the actual cleaning procedure. Its the only mandatory method implementation.
    def clean
      raise NotImplementedError
    end

    # Runs the supplied block, guaranteeing #clean runs afterwards.
    #
    # Pass +recorder:+ (any object responding to #record) to capture lifecycle
    # events. When the same recorder is shared by nested #cleaning calls, each
    # event is tagged with its nesting +scope+ (outer = 0, inner = 1, ...) so
    # the scopes can be told apart.
    def cleaning(recorder: nil, &block)
      scope = begin_scope(recorder)
      start
      begin
        block.call
      rescue => block_error
        record_event(recorder, :block_error, scope, block_error)
        raise
      ensure
        begin
          clean
        rescue => clean_error
          record_event(recorder, :clean_error, scope, clean_error)
          raise
        else
          record_event(recorder, :clean_completed, scope) if $!
        ensure
          end_scope(recorder)
        end
      end
    end

    private

    def begin_scope(recorder)
      return nil unless recorder

      RECORDER_SCOPES_MUTEX.synchronize do
        stack = RECORDER_SCOPES[recorder] ||= []
        stack << (stack.empty? ? 0 : stack.last + 1)
        stack.last
      end
    end

    def end_scope(recorder)
      return unless recorder

      RECORDER_SCOPES_MUTEX.synchronize do
        stack = RECORDER_SCOPES[recorder]
        stack&.pop
        RECORDER_SCOPES.delete(recorder) if stack && stack.empty?
      end
    end

    def record_event(recorder, event, scope, error = nil)
      return unless recorder

      payload = { event: event, scope: scope }
      payload[:error] = error if error
      recorder.record(payload)
    end
  end
end
