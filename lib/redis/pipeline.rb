# frozen_string_literal: true

require "delegate"

class Redis
  class PipelinedConnection
    attr_accessor :db

    def initialize(pipeline, futures = [], client: pipeline, exception: true)
      @pipeline = pipeline
      @client = client
      @futures = futures
      @exception = exception
      @grouped_futures = []
    end

    include Commands

    def pipelined
      yield self
    end

    def multi
      transaction = MultiConnection.new(@pipeline, @futures, client: @client, exception: @exception,
                                        defer_futures: true)
      send_command([:multi], grouped: false)
      size = @futures.size
      yield transaction
      multi_future = MultiFuture.new(@futures[size..-1])
      @pipeline.call_v([:exec]) do |result|
        multi_future._set(result)
      end
      @futures << multi_future
      @grouped_futures << multi_future
      multi_future
    end

    # The values of the top-level commands in the order they were issued: one
    # entry per command, and one entry per +multi+ block holding the results of
    # its EXEC (+nil+ when the transaction was aborted, e.g. after WATCH).
    def grouped_results
      @grouped_futures.map(&:value)
    end

    private

    def synchronize
      yield self
    end

    def send_command(command, grouped: true, &block)
      future = Future.new(command, block, @exception)
      @pipeline.call_v(command) do |result|
        future._set(result)
      end
      @futures << future
      @grouped_futures << future if grouped
      future
    end

    def send_blocking_command(command, timeout, &block)
      future = Future.new(command, block, @exception)
      @pipeline.blocking_call_v(timeout, command) do |result|
        future._set(result)
      end
      @futures << future
      @grouped_futures << future
      future
    end
  end

  class MultiConnection < PipelinedConnection
    def initialize(pipeline, futures = [], client: pipeline, exception: true, defer_futures: false)
      super(pipeline, futures, client: client, exception: exception)
      @defer_futures = defer_futures
    end

    def multi
      raise Redis::BaseError, "Can't nest multi transaction"
    end

    private

    # Blocking commands inside transaction behave like non-blocking.
    # It shouldn't be done though.
    # https://redis.io/commands/blpop/#blpop-inside-a-multi--exec-transaction
    def send_blocking_command(command, _timeout, &block)
      send_command(command, &block)
    end

    def send_command(command, &block)
      future = Future.new(command, block, @exception)
      @pipeline.call_v(command) do |result|
        if @defer_futures && !result.is_a?(::StandardError)
          # Inside a pipeline the server answers QUEUED at queue time, which is
          # not the command's value: the EXEC reply distributes the real results
          # (see MultiFuture). Immediate errors (e.g. unknown command) are still
          # delivered here, so the future keeps its specific error.
          result
        else
          future._set(result)
        end
      end
      @futures << future
      future
    end
  end

  class FutureNotReady < RuntimeError
    def initialize
      super("Value will be available once the pipeline executes.")
    end

    def exception(*)
      frozen? ? dup : super
    end
  end

  class Future < BasicObject
    FutureNotReady = ::Redis::FutureNotReady.new.freeze

    def initialize(command, coerce, exception)
      @command = command
      @object = FutureNotReady
      @coerce = coerce
      @exception = exception
    end

    def inspect
      "<Redis::Future #{@command.inspect}>"
    end

    def _set(object)
      @object = @coerce && !object.is_a?(::StandardError) ? @coerce.call(object) : object
      value
    end

    def _set_unless_error(object)
      # A future that only ever saw QUEUED is still pending (its @object is the
      # FutureNotReady sentinel, itself a StandardError); it must accept the
      # transaction-level error rather than keep waiting for a value.
      _set(object) if @object.equal?(FutureNotReady) || !@object.is_a?(::StandardError)
    end

    def value
      ::Kernel.raise(@object) if @exception && @object.is_a?(::StandardError)
      @object
    end

    def is_a?(other)
      self.class.ancestors.include?(other)
    end

    def class
      Future
    end
  end

  class MultiFuture < Future
    def initialize(futures)
      @futures = futures
      @command = [:exec]
      @object = FutureNotReady
    end

    def _set(replies)
      @object = if replies && !replies.is_a?(::StandardError)
        @futures.map.with_index do |future, index|
          future._set(replies[index])
          future.value
        end
      elsif replies.is_a?(::StandardError)
        @futures.each { |future| future._set_unless_error(replies) }
        replies
      else
        replies
      end
    end
  end
end
