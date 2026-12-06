# frozen_string_literal: true

module Net
  class IMAP < Protocol

    # {CommandObserver} is an optional, scope-limited subscription to the
    # responses that arrive while a single {Net::IMAP} command is in flight on a
    # shared connection.
    #
    # A command's tagged completion always belongs to the request that sent
    # its tag: the waiting command call receives the {TaggedResponse} through
    # the normal tag registry.  An observer only taps the *untagged* responses
    # that match its scope, so it can never consume or redirect the command's
    # completion, and it never replaces the connection-wide response listeners
    # installed with {Net::IMAP#add_response_handler} or the unhandled
    # response store accessed through {Net::IMAP#responses}.
    #
    # For +STATUS+ requests, the observer is scoped to the requested mailbox:
    # only an untagged +STATUS+ response whose parsed
    # {StatusData#mailbox} is exactly that mailbox is delivered.  Interleaved
    # +STATUS+ responses for other mailboxes, and all other unsolicited
    # responses (such as +EXISTS+ or +EXPUNGE+), continue through the existing
    # listener channels and are not added to the observer's queue.
    #
    # == Usage
    #
    # Observers are created before the command is sent and passed to the
    # command as the +observer:+ keyword.  Because the command methods block
    # until their tagged completion, concurrent observations are driven from
    # separate threads (the connection mutex is released while waiting for a
    # tag):
    #
    #   observer = Net::IMAP::CommandObserver.for_status("Archive")
    #   result = Thread.new do
    #     imap.status("Archive", ["MESSAGES", "UIDNEXT"], observer: observer)
    #   end
    #
    #   # Progress for "Archive" only, as it arrives on the receiver thread:
    #   observer.each_event do |response|
    #     puts response.data.attr
    #   end
    #
    #   # Cancel the subscription at any time.  The underlying STATUS call is
    #   # unaffected and still returns its result when the late tag arrives.
    #   observer.cancel
    #
    #   p result.value # => {"MESSAGES"=>12, "UIDNEXT"=>4321}
    #
    # A canceled or completed observer never becomes active again: responses
    # that arrive after the terminal transition are dropped, so a late
    # +STATUS+ or tag for the canceled request cannot reopen the subscription
    # or be attributed to a later command that happens to use the same
    # response name.
    #
    # Observers can also be used with any command via
    # {Net::IMAP#observe_command}, or created with a custom +matcher+ proc.
    class CommandObserver

      # Returned by {#pop_event} and yielded by {#each_event} after the
      # observation has reached a terminal state and all buffered events have
      # been consumed.
      END_OF_OBSERVATION = Object.new.freeze

      # The command name the observer is bound to, e.g. `"STATUS"`.
      #
      # It is +nil+ until {#bind!} is called while the command is being sent.
      attr_reader :command

      # The tag of the command this observer is bound to.
      #
      # The tag is the stable ownership identity for the request: observers are
      # registered under it for the command's lifetime and are never rebound to
      # a later command.  +nil+ until {#bind!}.
      attr_reader :tag

      # The exact mailbox name scope, or +nil+ for a matcher-less observer that
      # accepts every untagged response.
      attr_reader :mailbox

      # The thread-safe queue of matched {UntaggedResponse} objects.
      #
      # Business responses are enqueued as the receiver thread processes them.
      # The queue is closed when the observation ends (canceled, completed, or
      # failed); already queued events remain available until drained.
      attr_reader :queue

      # The tagged completion response for the bound command, once it arrives.
      #
      # The tagged response is owned by the command call itself (see
      # {Net::IMAP#get_tagged_response}); this is only a reference for
      # observers that want to reconcile completion.  It is not enqueued as an
      # event.
      attr_reader :completion

      # The exception that terminated the observation because the connection or
      # receiver failed, or +nil+.
      attr_reader :error

      # Creates a new observer.
      #
      # [command]
      #   Optional command name (e.g. `"STATUS"`), used for documentation and
      #   recorded at bind time.
      # [tag]
      #   Optional preassigned tag.  Normally the tag is assigned by the
      #   client and supplied to {#bind!} when the command is sent.
      # [mailbox]
      #   When given, only untagged +STATUS+ responses whose
      #   {StatusData#mailbox} equals this exact string match the scope.
      # [matcher]
      #   Optional callable invoked with each {UntaggedResponse}; when it
      #   returns truthy the response is delivered.  Takes precedence over
      #   +mailbox+.
      # [queue]
      #   Optional custom {Queue}; a new unbounded +Queue+ is used by default.
      def initialize(command: nil, tag: nil, mailbox: nil, matcher: nil,
                     queue: Queue.new)
        @command = command ? command.to_s.upcase : nil
        @tag = tag
        @mailbox = mailbox ? String(mailbox) : nil
        @matcher = matcher
        @queue = queue
        @mutex = Mutex.new
        @condition = ConditionVariable.new
        @state = :pending
        @completion = nil
        @error = nil
        @delivered_count = 0
      end

      # Creates a {CommandObserver} scoped to +mailbox+ for a +STATUS+ request.
      #
      # Only +STATUS+ responses for the exact +mailbox+ are observed.  Any
      # additional keyword arguments are forwarded to {#initialize}.
      def self.for_status(mailbox, **options)
        new(command: "STATUS", mailbox: mailbox, **options)
      end

      # Returns +true+ before the observer has been bound to a command tag.
      def pending?
        @mutex.synchronize { @state == :pending }
      end

      # Returns +true+ while the observer is subscribed and accepting events.
      def active?
        @mutex.synchronize { @state == :active }
      end

      # Returns +true+ after {#cancel}.  Cancellation is terminal and
      # idempotent.
      def canceled?
        @mutex.synchronize { @state == :canceled }
      end

      # Returns +true+ after the bound command's tagged completion was handled.
      def completed?
        @mutex.synchronize { @state == :completed }
      end

      # Returns +true+ after the connection/receiver failed.
      def failed?
        @mutex.synchronize { @state == :failed }
      end

      # Returns +true+ once the observer has reached any terminal state.
      def ended?
        @mutex.synchronize { @state != :pending && @state != :active }
      end

      # Number of matched responses actually enqueued while active.
      def delivered_count
        @mutex.synchronize { @delivered_count }
      end

      # :call-seq:
      #   observer.pop_event(timeout: nil) -> UntaggedResponse, END_OF_OBSERVATION, or nil
      #
      # Pops the next observed response from the queue.
      #
      # Returns an {UntaggedResponse} when one is available.  Returns
      # {END_OF_OBSERVATION} after the observation has reached a terminal
      # state and its queue has been drained.  With +timeout+ (seconds),
      # returns +nil+ if no event is available before the deadline while the
      # observation remains active.
      def pop_event(timeout: nil)
        unless timeout.nil? || (Numeric === timeout && timeout >= 0)
          raise ArgumentError, "timeout must be a non-negative number or nil"
        end

        if (event = try_pop)
          return event
        end
        return END_OF_OBSERVATION if ended?

        deadline = timeout && Time.now + timeout
        terminal_states = %i[canceled completed failed]
        @mutex.synchronize do
          loop do
            if (event = try_pop)
              return event
            end
            return END_OF_OBSERVATION if terminal_states.include?(@state)
            if timeout
              remaining = deadline - Time.now
              return nil if remaining <= 0
              @condition.wait(@mutex, remaining)
            else
              @condition.wait(@mutex)
            end
          end
        end
      end

      # :call-seq:
      #   observer.each_event { |response| ... } -> observer
      #   observer.each_event                   -> Enumerator
      #
      # Yields observed responses in arrival order until the observation ends
      # and its queue is drained, then returns +self+.  Does not time out: use
      # {#pop_event} with a timeout for bounded waiting.
      def each_event(&block)
        return enum_for(__method__) unless block_given?
        loop do
          event = pop_event
          break self if event == END_OF_OBSERVATION
          yield event
        end
      end

      # Drains and returns all currently queued observed responses without
      # blocking.  Responses delivered later are returned by subsequent calls.
      def drain
        events = []
        while (event = pop_event(timeout: 0)) && event != END_OF_OBSERVATION
          events << event
        end
        events
      end

      # Blocks until the observation reaches a terminal state (canceled,
      # completed, or failed) or +timeout+ seconds elapse.
      #
      # Returns +true+ if the observation ended, or +false+ on timeout.
      def wait_until_ended(timeout: nil)
        deadline = timeout && Time.now + timeout
        terminal_states = %i[canceled completed failed]
        @mutex.synchronize do
          until terminal_states.include?(@state)
            remaining = timeout && deadline - Time.now
            return false if timeout && remaining <= 0
            @condition.wait(@mutex, remaining)
          end
          true
        end
      end

      # Cancels the observation subscription.
      #
      # Cancellation is independent of the underlying IMAP command: the
      # command continues to wait for its tag and its call result is unaffected.
      # After cancellation, already queued events can still be drained, but
      # any response that arrives later is dropped.  The observer can never
      # become active again.
      def cancel
        terminalize!(:canceled)
      end

      # Whether +response+ matches this observer's scope.  Called by the
      # receiver thread while dispatching responses.
      #
      # A canceled or otherwise inactive observer never matches, which is the
      # first line of defense against late messages reopening a subscription.
      def matches?(response)
        active? && self.class.scope_match?(
          response, mailbox: @mailbox, matcher: @matcher
        )
      end

      # Delivers a matched +response+ to the queue.  Returns +true+ when
      # enqueued, or +false+ when the observer is no longer active and the
      # response was dropped.
      #
      # @api private
      def deliver(response)
        @mutex.synchronize do
          return false unless @state == :active
          @queue << response
          @delivered_count += 1
          @condition.signal
          true
        end
      end

      # Binds the observer to the command's generated tag exactly once.
      #
      # @api private
      def bind!(tag:, command:)
        @mutex.synchronize do
          raise ArgumentError, "command observer already bound to tag #{@tag.inspect}" if @tag
          @tag = tag
          @command ||= command.to_s.upcase
          @state = :active
          @condition.broadcast
        end
      end

      # Marks the observation completed by the command's tagged response.
      #
      # A cancellation that happened earlier remains terminal: the observer is
      # not reopened and the completion is only recorded.
      #
      # @api private
      def complete!(tagged_response)
        @completion = tagged_response
        terminalize!(:completed)
      end

      # Terminates the observation because the connection or receiver failed.
      #
      # @api private
      def fail!(error)
        @error = error
        terminalize!(:failed)
      end

      # Shared scope predicate used by both public observers and the internal
      # per-command result collector.
      #
      # With a +matcher+ callable, it is invoked with the response.  With a
      # +mailbox+, only exact-mailbox +STATUS+ data matches.  Without either,
      # every {UntaggedResponse} matches.
      def self.scope_match?(response, mailbox:, matcher:)
        if matcher
          return !!matcher.call(response)
        end
        return true if mailbox.nil?
        return false unless response.is_a?(UntaggedResponse)
        return false unless response.name == "STATUS"
        data = response.data
        return false unless data.is_a?(StatusData)
        data.mailbox == mailbox
      end

      private

      # Non-blocking queue pop; returns +nil+ when the queue is empty.
      def try_pop
        @queue.pop(true)
      rescue ThreadError
        nil
      end

      def terminalize!(new_state)
        @mutex.synchronize do
          return @state if %i[canceled completed failed].include?(@state)
          @state = new_state
          @condition.broadcast
          close_queue_locked
          @state
        end
      end

      # Closes the event queue so consumers using the raw {#queue} are also
      # released at termination.  Must be called with @mutex held.
      def close_queue_locked
        @queue.close unless @queue.closed?
      rescue StandardError
        # Termination is still reported through the state predicates and the
        # condition variable on runtimes whose Queue lacks #close.
      end
    end

    # Internal collector that keeps the calling command's result correctly
    # attributed even when STATUS responses for several mailboxes are
    # interleaved on one connection.
    #
    # Unlike {CommandObserver}, this collector has no public lifecycle and is
    # never canceled: it is owned by the blocking command call and lives for
    # exactly that command's tag.  It records every scope-matched response so
    # {Net::IMAP#status} can return the STATUS data for its own mailbox rather
    # than the last STATUS entry in the shared unhandled-response hash.
    #
    # @api private
    class CommandResponseCollector

      attr_reader :mailbox, :responses, :tag, :completion, :error

      def initialize(mailbox: nil, matcher: nil)
        @mailbox = mailbox ? String(mailbox) : nil
        @matcher = matcher
        @responses = []
        @tag = nil
        @completion = nil
        @error = nil
        @ended = false
      end

      def bind!(tag:, command:)
        @tag = tag
      end

      def matches?(response)
        CommandObserver.scope_match?(
          response, mailbox: @mailbox, matcher: @matcher
        )
      end

      def deliver(response)
        @responses << response
      end

      def complete!(tagged_response)
        @completion = tagged_response
        @ended = true
      end

      def fail!(error)
        @error = error
        @ended = true
      end

      def ended? = @ended

      # The last collected {StatusData} for the requested mailbox, or +nil+.
      def status_data
        @responses.reverse_each.lazy
          .map { |response| response.data }
          .find { |data| data.is_a?(StatusData) && data.mailbox == @mailbox }
      end
    end

  end
end
