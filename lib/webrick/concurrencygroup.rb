# frozen_string_literal: true
#
# concurrencygroup.rb -- ConcurrencyGroup class

require_relative 'log'

module WEBrick

  ##
  # A ConcurrencyGroup caps how many requests may be admitted at the same
  # time for the servlets that belong to it.  The capacity is chosen by the
  # server (see the <code>:ConcurrencyGroups</code> option of
  # WEBrick::HTTPServer), never by the client.
  #
  # A request tries to #enter the group before its servlet is invoked.  When
  # the group is full, #enter returns +false+ and the server replies with
  # 503 Service Unavailable instead of queuing the request.  An admitted
  # request always releases its slot through #leave, whether the servlet
  # finishes normally, raises, or the connection goes away.
  #
  # Servlets mounted without a group, such as a lightweight health check, are
  # not affected by any group capacity.

  class ConcurrencyGroup

    ##
    # The maximum number of requests the group admits concurrently.

    attr_reader :capacity

    ##
    # The name the group is registered under on the server.

    attr_reader :name

    ##
    # Creates a group that admits at most +capacity+ requests at once.
    # +name+ is only used for identification and logging.

    def initialize(capacity, name = nil)
      capacity = Integer(capacity)
      raise ArgumentError, "capacity must be positive" unless capacity > 0
      @name = name
      @capacity = capacity
      @active = 0
      @mutex = Mutex.new
    end

    ##
    # Attempts to occupy a slot without blocking.  Returns +true+ when a slot
    # was acquired, or +false+ when the group is already at capacity.

    def enter
      @mutex.synchronize do
        return false if @active >= @capacity
        @active += 1
        true
      end
    end

    ##
    # Releases a slot previously acquired with #enter.

    def leave
      @mutex.synchronize do
        raise ServerError, "no slot to release on group #{@name.inspect}" if @active <= 0
        @active -= 1
      end
    end

    ##
    # The number of slots currently held by in-flight requests.

    def active
      @mutex.synchronize { @active }
    end

    ##
    # The number of slots still available for new requests.

    def available
      @mutex.synchronize { @capacity - @active }
    end
  end
end
