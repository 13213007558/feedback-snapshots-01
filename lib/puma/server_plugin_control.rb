module Puma
  # ServerPluginControl provides a control interface for server plugins to
  # interact with and manage server settings dynamically.
  #
  # This class acts as a facade between plugins and the Puma server,
  # allowing plugins to safely modify server configuration and thread pool
  # settings without direct access to the server's internal state.
  #
  class ServerPluginControl
    def initialize(server)
      @server = server
    end

    # Returns the maximum number of threads in the thread pool.
    def max_threads
      @server.max_threads
    end

    # Returns the minimum number of threads in the thread pool.
    def min_threads
      @server.min_threads
    end

    # Updates the minimum and maximum number of threads in the thread pool.
    # Omitted arguments default to the corresponding current thread limits.
    #
    # @see Puma::Server#update_thread_pool_min_max
    #
    def update_thread_pool_min_max(min: min_threads, max: max_threads)
      @server.update_thread_pool_min_max(min: min, max: max)
    end

    # Confirm a temporary runtime admission capacity for requests starting after
    # the confirmation. The configured max_threads remains the hard ceiling.
    #
    # @see Puma::Server#confirm_admission
    def confirm_admission(capacity, fast_reserve: nil, reason: nil, source: 'plugin')
      @server.confirm_admission(
        capacity: capacity,
        fast_reserve: fast_reserve,
        reason: reason,
        source: source
      )
    end

    # Withdraw the latest confirmed admission policy.
    #
    # @see Puma::Server#revert_admission!
    def revert_admission!
      @server.revert_admission!
    end

    # Combined admission/thread-pool/socket-wait/acceptance evidence record.
    def admission_record
      @server.admission_record
    end
  end
end
