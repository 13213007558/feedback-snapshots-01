# frozen_string_literal: true

module Excon
  class Connection
    include Utils

    attr_reader :data

    def connection
      Excon.display_warning('Excon::Connection#connection is deprecated use Excon::Connection#data instead.')
      @data
    end
    def connection=(new_params)
      Excon.display_warning('Excon::Connection#connection= is deprecated. Use of this method may cause unexpected results.')
      @data = new_params
    end

    def params
      Excon.display_warning('Excon::Connection#params is deprecated use Excon::Connection#data instead.')
      @data
    end
    def params=(new_params)
      Excon.display_warning('Excon::Connection#params= is deprecated. Use of this method may cause unexpected results.')
      @data = new_params
    end

    def proxy
      Excon.display_warning('Excon::Connection#proxy is deprecated use Excon::Connection#data[:proxy] instead.')
      @data[:proxy]
    end
    def proxy=(new_proxy)
      Excon.display_warning('Excon::Connection#proxy= is deprecated. Use of this method may cause unexpected results.')
      @data[:proxy] = new_proxy
    end

    def logger
      if @data[:instrumentor] && @data[:instrumentor].respond_to?(:logger)
        @data[:instrumentor].logger
      end
    end
    def logger=(logger)
      @data[:instrumentor] = Excon::LoggingInstrumentor
      @data[:logger] = logger
    end

    # Initializes a new Connection instance
    # @param [Hash<Symbol, >] params One or more optional params
    # @option params [String] :body Default text to be sent over a socket. Only used if :body absent in Connection#request params
    # @option params [Hash<Symbol, String>] :headers The default headers to supply in a request. Only used if params[:headers] is not supplied to Connection#request
    # @option params [String] :host The destination host's reachable DNS name or IP, in the form of a String. IPv6 addresses must be wrapped (e.g. [::1]).  See URI#host.
    # @option params [String] :hostname Same as host, but usable for socket connections. IPv6 addresses must not be wrapped (e.g. ::1).  See URI#hostname.
    # @option params [String] :path Default path; appears after 'scheme://host:port/'. Only used if params[:path] is not supplied to Connection#request
    # @option params [Fixnum] :port The port on which to connect, to the destination host
    # @option params [Hash]   :query Default query; appended to the 'scheme://host:port/path/' in the form of '?key=value'. Will only be used if params[:query] is not supplied to Connection#request
    # @option params [String] :scheme The protocol; 'https' causes OpenSSL to be used
    # @option params [String] :socket The path to the unix socket (required for 'unix://' connections)
    # @option params [String] :ciphers Only use the specified SSL/TLS cipher suites; use OpenSSL cipher spec format e.g. 'HIGH:!aNULL:!3DES' or 'AES256-SHA:DES-CBC3-SHA'
    # @option params [String] :proxy Proxy server; e.g. 'http://myproxy.com:8888'
    # @option params [Fixnum] :retry_limit Set how many times we'll retry a failed request.  (Default 4)  Only applies to :idempotent requests.
    # @option params [Fixnum] :retry_interval Set how long to wait between retries. (Default 0)  Only applies to :idempotent requests.
    # @option params [Class] :instrumentor Responds to #instrument as in ActiveSupport::Notifications
    # @option params [String] :instrumentor_name Name prefix for #instrument events.  Defaults to 'excon'
    # @option params [Resolv, nil] :resolv_resolver A ready to use +Resolv+ resolver instance.
    # @option params [Class] :resolver_factory Const of the resolver factory.  Defaults to 'Excon::ResolverFactory'
    # @option params [true, false] :tls_policy_reuse Scope TLS socket reuse to the effective verification policy (default true); false keeps address-only reuse
    # @option params [Object, nil] :tls_policy A caller-supplied generation for trust state Excon cannot inspect (e.g. an opaque cert store); changing it rotates the policy
    def initialize(params = {})
      @pid = Process.pid
      @sockets_mutex = Mutex.new
      # sockets -> { :policy, :active, :retired, :closed }, see #track_socket
      @socket_entries = {}.compare_by_identity
      # address key -> the policy generation its current sockets were built
      # under. A rotation retires only that generation for that address.
      @socket_policies = {}
      # request datum object_id -> socket acquired for it, released once the
      # response has been read. Keyed by id because WeakKeyMap compares Hash
      # keys by value, and each request's datum is an equally-shaped Hash.
      @_excon_acquired_sockets = {}
      @data = Excon.defaults.dup
      # merge does not deep-dup, so make sure headers is not the original
      @data[:headers] = @data[:headers].dup

      # the same goes for :middlewares
      @data[:middlewares] = @data[:middlewares].dup

      @data.merge!(params)
      validate_params(:connection, @data, @data[:middlewares])
      validate_tls_policy(@data)

      if @data.key?(:host) && !@data.key?(:hostname)
        Excon.display_warning('hostname is missing! For IPv6 support, provide both host and hostname: Excon::Connection#new(:host => uri.host, :hostname => uri.hostname, ...).')
        @data[:hostname] = @data[:host]
      end

      setup_proxy

      if ENV.has_key?('EXCON_STANDARD_INSTRUMENTOR')
        @data[:instrumentor] = Excon::StandardInstrumentor
      end

      if @data[:debug] || ENV.has_key?('EXCON_DEBUG')
        @data[:debug_request] = @data[:debug_response] = true
        @data[:instrumentor] = Excon::StandardInstrumentor
      end

      if @data[:scheme] == UNIX
        # 'uri' >= v0.12.0 returns an empty string instead of nil for no host.
        # So treat the parameter as present if and only if it is both non-nill and non-empty.
        if @data[:host] && !@data[:host].empty?
          raise ArgumentError, "The `:host` parameter should not be set for `unix://` connections.\n" +
                               "When supplying a `unix://` URI, it should start with `unix:/` or `unix:///`."
        elsif !@data[:socket]
          raise ArgumentError, 'You must provide a `:socket` for `unix://` connections'
        else
          @socket_key = "#{@data[:scheme]}://#{@data[:socket]}"
        end
      else
        if @data.key?(:host) && @data[:host].nil?
          raise Excon::Error::InvalidHost, "host is required for non-Unix connections; " \
                                                "the URL may be malformed (e.g. missing \"//\" after the scheme)"
        end
        @socket_key = "#{@data[:scheme]}://#{@data[:host]}#{port_string(@data)}"
      end
      reset
    end

    def error_call(datum)
      if datum[:error]
        raise(datum[:error])
      end
    end

    def request_call(datum)
      begin
        if datum.has_key?(:response)
          # we already have data from a middleware, so bail
          return datum
        else
          if include_unsafe_chars?(datum[:host].to_s)
            raise Excon::Errors::InvalidHost, "host #{datum[:host].inspect} contains unsafe \"\\0\", \"\\n\" or \"\\r\""
          end
          if include_unsafe_chars?(datum[:method].to_s)
            raise Excon::Errors::InvalidMethod, "method #{datum[:method].inspect} contains unsafe \"\\0\", \"\\n\" or \"\\r\""
          end
          if include_unsafe_chars?(datum[:path])
            raise Excon::Errors::InvalidPath, "path #{datum[:path].inspect} contains unsafe \"\\0\", \"\\n\" or \"\\r\""
          end
          query = query_string(datum)
          if include_unsafe_chars?(query)
            raise Excon::Errors::InvalidQuery, "query contains unsafe \"\\0\", \"\\n\" or \"\\r\""
          end

          datum_socket = acquire_socket(datum)
          datum_socket ||= socket(datum)
          datum_socket.data = datum
          # start with "METHOD /path"
          request = datum[:method].to_s.upcase + ' '
          if datum[:proxy] && datum[:scheme] != HTTPS
            request << datum[:scheme] << '://' << datum[:host] << port_string(datum)
          end

          request << datum[:path]

          # add query to path, if there is one
          request << query

          # finish first line with "HTTP/1.1\r\n"
          request << HTTP_1_1

          if datum.has_key?(:request_block)
            datum[:headers]['Transfer-Encoding'] = 'chunked'
          else
            body = datum[:body].is_a?(String) ? StringIO.new(datum[:body]) : datum[:body]

            # The HTTP spec isn't clear on it, but specifically, GET requests don't usually send bodies;
            # if they don't, sending Content-Length:0 can cause issues.
            unless datum[:method].to_s.casecmp?('GET') && body.nil?
              unless datum[:headers].has_key?('Content-Length')
                datum[:headers]['Content-Length'] = detect_content_length(body)
              end
            end
          end

          # add headers to request
          request << Utils.headers_hash_to_s(datum[:headers])

          # add additional "\r\n" to indicate end of headers
          request << CR_NL

          if datum.has_key?(:request_block)
            socket(datum).write(request) # write out request + headers
            while true # write out body with chunked encoding
              chunk = datum[:request_block].call
              chunk = binary_encode(chunk)
              if chunk.length > 0
                socket(datum).write(chunk.length.to_s(16) << CR_NL << chunk << CR_NL)
              else
                socket(datum).write("0#{CR_NL}#{CR_NL}")
                break
              end
            end
          elsif body.nil?
            socket(datum).write(request) # write out request + headers
          else # write out body
            if body.respond_to?(:binmode) && !body.is_a?(StringIO)
              body.binmode
            end
            if body.respond_to?(:rewind)
              body.rewind  rescue nil
            end

            # if request + headers is less than chunk size, fill with body
            request = binary_encode(request)
            chunk = body.read([datum[:chunk_size] - request.length, 0].max)
            if chunk
              chunk = binary_encode(chunk)
              socket(datum).write(request << chunk)
            else
              socket(datum).write(request) # write out request + headers
            end

            while (chunk = body.read(datum[:chunk_size]))
              socket(datum).write(chunk)
            end
          end
        end
      rescue => error
        case error
        when Excon::Errors::InvalidParameter, Excon::Errors::StubNotFound, Excon::Errors::Timeout
          raise(error)
        when Errno::EPIPE
          # Read whatever remains in the pipe to aid in debugging
          response = socket.read rescue ""
          error = Excon::Error.new(response + error.message)
          raise_socket_error(error)
        else
          raise_socket_error(error)
        end
      end

      datum
    end

    def response_call(datum)
      # ensure response_block is yielded to and body is empty from middlewares
      if datum.has_key?(:response_block) && !(datum[:response][:body].nil? || datum[:response][:body].empty?)
        response_body = datum[:response][:body].dup
        datum[:response][:body] = ''
        content_length = remaining = response_body.bytesize
        while remaining > 0
          datum[:response_block].call(response_body.slice!(0, [datum[:chunk_size], remaining].min), [remaining - datum[:chunk_size], 0].max, content_length)
          remaining -= datum[:chunk_size]
        end
      end
      datum
    end

    # Sends the supplied request to the destination host.
    # @yield [chunk] @see Response#self.parse
    # @param [Hash<Symbol, >] params One or more optional params, override defaults set in Connection.new
    # @option params [String] :body text to be sent over a socket
    # @option params [Hash<Symbol, String>] :headers The default headers to supply in a request
    # @option params [String] :path appears after 'scheme://host:port/'
    # @option params [Hash]   :query appended to the 'scheme://host:port/path/' in the form of '?key=value'
    def request(params={}, &block)
      # Set once the socket is left fit for the next request. Leaving early
      # without passing through the rescue below (Timeout.timeout,
      # Thread#raise, Thread#kill, Interrupt, throw) can leave a request
      # half-written or a response unread on it, so ensure then resets it.
      socket_reusable = false
      # A pipelined request hands its socket to #requests, which releases it
      # once the response has been read.
      defer_socket_release = false

      # @data has defaults, merge in new params to override
      datum = @data.merge(params)

      # Sample the policy once per request, so a rotation mid-request cannot
      # split one request between two handshake generations. The value is
      # internal: it is never cached on the connection and is kept out of
      # instrumentor and pretty-print output.
      datum.delete(:tls_policy_identity)
      datum[:tls_policy_identity] = Excon::TLSPolicy.identity(datum) if Excon::TLSPolicy.reuse?(datum)

      # Set the deadline for the current request in order to determine when we have run out of time.
      # Only set when a request timeout has been defined.
      if datum[:timeout]
        datum[:deadline] = Process.clock_gettime(Process::CLOCK_MONOTONIC) + datum[:timeout]
      end

      # header names are case-insensitive, so request headers replace defaults regardless of casing
      request_headers = datum[:headers] || {}
      datum[:headers] = @data[:headers].reject do |key, _|
        request_headers.keys.any? { |k| k.to_s.casecmp?(key.to_s) }
      end.merge(request_headers)

      validate_params(:request, params, datum[:middlewares])
      validate_tls_policy(datum)
      # If the user passed in new middleware, we want to validate that the original connection parameters
      # are still valid with the provided middleware.
      if params[:middlewares]
        validate_params(:connection, @data, datum[:middlewares])
      end

      if datum[:user] || datum[:password]
        user, pass = Utils.unescape_uri(datum[:user].to_s), Utils.unescape_uri(datum[:password].to_s)
        datum[:headers]['Authorization'] ||= 'Basic ' + ["#{user}:#{pass}"].pack('m').delete(Excon::CR_NL)
      end

      host_key = datum[:headers].keys.detect {|k| k.casecmp?('Host') } || 'Host'
      if datum[:scheme] == UNIX
        datum[:headers][host_key] ||= ''
      else
        if datum[:host].nil?
          raise Excon::Error::InvalidHost, "host is required for non-Unix connections; " \
                                                "the URL may be malformed (e.g. missing \"//\" after the scheme)"
        end
        datum[:headers][host_key] ||= datum[:host] + port_string(datum)
      end

      # RFC 7230, section 5.4, states that the Host header SHOULD be the first one # to be present.
      # Some web servers will reject the request if it comes too late, so let's hoist it to the top.
      if (host = datum[:headers].delete(host_key))
        datum[:headers] = { host_key => host }.merge(datum[:headers])
      end

      # default to GET if no method specified
      unless datum[:method]
        datum[:method] = :get
      end

      # if path is empty or doesn't start with '/', insert one
      unless datum[:path][0, 1] == '/'
        datum[:path] = datum[:path].dup.insert(0, '/')
      end

      if block_given?
        Excon.display_warning('Excon requests with a block are deprecated, pass :response_block instead.')
        datum[:response_block] = block
      end

      datum[:connection] = self

      datum[:stack] = datum[:middlewares].map do |middleware|
        lambda {|stack| middleware.new(stack)}
      end.reverse.inject(self) do |middlewares, middleware|
        middleware.call(middlewares)
      end
      datum = datum[:stack].request_call(datum)

      unless datum[:pipeline]
        datum = response(datum)

        if datum[:persistent]
          if (key = datum[:response][:headers].keys.detect {|k| k.casecmp?('Connection') })
            if datum[:response][:headers][key].casecmp?('close')
              reset
            end
          end
        else
          reset
        end

        socket_reusable = true
        defer_socket_release = true
        Excon::Response.new(datum[:response])
      else
        # the response is read later, by #requests
        socket_reusable = true
        datum
      end
    rescue => error
      if datum && Excon::TLSPolicy.reuse?(datum)
        # Retire only this request's pooled socket: it may be dirty, but
        # other policy generations, including a response still in progress,
        # are not this failure's to cut off. If the failure was the new
        # handshake itself there is no acquired socket; the generation it
        # replaced was retired as soon as the handshake succeeded, so the
        # next request still cannot reuse the old one.
        failed_socket = acquired_socket_for(datum)
        release_socket(failed_socket)
        retire_socket(failed_socket)
        socket_reusable = true
      else
        reset
        socket_reusable = true
      end

      # If we didn't get far enough to initialize datum and the middleware stack, just raise
      raise error if !datum

      datum[:error] = error
      if datum[:stack]
        datum[:stack].error_call(datum)
      else
        raise error
      end
    ensure
      if !socket_reusable
        reset
      elsif defer_socket_release
        release_socket(acquired_socket_for(datum))
      end
    end

    # Sends the supplied requests to the destination host using pipelining.
    # @param pipeline_params [Array<Hash>] An array of one or more optional params, override defaults set in Connection.new, see #request for details
    def requests(pipeline_params)
      # as in #request: reset unless every response was read
      socket_reusable = false
      # the pooled sockets the requests acquired, released once their
      # responses have been read below
      defer_socket_release = false
      pipeline_sockets = []

      pipeline_params.each {|params| params.merge!(:pipeline => true, :persistent => true) }
      pipeline_params.last[:persistent] = @data[:persistent]

      datums = pipeline_params.map do |params|
        request(params)
      end
      pipeline_sockets = datums.map { |datum| acquired_socket_for(datum) }
      responses = datums.map do |datum|
        Excon::Response.new(response(datum)[:response])
      end

      if @data[:persistent]
        if (key = responses.last[:headers].keys.detect {|k| k.casecmp?('Connection') })
          if responses.last[:headers][key].casecmp?('close')
            reset
          end
        end
      else
        reset
      end

      socket_reusable = true
      defer_socket_release = true
      responses
    ensure
      if !socket_reusable
        reset
      elsif defer_socket_release
        pipeline_sockets.each { |socket| release_socket(socket) }
      end
    end

    # Sends the supplied requests to the destination host using pipelining in
    # batches of @limit [Numeric] requests. This is your soft file descriptor
    # limit by default, typically 256.
    # @param pipeline_params [Array<Hash>] An array of one or more optional params, override defaults set in Connection.new, see #request for details
    def batch_requests(pipeline_params, limit = nil)
      limit ||= Process.respond_to?(:getrlimit) ? Process.getrlimit(:NOFILE).first : 256
      responses = []

      pipeline_params.each_slice(limit) do |params|
        responses.concat(requests(params))
      end

      responses
    end

    def reset
      lock_sockets do
        store = socket_store
        store.each do |key, socket|
          next unless socket

          close_socket_entry(socket, entry_for(socket))
          store.delete(key) if store[key].equal?(socket)
        end
        @socket_policies.clear
        # also drop a socket left from before #socket tracked entries
        if (untracked = store.delete(@socket_key))
          untracked.close rescue nil
        end
      end
    end

    # Generate HTTP request verb methods
    Excon::HTTP_VERBS.each do |method|
      class_eval <<-DEF, __FILE__, __LINE__ + 1
        def #{method}(params={}, &block)
          request(params.merge!(:method => :#{method}), &block)
        end
      DEF
    end

    def retry_limit=(new_retry_limit)
      Excon.display_warning('Excon::Connection#retry_limit= is deprecated, pass :retry_limit to the initializer.')
      @data[:retry_limit] = new_retry_limit
    end

    def retry_limit
      Excon.display_warning('Excon::Connection#retry_limit is deprecated, use Excon::Connection#data[:retry_limit].')
      @data[:retry_limit] ||= DEFAULT_RETRY_LIMIT
    end

    def inspect
      vars = instance_variables.inject({}) do |accum, var|
        accum.merge!(var.to_sym => instance_variable_get(var))
      end
      vars[:'@data'] = Utils.redact(vars[:'@data'])
      inspection = '#<Excon::Connection:'
      inspection += (object_id << 1).to_s(16)
      vars.each do |key, value|
        inspection += " #{key}=#{value.inspect}"
      end
      inspection += '>'
      inspection
    end

    def valid_request_keys(middlewares)
      valid_middleware_keys(middlewares) + Excon::VALID_REQUEST_KEYS
    end

    private

    def detect_content_length(body)
      if body.respond_to?(:size)
        # IO object: File, Tempfile, StringIO, etc.
        body.size
      elsif body.respond_to?(:stat)
        # for 1.8.7 where file does not have size
        body.stat.size
      else
        0
      end
    end

    def valid_middleware_keys(middlewares)
      middlewares.flat_map do |middleware|
        if middleware.respond_to?(:valid_parameter_keys)
          middleware.valid_parameter_keys
        else
          Excon.display_warning(
            "Excon middleware #{middleware} does not define #valid_parameter_keys"
          )
          []
        end
      end
    end

    def validate_params(validation, params, middlewares)
      valid_keys = case validation
      when :connection
        valid_middleware_keys(middlewares) + Excon::VALID_CONNECTION_KEYS
      when :request
        valid_request_keys(middlewares)
      else
        raise ArgumentError.new("Invalid validation type '#{validation}'")
      end

      if validation == :connection && params[:omit_default_port] != true
        Excon.display_warning(
          'The `omit_default_port` connection option is deprecated, please use `include_default_port` instead.'
        )
      end

      invalid_keys = params.keys - valid_keys
      unless invalid_keys.empty?
        Excon.display_warning("Invalid Excon #{validation} keys: #{invalid_keys.map(&:inspect).join(', ')}")

        if validation == :request
          deprecated_keys = invalid_keys & Excon::DEPRECATED_VALID_REQUEST_KEYS.keys
          mw_msg = deprecated_keys.map do |k|
            "#{k}: #{Excon::DEPRECATED_VALID_REQUEST_KEYS[k]}"
          end.join(', ')
          Excon.display_warning(
            "The following request keys are only valid with the associated middleware: #{mw_msg}"
          )
        end
      end
    end

    def validate_tls_policy(datum)
      return unless datum.key?(:tls_policy)
      return if Excon::TLSPolicy.supported?(datum)

      raise Excon::Error::InvalidParameter,
            'The `:tls_policy` parameter should only be used with TLS requests.'
    end

    def response(datum={})
      datum[:stack].response_call(datum)
    rescue => error
      case error
      when Excon::Errors::HTTPStatusError, Excon::Errors::Timeout, Excon::Errors::TooManyRedirects
        raise(error)
      else
        raise_socket_error(error)
      end
    end

    def socket(datum = @data)
      key = socket_key_for(datum)
      policy = policy_identity(datum)
      store = nil
      existing = nil
      lock_sockets do
        store = socket_store
        existing = store[key]
      end
      return existing if existing

      # Build outside the lock: a TLS handshake can be slow, and holding the
      # connection's socket mutex through it would block other threads.
      candidate = build_socket(datum)
      lock_sockets do
        if (winner = store[key])
          candidate.close rescue nil
          winner
        else
          # Only once a socket is in hand does the previous generation stop
          # being reusable, so a failed handshake does not disturb it.
          retire_previous_policy_locked(policy)
          remember_policy_locked(policy)
          register_socket(candidate, datum, key, store)
        end
      end
    end

    # The cache key a socket for this datum belongs under. A TLS socket also
    # carries the identity of its effective verification policy, so a request
    # never reuses a handshake made under a different one. Other schemes, and
    # requests that set :tls_policy_reuse to false, keep the address alone.
    def socket_key_for(datum)
      policy = policy_identity(datum)
      policy ? "#{@socket_key}|#{policy}" : @socket_key
    end

    # The TLS verification policy this datum would handshake under, or nil
    # when it does not use TLS or has set :tls_policy_reuse to false. An
    # explicit :tls_policy value is a caller-supplied generation for state
    # Excon cannot inspect, such as an opaque cert store.
    def policy_identity(datum)
      return nil unless Excon::TLSPolicy.reuse?(datum)

      datum[:tls_policy_identity] || Excon::TLSPolicy.identity(datum)
    end

    def build_socket(datum)
      unix_proxy = datum[:proxy] ? datum[:proxy][:scheme] == UNIX : false
      if datum[:scheme] == UNIX || unix_proxy
        Excon::UnixSocket.new(datum)
      elsif datum[:socks5_proxy]
        # SOCKS5 proxy - use appropriate socket based on target scheme
        if datum[:ssl_uri_schemes].include?(datum[:scheme])
          Excon::SOCKS5SSLSocket.new(datum)
        else
          Excon::SOCKS5Socket.new(datum)
        end
      elsif datum[:ssl_uri_schemes].include?(datum[:scheme])
        Excon::SSLSocket.new(datum)
      else
        Excon::Socket.new(datum)
      end
    end

    # Registers a socket under +key+ in +store+, recording the policy it was
    # built under. Caller holds @sockets_mutex.
    def register_socket(new_socket, datum, key, store)
      store[key] = new_socket
      track_socket(new_socket, datum).merge!(:key => key, :store => store)
      new_socket
    end

    # Registers a socket against the policy it handshaked under, and the
    # cache slot it lives in, so a newer policy can find it to retire it,
    # and #reset can close it once.
    def track_socket(new_socket, datum)
      entry = {
        :policy => policy_identity(datum),
        :address => @socket_key,
        :active => 0,
        :retired => false,
        :closed => false,
        :key => nil,
        :store => nil
      }
      @socket_entries[new_socket] = entry
      entry
    end

    # Accounts for one request starting on +datum+'s pooled TLS socket,
    # opening it if needed, and returns it (nil for other schemes, which keep
    # the plain cache). A retired socket is one a newer policy has replaced;
    # it is never handed to a new request, even if a race left it in a cache.
    def acquire_socket(datum)
      policy = policy_identity(datum)
      return nil if policy.nil?

      key = socket_key_for(datum)
      store = nil
      socket = nil
      lock_sockets do
        store = socket_store
        socket = store[key]
        if socket && entry_for(socket)[:retired]
          store.delete(key)
          socket = nil
        end
        entry_for(socket)[:active] += 1 if socket
      end

      unless socket
        candidate = build_socket(datum)
        lock_sockets do
          if (winner = store[key])
            candidate.close rescue nil
            socket = winner
          else
            # Retire the superseded generation once the new handshake is in
            # hand: its socket closes as soon as any response still in
            # progress on it has been read.
            retire_previous_policy_locked(policy)
            remember_policy_locked(policy)
            socket = register_socket(candidate, datum, key, store)
          end
          entry_for(socket)[:active] += 1
        end
      end

      @_excon_acquired_sockets[datum.object_id] = socket
      socket
    end

    # Removes and returns the pooled socket acquired for +datum+.
    def acquired_socket_for(datum)
      return nil unless datum

      @_excon_acquired_sockets.delete(datum.object_id)
    end

    # Called once a request that acquired a socket has read its response, or
    # failed. A retired socket closes here, after its last response, so an
    # update to the policy never cuts off a response already in progress.
    def release_socket(socket)
      return if socket.nil?

      lock_sockets do
        entry = entry_for(socket)
        entry[:active] -= 1 if entry[:active] > 0
        close_socket_entry(socket, entry) if entry[:retired] && entry[:active] == 0
      end
    end

    # Marks a socket as no longer reusable, closing it now unless a response
    # is still being read on it (it then closes on the last release).
    def retire_socket(socket)
      return if socket.nil?

      lock_sockets do
        entry = entry_for(socket)
        entry[:retired] = true
        close_socket_entry(socket, entry) if entry[:active] == 0
      end
    end

    def entry_for(socket)
      @socket_entries[socket] ||= {
        :policy => nil, :address => @socket_key, :active => 0, :retired => false,
        :closed => false, :key => nil, :store => nil
      }
    end

    # Closes a socket once, whether a policy change retired it or #reset
    # dropped it, and removes it from the cache slot it was registered in.
    def close_socket_entry(socket, entry)
      return if entry[:closed]

      entry[:closed] = true
      store = entry[:store]
      if store && entry[:key] && store[entry[:key]].equal?(socket)
        store.delete(entry[:key])
      end
      @socket_entries.delete(socket)
      socket.close rescue nil
    end

    # Retires the sockets of the policy generation this address last used,
    # when a request is about to handshake under a different one. A socket
    # with a response in progress is marked retired and closes when it is
    # released, so an update never cuts off a response already in flight.
    # Sockets from other threads are registered too, so this reaches a
    # response being read there.
    #
    # Retirement is scoped to this address and its current generation: a
    # socket of another address, or from an older generation that a further
    # rotation already passed, is left to its own release. Caller holds
    # @sockets_mutex.
    def retire_previous_policy_locked(policy)
      previous = @socket_policies[@socket_key]
      return if previous.nil? || previous == policy

      @socket_entries.keys.each do |socket|
        entry = entry_for(socket)
        next if entry[:address] != @socket_key || entry[:policy] != previous || entry[:closed]

        entry[:retired] = true
        close_socket_entry(socket, entry) if entry[:active] == 0
      end
    end

    # Caller holds @sockets_mutex.
    def remember_policy_locked(policy)
      @socket_policies[@socket_key] = policy unless policy.nil?
    end

    # Threads sharing this connection all read and write the socket cache.
    # On a Ruby without a GVL (JRuby) concurrent updates can lose another
    # thread's entry, so that thread opens a new socket mid-request.
    def sockets
      lock_sockets { socket_store }
    end

    def lock_sockets(&block)
      @sockets_mutex.synchronize(&block)
    end

    # The per-thread socket cache. Callers hold @sockets_mutex, so this must
    # not take it again (Mutex is not reentrant).
    def socket_store
      if @pid != Process.pid
        @_excon_sockets&.clear # GC will take care of closing sockets
        @socket_entries = {}.compare_by_identity
        @socket_policies = {}
        @_excon_acquired_sockets = {}
        @pid = Process.pid
      end

      if @data[:thread_safe_sockets]
        @_excon_sockets ||= ObjectSpace::WeakKeyMap.new

        # In a multi-threaded world, if the same connection is used by multiple
        # threads at the same time to connect to the same destination, they may
        # stomp on each other's sockets.  This ensures every thread gets their
        # own socket cache, within the context of a single connection.
        @_excon_sockets[Thread.current] ||= {}
      else
        @_excon_sockets ||= {}.compare_by_identity
      end
    end

    def raise_socket_error(error)
      # already a Socket error (e.g. from a proxy handshake): wrapping it
      # again would add nothing but its class name to the message
      if error.is_a?(Excon::Error::Socket)
        raise(error)
      elsif error.message.include?('certificate verify failed')
        raise(Excon::Errors::CertificateError.new(error))
      else
        raise(Excon::Errors::SocketError.new(error))
      end
    end

    def proxy_match_host_port(host, port)
        host_match = if host.is_a? IPAddr
                       begin
                         host.include? @data[:host]
                       rescue IPAddr::Error
                         false
                       end
                     elsif host == '*'
                       true
                     else
                       /(^|\.)#{Regexp.escape(host)}$/.match(@data[:host])
                     end
        host_match && (port.nil? || port.to_i == @data[:port])
    end

    def proxy_from_env
      if (no_proxy_env = ENV['no_proxy'] || ENV['NO_PROXY'])
        no_proxy_list = no_proxy_env.scan(/\s*(?:\[([\dA-Fa-f:\/]+)\]|\*?\.?([^\s,:]+))(?::(\d+))?\s*/i).map { |e|
          if e[0]
            begin
              [IPAddr.new(e[0]), e[2]]
            rescue IPAddr::Error
              nil
            end
          else
            begin
              [IPAddr.new(e[1]), e[2]]
            rescue IPAddr::Error
              [e[1], e[2]]
            end
          end
        }.reject { |e| e.nil? || e[0].nil? }
      end

      unless no_proxy_env && no_proxy_list.index { |h| proxy_match_host_port(h[0], h[1]) }
        if @data[:scheme] == HTTPS && (ENV.has_key?('https_proxy') || ENV.has_key?('HTTPS_PROXY'))
          @data[:proxy] = ENV['https_proxy'] || ENV['HTTPS_PROXY']
        elsif (ENV.has_key?('http_proxy') || ENV.has_key?('HTTP_PROXY'))
          @data[:proxy] = ENV['http_proxy'] || ENV['HTTP_PROXY']
        end
      end
    end

    def setup_proxy
      if @data[:disable_proxy]
        if @data[:proxy]
          raise ArgumentError, "`:disable_proxy` parameter and `:proxy` parameter cannot both be set at the same time."
        end
        return
      end

      return if @data[:scheme] == UNIX

      proxy_from_env

      case @data[:proxy]
      when nil
        @data.delete(:proxy)
      when ''
        @data.delete(:proxy)
      when Hash
        # no processing needed
      when String, URI
        uri = if @data[:proxy].is_a?(String)
          uri_parser = @data[:uri_parser] || Excon.defaults[:uri_parser]
          uri_parser.parse(@data[:proxy])
        else
          @data[:proxy]
        end
        @data[:proxy] = {
          :host       => uri.host,
          :hostname   => uri.hostname,
          # path is only sensible for a Unix socket proxy
          :path       => uri.scheme == UNIX ? uri.path : nil,
          :port       => uri.port,
          :scheme     => uri.scheme,
        }
        if uri.password
          @data[:proxy][:password] = uri.password
        end
        if uri.user
          @data[:proxy][:user] = uri.user
        end
        if @data[:ssl_proxy_headers] && !@data[:ssl_uri_schemes].include?(@data[:scheme])
          raise ArgumentError, "The `:ssl_proxy_headers` parameter should only be used with HTTPS requests."
        end
        if @data[:proxy][:scheme] == UNIX
          # URI.parse might return empty string for security reasons.
          @data[:proxy][:host] = nil if @data[:proxy][:host] == ""
          if @data[:proxy][:host]
            raise ArgumentError, "The `:host` parameter should not be set for `unix://` proxies.\n" +
                                 "When supplying a `unix://` URI, it should start with `unix:/` or `unix:///`."
          end
          if @data[:ssl_uri_schemes].include?(@data[:scheme])
            Excon.display_warning("A `unix://` proxy cannot carry an `#{@data[:scheme]}://` request. " +
                                  "Excon has no TLS support over a Unix socket, so the request is sent to the proxy in plain text.")
          end
        else
          unless uri.host && uri.port && uri.scheme
            raise Excon::Errors::ProxyParse, "Proxy is invalid"
          end
        end
      else
        raise Excon::Errors::ProxyParse, "Proxy is invalid"
      end

      if @data.has_key?(:proxy) && @data[:scheme] == 'http'
        @data[:headers]['Proxy-Connection'] ||= 'Keep-Alive'
        # https credentials happen in handshake
        if @data[:proxy].has_key?(:user) || @data[:proxy].has_key?(:password)
          user, pass = Utils.unescape_form(@data[:proxy][:user].to_s), Utils.unescape_form(@data[:proxy][:password].to_s)
          auth = ["#{user}:#{pass}"].pack('m').delete(Excon::CR_NL)
          @data[:headers]['Proxy-Authorization'] = 'Basic ' + auth
        end
      end
    end
  end
end
